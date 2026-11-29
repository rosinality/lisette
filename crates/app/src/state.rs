//! The app's state, and the work behind each action.
//!
//! Secrets never live in signals. The vault, the material to unlock again
//! offline, and what is typed into password and code fields sit in a
//! thread-local [`Store`] on the engine thread; signals hold only the phase,
//! messages and a version number that tells views the vault changed.
//!
//! Long work (the KDF, network) runs in [`blocking`] tasks spawned under the
//! root owner, so closing a page never cancels them halfway.

use std::{
    cell::RefCell,
    sync::{Mutex, mpsc},
};

use lisette_client::{
    Api, Endpoints, LISETTE_MACOS, TwoFactorProvider,
    config::Config,
    items::{Entry, Vault},
    session::{self, Offline, Prompts, UnlockError},
};
use lisette_core::Kdf;
use nsh_core::prelude::*;
use zeroize::Zeroizing;

/// Where the app signs in and keeps its settings.
#[derive(Clone)]
pub struct AppConfig {
    /// The server's services.
    pub endpoints: Endpoints,
    /// A short name for the server, used as the key for saved settings.
    pub server: &'static str,
    /// The settings directory.
    pub config: Config,
}

static APP_CONFIG: Mutex<Option<AppConfig>> = Mutex::new(None);

/// Sets where the app signs in. Call before the app starts.
pub fn configure(config: AppConfig) {
    *APP_CONFIG.lock().unwrap() = Some(config);
}

pub(crate) fn app_config() -> AppConfig {
    APP_CONFIG
        .lock()
        .unwrap()
        .clone()
        .expect("lisette_app::configure() runs before the app starts")
}

/// Which page shows.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(crate) enum Page {
    #[default]
    SignIn,
    Working,
    Code,
    Locked,
    Vault,
}

/// What the views read. No secrets.
#[derive(Clone, Default, PartialEq)]
pub(crate) struct Ui {
    pub page: Page,
    /// The working page's message, or the code page's question.
    pub message: String,
    /// The last error, shown on the sign-in and lock pages.
    pub error: Option<String>,
    /// Bumped whenever the vault in the store changes.
    pub version: u64,
}

pub(crate) fn ui() -> Signal<Ui> {
    global::<Ui>()
}

/// The list's query and selection.
#[derive(Clone, Default, PartialEq)]
pub(crate) struct ListState {
    pub query: String,
    pub selected: usize,
}

pub(crate) fn list_state() -> Signal<ListState> {
    global::<ListState>()
}

/// The sign-in form's non-secret fields, kept across page changes so a
/// failed sign-in does not clear them. Filled from the saved settings once.
#[derive(Clone, Default, PartialEq)]
pub(crate) struct Draft {
    pub loaded: bool,
    pub email: String,
    pub kdf: String,
}

pub(crate) fn draft() -> Signal<Draft> {
    let d = global::<Draft>();
    if !d.with_untracked(|d| d.loaded) {
        let cfg = app_config();
        let email = cfg.config.email().unwrap_or_default();
        let kdf = cfg
            .config
            .kdf(cfg.server, &email)
            .map(|k| k.to_string())
            .unwrap_or_default();
        d.set(Draft {
            loaded: true,
            email,
            kdf,
        });
    }
    d
}

#[derive(Default)]
struct Store {
    vault: Option<Vault>,
    offline: Option<Offline>,
    /// What the password field holds, read when the form is submitted.
    password: Zeroizing<String>,
    /// What the code field holds.
    code: Zeroizing<String>,
    /// Sends a typed code to the sign-in worker. Dropping it cancels.
    code_tx: Option<mpsc::Sender<Zeroizing<String>>>,
    /// The root component's owner, for tasks that outlive any page.
    root: Option<Owner>,
}

thread_local! {
    static STORE: RefCell<Store> = RefCell::default();
}

pub(crate) fn set_root_owner(owner: Owner) {
    STORE.with(|s| s.borrow_mut().root = Some(owner));
}

fn on_root(f: impl FnOnce()) {
    match STORE.with(|s| s.borrow().root) {
        Some(owner) => owner.run(f),
        None => f(),
    }
}

pub(crate) fn set_password(text: &str) {
    STORE.with(|s| s.borrow_mut().password = Zeroizing::new(text.to_owned()));
}

pub(crate) fn set_code(text: &str) {
    STORE.with(|s| s.borrow_mut().code = Zeroizing::new(text.to_owned()));
}

fn take_password() -> Zeroizing<String> {
    STORE.with(|s| std::mem::take(&mut s.borrow_mut().password))
}

/// The entries matching the query, in display order.
pub(crate) fn search(query: &str) -> Vec<Entry> {
    STORE.with(|s| {
        s.borrow()
            .vault
            .as_ref()
            .map(|v| v.search(query).into_iter().cloned().collect())
            .unwrap_or_default()
    })
}

/// How many items the vault has.
pub(crate) fn item_count() -> usize {
    STORE.with(|s| s.borrow().vault.as_ref().map_or(0, |v| v.entries().len()))
}

fn show(page: Page, message: &str) {
    ui().update(|u| {
        u.page = page;
        u.message = message.to_owned();
    });
}

fn fail(page: Page, error: String) {
    ui().update(|u| {
        u.page = page;
        u.error = Some(error);
        u.message.clear();
    });
}

fn opened(vault: Vault, offline: Option<Offline>) {
    STORE.with(|s| {
        let mut s = s.borrow_mut();
        s.vault = Some(vault);
        if offline.is_some() {
            s.offline = offline;
        }
    });
    list_state().set(ListState::default());
    ui().update(|u| {
        u.page = Page::Vault;
        u.error = None;
        u.message.clear();
        u.version += 1;
    });
}

/// Messages from the sign-in worker to the UI.
enum Msg {
    Note(String),
    Code(String),
}

/// Prompts for the sign-in worker: questions go to the UI through a
/// channel, and the worker waits for the typed code.
struct ChannelPrompts {
    msg: tokio::sync::mpsc::UnboundedSender<Msg>,
    codes: mpsc::Receiver<Zeroizing<String>>,
}

impl Prompts for ChannelPrompts {
    fn choose_two_factor(
        &mut self,
        providers: &[TwoFactorProvider],
    ) -> Result<TwoFactorProvider, String> {
        // Authenticator app first: it needs no email round trip.
        [
            TwoFactorProvider::Authenticator,
            TwoFactorProvider::YubiKey,
            TwoFactorProvider::Email,
        ]
        .into_iter()
        .find(|p| providers.contains(p))
        .ok_or_else(|| "no supported two-step method".into())
    }

    fn code(&mut self, label: &str) -> Result<Zeroizing<String>, String> {
        self.msg
            .send(Msg::Code(label.trim_end_matches([':', ' ']).to_owned()))
            .map_err(|_| "cancelled")?;
        self.codes
            .recv()
            .map_err(|_| "sign-in cancelled".to_owned())
    }

    fn note(&mut self, message: &str) {
        let _ = self.msg.send(Msg::Note(message.to_owned()));
    }
}

/// Signs in with the server, syncs, and opens the vault.
pub(crate) fn sign_in(email: String, kdf: Option<Kdf>) {
    if ui().with(|u| u.page) != Page::SignIn {
        return;
    }
    let password = take_password();
    if email.trim().is_empty() || password.is_empty() {
        fail(Page::SignIn, "Enter the email and master password.".into());
        return;
    }
    ui().update(|u| u.error = None);
    show(Page::Working, "Signing in…");
    let cfg = app_config();
    let (msg_tx, mut msg_rx) = tokio::sync::mpsc::unbounded_channel::<Msg>();
    let (code_tx, code_rx) = mpsc::channel::<Zeroizing<String>>();
    STORE.with(|s| s.borrow_mut().code_tx = Some(code_tx));

    on_root(|| {
        spawn(async move {
            while let Some(m) = msg_rx.recv().await {
                match m {
                    Msg::Note(n) => show(Page::Working, &n),
                    Msg::Code(q) => show(Page::Code, &q),
                }
            }
        });
        spawn(async move {
            let result = blocking(move || {
                let api = Api::new(
                    cfg.endpoints.clone(),
                    LISETTE_MACOS,
                    cfg.config.device_id()?,
                );
                let mut prompts = ChannelPrompts {
                    msg: msg_tx,
                    codes: code_rx,
                };
                let (vault, offline, d) =
                    session::open(&api, &email, &password, kdf, &mut prompts).map_err(|e| e.0)?;
                // Remember what worked. Failures here do not stop the sign-in.
                if let (Some(true), Some(k)) = (d.kdf_matches_login, d.login_kdf) {
                    let _ = cfg.config.save_kdf(cfg.server, &email, k);
                }
                let _ = cfg.config.save_email(&email);
                Ok::<_, String>((vault, offline))
            })
            .await;
            STORE.with(|s| s.borrow_mut().code_tx = None);
            match result {
                Ok(Ok((vault, offline))) => opened(vault, Some(offline)),
                Ok(Err(e)) => fail(Page::SignIn, e),
                Err(_) => fail(Page::SignIn, "sign-in stopped unexpectedly".into()),
            }
        });
    });
}

/// Sends the typed code to the waiting sign-in worker.
pub(crate) fn submit_code() {
    let code = STORE.with(|s| std::mem::take(&mut s.borrow_mut().code));
    let sent = STORE.with(|s| s.borrow().code_tx.as_ref().map(|tx| tx.send(code).is_ok()));
    if sent == Some(true) {
        show(Page::Working, "Checking the code…");
    }
}

/// Stops a sign-in waiting for a code.
pub(crate) fn cancel_sign_in() {
    // Dropping the sender makes the worker's wait fail, so it returns.
    STORE.with(|s| s.borrow_mut().code_tx = None);
    show(Page::Working, "Cancelling…");
}

/// Unlocks again with the master password, without the server.
pub(crate) fn unlock() {
    if ui().with(|u| u.page) != Page::Locked {
        return;
    }
    let password = take_password();
    let Some(offline) = STORE.with(|s| s.borrow_mut().offline.take()) else {
        fail(Page::SignIn, "Sign in again.".into());
        return;
    };
    ui().update(|u| u.error = None);
    show(Page::Working, "Unlocking…");
    on_root(|| {
        spawn(async move {
            let result = blocking(move || {
                let r = offline.unlock(&password);
                (offline, r)
            })
            .await;
            match result {
                Ok((offline, Ok(vault))) => {
                    STORE.with(|s| s.borrow_mut().offline = Some(offline));
                    opened(vault, None);
                }
                Ok((offline, Err(e))) => {
                    STORE.with(|s| s.borrow_mut().offline = Some(offline));
                    let msg = match e {
                        UnlockError::WrongPassword => "Wrong master password.".to_owned(),
                        UnlockError::Other(e) => e,
                    };
                    fail(Page::Locked, msg);
                }
                Err(_) => fail(
                    Page::SignIn,
                    "unlock stopped unexpectedly; sign in again".into(),
                ),
            }
        });
    });
}

/// Locks: drops the decrypted vault and its keys.
pub(crate) fn lock() {
    if ui().with(|u| u.page) != Page::Vault {
        return;
    }
    STORE.with(|s| s.borrow_mut().vault = None);
    list_state().set(ListState::default());
    ui().update(|u| {
        u.page = Page::Locked;
        u.error = None;
        u.version += 1;
    });
}

/// Signs out: forgets everything held for this account.
pub(crate) fn sign_out() {
    STORE.with(|s| {
        let mut s = s.borrow_mut();
        s.vault = None;
        s.offline = None;
    });
    list_state().set(ListState::default());
    ui().update(|u| {
        u.page = Page::SignIn;
        u.error = None;
        u.version += 1;
    });
}
