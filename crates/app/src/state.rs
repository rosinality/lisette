//! The app's state, and the work behind each action.
//!
//! Secrets never live in signals. The vault, the material to unlock again
//! offline, and what is typed into password and code fields sit in a
//! thread-local [`Store`] on the engine thread; signals hold only the phase,
//! messages and a version number that tells views the vault changed.
//!
//! Long work (the KDF, network, the Keychain) runs in [`blocking`] tasks
//! spawned under the root owner, so closing a page never cancels them
//! halfway.
//!
//! After each unlock, and on "Sync now", the vault syncs in the background
//! with the refresh token saved at sign-in ([`TokenStore`]). While unlocked,
//! it also checks every [`AppConfig::sync_interval`] whether the vault changed
//! on the server (one small request) and syncs only then. The access token
//! is reused while it is good, and dropped on lock. The newer sync replaces
//! the vault only when it decrypts with the user key in hand
//! ([`Offline::resync`]); a result that arrives after locking or signing out
//! is dropped.

use std::{
    cell::RefCell,
    sync::{Mutex, MutexGuard, mpsc},
    time::Duration,
};

use lisette_client::details::FieldPath;
use lisette_client::{
    Api, ApiError, Endpoints, LISETTE_MACOS, TwoFactorProvider,
    config::{AutoLock, Config},
    edit::{Draft as ItemDraft, Original, merge_saved},
    items::{Category, Entry, Kind, Vault},
    session::{self, Offline, Opened, Prompts, ResyncError, UnlockError},
};
use lisette_core::totp::Code;
use lisette_core::{
    Kdf,
    generator::{OsRandom, PassphraseRules, PasswordRules},
};
use nsh_core::prelude::*;
use zeroize::Zeroizing;

use crate::{
    biometrics::{BioError, Biometrics, Stored},
    clipboard::Clipboard,
    tokens::{TokenError, TokenStore},
};

/// Where the app signs in and keeps its settings.
#[derive(Clone)]
pub struct AppConfig {
    /// The server's services.
    pub endpoints: Endpoints,
    /// A short name for the server, used as the key for saved settings.
    pub server: &'static str,
    /// The settings directory.
    pub config: Config,
    /// Where copies go.
    pub clipboard: Clipboard,
    /// How long a copied secret stays on the clipboard.
    pub clipboard_clear: Duration,
    /// How long without keyboard or mouse use before the vault locks.
    pub auto_lock: Duration,
    /// Count idle time across the whole Mac (the app sets this) instead of
    /// only use of lisette's own windows (tests).
    pub mac_idle: bool,
    /// Where the refresh token is kept.
    pub tokens: TokenStore,
    /// How often an unlocked vault checks the server for changes.
    pub sync_interval: Duration,
    /// Touch ID and where its key is kept.
    pub biometrics: Biometrics,
    /// Give the keyboard back to the previous app after a quick-access copy.
    pub return_focus: bool,
    /// Whether the "Show in Charlotte" setting may start the socket server
    /// and install Charlotte's manifest (the app; tests use the handler
    /// without either).
    pub charlotte: bool,
    /// Whether website icons may be fetched from the server's icon service
    /// (the app; tests turn it on only where they serve icons).
    pub website_icons: bool,
    /// Whether the SSH agent setting may listen on a socket (the app, and
    /// the agent's tests).
    pub ssh_agent: bool,
    /// Where the SSH agent listens (a path of at most about 100 bytes).
    pub ssh_agent_socket: std::path::PathBuf,
    /// How long a signature waits for the person's answer.
    pub agent_ask_timeout: Duration,
    /// Dev only (the `shots` example): what the app does by itself once
    /// it starts, to show a page for a screenshot.
    #[cfg(feature = "shots")]
    pub demo: Option<Demo>,
}

/// Dev only: signs in as `email` with `password` and `kdf`, then selects
/// row `select` of the list, and locks again when `lock` is set.
#[cfg(feature = "shots")]
#[derive(Clone, Default)]
pub struct Demo {
    pub email: String,
    pub kdf: String,
    pub password: String,
    pub select: usize,
    pub query: String,
    pub lock: bool,
    pub stay_signed_out: bool,
    pub edit: bool,
    /// Turns Touch ID unlock on first (with fake biometrics).
    pub touch_id: bool,
    /// Opens "settings", "generator" or "quick" over the vault.
    pub open: String,
    /// Asks for the master password of the selected (re-prompt) item.
    pub ask: bool,
    /// Shows the selected item's password history.
    pub show_history: bool,
    /// A sync problem to show.
    pub sync_note: Option<String>,
    /// Chooses this many rows from the selected one on.
    pub mark: usize,
    /// Asks to move the chosen (or selected) items to the trash.
    pub trash: bool,
    /// "new": a folder's name asked; "delete": deleting the first folder
    /// asked.
    pub folder: String,
    /// "items": the chosen rows (or the selected one) dragged over Home;
    /// "folder": the last folder dragged above the first.
    pub drag: String,
    /// Shows the SSH agent's question about the selected item's key.
    pub agent_ask: bool,
}

/// Dev only: whether the demo shows the password history.
#[cfg(feature = "shots")]
pub(crate) fn demo_shows_history() -> bool {
    app_config().demo.is_some_and(|d| d.show_history)
}

#[cfg(feature = "shots")]
pub(crate) fn run_demo() {
    let Some(d) = app_config().demo else { return };
    if d.stay_signed_out {
        draft().update(|x| x.email = d.email.clone());
        return;
    }
    set_password(&d.password);
    sign_in(d.email.clone(), d.kdf.parse().ok());
    let seen = std::cell::Cell::new(false);
    effect(move || {
        if ui().with(|u| u.page) == Page::Vault && !seen.replace(true) {
            list_state().update(|l| {
                l.query = d.query.clone();
                l.selected = d.select;
            });
            if d.touch_id {
                toggle_touch_id();
            }
            if d.lock && !d.touch_id {
                lock();
            }
            if d.ask {
                ask_selected();
            }
            if let Some(n) = d.sync_note.clone() {
                ui().update(|u| u.sync_note = Some(n));
            }
            if d.mark >= 2 {
                press_row(d.select + d.mark - 1, false, true);
            }
            if d.trash {
                ask_trash_chosen();
            }
            let first = folders().first().map(|f| f.id.clone());
            match (d.folder.as_str(), first) {
                ("new", _) => begin_new_folder(),
                ("delete", Some(id)) => ask_delete_folder(&id),
                _ => {}
            }
            let ids: Vec<String> = folders().into_iter().map(|f| f.id).collect();
            match (d.drag.as_str(), ids.first(), ids.last()) {
                ("items", Some(first), _) => {
                    let l = list_state().with_untracked(|l| l.clone());
                    let items = if l.marked.is_empty() {
                        list(&l.category, &l.query)
                            .get(l.selected)
                            .map(|e| vec![e.id.clone()])
                            .unwrap_or_default()
                    } else {
                        l.marked
                    };
                    let over = ids.get(1).unwrap_or(first).clone();
                    crate::dnd::demo(crate::dnd::What::Items(items), Category::Folder(over));
                }
                ("folder", Some(first), Some(last)) => crate::dnd::demo(
                    crate::dnd::What::Folder(last.clone()),
                    Category::Folder(first.clone()),
                ),
                _ => {}
            }
            if d.agent_ask {
                let key = list(&Category::All, &d.query)
                    .get(d.select)
                    .map(|e| e.name.clone())
                    .unwrap_or_default();
                crate::agent::demo_ask(&key, "git");
            }
            match d.open.as_str() {
                "settings" => open_settings(),
                "generator" => open_generator(),
                "quick" => open_quick(),
                _ => {}
            }
            if d.edit {
                let id = list(&Category::All, &d.query)
                    .get(d.select)
                    .map(|e| e.id.clone());
                if let Some(id) = id {
                    begin_edit(&id);
                }
            }
        }
    });
    // Locks once Touch ID unlock is on, to show the lock page with it.
    if d.lock && d.touch_id {
        let locked = std::cell::Cell::new(false);
        effect(move || {
            if ui().with(|u| u.touch_id_on) && !locked.replace(true) {
                lock();
            }
        });
    }
}

impl AppConfig {
    /// The defaults: the system clipboard cleared after 30 s, auto-lock
    /// after 15 idle minutes (unless chosen in Settings), and the refresh token in memory only (the app
    /// chooses the Keychain; tests never touch it).
    pub fn new(endpoints: Endpoints, server: &'static str, config: Config) -> Self {
        let socket = config.dir().join("ssh-agent.sock");
        Self {
            endpoints,
            server,
            config,
            clipboard: Clipboard::Native,
            clipboard_clear: Duration::from_secs(30),
            auto_lock: Duration::from_secs(15 * 60),
            mac_idle: false,
            tokens: TokenStore::memory(),
            sync_interval: Duration::from_secs(15 * 60),
            biometrics: Biometrics::none(),
            return_focus: false,
            charlotte: false,
            website_icons: false,
            ssh_agent: false,
            ssh_agent_socket: socket,
            agent_ask_timeout: Duration::from_secs(60),
            #[cfg(feature = "shots")]
            demo: None,
        }
    }
}

static APP_CONFIG: Mutex<Option<AppConfig>> = Mutex::new(None);

/// The session's generation. Signing in or out moves it on, under this lock,
/// before touching the stored token; a sync worker writes or deletes the
/// token only under the lock and only if the generation is still the one it
/// started in. So a late worker never brings back a token after sign-out.
static SESSION: Mutex<u64> = Mutex::new(0);

fn session_lock() -> MutexGuard<'static, u64> {
    SESSION.lock().unwrap_or_else(|e| e.into_inner())
}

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
    /// A short status line on the vault page ("Password copied ...").
    pub notice: Option<String>,
    /// When the vault in hand was synced (Unix seconds), for "synced 3 h ago".
    pub synced_at: Option<u64>,
    /// The background sync's state, when there is something to say
    /// ("syncing…", why it did not sync).
    pub sync_note: Option<String>,
    /// Whether this Mac can use Touch ID.
    pub touch_id_available: bool,
    /// Whether Touch ID unlock is on for the account.
    pub touch_id_on: bool,
    /// Whether the master password unlocked since launch: Touch ID unlock
    /// works only after that.
    pub password_since_launch: bool,
}

/// "just now", "5 min ago", "3 h ago", "2 days ago".
pub(crate) fn ago(unix: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let s = now.saturating_sub(unix);
    match s {
        0..60 => "just now".into(),
        60..3600 => format!("{} min ago", s / 60),
        3600..86_400 => format!("{} h ago", s / 3600),
        _ => format!("{} days ago", s / 86_400),
    }
}

pub(crate) fn ui() -> Signal<Ui> {
    global::<Ui>()
}

/// The quick-access window: open or not, its own query and selection (the
/// main window's are left alone), and whether to show it again once an
/// unlock started from it succeeds (a Touch ID prompt takes the focus, and
/// the window closes when it loses it).
#[derive(Clone, Default, PartialEq)]
pub(crate) struct Quick {
    pub open: bool,
    pub query: String,
    pub selected: usize,
    pub reopen_after_unlock: bool,
    /// Why nothing was copied ("This item has no verification code.").
    pub note: Option<String>,
}

pub(crate) fn quick() -> Signal<Quick> {
    global::<Quick>()
}

/// Whether the main window is open. Closing it keeps lisette running in the
/// menu bar (with the vault as it was, auto-lock still counting).
#[derive(Clone, Copy, PartialEq)]
pub(crate) struct MainShown(pub bool);

impl Default for MainShown {
    fn default() -> Self {
        Self(true)
    }
}

pub(crate) fn main_shown() -> Signal<MainShown> {
    global::<MainShown>()
}

/// Shows the main window: opens it again, or brings it to the front.
pub(crate) fn show_main() {
    if main_shown().with_untracked(|m| m.0) {
        let _ = nsh_core::element::desktop::open_window(
            nsh_core::element::desktop::window().id("main"),
        );
    } else {
        main_shown().set(MainShown(true));
    }
}

/// Opens the quick-access window with an empty search, remembering which
/// app was in front.
pub(crate) fn open_quick() {
    let cfg = app_config();
    on_root(move || {
        spawn(async move {
            let previous = if cfg.return_focus {
                crate::focus::frontmost_other().await
            } else {
                None
            };
            STORE.with(|s| s.borrow_mut().previous_app = previous);
            ui().update(|u| u.error = None);
            quick().set(Quick {
                open: true,
                ..Default::default()
            });
        });
    });
}

/// Closes it; after a copy or Escape, gives the keyboard back to the app
/// that was in front.
pub(crate) fn close_quick(give_back: bool) {
    quick().update(|q| q.open = false);
    let previous = STORE.with(|s| s.borrow_mut().previous_app.take());
    if let (true, Some(pid)) = (give_back, previous) {
        on_root(move || {
            spawn(async move { crate::focus::activate(pid).await });
        });
    }
}

/// Unlocks with the password typed in the quick-access window.
pub(crate) fn quick_unlock() {
    quick().update(|q| q.reopen_after_unlock = true);
    unlock();
}

/// Unlocks with Touch ID from the quick-access window.
pub(crate) fn quick_unlock_touch_id() {
    quick().update(|q| q.reopen_after_unlock = true);
    unlock_touch_id();
}

/// Follows the page: once an unlock started from quick access opens the
/// vault, quick access shows again; any other outcome forgets it.
pub(crate) fn follow_quick(page: Page) {
    match page {
        Page::Working => {}
        Page::Vault => {
            if quick().with_untracked(|q| q.reopen_after_unlock) {
                quick().update(|q| {
                    q.reopen_after_unlock = false;
                    q.open = true;
                });
            }
        }
        _ => {
            if quick().with_untracked(|q| q.reopen_after_unlock) {
                quick().update(|q| q.reopen_after_unlock = false);
            }
        }
    }
}

/// The list's query and selection.
#[derive(Clone, Default, PartialEq)]
pub(crate) struct ListState {
    pub query: String,
    pub selected: usize,
    /// The items chosen together (⌘-click, Shift-click), by id; empty, or
    /// at least two. Only items the list shows: it is pruned as it changes.
    pub marked: Vec<String>,
    /// What the sidebar has chosen; a search ignores it.
    pub category: Category,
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
    /// The token of the last secret copied, while it may be on the clipboard.
    clip_token: Option<isize>,
    /// The task that clears it.
    clip_task: Option<Spawned<()>>,
    /// Auto-lock: ticks since the last keyboard or mouse use, and the ticker.
    idle_ticks: u32,
    idle_task: Option<Spawned<()>>,
    /// Moves on at every lock and sign-out: a sync result from an earlier
    /// generation is dropped.
    sync_gen: u64,
    /// The generation a sync is running in, if one is: one at a time.
    syncing: Option<u64>,
    /// The access token while unlocked, and until when to use it.
    access: Option<Access>,
    /// The server's revision date of the vault in hand, once known.
    revision: Option<i64>,
    /// The periodic check.
    sync_task: Option<Spawned<()>>,
    /// The app in front when quick access opened (its process id).
    previous_app: Option<i32>,
    /// The item being edited as it was synced (`None` for a new item).
    editing: Option<Original>,
    /// Counts saves: a sync that started before one is not taken (it could
    /// hold the item as it was), and runs again.
    writes: u64,
    /// What the re-prompt's master password field holds.
    reprompt_password: Zeroizing<String>,
    /// What the trash confirmation's master password field holds.
    trash_password: Zeroizing<String>,
    /// A move to a folder or a favorite change is with the server: no
    /// other starts meanwhile.
    changing: bool,
    /// The folders' order (lisette's own), once read from the settings.
    folder_order: Option<Vec<String>>,
    /// Numbers the editor's SSH key tasks; never goes back.
    ssh_tasks: u64,
}

/// An access token and when to stop using it.
#[derive(Clone)]
struct Access {
    token: Zeroizing<String>,
    until: std::time::Instant,
}

thread_local! {
    static STORE: RefCell<Store> = RefCell::default();
}

/// Opens on the lock page when there is a cached vault for this server:
/// unlocking then needs only the master password, no network. A cache for
/// another server, in an unknown format or damaged, is ignored.
pub(crate) fn load_cache() {
    let cfg = app_config();
    let Some(text) = cfg.config.cache() else {
        return;
    };
    let Ok((offline, server, email)) = Offline::from_cache(&text) else {
        return;
    };
    if server != cfg.server {
        return;
    }
    let synced_at = offline.synced_at();
    STORE.with(|s| s.borrow_mut().offline = Some(offline));
    let touch_id_on = cfg.config.touch_id(cfg.server, &email);
    draft().update(|d| d.email = email);
    ui().update(|u| {
        u.page = Page::Locked;
        u.synced_at = Some(synced_at);
        u.touch_id_on = touch_id_on;
        u.touch_id_available = cfg.biometrics.available();
    });
}

pub(crate) fn set_root_owner(owner: Owner) {
    STORE.with(|s| s.borrow_mut().root = Some(owner));
}

/// The session's generation: moves on at every lock and sign-out.
pub(crate) fn session_generation() -> u64 {
    STORE.with(|s| s.borrow().sync_gen)
}

pub(crate) fn on_root(f: impl FnOnce()) {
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

/// One line of the sidebar.
#[derive(Clone, PartialEq)]
pub(crate) struct SidebarItem {
    pub category: Category,
    pub label: String,
    pub count: usize,
    /// A heading to show above it ("Folders").
    pub heading: Option<&'static str>,
}

/// The sidebar: every item, favorites, each kind present, the folders and
/// the collections.
pub(crate) fn sidebar() -> Vec<SidebarItem> {
    let ordered = folders();
    STORE.with(|s| {
        let s = s.borrow();
        let Some(v) = s.vault.as_ref() else {
            return Vec::new();
        };
        let item = |category: Category, label: String, heading| {
            let count = v.count(&category);
            SidebarItem {
                category,
                label,
                count,
                heading,
            }
        };
        let mut out = vec![
            item(Category::All, "All items".into(), None),
            item(Category::Favorites, "Favorites".into(), None),
        ];
        let mut heading = Some("Kinds");
        for k in Kind::ALL {
            let i = item(Category::Kind(k), k.plural().into(), heading);
            if i.count > 0 {
                out.push(i);
                heading = None;
            }
        }
        // Always a "Folders" heading: it is where a folder is added.
        let mut heading = Some("Folders");
        for f in &ordered {
            out.push(item(
                Category::Folder(f.id.clone()),
                f.name.clone(),
                heading,
            ));
            heading = None;
        }
        out.push(item(Category::NoFolder, "No folder".into(), heading));
        let mut heading = Some("Collections");
        for c in v.collections() {
            out.push(item(
                Category::Collection(c.id.clone()),
                c.name.clone(),
                heading,
            ));
            heading = None;
        }
        out
    })
}

/// What the list shows: the search's matches among all items, or the
/// category's entries.
pub(crate) fn list(category: &Category, query: &str) -> Vec<Entry> {
    STORE.with(|s| {
        s.borrow()
            .vault
            .as_ref()
            .map(|v| v.list(category, query).into_iter().cloned().collect())
            .unwrap_or_default()
    })
}

/// Whether a category still exists in the vault (a sync may remove a
/// folder).
fn category_exists(category: &Category) -> bool {
    STORE.with(|s| {
        let s = s.borrow();
        let Some(v) = s.vault.as_ref() else {
            return false;
        };
        match category {
            Category::Folder(id) => v.folders().iter().any(|f| &f.id == id),
            Category::Collection(id) => v.collections().iter().any(|c| &c.id == id),
            _ => true,
        }
    })
}

/// The best `limit` entries matching the query among all items, best
/// first.
pub(crate) fn search_top(query: &str, limit: usize) -> Vec<Entry> {
    STORE.with(|s| {
        s.borrow()
            .vault
            .as_ref()
            .map(|v| v.search(query).into_iter().take(limit).cloned().collect())
            .unwrap_or_default()
    })
}

/// The open vault's entry `id`.
pub(crate) fn entry(id: &str) -> Option<Entry> {
    with_vault(|v| v.entries().iter().find(|e| e.id == id).cloned()).flatten()
}

/// The item's first website that opens in a browser, decrypted now.
pub(crate) fn website(id: &str) -> Option<String> {
    with_vault(|v| v.website(id)).flatten()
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
    forget_master();
    ui().update(|u| {
        u.page = Page::Vault;
        u.error = None;
        u.notice = None;
        u.message.clear();
        u.version += 1;
    });
    start_auto_lock();
    start_periodic_sync();
    crate::icons::refresh();
}

/// Checks the server for changes every [`AppConfig::sync_interval`] while
/// the vault is open.
fn start_periodic_sync() {
    let every = app_config().sync_interval;
    on_root(|| {
        let task = set_interval(every, || {
            if ui().with_untracked(|u| u.page) == Page::Vault {
                start_sync(SyncKind::Check);
            }
        });
        STORE.with(|s| {
            if let Some(old) = s.borrow_mut().sync_task.replace(task) {
                old.cancel();
            }
        });
    });
}

/// Forgets the session's in-memory parts and stops the timers (lock and
/// sign-out).
fn stop_session(s: &mut Store) {
    s.vault = None;
    s.reprompt_password = Zeroizing::default();
    s.editing = None;
    s.sync_gen += 1;
    s.access = None;
    s.revision = None;
    for t in [s.idle_task.take(), s.sync_task.take()]
        .into_iter()
        .flatten()
    {
        t.cancel();
    }
}

/// The auto-lock in force: the one chosen in Settings, or the default.
pub(crate) fn auto_lock_choice() -> Option<AutoLock> {
    app_config().config.auto_lock()
}

fn auto_lock_limit() -> Option<Duration> {
    match auto_lock_choice() {
        Some(AutoLock::Never) => None,
        Some(AutoLock::Minutes(m)) => Some(Duration::from_secs(u64::from(m) * 60)),
        None => Some(app_config().auto_lock),
    }
}

/// Starts (or restarts, with the current choice) the inactivity ticker. It
/// runs under the root owner. With [`AppConfig::mac_idle`] it reads the
/// Mac's idle time; otherwise it counts ticks since the last use of
/// lisette's windows ([`activity`]).
fn start_auto_lock() {
    let cfg = app_config();
    let Some(limit) = auto_lock_limit() else {
        if let Some(old) = STORE.with(|s| s.borrow_mut().idle_task.take()) {
            old.cancel();
        }
        return;
    };
    let tick = (limit / 30).clamp(Duration::from_secs(1), Duration::from_secs(30));
    let ticks_to_lock = (limit.as_millis() / tick.as_millis()).max(1) as u32;
    STORE.with(|s| s.borrow_mut().idle_ticks = 0);
    on_root(move || {
        let task = set_interval(tick, move || {
            let ticks = STORE.with(|s| {
                let mut s = s.borrow_mut();
                s.idle_ticks += 1;
                s.idle_ticks
            });
            let idle_enough = match cfg.mac_idle.then(crate::idle::mac_idle).flatten() {
                Some(idle) => idle >= limit,
                None => ticks >= ticks_to_lock,
            };
            if idle_enough {
                lock();
            }
        });
        STORE.with(|s| {
            if let Some(old) = s.borrow_mut().idle_task.replace(task) {
                old.cancel();
            }
        });
    });
}

/// The person used the keyboard or mouse: restart the auto-lock count.
pub(crate) fn activity() {
    STORE.with(|s| s.borrow_mut().idle_ticks = 0);
}

/// What can be copied from an item.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Field {
    Username,
    Password,
    Totp,
    /// A card's, identity's or SSH key's field, or a custom field
    /// (`secret`: behind the re-prompt, and cleared from the clipboard).
    Extra {
        path: FieldPath,
        secret: bool,
    },
}

impl Field {
    fn label(self, id: &str) -> String {
        match self {
            Field::Username => "Username".into(),
            Field::Password => "Password".into(),
            Field::Totp => "Verification code".into(),
            Field::Extra { path, .. } => {
                with_vault(|v| v.field_label(id, path)).unwrap_or_else(|| "Field".into())
            }
        }
    }

    /// Whether it is a secret: asked for behind the re-prompt, and cleared
    /// from the clipboard.
    fn secret(self) -> bool {
        match self {
            Field::Username => false,
            Field::Extra { secret, .. } => secret,
            _ => true,
        }
    }
}

/// The item's sections beyond a login's fields (no secret values in them).
pub(crate) fn sections(id: &str) -> Vec<lisette_client::details::Section> {
    with_vault(|v| v.sections(id)).unwrap_or_default()
}

/// A secret row's value, for revealing it: `None` before the item's
/// re-prompt.
pub(crate) fn extra_value(id: &str, path: FieldPath) -> Option<Zeroizing<String>> {
    if needs_master(id) {
        return None;
    }
    with_vault(|v| v.field(id, path)).flatten()
}

/// The list's second line for a card, an identity or an SSH key (a card's
/// last digits not while the item waits for its re-prompt).
pub(crate) fn subtitle(id: &str, reprompt: bool) -> Option<String> {
    with_vault(|v| v.subtitle(id, !reprompt)).flatten()
}

pub(crate) fn with_vault<R>(f: impl FnOnce(&Vault) -> R) -> Option<R> {
    STORE.with(|s| s.borrow().vault.as_ref().map(f))
}

/// The item's password, decrypted now, for revealing it. `None` too while
/// the item waits for its master password re-prompt.
pub(crate) fn password(id: &str) -> Option<Zeroizing<String>> {
    if needs_master(id) {
        return None;
    }
    with_vault(|v| v.password(id).ok().flatten()).flatten()
}

/// The item's notes, decrypted now (not before its re-prompt).
pub(crate) fn notes(id: &str) -> Option<Zeroizing<String>> {
    if needs_master(id) {
        return None;
    }
    with_vault(|v| v.notes(id).ok().flatten()).flatten()
}

/// The item's old passwords, newest first, with when each was replaced
/// (local time). Empty before its re-prompt.
pub(crate) fn password_history(id: &str) -> Vec<(String, Option<String>)> {
    if needs_master(id) {
        return Vec::new();
    }
    with_vault(|v| v.password_history(id).unwrap_or_default())
        .unwrap_or_default()
        .into_iter()
        .map(|h| {
            (
                h.password.to_string(),
                h.replaced.as_deref().map(local_time),
            )
        })
        .collect()
}

/// Copies the `n`th old password (cleared again as any secret is).
pub(crate) fn copy_old_password(id: &str, n: usize) {
    if needs_master(id) {
        ask_master(id, Pending::Show);
        return;
    }
    let old = with_vault(|v| v.password_history(id).ok())
        .flatten()
        .and_then(|mut h| (n < h.len()).then(|| h.swap_remove(n).password));
    match old {
        Some(p) => copy_value("Old password", p, true),
        None => notify("That old password is gone."),
    }
}

/// A server date (ISO 8601, UTC) in local time: "30 Nov 2026, 11:00". One
/// that does not parse is shown as it came.
pub(crate) fn local_time(iso: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(iso)
        .map(|t| {
            t.with_timezone(&chrono::Local)
                .format("%-d %b %Y, %H:%M")
                .to_string()
        })
        .unwrap_or_else(|_| iso.to_owned())
}

/// The item's current TOTP code (not before its re-prompt).
pub(crate) fn totp_code(id: &str) -> Option<Code> {
    if needs_master(id) {
        return None;
    }
    with_vault(|v| v.totp(id).ok().flatten().map(|t| t.code_now())).flatten()
}

/// Bitwarden's "Master password re-prompt" on an item: its password, code
/// and notes, and editing it, need the master password again (Touch ID
/// does not do). Once given, it holds for that item until another item is
/// selected, or lisette locks. Only ids here, no secrets.
#[derive(Clone, Default, PartialEq)]
pub(crate) struct Reprompt {
    /// The item the master password was given for.
    pub approved: Option<String>,
    /// The item that asks now (its field shows), and what to do once given.
    pub asking: Option<(String, Pending)>,
    /// The password is being checked.
    pub checking: bool,
    /// Why it was not taken ("Wrong master password.").
    pub error: Option<String>,
}

/// What to do once the re-prompt is answered.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Pending {
    /// Show the item's secrets.
    Show,
    /// Copy a field.
    Copy(Field),
    /// Open the editor.
    Edit,
}

pub(crate) fn reprompt() -> Signal<Reprompt> {
    global::<Reprompt>()
}

/// Whether the item needs its master password re-prompt before its secrets
/// are read. Untracked: for actions, not views.
pub(crate) fn needs_master(id: &str) -> bool {
    let flagged = with_vault(|v| v.entries().iter().any(|e| e.id == id && e.reprompt));
    flagged == Some(true) && reprompt().with_untracked(|r| r.approved.as_deref() != Some(id))
}

/// Asks for the master password for the item, then does `then`.
pub(crate) fn ask_master(id: &str, then: Pending) {
    reprompt().update(|r| {
        r.asking = Some((id.to_owned(), then));
        r.error = None;
    });
}

/// Asks for the selected item's master password, to show its secrets.
pub(crate) fn ask_selected() {
    let l = list_state().with_untracked(|l| l.clone());
    if let Some(e) = list(&l.category, &l.query).get(l.selected) {
        ask_master(&e.id, Pending::Show);
    }
}

/// Stops asking (the field's Cancel and Escape).
pub(crate) fn cancel_master() {
    STORE.with(|s| s.borrow_mut().reprompt_password = Zeroizing::default());
    reprompt().update(|r| {
        r.asking = None;
        r.error = None;
    });
}

/// Forgets any re-prompt given or asked (the window closed, a new unlock).
pub(crate) fn forget_master() {
    STORE.with(|s| s.borrow_mut().reprompt_password = Zeroizing::default());
    reprompt().set(Reprompt::default());
}

/// Another item is shown: what was given or asked for an earlier one goes.
pub(crate) fn item_shown(id: Option<&str>) {
    // Asked about one item, and now another shows: the question goes.
    let other = list_state().with_untracked(|l| l.marked.is_empty())
        && trash().with_untracked(|t| {
            !t.ids.is_empty() && !(t.ids.len() == 1 && Some(t.ids[0].as_str()) == id)
        });
    if other {
        cancel_trash();
    }
    let stale = reprompt().with_untracked(|r| {
        r.approved.as_deref().is_some_and(|a| Some(a) != id)
            || r.asking
                .as_ref()
                .is_some_and(|(a, _)| Some(a.as_str()) != id)
    });
    if stale {
        STORE.with(|s| s.borrow_mut().reprompt_password = Zeroizing::default());
        reprompt().update(|r| {
            if r.approved.as_deref() != id {
                r.approved = None;
            }
            if r.asking
                .as_ref()
                .is_some_and(|(a, _)| Some(a.as_str()) != id)
            {
                r.asking = None;
                r.error = None;
            }
        });
    }
}

pub(crate) fn set_reprompt_password(text: &str) {
    STORE.with(|s| s.borrow_mut().reprompt_password = Zeroizing::new(text.to_owned()));
}

/// Checks the re-prompt's master password locally, off the UI thread, then
/// does what was asked.
pub(crate) fn submit_master() {
    let Some((id, then)) =
        reprompt().with_untracked(|r| (!r.checking).then(|| r.asking.clone()).flatten())
    else {
        return;
    };
    let password = STORE.with(|s| std::mem::take(&mut s.borrow_mut().reprompt_password));
    let Some(check) = STORE.with(|s| s.borrow().offline.as_ref().map(|o| o.password_check()))
    else {
        return;
    };
    let generation = STORE.with(|s| s.borrow().sync_gen);
    reprompt().update(|r| {
        r.checking = true;
        r.error = None;
    });
    on_root(move || {
        spawn(async move {
            let result = blocking(move || check.verify(&password)).await;
            let current = STORE.with(|s| s.borrow().sync_gen == generation)
                && ui().with_untracked(|u| u.page) == Page::Vault
                && reprompt().with_untracked(|r| r.asking.as_ref().is_some_and(|(a, _)| *a == id));
            if !current {
                reprompt().update(|r| r.checking = false);
                return;
            }
            match result {
                Ok(Ok(())) => {
                    reprompt().update(|r| {
                        r.approved = Some(id.clone());
                        r.asking = None;
                        r.checking = false;
                        r.error = None;
                    });
                    match then {
                        Pending::Show => {}
                        Pending::Copy(field) => {
                            copy(field, &id);
                        }
                        Pending::Edit => begin_edit(&id),
                    }
                }
                Ok(Err(e)) => reprompt().update(|r| {
                    r.checking = false;
                    r.error = Some(match e {
                        UnlockError::WrongPassword => "Wrong master password.".to_owned(),
                        UnlockError::Other(e) => e,
                    });
                }),
                Err(_) => reprompt().update(|r| {
                    r.checking = false;
                    r.error = Some("The check stopped unexpectedly.".into());
                }),
            }
        });
    });
}

/// The value of a field of the item, decrypted now.
pub(crate) fn field_value(field: Field, id: &str) -> Option<Zeroizing<String>> {
    if field.secret() && needs_master(id) {
        return None;
    }
    match field {
        Field::Extra { path, .. } => with_vault(|v| v.field(id, path)).flatten(),
        Field::Username => with_vault(|v| {
            v.entries()
                .iter()
                .find(|e| e.id == id)
                .and_then(|e| e.username.clone())
                .map(Zeroizing::new)
        })
        .flatten(),
        Field::Password => password(id),
        Field::Totp => totp_code(id).map(|c| Zeroizing::new(c.code)),
    }
}

/// What a copy did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Copied {
    Yes,
    /// The item has nothing there.
    Empty,
    /// The item asks for the master password first: its field shows, and
    /// the copy happens once it is given.
    NeedsMaster,
}

/// Copies a field of the item, and clears the clipboard again after the
/// configured time unless something else was copied since.
pub(crate) fn copy(field: Field, id: &str) -> Copied {
    if field.secret() && needs_master(id) {
        ask_master(id, Pending::Copy(field));
        return Copied::NeedsMaster;
    }
    let Some(value) = field_value(field, id) else {
        notify(&format!("{} is empty.", field.label(id)));
        return Copied::Empty;
    };
    copy_value(field.label(id), value, field.secret());
    Copied::Yes
}

/// Copies a field now, for a caller that must know it is on the clipboard
/// before it answers (Charlotte).
#[cfg_attr(not(feature = "charlotte"), allow(dead_code))]
pub(crate) async fn copy_now(field: Field, id: &str) -> Result<(), String> {
    let value = field_value(field, id).ok_or_else(|| format!("{} is empty.", field.label(id)))?;
    if put_on_clipboard(field.label(id), value, field.secret()).await {
        Ok(())
    } else {
        Err("Copying failed.".into())
    }
}

/// Copies `value`. A secret is cleared from the clipboard after
/// [`AppConfig::clipboard_clear`] (if still there) and on lock.
pub(crate) fn copy_value(label: impl Into<String>, value: Zeroizing<String>, secret: bool) {
    let label = label.into();
    on_root(move || {
        spawn(async move {
            put_on_clipboard(label, value, secret).await;
        });
    });
}

/// Writes `value` to the clipboard and, for a secret, starts the timer
/// that clears it. True once it is there.
async fn put_on_clipboard(label: String, value: Zeroizing<String>, secret: bool) -> bool {
    let cfg = app_config();
    let Some(token) = cfg.clipboard.write(value, secret).await else {
        notify("Copying failed.");
        return false;
    };
    if !secret {
        notify(&format!("{label} copied."));
        return true;
    }
    STORE.with(|s| s.borrow_mut().clip_token = Some(token));
    let secs = cfg.clipboard_clear.as_secs();
    notify(&format!(
        "{label} copied. The clipboard clears in {secs} s."
    ));
    on_root(move || {
        let task = spawn(async move {
            timer(cfg.clipboard_clear).await;
            cfg.clipboard.clear_if(token).await;
            let ours = STORE.with(|s| {
                let mut s = s.borrow_mut();
                (s.clip_token == Some(token)).then(|| s.clip_token.take())
            });
            if ours.is_some() {
                notify("Clipboard cleared.");
            }
        });
        STORE.with(|s| {
            if let Some(old) = s.borrow_mut().clip_task.replace(task) {
                old.cancel();
            }
        });
    });
    true
}

/// The generator window and what it shows. The value is a secret on
/// screen: it is dropped when the window closes and on lock.
#[derive(Clone, Default, PartialEq)]
pub(crate) struct Generator {
    pub open: bool,
    pub passphrase: bool,
    pub rules: PasswordRules,
    pub phrase: PassphraseRules,
    pub value: String,
}

pub(crate) fn generator() -> Signal<Generator> {
    global::<Generator>()
}

/// Draws a new value with the current rules.
pub(crate) fn regenerate() {
    let (passphrase, rules, phrase) =
        generator().with_untracked(|g| (g.passphrase, g.rules, g.phrase.clone()));
    let made = if passphrase {
        lisette_core::generator::passphrase(&phrase, &mut OsRandom)
    } else {
        lisette_core::generator::password(&rules, &mut OsRandom)
    };
    let value = made.map(|v| v.to_string()).unwrap_or_default();
    generator().update(|g| g.value = value);
}

/// Opens the generator window with a fresh value.
pub(crate) fn open_generator() {
    generator().update(|g| g.open = true);
    regenerate();
}

/// Forgets the generated value (window closed, lock, sign-out).
pub(crate) fn forget_generated() {
    generator().update(|g| {
        g.value.clear();
        g.open = false;
    });
}

fn notify(message: &str) {
    ui().update(|u| u.notice = Some(message.to_owned()));
}

/// Clears a secret this app copied, now (on lock and quit).
fn clear_clipboard_now() {
    let token = STORE.with(|s| {
        let mut s = s.borrow_mut();
        if let Some(t) = s.clip_task.take() {
            t.cancel();
        }
        s.clip_token.take()
    });
    if let Some(token) = token {
        let cfg = app_config();
        on_root(move || {
            spawn(async move { cfg.clipboard.clear_if(token).await });
        });
    }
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
    if ui().with_untracked(|u| u.page) != Page::SignIn {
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
                let Opened {
                    vault,
                    offline,
                    diagnosis: d,
                    refresh_token,
                } = session::open(&api, &email, &password, kdf, &mut prompts).map_err(|e| e.0)?;
                // The session for background sync. A new sign-in starts a new
                // generation, so a sync still running for the old one cannot
                // overwrite or delete this token.
                {
                    let mut generation = session_lock();
                    *generation += 1;
                    let account = TokenStore::account(cfg.server, &email);
                    match &refresh_token {
                        Some(t) => {
                            let _ = cfg.tokens.set(&account, t);
                        }
                        None => {
                            let _ = cfg.tokens.delete(&account);
                        }
                    }
                }
                // Remember what worked. Failures here do not stop the sign-in.
                if let (Some(true), Some(k)) = (d.kdf_matches_login, d.login_kdf) {
                    let _ = cfg.config.save_kdf(cfg.server, &email, k);
                }
                let _ = cfg.config.save_email(&email);
                // A key kept from an earlier sign-in may be stale.
                let account = TokenStore::account(cfg.server, &email);
                let _ = cfg.biometrics.delete(&account);
                let _ = cfg.config.set_touch_id(cfg.server, &email, false);
                // The sealed vault, so the next start unlocks offline. A
                // failure only costs that: the sign-in still succeeds.
                let _ = cfg.config.save_cache(&offline.to_cache(cfg.server, &email));
                Ok::<_, String>((vault, offline))
            })
            .await;
            STORE.with(|s| s.borrow_mut().code_tx = None);
            match result {
                Ok(Ok((vault, offline))) => {
                    let synced_at = offline.synced_at();
                    let available = app_config().biometrics.available();
                    ui().update(|u| {
                        u.synced_at = Some(synced_at);
                        u.sync_note = None;
                        u.password_since_launch = true;
                        u.touch_id_on = false;
                        u.touch_id_available = available;
                    });
                    opened(vault, Some(offline));
                }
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
    if ui().with_untracked(|u| u.page) != Page::Locked {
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
                    ui().update(|u| u.password_since_launch = true);
                    opened(vault, None);
                    start_sync(SyncKind::Full);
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
    if ui().with_untracked(|u| u.page) != Page::Vault {
        return;
    }
    STORE.with(|s| stop_session(&mut s.borrow_mut()));
    crate::icons::forget();
    clear_clipboard_now();
    forget_generated();
    editor().set(Editor::default());
    reprompt().set(Reprompt::default());
    list_state().set(ListState::default());
    cancel_trash();
    folder_edit().set(FolderEdit::default());
    crate::dnd::cancel();
    crate::agent::forget();
    ui().update(|u| {
        u.sync_note = None;
        u.page = Page::Locked;
        u.error = None;
        u.notice = None;
        u.version += 1;
    });
}

/// Signs out: forgets everything held for this account.
pub(crate) fn sign_out() {
    STORE.with(|s| {
        let mut s = s.borrow_mut();
        stop_session(&mut s);
        s.offline = None;
        // Signing out forgets the cached vault too, and the folders' order.
        let _ = app_config().config.remove_cache();
        let _ = app_config().config.remove_folder_order();
        s.folder_order = None;
    });
    crate::icons::delete();
    clear_clipboard_now();
    forget_generated();
    editor().set(Editor::default());
    reprompt().set(Reprompt::default());
    cancel_trash();
    folder_edit().set(FolderEdit::default());
    crate::dnd::cancel();
    crate::agent::forget();
    // And the saved session, off the UI thread: the Keychain may prompt.
    let cfg = app_config();
    let account = TokenStore::account(cfg.server, &draft().with_untracked(|d| d.email.clone()));
    on_root(move || {
        spawn(async move {
            let _ = blocking(move || {
                let mut generation = session_lock();
                *generation += 1;
                let _ = cfg.biometrics.delete(&account);
                cfg.tokens.delete(&account)
            })
            .await;
        });
    });
    let cfg = app_config();
    let _ = cfg.config.set_touch_id(
        cfg.server,
        &draft().with_untracked(|d| d.email.clone()),
        false,
    );
    list_state().set(ListState::default());
    ui().update(|u| {
        u.sync_note = None;
        u.touch_id_on = false;
        u.page = Page::SignIn;
        u.error = None;
        u.version += 1;
    });
}

/// Why a background sync did not happen.
enum SyncFail {
    /// No session saved (signed in before sync came in, or the Keychain
    /// item was removed).
    NoSession,
    /// The server refused the saved session; it was deleted.
    Expired,
    /// Anything else (offline, server error, Keychain denied): the session
    /// is kept for next time.
    Other(String),
}

/// What a sync does.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SyncKind {
    /// Downloads the vault (after unlock, "Sync now"). Says so while it runs.
    Full,
    /// Asks whether the vault changed and downloads it only then (the
    /// periodic check). Quiet unless something goes wrong.
    Check,
}

/// What came back from the server.
enum Fetched {
    /// The vault did not change since the last sync.
    Unchanged,
    /// The vault, as of `revision` (when the server said).
    Changed(serde_json::Value),
}

/// The network half of a sync, run off the UI thread. Uses the access token
/// in hand while it is good; otherwise (or when the server no longer takes
/// it) gets a new one with the saved refresh token, keeping a rotated
/// refresh token. Returns the access token for next time, and the server's
/// revision date when it gave one.
fn fetch_sync(
    cfg: &AppConfig,
    account: &str,
    kind: SyncKind,
    access: Option<Access>,
    known_revision: Option<i64>,
) -> (Option<Access>, Option<i64>, Result<Fetched, SyncFail>) {
    let device = match cfg.config.device_id() {
        Ok(d) => d,
        Err(e) => return (access, None, Err(SyncFail::Other(e))),
    };
    let api = Api::new(cfg.endpoints.clone(), LISETTE_MACOS, device);
    let usable = access.filter(|a| a.until > std::time::Instant::now());
    let reused = usable.is_some();
    let mut access = match usable {
        Some(a) => a,
        None => match new_access(cfg, &api, account) {
            Ok(a) => a,
            Err(e) => return (None, None, Err(e)),
        },
    };
    let mut revision = api.revision_date(&access.token);
    if reused && revision == Err(ApiError::Unauthorized) {
        // Revoked or expired early: one new access token, one more try.
        access = match new_access(cfg, &api, account) {
            Ok(a) => a,
            Err(e) => return (None, None, Err(e)),
        };
        revision = api.revision_date(&access.token);
    }
    let revision = match revision {
        Ok(r) => Some(r),
        Err(e) if kind == SyncKind::Check => {
            return (Some(access), None, Err(SyncFail::Other(e.to_string())));
        }
        // A full sync goes ahead without it.
        Err(_) => None,
    };
    if kind == SyncKind::Check && revision.is_some() && revision == known_revision {
        return (Some(access), revision, Ok(Fetched::Unchanged));
    }
    let result = api
        .sync(&access.token)
        .map(Fetched::Changed)
        .map_err(|e| SyncFail::Other(e.to_string()));
    (Some(access), revision, result)
}

/// A new access token from the saved refresh token.
fn new_access(cfg: &AppConfig, api: &Api, account: &str) -> Result<Access, SyncFail> {
    let generation = *session_lock();
    let token = match cfg.tokens.get(account) {
        Ok(t) => t,
        Err(TokenError::NotFound) => return Err(SyncFail::NoSession),
        Err(TokenError::Unavailable(e)) => return Err(SyncFail::Other(e)),
    };
    let fresh = match api.refresh(&token) {
        Ok(r) => r,
        Err(ApiError::SessionExpired) => {
            // Delete only the token that was refused: another sync (after a
            // quick lock and unlock) may have saved a rotated one meanwhile.
            let current = session_lock();
            let still_ours = cfg
                .tokens
                .get(account)
                .is_ok_and(|t| t.as_str() == token.as_str());
            if *current != generation || !still_ours {
                return Err(SyncFail::Other(
                    "the server refused an older session".into(),
                ));
            }
            let _ = cfg.tokens.delete(account);
            return Err(SyncFail::Expired);
        }
        Err(e) => return Err(SyncFail::Other(e.to_string())),
    };
    if let Some(rotated) = &fresh.refresh_token
        && rotated.as_str() != token.as_str()
    {
        let current = session_lock();
        if *current != generation {
            return Err(SyncFail::Other("signed out".into()));
        }
        cfg.tokens
            .set(account, rotated)
            .map_err(|e| SyncFail::Other(format!("saving the session: {e}")))?;
    }
    // Stop using it a little before the server does.
    let life = fresh.expires_in.unwrap_or(3600).saturating_sub(300).max(60);
    Ok(Access {
        token: fresh.access_token,
        until: std::time::Instant::now() + Duration::from_secs(life),
    })
}

/// "Sync now": downloads the vault whether or not it changed.
pub(crate) fn sync_now() {
    if ui().with_untracked(|u| u.page) == Page::Vault {
        start_sync(SyncKind::Full);
    }
}

/// Starts a sync in the background, unless one is already running.
fn start_sync(kind: SyncKind) {
    let cfg = app_config();
    let account = TokenStore::account(cfg.server, &draft().with_untracked(|d| d.email.clone()));
    let started = STORE.with(|s| {
        let mut s = s.borrow_mut();
        if s.syncing == Some(s.sync_gen) {
            return None;
        }
        s.syncing = Some(s.sync_gen);
        Some((s.sync_gen, s.access.clone(), s.revision, s.writes))
    });
    let Some((generation, access, known, writes)) = started else {
        return;
    };
    if kind == SyncKind::Full {
        ui().update(|u| u.sync_note = Some("syncing…".into()));
    }
    on_root(move || {
        spawn(async move {
            let result = blocking(move || fetch_sync(&cfg, &account, kind, access, known)).await;
            let current = STORE.with(|s| {
                let mut s = s.borrow_mut();
                if s.syncing == Some(generation) {
                    s.syncing = None;
                }
                s.sync_gen == generation
            }) && ui().with_untracked(|u| u.page) == Page::Vault;
            if !current {
                return;
            }
            let (access, revision, result) = match result {
                Ok(r) => r,
                Err(_) => (
                    None,
                    None,
                    Err(SyncFail::Other("the sync stopped unexpectedly".into())),
                ),
            };
            STORE.with(|s| s.borrow_mut().access = access);
            let note = match result {
                Ok(Fetched::Unchanged) => {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .ok();
                    ui().update(|u| u.synced_at = now.or(u.synced_at));
                    None
                }
                Ok(Fetched::Changed(_)) if STORE.with(|s| s.borrow().writes) != writes => {
                    // Fetched before a save landed: it may hold the item as
                    // it was. Fetch again.
                    start_sync(SyncKind::Full);
                    return;
                }
                Ok(Fetched::Changed(sync)) => {
                    let note = apply_sync(&sync);
                    if note.is_none() {
                        STORE.with(|s| s.borrow_mut().revision = revision);
                    }
                    note
                }
                Err(SyncFail::NoSession) => {
                    Some("not syncing: sign out and in once to turn sync on".to_owned())
                }
                Err(SyncFail::Expired) => {
                    Some("not syncing: the session expired; sign out and in again".to_owned())
                }
                Err(SyncFail::Other(e)) => Some(format!("not synced: {e}")),
            };
            ui().update(|u| u.sync_note = note);
        });
    });
}

/// Puts a newer sync in place of the vault, keeping the query and the
/// selected item. Returns a note when it was not taken.
fn apply_sync(sync: &serde_json::Value) -> Option<String> {
    let before = list_state().with_untracked(|l| l.clone());
    let selected_id = list(&before.category, &before.query)
        .get(before.selected)
        .map(|e| e.id.clone());
    let taken = STORE.with(|s| {
        let mut s = s.borrow_mut();
        let (Some(vault), Some(offline)) = (s.vault.as_ref(), s.offline.as_ref()) else {
            return Err(None);
        };
        let (vault, offline) = offline.resync(vault, sync).map_err(|e| {
            Some(match e {
                ResyncError::KeysChanged => {
                    "not synced: the master password or keys changed; sign out and in again"
                        .to_owned()
                }
                e => format!("not synced: {e}"),
            })
        })?;
        s.vault = Some(vault);
        s.offline = Some(offline);
        Ok(())
    });
    if let Err(note) = taken {
        return note;
    }
    let cfg = app_config();
    let email = draft().with_untracked(|d| d.email.clone());
    let (cache, synced_at) = STORE.with(|s| {
        let s = s.borrow();
        let o = s.offline.as_ref().expect("just set");
        (o.to_cache(cfg.server, &email), o.synced_at())
    });
    let _ = cfg.config.save_cache(&cache);
    crate::icons::refresh();
    let category = if category_exists(&before.category) {
        before.category.clone()
    } else {
        Category::All
    };
    let rows = list(&category, &before.query);
    let selected = selected_id
        .and_then(|id| rows.iter().position(|e| e.id == id))
        .unwrap_or_else(|| before.selected.min(rows.len().saturating_sub(1)));
    batch(|| {
        list_state().update(|l| {
            l.selected = selected;
            l.category = category;
        });
        ui().update(|u| {
            u.version += 1;
            u.synced_at = Some(synced_at);
        });
    });
    None
}

fn current_account() -> (AppConfig, String, String) {
    let cfg = app_config();
    let email = draft().with_untracked(|d| d.email.clone());
    let account = TokenStore::account(cfg.server, &email);
    (cfg, email, account)
}

/// Turns Touch ID unlock on (after a Touch ID check) or off, for the open
/// vault.
pub(crate) fn toggle_touch_id() {
    if ui().with_untracked(|u| u.page) != Page::Vault {
        return;
    }
    let (cfg, email, account) = current_account();
    if ui().with_untracked(|u| u.touch_id_on) {
        let _ = cfg.config.set_touch_id(cfg.server, &email, false);
        ui().update(|u| u.touch_id_on = false);
        notify("Touch ID unlock is off.");
        on_root(move || {
            spawn(async move {
                let _ = blocking(move || cfg.biometrics.delete(&account)).await;
            });
        });
        return;
    }
    let Some(key) = with_vault(|v| v.user_key_bytes()) else {
        return;
    };
    let generation = STORE.with(|s| s.borrow().sync_gen);
    let account2 = account.clone();
    on_root(move || {
        spawn(async move {
            let bio = cfg.biometrics.clone();
            let result = blocking(move || {
                let state = bio.authenticate("turn on Touch ID unlock")?;
                bio.store(&account, &Stored { key, state })
                    .map_err(BioError::Failed)
            })
            .await;
            if STORE.with(|s| s.borrow().sync_gen) != generation {
                // Locked meanwhile: take back a key stored just now, so
                // Touch ID stays off until turned on again.
                if matches!(result, Ok(Ok(()))) {
                    let bio = cfg.biometrics.clone();
                    let _ = blocking(move || bio.delete(&account2)).await;
                }
                return;
            }
            match result {
                Ok(Ok(())) => {
                    let _ = cfg.config.set_touch_id(cfg.server, &email, true);
                    ui().update(|u| u.touch_id_on = true);
                    notify("Touch ID unlock is on.");
                }
                Ok(Err(BioError::Cancelled)) => notify("Touch ID unlock stays off."),
                Ok(Err(BioError::Unavailable(e) | BioError::Failed(e))) => {
                    notify(&format!("Touch ID unlock stays off: {e}"))
                }
                Err(_) => notify("Touch ID unlock stays off."),
            }
        });
    });
}

/// Whether Touch ID can unlock now (it is on, and the master password
/// unlocked once since launch).
pub(crate) fn touch_id_ready() -> bool {
    ui().with_untracked(|u| u.page == Page::Locked && u.touch_id_on && u.password_since_launch)
}

/// Shows the main window in front, with item `id` selected when given
/// (unless an edit is open: its draft stays as it is).
pub(crate) fn show_item(id: Option<&str>) {
    if let Some(id) = id
        && !editing()
    {
        let at = list(&Category::All, "").iter().position(|e| e.id == id);
        list_state().set(ListState {
            selected: at.unwrap_or(0),
            ..Default::default()
        });
    }
    show_main();
    if app_config().return_focus {
        on_root(|| {
            spawn(crate::focus::activate_self());
        });
    }
}

/// Unlocks with Touch ID: the prompt, then the key from the Keychain.
pub(crate) fn unlock_touch_id() {
    if !touch_id_ready() {
        return;
    }
    let Some(offline) = STORE.with(|s| s.borrow_mut().offline.take()) else {
        return;
    };
    let (cfg, email, account) = current_account();
    ui().update(|u| u.error = None);
    show(Page::Working, "Waiting for Touch ID…");
    on_root(move || {
        spawn(async move {
            let bio = cfg.biometrics.clone();
            let result = blocking(move || {
                let r = (|| {
                    let state = bio
                        .authenticate("unlock your vault")
                        .map_err(|e| (e, false))?;
                    let stored = bio
                        .load(&account)
                        .map_err(|_| (BioError::Failed("the stored key is gone".into()), true))?;
                    if stored.state != state {
                        // Fingerprints were added or removed since.
                        let _ = bio.delete(&account);
                        return Err((
                            BioError::Failed(
                                "the enrolled fingerprints changed since Touch ID unlock was \
                                 turned on. Unlock with the master password and turn it on again"
                                    .into(),
                            ),
                            true,
                        ));
                    }
                    offline
                        .unlock_with_user_key(&stored.key)
                        .map_err(|e| (BioError::Failed(e.to_string()), true))
                })();
                (offline, r)
            })
            .await;
            match result {
                Ok((offline, Ok(vault))) => {
                    STORE.with(|s| s.borrow_mut().offline = Some(offline));
                    opened(vault, None);
                    start_sync(SyncKind::Full);
                }
                Ok((offline, Err((e, turn_off)))) => {
                    STORE.with(|s| s.borrow_mut().offline = Some(offline));
                    if turn_off {
                        let _ = cfg.config.set_touch_id(cfg.server, &email, false);
                        ui().update(|u| u.touch_id_on = false);
                    }
                    let msg = match e {
                        BioError::Cancelled => "Touch ID cancelled.".to_owned(),
                        BioError::Unavailable(e) => format!("Touch ID is not available: {e}"),
                        BioError::Failed(e) => format!("Touch ID unlock failed: {e}"),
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

/// The Settings window and its shortcut recorder.
#[derive(Clone, Default, PartialEq)]
pub(crate) struct Settings {
    pub open: bool,
    pub recording: bool,
    /// The quick-access shortcut in use, as a keystroke.
    pub shortcut: Option<String>,
    /// What happened to the last change, or why the saved one is not active.
    pub note: Option<String>,
    /// What the last auto-lock change did.
    pub auto_lock_note: Option<String>,
    /// What the Charlotte setting did, or why it is not reachable.
    pub charlotte_note: Option<String>,
    /// What the SSH agent setting did, or why it is not listening.
    pub ssh_agent_note: Option<String>,
    /// Moves on when a saved setting changes, for views that read files.
    pub version: u64,
}

pub(crate) fn settings() -> Signal<Settings> {
    global::<Settings>()
}

/// Chooses when the vault locks by itself, and applies it at once.
pub(crate) fn set_auto_lock(choice: AutoLock) {
    let cfg = app_config();
    let note = match cfg.config.save_auto_lock(choice) {
        Ok(()) => match choice {
            AutoLock::Never => {
                "Lisette locks only when the Mac sleeps, on Lock (⌘L), or on quit.".to_owned()
            }
            m => format!("Lisette locks after {} without use of the Mac.", m.label()),
        },
        Err(e) => format!("Not saved: {e}"),
    };
    settings().update(|s| {
        s.auto_lock_note = Some(note);
        s.version += 1;
    });
    if ui().with_untracked(|u| u.page) == Page::Vault {
        start_auto_lock();
    }
}

/// Opens the Settings window.
pub(crate) fn open_settings() {
    settings().update(|s| {
        s.open = true;
        s.recording = false;
    });
}

/// A keystroke's label as macOS writes it (`⌥⇧Space`).
pub(crate) fn shortcut_label(keystroke: &str) -> String {
    nsh_core::desktop::Shortcut::parse(keystroke, true)
        .map(|s| s.label_for(nsh_core::platform::Os::MacOs))
        .unwrap_or_else(|_| keystroke.to_owned())
}

/// The keystroke a key press makes, for the recorder: `Ok(None)` while only
/// modifiers are down, an error for a key without Command, Control or
/// Option (it would take the key from every app).
pub(crate) fn keystroke_of(ev: &KeyEvent) -> Result<Option<String>, String> {
    let m = ev.modifiers;
    keystroke_from(ev.code.as_ref(), [m.ctrl, m.alt, m.shift, m.cmd])
}

/// [`keystroke_of`] from the key's physical code and the modifiers held
/// (Control, Option, Shift, Command).
fn keystroke_from(
    code: &str,
    [ctrl, alt, shift, cmd]: [bool; 4],
) -> Result<Option<String>, String> {
    let key = match code {
        c if c.starts_with("Key") && c.len() == 4 => c[3..].to_ascii_lowercase(),
        c if c.starts_with("Digit") && c.len() == 6 => c[5..].to_owned(),
        c if c.starts_with('F') && c[1..].parse::<u8>().is_ok_and(|n| (1..=20).contains(&n)) => {
            c.to_ascii_lowercase()
        }
        "Space" => "space".into(),
        "Minus" => "-".into(),
        "Equal" => "=".into(),
        "BracketLeft" => "[".into(),
        "BracketRight" => "]".into(),
        "Semicolon" => ";".into(),
        "Quote" => "'".into(),
        "Comma" => ",".into(),
        "Period" => ".".into(),
        "Slash" => "/".into(),
        "Backslash" => "\\".into(),
        "Backquote" => "`".into(),
        "Enter" => "enter".into(),
        "ArrowUp" => "up".into(),
        "ArrowDown" => "down".into(),
        "ArrowLeft" => "left".into(),
        "ArrowRight" => "right".into(),
        c if c.starts_with("Shift")
            || c.starts_with("Control")
            || c.starts_with("Alt")
            || c.starts_with("Meta")
            || c == "CapsLock"
            || c == "Fn" =>
        {
            return Ok(None);
        }
        _ => return Err("That key cannot be a shortcut.".into()),
    };
    if !(cmd || ctrl || alt) {
        // Typing (a keystroke's name, say): not a shortcut press.
        return Ok(None);
    }
    let mut parts = Vec::new();
    for (on, name) in [(ctrl, "ctrl"), (alt, "alt"), (shift, "shift"), (cmd, "cmd")] {
        if on {
            parts.push(name);
        }
    }
    let keystroke = format!("{}+{key}", parts.join("+"));
    nsh_core::desktop::Shortcut::parse(&keystroke, true).map_err(|e| e.0)?;
    Ok(Some(keystroke))
}

/// A keystroke typed by name (`alt+shift+space`), checked as a recorded one is.
pub(crate) fn keystroke_text(text: &str) -> Result<String, String> {
    let t = text.trim().to_ascii_lowercase();
    let shortcut = nsh_core::desktop::Shortcut::parse(&t, true).map_err(|e| e.0)?;
    let names: Vec<&str> = t.split('+').collect();
    let has = |n: &[&str]| names[..names.len() - 1].iter().any(|x| n.contains(x));
    if !(has(&[
        "cmd", "command", "meta", "mod", "ctrl", "control", "alt", "option", "opt",
    ])) {
        return Err("Use Command, Control or Option with the key.".into());
    }
    let _ = shortcut;
    Ok(t)
}

/// Registers the saved shortcut at start (none by default).
pub(crate) fn load_shortcut() {
    let Some(keystroke) = app_config().config.shortcut() else {
        return;
    };
    settings().update(|s| s.shortcut = Some(keystroke.clone()));
    on_root(move || {
        let answer = nsh_core::element::desktop::register_global_shortcut(&keystroke, open_quick);
        spawn(async move {
            if !answer.await {
                let label = shortcut_label(&keystroke);
                settings().update(|s| {
                    s.note = Some(format!(
                        "{label} is not active: another app or the system uses it. Choose another."
                    ))
                });
            }
        });
    });
}

/// Sets the quick-access shortcut (`None` clears it). A keystroke another
/// app or the system holds is refused, and the one before stays.
pub(crate) fn set_shortcut(keystroke: Option<String>) {
    use nsh_core::element::desktop::{register_global_shortcut, unregister_global_shortcut};
    let old = settings().with_untracked(|s| s.shortcut.clone());
    settings().update(|s| s.recording = false);
    // Registered right here under the root owner: a shortcut lives as long
    // as the owner it was registered under, so never from inside a task.
    on_root(move || {
        if let Some(o) = &old {
            unregister_global_shortcut(o);
        }
        let cfg = app_config();
        let Some(new) = keystroke else {
            let _ = cfg.config.save_shortcut(None);
            settings().update(|s| {
                s.shortcut = None;
                s.note = Some("Quick access has no shortcut.".into());
            });
            return;
        };
        let answer = register_global_shortcut(&new, open_quick);
        spawn(async move {
            let label = shortcut_label(&new);
            if answer.await {
                let _ = cfg.config.save_shortcut(Some(&new));
                settings().update(|s| {
                    s.shortcut = Some(new);
                    s.note = Some(format!("{label} opens quick access."));
                });
                return;
            }
            // Taken: the one before comes back.
            if let Some(o) = old {
                on_root(move || {
                    drop(register_global_shortcut(&o, open_quick));
                });
            }
            settings().update(|s| {
                s.note = Some(format!(
                    "{label} is taken by another app or the system. Choose another."
                ))
            });
        });
    });
}

#[cfg(test)]
mod tests {
    use super::keystroke_from;

    #[test]
    fn recorded_keys_become_keystrokes() {
        let none = [false; 4];
        let alt_shift = [false, true, true, false];
        let cmd = [false, false, false, true];
        assert_eq!(
            keystroke_from("Space", alt_shift),
            Ok(Some("alt+shift+space".into()))
        );
        assert_eq!(
            keystroke_from("KeyK", [true, false, false, true]),
            Ok(Some("ctrl+cmd+k".into()))
        );
        assert_eq!(keystroke_from("Digit1", cmd), Ok(Some("cmd+1".into())));
        assert_eq!(
            keystroke_from("F5", alt_shift),
            Ok(Some("alt+shift+f5".into()))
        );
        assert_eq!(keystroke_from("Slash", cmd), Ok(Some("cmd+/".into())));
        // Modifiers alone: keep listening.
        assert_eq!(keystroke_from("ShiftLeft", alt_shift), Ok(None));
        assert_eq!(keystroke_from("MetaRight", cmd), Ok(None));
        // A key alone, or with Shift only, is typing, not a shortcut.
        assert_eq!(keystroke_from("KeyA", none), Ok(None));
        assert_eq!(
            keystroke_from("KeyA", [false, false, true, false]),
            Ok(None)
        );
        assert!(keystroke_from("Escape", cmd).is_err());
        // Typed by name: the same rule.
        assert_eq!(
            super::keystroke_text(" Alt+Shift+Space "),
            Ok("alt+shift+space".into())
        );
        assert!(super::keystroke_text("shift+k").is_err());
        assert!(super::keystroke_text("k").is_err());
        assert!(super::keystroke_text("alt+nope").is_err());
        assert_eq!(super::shortcut_label("alt+shift+space"), "⌥⇧Space");
    }
}

// ---- Editing ---------------------------------------------------------

/// The editor: the draft (decrypted; it is on screen anyway) and how the
/// save is going. Dropped on lock and sign-out.
#[derive(Clone, Default, PartialEq)]
pub(crate) struct Editor {
    pub open: bool,
    /// A new item rather than a change.
    pub new: bool,
    pub draft: ItemDraft,
    pub saving: bool,
    pub error: Option<String>,
    pub show_password: bool,
    pub show_generator: bool,
    /// The SSH key being made or imported for this draft, by task number:
    /// a task's key goes only into the draft that started it.
    pub ssh_task: Option<u64>,
    /// An existing item's key was replaced in the draft.
    pub ssh_replaced: bool,
    /// The SSH key import form is open, with what was pasted and its
    /// passphrase.
    pub ssh_import: bool,
    pub ssh_text: Zeroizing<String>,
    pub ssh_passphrase: Zeroizing<String>,
}

pub(crate) fn editor() -> Signal<Editor> {
    global::<Editor>()
}

pub(crate) fn editing() -> bool {
    editor().with_untracked(|e| e.open)
}

/// Edits an item, if lisette can carry all of it; otherwise says why.
pub(crate) fn begin_edit(id: &str) {
    // A move or a favorite on its way: the draft would hold the item as it
    // was, and saving it would undo that.
    if STORE.with(|s| s.borrow().changing) {
        notify("A change is on its way; edit again in a moment.");
        return;
    }
    if needs_master(id) {
        ask_master(id, Pending::Edit);
        return;
    }
    match with_vault(|v| v.begin_edit(id)) {
        Some(Ok((original, draft))) => {
            STORE.with(|s| s.borrow_mut().editing = Some(original));
            editor().set(Editor {
                open: true,
                draft,
                ..Default::default()
            });
        }
        Some(Err(why)) => notify(&why),
        None => {}
    }
}

/// Starts a new item (a login), in the folder being shown if one is.
pub(crate) fn new_item() {
    if ui().with_untracked(|u| u.page) != Page::Vault {
        return;
    }
    // Never over a draft (or a save still on its way).
    if editing() {
        editor()
            .update(|e| e.error = Some("Save or cancel this item before starting another.".into()));
        return;
    }
    let mut draft = ItemDraft::new(Kind::Login);
    if let Category::Folder(id) = list_state().with_untracked(|l| l.category.clone()) {
        draft.folder_id = Some(id);
    }
    STORE.with(|s| s.borrow_mut().editing = None);
    editor().set(Editor {
        open: true,
        new: true,
        draft,
        ..Default::default()
    });
}

/// Leaves the editor without saving.
pub(crate) fn cancel_edit() {
    STORE.with(|s| s.borrow_mut().editing = None);
    editor().set(Editor::default());
}

/// The folders in the order shown (the sidebar, the editor's folder
/// choice): as arranged in lisette, then the others by name.
pub(crate) fn folders() -> Vec<lisette_client::items::Group> {
    let mut all = with_vault(|v| v.folders().to_vec()).unwrap_or_default();
    let order = folder_order();
    let rank = |id: &str| order.iter().position(|o| o == id).unwrap_or(usize::MAX);
    // Stable: those not arranged keep the vault's order, by name.
    all.sort_by_key(|f| rank(&f.id));
    all
}

/// The folders' order as saved, read once.
fn folder_order() -> Vec<String> {
    if let Some(o) = STORE.with(|s| s.borrow().folder_order.clone()) {
        return o;
    }
    let o = app_config().config.folder_order();
    STORE.with(|s| s.borrow_mut().folder_order = Some(o.clone()));
    o
}

/// Puts folder `id` at `place` among the others (0: first), as dragged
/// in the sidebar. Only lisette shows this order: Bitwarden keeps none.
pub(crate) fn place_folder(id: &str, place: usize) {
    let mut ids: Vec<String> = folders().into_iter().map(|f| f.id).collect();
    let Some(from) = ids.iter().position(|i| i == id) else {
        return;
    };
    let moved = ids.remove(from);
    let place = place.min(ids.len());
    ids.insert(place, moved);
    if place == from {
        return;
    }
    let _ = app_config().config.save_folder_order(&ids);
    STORE.with(|s| s.borrow_mut().folder_order = Some(ids));
    ui().update(|u| u.version += 1);
}

/// Moves folder `id` one place up (`-1`) or down (`1`).
pub(crate) fn shift_folder(id: &str, by: isize) {
    let ids: Vec<String> = folders().into_iter().map(|f| f.id).collect();
    if let Some(at) = ids.iter().position(|i| i == id) {
        let to = at as isize + by;
        if (0..ids.len() as isize).contains(&to) {
            place_folder(id, to as usize);
        }
    }
}

/// Where folder `id` is among the folders, and how many there are.
pub(crate) fn folder_place(id: &str) -> Option<(usize, usize)> {
    let ids: Vec<String> = folders().into_iter().map(|f| f.id).collect();
    ids.iter().position(|i| i == id).map(|at| (at, ids.len()))
}

/// A folder's name.
pub(crate) fn folder_name(id: &str) -> Option<String> {
    with_vault(|v| {
        v.folders()
            .iter()
            .find(|f| f.id == id)
            .map(|f| f.name.clone())
    })
    .flatten()
}

enum Write {
    Put {
        id: String,
        body: serde_json::Value,
    },
    Post {
        body: serde_json::Value,
    },
    /// Moves items to the trash; answered with `Null`.
    Trash {
        ids: Vec<String>,
    },
    /// Creates a folder (its name sealed).
    FolderPost {
        name: String,
    },
    /// Renames a folder.
    FolderPut {
        id: String,
        name: String,
    },
    /// Deletes a folder; answered with `Null`.
    FolderDelete {
        id: String,
    },
    /// Moves items into a folder (`None`: out of any); answered with
    /// `Null`.
    Move {
        ids: Vec<String>,
        folder: Option<String>,
    },
    /// Sets the favorite of items (each with its folder, which goes with
    /// it); answered with the items, in order.
    Favorite {
        items: Vec<(String, Option<String>)>,
        favorite: bool,
    },
}

/// The network half of a save, off the UI thread: the access token in
/// hand, or a new one; after a 401 one new token and one more try. Never
/// tried again after a network failure: the server may have taken it.
fn send_write(
    cfg: &AppConfig,
    account: &str,
    access: Option<Access>,
    write: &Write,
) -> (Option<Access>, Result<serde_json::Value, (String, bool)>) {
    let device = match cfg.config.device_id() {
        Ok(d) => d,
        Err(e) => return (access, Err((e, false))),
    };
    let api = Api::new(cfg.endpoints.clone(), LISETTE_MACOS, device);
    let fail = |e: SyncFail| match e {
        SyncFail::NoSession => (
            "Saving needs a session: sign out and in once, then try again.".to_owned(),
            false,
        ),
        SyncFail::Expired => (
            "The session expired: sign out and in again, then try again.".to_owned(),
            false,
        ),
        SyncFail::Other(e) => (format!("Not saved: {e}"), false),
    };
    let usable = access.filter(|a| a.until > std::time::Instant::now());
    let reused = usable.is_some();
    let mut access = match usable {
        Some(a) => a,
        None => match new_access(cfg, &api, account) {
            Ok(a) => a,
            Err(e) => return (None, Err(fail(e))),
        },
    };
    let send = |token: &str| match write {
        Write::Put { id, body } => api.put_cipher(token, id, body),
        Write::Post { body } => api.post_cipher(token, body),
        Write::Trash { ids } => api
            .trash_ciphers(token, ids)
            .map(|()| serde_json::Value::Null),
        Write::FolderPost { name } => api.post_folder(token, name),
        Write::FolderPut { id, name } => api.put_folder(token, id, name),
        Write::FolderDelete { id } => api
            .delete_folder(token, id)
            .map(|()| serde_json::Value::Null),
        Write::Move { ids, folder } => api
            .move_ciphers(token, ids, folder.as_deref())
            .map(|()| serde_json::Value::Null),
        Write::Favorite { items, favorite } => items
            .iter()
            .map(|(id, folder)| api.put_cipher_partial(token, id, folder.as_deref(), *favorite))
            .collect::<Result<Vec<_>, _>>()
            .map(serde_json::Value::Array),
    };
    let (not_done, done) = match write {
        Write::Trash { .. } => ("Not moved to the Trash", "moved to the Trash"),
        Write::Move { .. } => ("Not moved", "moved"),
        Write::Favorite { .. } => ("Not changed", "changed"),
        _ => ("Not saved", "saved"),
    };
    let mut result = send(&access.token);
    if reused && result == Err(ApiError::Unauthorized) {
        access = match new_access(cfg, &api, account) {
            Ok(a) => a,
            Err(e) => return (None, Err(fail(e))),
        };
        result = send(&access.token);
    }
    let result = result.map_err(|e| match e {
        ApiError::Network(_) => (
            format!("{e}. It may or may not have been {done}; Lisette syncs to find out."),
            true,
        ),
        // `lastKnownRevisionDate` was older than the server's: the item
        // changed elsewhere since the edit began. Saving over it would undo
        // that change, so the draft stays and a sync brings the new version.
        ApiError::Refused(m) if m.to_lowercase().contains("out of date") => (
            "Not saved: this item was changed elsewhere since you began editing. \
             Your changes are still here; Lisette syncs the new version. \
             Cancel and edit again to start from it."
                .to_owned(),
            true,
        ),
        ApiError::Refused(m) => (format!("The server refused the change: {m}"), false),
        e => (format!("{not_done}: {e}"), false),
    });
    (Some(access), result)
}

/// Saves the editor's draft: encrypts here, sends in the background, then
/// takes the server's answer into the vault and the sealed copy and
/// selects the item.
pub(crate) fn save_edit() {
    let (open, saving, draft, new) =
        editor().with_untracked(|e| (e.open, e.saving, e.draft.clone(), e.new));
    if !open || saving {
        return;
    }
    let original = STORE.with(|s| s.borrow().editing.clone());
    let built = with_vault(|v| match (&original, new) {
        (Some(o), false) => v.edit_request(o, &draft).map(|body| Write::Put {
            id: o.id().to_owned(),
            body,
        }),
        (_, true) => v.create_request(&draft).map(|body| Write::Post { body }),
        (None, false) => Err("Nothing is being edited.".to_owned()),
    });
    let write = match built {
        Some(Ok(w)) => w,
        Some(Err(why)) => {
            editor().update(|e| e.error = Some(why));
            return;
        }
        None => return,
    };
    editor().update(|e| {
        e.saving = true;
        e.error = None;
    });
    let (cfg, _, account) = current_account();
    let (generation, access) = STORE.with(|s| {
        let s = s.borrow();
        (s.sync_gen, s.access.clone())
    });
    on_root(move || {
        spawn(async move {
            let sent = blocking(move || send_write(&cfg, &account, access, &write)).await;
            let current = STORE.with(|s| s.borrow().sync_gen == generation)
                && ui().with_untracked(|u| u.page) == Page::Vault;
            if !current {
                // Locked or signed out meanwhile: the next sync shows it.
                return;
            }
            let (access, result) = match sent {
                Ok(r) => r,
                Err(_) => (
                    None,
                    Err(("The save stopped unexpectedly.".to_owned(), true)),
                ),
            };
            STORE.with(|s| s.borrow_mut().access = access);
            match result {
                Ok(reply) => saved(original.as_ref(), &reply),
                Err((why, check)) => {
                    editor().update(|e| {
                        e.saving = false;
                        e.error = Some(why);
                    });
                    if check {
                        start_sync(SyncKind::Full);
                    }
                }
            }
        });
    });
}

/// Takes a saved item into the vault and the sealed copy.
fn saved(original: Option<&Original>, reply: &serde_json::Value) {
    let item = merge_saved(original, reply);
    let id = item
        .get("id")
        .and_then(|i| i.as_str())
        .unwrap_or("")
        .to_owned();
    let taken = STORE.with(|s| {
        let mut s = s.borrow_mut();
        s.writes += 1;
        s.editing = None;
        let (Some(vault), Some(offline)) = (s.vault.as_ref(), s.offline.as_ref()) else {
            return false;
        };
        match offline.with_item(vault, &item) {
            Ok((vault, offline)) => {
                s.vault = Some(vault);
                s.offline = Some(offline);
                true
            }
            Err(_) => false,
        }
    });
    if taken {
        crate::icons::refresh();
    }
    editor().set(Editor::default());
    if !taken {
        // Saved on the server; a full sync brings it.
        notify("Saved. Syncing to show it.");
        start_sync(SyncKind::Full);
        return;
    }
    let cfg = app_config();
    let email = draft().with_untracked(|d| d.email.clone());
    if let Some(cache) = STORE.with(|s| {
        s.borrow()
            .offline
            .as_ref()
            .map(|o| o.to_cache(cfg.server, &email))
    }) {
        let _ = cfg.config.save_cache(&cache);
    }
    // Show it: in the current list if it is there, otherwise in all items.
    let (mut category, query) =
        list_state().with_untracked(|l| (l.category.clone(), l.query.clone()));
    let mut at = list(&category, &query).iter().position(|e| e.id == id);
    if at.is_none() {
        category = Category::All;
        at = list(&category, "").iter().position(|e| e.id == id);
    }
    batch(|| {
        list_state().update(|l| {
            if l.category != category {
                l.category = category;
                l.query.clear();
            }
            l.selected = at.unwrap_or(0);
            l.marked.clear();
        });
        ui().update(|u| u.version += 1);
        notify("Saved.");
    });
}

// Choosing several items, and moving them to the trash.

/// A press on the list's row at `index`: alone it selects the row; with ⌘
/// it adds the row to the chosen items or takes it out; with Shift it
/// chooses every row from the selected one to it.
pub(crate) fn press_row(index: usize, cmd: bool, shift: bool) {
    let (category, query) = list_state().with_untracked(|l| (l.category.clone(), l.query.clone()));
    let ids: Vec<String> = list(&category, &query).into_iter().map(|e| e.id).collect();
    let Some(id) = ids.get(index).cloned() else {
        return;
    };
    cancel_trash();
    list_state().update(|l| {
        if shift {
            let from = l.selected.min(ids.len().saturating_sub(1));
            let (a, b) = (from.min(index), from.max(index));
            l.marked = ids[a..=b].to_vec();
        } else if cmd {
            let mut marked = if l.marked.is_empty() {
                ids.get(l.selected).cloned().into_iter().collect()
            } else {
                std::mem::take(&mut l.marked)
            };
            match marked.iter().position(|m| *m == id) {
                Some(at) => {
                    marked.remove(at);
                }
                None => marked.push(id),
            }
            l.selected = match marked.as_slice() {
                // Back to one: that one is selected.
                [only] => ids.iter().position(|i| i == only).unwrap_or(index),
                _ => index,
            };
            l.marked = marked;
        } else {
            l.marked.clear();
            l.selected = index;
        }
        if l.marked.len() < 2 {
            l.marked.clear();
        }
    });
}

/// Chooses every item the list shows.
pub(crate) fn mark_all() {
    cancel_trash();
    let (category, query) = list_state().with_untracked(|l| (l.category.clone(), l.query.clone()));
    let ids: Vec<String> = list(&category, &query).into_iter().map(|e| e.id).collect();
    list_state().update(|l| l.marked = if ids.len() < 2 { Vec::new() } else { ids });
}

/// Back to the one selected item.
pub(crate) fn clear_marks() {
    cancel_trash();
    list_state().update(|l| l.marked.clear());
}

/// Keeps only the chosen items the list still shows (`shown`: its ids).
pub(crate) fn prune_marks(shown: &[String]) {
    // A question about an item the list no longer shows goes.
    if trash().with_untracked(|t| t.ids.iter().any(|i| !shown.contains(i))) {
        cancel_trash();
    }
    let keep = list_state().with_untracked(|l| {
        let kept: Vec<String> = l
            .marked
            .iter()
            .filter(|m| shown.contains(m))
            .cloned()
            .collect();
        (kept.len() != l.marked.len()).then_some(kept)
    });
    if let Some(mut kept) = keep {
        if kept.len() < 2 {
            kept.clear();
        }
        list_state().update(|l| l.marked = kept);
        // What was being confirmed is no longer what is chosen.
        cancel_trash();
    }
}

/// Moving items to the trash: what is being confirmed, and how it goes.
#[derive(Clone, Default, PartialEq)]
pub(crate) struct Trash {
    /// The items asked about, by id; empty: nothing is being confirmed.
    pub ids: Vec<String>,
    /// Their names, for the question.
    pub names: Vec<String>,
    /// Some of them ask for the master password first.
    pub needs_master: bool,
    /// Checking the password or waiting for the server.
    pub working: bool,
    pub error: Option<String>,
}

pub(crate) fn trash() -> Signal<Trash> {
    global::<Trash>()
}

/// Asks to move these items (the chosen ones, or the one shown) to the
/// trash: only those the list shows.
pub(crate) fn ask_trash(ids: Vec<String>) {
    let (category, query) = list_state().with_untracked(|l| (l.category.clone(), l.query.clone()));
    let shown: Vec<Entry> = list(&category, &query)
        .into_iter()
        .filter(|e| ids.contains(&e.id))
        .collect();
    if shown.is_empty() {
        return;
    }
    STORE.with(|s| s.borrow_mut().trash_password = Zeroizing::default());
    trash().set(Trash {
        ids: shown.iter().map(|e| e.id.clone()).collect(),
        names: shown.iter().map(|e| e.name.clone()).collect(),
        needs_master: shown.iter().any(|e| e.reprompt),
        working: false,
        error: None,
    });
}

/// Asks about the chosen items, or the selected one.
pub(crate) fn ask_trash_chosen() {
    let l = list_state().with_untracked(|l| l.clone());
    let ids = if l.marked.is_empty() {
        list(&l.category, &l.query)
            .get(l.selected)
            .map(|e| vec![e.id.clone()])
            .unwrap_or_default()
    } else {
        l.marked
    };
    ask_trash(ids);
}

pub(crate) fn cancel_trash() {
    STORE.with(|s| s.borrow_mut().trash_password = Zeroizing::default());
    if trash().with_untracked(|t| *t != Trash::default()) {
        trash().set(Trash::default());
    }
}

pub(crate) fn set_trash_password(text: &str) {
    STORE.with(|s| s.borrow_mut().trash_password = Zeroizing::new(text.to_owned()));
}

/// The confirmation's "Move to Trash": checks the master password if an
/// item asks for it, then sends, in the background.
pub(crate) fn confirm_trash() {
    let Some((ids, needs_master)) = trash().with_untracked(|t| {
        (!t.working && !t.ids.is_empty()).then(|| (t.ids.clone(), t.needs_master))
    }) else {
        return;
    };
    // Only what the list shows, still.
    let (category, query) = list_state().with_untracked(|l| (l.category.clone(), l.query.clone()));
    let shown: Vec<String> = list(&category, &query).into_iter().map(|e| e.id).collect();
    if ids.iter().any(|i| !shown.contains(i)) {
        cancel_trash();
        return;
    }
    let check = if needs_master {
        // A copy: the field still shows it, to fix a typo and try again.
        let password = STORE.with(|s| s.borrow().trash_password.clone());
        if password.is_empty() {
            trash().update(|t| t.error = Some("Enter your master password.".into()));
            return;
        }
        let Some(check) = STORE.with(|s| s.borrow().offline.as_ref().map(|o| o.password_check()))
        else {
            return;
        };
        Some((check, password))
    } else {
        None
    };
    trash().update(|t| {
        t.working = true;
        t.error = None;
    });
    let (cfg, _, account) = current_account();
    let (generation, access) = STORE.with(|s| {
        let s = s.borrow();
        (s.sync_gen, s.access.clone())
    });
    let asked = ids.clone();
    on_root(move || {
        spawn(async move {
            let still = |asked: &Vec<String>| {
                STORE.with(|s| s.borrow().sync_gen == generation)
                    && ui().with_untracked(|u| u.page) == Page::Vault
                    && trash().with_untracked(|t| t.working && t.ids == *asked)
            };
            if let Some((check, password)) = check {
                let checked = blocking(move || check.verify(&password)).await;
                if !still(&asked) {
                    return;
                }
                let why = match checked {
                    Ok(Ok(())) => None,
                    Ok(Err(UnlockError::WrongPassword)) => Some("Wrong master password.".into()),
                    Ok(Err(UnlockError::Other(e))) => Some(e),
                    Err(_) => Some("The check stopped unexpectedly.".into()),
                };
                if let Some(why) = why {
                    trash().update(|t| {
                        t.working = false;
                        t.error = Some(why);
                    });
                    return;
                }
            }
            let write = Write::Trash { ids: ids.clone() };
            let sent = blocking(move || send_write(&cfg, &account, access, &write)).await;
            if !(STORE.with(|s| s.borrow().sync_gen == generation)
                && ui().with_untracked(|u| u.page) == Page::Vault)
            {
                // Locked or signed out meanwhile: the next sync shows it.
                return;
            }
            let (access, result) = match sent {
                Ok(r) => r,
                Err(_) => (None, Err(("Stopped unexpectedly.".to_owned(), true))),
            };
            STORE.with(|s| s.borrow_mut().access = access);
            match result {
                Ok(_) => trashed(&ids),
                Err((why, _)) => {
                    trash().update(|t| {
                        t.working = false;
                        t.error = Some(why);
                    });
                    // Some may have gone anyway (a network failure, or a
                    // later request of more than 500 refused): ask.
                    start_sync(SyncKind::Full);
                }
            }
        });
    });
}

/// The server took the items to the trash: out of the vault and the sealed
/// copy now, then a sync, since the server skips without a word what the
/// account may not delete.
fn trashed(ids: &[String]) {
    let when = lisette_client::edit::now_rfc3339();
    STORE.with(|s| {
        let mut s = s.borrow_mut();
        s.writes += 1;
        let (Some(vault), Some(offline)) = (s.vault.as_ref(), s.offline.as_ref()) else {
            return;
        };
        if let Ok((vault, offline)) = offline.with_deleted(vault, ids, &when) {
            s.vault = Some(vault);
            s.offline = Some(offline);
        }
    });
    let cfg = app_config();
    let email = draft().with_untracked(|d| d.email.clone());
    if let Some(cache) = STORE.with(|s| {
        s.borrow()
            .offline
            .as_ref()
            .map(|o| o.to_cache(cfg.server, &email))
    }) {
        let _ = cfg.config.save_cache(&cache);
    }
    let n = ids.len();
    STORE.with(|s| s.borrow_mut().trash_password = Zeroizing::default());
    batch(|| {
        trash().set(Trash::default());
        list_state().update(|l| {
            l.marked.clear();
            let shown = list(&l.category, &l.query).len();
            l.selected = l.selected.min(shown.saturating_sub(1));
        });
        ui().update(|u| u.version += 1);
        notify(&if n == 1 {
            "Moved to the Trash.".to_owned()
        } else {
            format!("Moved {n} items to the Trash.")
        });
    });
    start_sync(SyncKind::Full);
}

// Adding, renaming and deleting folders.

/// What is being done to a folder in the sidebar.
#[derive(Clone, Default, PartialEq, Debug)]
pub(crate) enum FolderTask {
    #[default]
    Nothing,
    /// A new folder's name is being typed.
    New,
    /// The folder with this id is being renamed.
    Rename(String),
    /// Deleting the folder with this id is asked.
    Delete(String),
}

#[derive(Clone, Default, PartialEq)]
pub(crate) struct FolderEdit {
    pub task: FolderTask,
    /// The name typed (a new folder, a rename).
    pub name: String,
    /// Waiting for the server.
    pub working: bool,
    pub error: Option<String>,
}

pub(crate) fn folder_edit() -> Signal<FolderEdit> {
    global::<FolderEdit>()
}

fn begin_folder(task: FolderTask, name: String) {
    if ui().with_untracked(|u| u.page) != Page::Vault || folder_edit().with_untracked(|f| f.working)
    {
        return;
    }
    folder_edit().set(FolderEdit {
        task,
        name,
        working: false,
        error: None,
    });
}

pub(crate) fn begin_new_folder() {
    begin_folder(FolderTask::New, String::new());
}

pub(crate) fn begin_rename_folder(id: &str) {
    let name = folder_name(id).unwrap_or_default();
    begin_folder(FolderTask::Rename(id.to_owned()), name);
}

pub(crate) fn ask_delete_folder(id: &str) {
    begin_folder(FolderTask::Delete(id.to_owned()), String::new());
}

pub(crate) fn set_folder_name(text: &str) {
    folder_edit().update(|f| f.name = text.to_owned());
}

pub(crate) fn cancel_folder() {
    if folder_edit().with_untracked(|f| !f.working) {
        folder_edit().set(FolderEdit::default());
    }
}

/// How many items the folder holds.
pub(crate) fn folder_count(id: &str) -> usize {
    with_vault(|v| v.count(&Category::Folder(id.to_owned()))).unwrap_or(0)
}

/// Sends the folder's new name, or its deletion, in the background.
pub(crate) fn submit_folder() {
    let Some((task, name)) = folder_edit().with_untracked(|f| {
        (!f.working && f.task != FolderTask::Nothing)
            .then(|| (f.task.clone(), f.name.trim().to_owned()))
    }) else {
        return;
    };
    let write = match &task {
        FolderTask::Nothing => return,
        FolderTask::Delete(id) => Write::FolderDelete { id: id.clone() },
        FolderTask::New | FolderTask::Rename(_) => {
            if name.is_empty() {
                folder_edit().update(|f| f.error = Some("Give the folder a name.".into()));
                return;
            }
            if let FolderTask::Rename(id) = &task
                && folder_name(id).as_deref() == Some(name.as_str())
            {
                // Unchanged: nothing to send.
                folder_edit().set(FolderEdit::default());
                return;
            }
            let sealed = match with_vault(|v| v.seal_folder_name(&name)) {
                Some(Ok(n)) => n,
                Some(Err(e)) => {
                    folder_edit().update(|f| f.error = Some(e.to_string()));
                    return;
                }
                None => return,
            };
            match &task {
                FolderTask::Rename(id) => Write::FolderPut {
                    id: id.clone(),
                    name: sealed,
                },
                _ => Write::FolderPost { name: sealed },
            }
        }
    };
    folder_edit().update(|f| {
        f.working = true;
        f.error = None;
    });
    let (cfg, _, account) = current_account();
    let (generation, access) = STORE.with(|s| {
        let s = s.borrow();
        (s.sync_gen, s.access.clone())
    });
    on_root(move || {
        spawn(async move {
            let sent = blocking(move || send_write(&cfg, &account, access, &write)).await;
            if !(STORE.with(|s| s.borrow().sync_gen == generation)
                && ui().with_untracked(|u| u.page) == Page::Vault)
            {
                return;
            }
            let (access, result) = match sent {
                Ok(r) => r,
                Err(_) => (None, Err(("Stopped unexpectedly.".to_owned(), true))),
            };
            STORE.with(|s| s.borrow_mut().access = access);
            match result {
                Ok(reply) => folder_done(&task, &reply),
                Err((why, check)) => {
                    folder_edit().update(|f| {
                        f.working = false;
                        f.error = Some(why);
                    });
                    if check {
                        start_sync(SyncKind::Full);
                    }
                }
            }
        });
    });
}

/// The server took the change: into the vault and the sealed copy.
fn folder_done(task: &FolderTask, reply: &serde_json::Value) {
    let taken = STORE.with(|s| {
        let mut s = s.borrow_mut();
        s.writes += 1;
        let (Some(vault), Some(offline)) = (s.vault.as_ref(), s.offline.as_ref()) else {
            return false;
        };
        let changed = match task {
            FolderTask::Delete(id) => offline.without_folder(vault, id),
            _ => offline.with_folder(vault, reply),
        };
        match changed {
            Ok((vault, offline)) => {
                s.vault = Some(vault);
                s.offline = Some(offline);
                true
            }
            Err(_) => false,
        }
    });
    if taken {
        let cfg = app_config();
        let email = draft().with_untracked(|d| d.email.clone());
        if let Some(cache) = STORE.with(|s| {
            s.borrow()
                .offline
                .as_ref()
                .map(|o| o.to_cache(cfg.server, &email))
        }) {
            let _ = cfg.config.save_cache(&cache);
        }
    }
    let new_id = reply.get("id").and_then(|i| i.as_str()).map(str::to_owned);
    batch(|| {
        folder_edit().set(FolderEdit::default());
        list_state().update(|l| match task {
            // The new folder is shown, empty, ready for items.
            FolderTask::New => {
                if let Some(id) = new_id.clone() {
                    l.category = Category::Folder(id);
                    l.query.clear();
                    l.selected = 0;
                    l.marked.clear();
                }
            }
            FolderTask::Delete(id) if l.category == Category::Folder(id.clone()) => {
                l.category = Category::All;
                l.selected = 0;
                l.marked.clear();
            }
            _ => {}
        });
        ui().update(|u| u.version += 1);
        notify(match task {
            FolderTask::New => "Folder added.",
            FolderTask::Rename(_) => "Folder renamed.",
            _ => "Folder deleted; its items are in No folder.",
        });
    });
    if !taken || matches!(task, FolderTask::Delete(_)) {
        start_sync(SyncKind::Full);
    }
}

/// After the vault changed (a sync, a folder deleted): what still names a
/// folder that is gone lets go of it, the folder's rename or delete
/// question and the draft being edited.
pub(crate) fn forget_gone_folders() {
    let ids: Vec<String> = folders().into_iter().map(|f| f.id).collect();
    let gone = |id: &String| !ids.contains(id);
    let stale = folder_edit().with_untracked(|f| match &f.task {
        FolderTask::Rename(id) | FolderTask::Delete(id) => !f.working && gone(id),
        _ => false,
    });
    if stale {
        folder_edit().set(FolderEdit::default());
    }
    if editor().with_untracked(|e| e.open && e.draft.folder_id.as_ref().is_some_and(gone)) {
        editor().update(|e| e.draft.folder_id = None);
    }
}

// Moving items to a folder, favorites.

/// Whether items may be moved or their favorite changed now: the vault
/// shown, and nothing else open that holds them as they are (the editor's
/// draft has the item's folder, favorite and revision; a trash question;
/// a folder being named or deleted), nor another change on its way.
pub(crate) fn can_change() -> bool {
    ui().with_untracked(|u| u.page) == Page::Vault
        && !editor().with_untracked(|e| e.open)
        && trash().with_untracked(|t| t.ids.is_empty())
        && folder_edit().with_untracked(|f| f.task == FolderTask::Nothing)
        && reprompt().with_untracked(|r| r.asking.is_none())
        && !STORE.with(|s| s.borrow().changing)
}

/// The items a drag of the row with `id` carries: the chosen ones when it
/// is one of them, else that one alone.
pub(crate) fn dragged_items(id: &str) -> Vec<String> {
    let marked = list_state().with_untracked(|l| l.marked.clone());
    if marked.iter().any(|m| m == id) {
        marked
    } else {
        vec![id.to_owned()]
    }
}

/// Moves the items into folder `folder` (`None`: No folder), those not
/// already there, in the background.
pub(crate) fn move_items(ids: &[String], folder: Option<String>) {
    if !can_change() {
        return;
    }
    if let Some(f) = &folder
        && folder_name(f).is_none()
    {
        return;
    }
    let ids: Vec<String> = ids
        .iter()
        .filter(|id| entry(id).is_some_and(|e| e.folder_id != folder))
        .cloned()
        .collect();
    if ids.is_empty() {
        return;
    }
    let name = match &folder {
        Some(f) => format!("\u{201c}{}\u{201d}", folder_name(f).unwrap_or_default()),
        None => "No folder".to_owned(),
    };
    let done = if ids.len() == 1 {
        format!("Moved to {name}.")
    } else {
        format!("Moved {} items to {name}.", ids.len())
    };
    let changes = ids
        .iter()
        .map(|id| {
            let value = folder.clone().map_or(serde_json::Value::Null, Into::into);
            (id.clone(), vec![("folderId", value)])
        })
        .collect();
    change(Write::Move { ids, folder }, changes, done);
}

/// Makes the items favorites, or no longer (`favorite`), those not
/// already so, in the background. Each keeps its folder.
pub(crate) fn set_favorite(ids: &[String], favorite: bool) {
    if !can_change() {
        return;
    }
    let items: Vec<(String, Option<String>)> = ids
        .iter()
        .filter_map(|id| entry(id))
        .filter(|e| e.favorite != favorite)
        .map(|e| (e.id, e.folder_id))
        .collect();
    if items.is_empty() {
        return;
    }
    let n = items.len();
    let done = match (favorite, n) {
        (true, 1) => "Added to Favorites.".to_owned(),
        (true, n) => format!("Added {n} items to Favorites."),
        (false, 1) => "Removed from Favorites.".to_owned(),
        (false, n) => format!("Removed {n} items from Favorites."),
    };
    let changes = items
        .iter()
        .map(|(id, _)| {
            (
                id.clone(),
                vec![("favorite", serde_json::Value::Bool(favorite))],
            )
        })
        .collect();
    change(Write::Favorite { items, favorite }, changes, done);
}

/// The details' star: the chosen items, or the selected one, become
/// favorites; when all already are, they no longer are.
pub(crate) fn toggle_favorite() {
    let l = list_state().with_untracked(|l| l.clone());
    let ids = if l.marked.is_empty() {
        list(&l.category, &l.query)
            .get(l.selected)
            .map(|e| vec![e.id.clone()])
            .unwrap_or_default()
    } else {
        l.marked
    };
    let all = !ids.is_empty() && ids.iter().all(|id| entry(id).is_some_and(|e| e.favorite));
    set_favorite(&ids, !all);
}

/// Whether the chosen items, or the selected one, are all favorites.
pub(crate) fn chosen_favorite(marked: &[String], selected: Option<&str>) -> bool {
    let ids: Vec<&str> = if marked.is_empty() {
        selected.into_iter().collect()
    } else {
        marked.iter().map(String::as_str).collect()
    };
    !ids.is_empty() && ids.iter().all(|id| entry(id).is_some_and(|e| e.favorite))
}

/// Sends a move or a favorite change; once the server took it, `changes`
/// go into the vault and the sealed copy, and a sync follows (the server
/// skips without a word what the account may not change, and each item's
/// revision moves on).
fn change(
    write: Write,
    changes: Vec<(String, Vec<(&'static str, serde_json::Value)>)>,
    done: String,
) {
    STORE.with(|s| s.borrow_mut().changing = true);
    let (cfg, _, account) = current_account();
    let (generation, access) = STORE.with(|s| {
        let s = s.borrow();
        (s.sync_gen, s.access.clone())
    });
    on_root(move || {
        spawn(async move {
            let sent = blocking(move || send_write(&cfg, &account, access, &write)).await;
            STORE.with(|s| s.borrow_mut().changing = false);
            if !(STORE.with(|s| s.borrow().sync_gen == generation)
                && ui().with_untracked(|u| u.page) == Page::Vault)
            {
                // Locked or signed out meanwhile: the next sync shows it.
                return;
            }
            let (access, result) = match sent {
                Ok(r) => r,
                Err(_) => (None, Err(("Stopped unexpectedly.".to_owned(), true))),
            };
            STORE.with(|s| s.borrow_mut().access = access);
            match result {
                Ok(reply) => changed(&changes, &reply, &done),
                Err((why, _)) => {
                    notify(&why);
                    // Some may have changed anyway (a network failure, a
                    // later request refused): ask.
                    start_sync(SyncKind::Full);
                }
            }
        });
    });
}

/// The server took a move or a favorite change.
fn changed(
    changes: &[(String, Vec<(&'static str, serde_json::Value)>)],
    reply: &serde_json::Value,
    done: &str,
) {
    // A favorite's answers are the items: their new revision dates.
    let mut changes = changes.to_vec();
    if let Some(items) = reply.as_array() {
        for item in items {
            let (Some(id), Some(rev)) = (
                item.get("id").and_then(|i| i.as_str()),
                item.get("revisionDate").filter(|r| r.is_string()),
            ) else {
                continue;
            };
            if let Some((_, fields)) = changes.iter_mut().find(|(i, _)| i == id) {
                fields.push(("revisionDate", rev.clone()));
            }
        }
    }
    // The selected item stays selected where the list now puts it.
    let selected_id = list_state().with_untracked(|l| {
        list(&l.category, &l.query)
            .get(l.selected)
            .map(|e| e.id.clone())
    });
    STORE.with(|s| {
        let mut s = s.borrow_mut();
        s.writes += 1;
        let (Some(vault), Some(offline)) = (s.vault.as_ref(), s.offline.as_ref()) else {
            return;
        };
        if let Ok((vault, offline)) = offline.with_fields(vault, &changes) {
            s.vault = Some(vault);
            s.offline = Some(offline);
        }
    });
    save_sealed();
    batch(|| {
        list_state().update(|l| {
            let shown = list(&l.category, &l.query);
            l.marked.retain(|m| shown.iter().any(|e| e.id == *m));
            if l.marked.len() < 2 {
                l.marked.clear();
            }
            l.selected = selected_id
                .as_ref()
                .and_then(|id| shown.iter().position(|e| e.id == *id))
                .unwrap_or(l.selected)
                .min(shown.len().saturating_sub(1));
        });
        ui().update(|u| u.version += 1);
        notify(done);
    });
    start_sync(SyncKind::Full);
}

/// Saves the sealed copy of the vault as it is now.
fn save_sealed() {
    let cfg = app_config();
    let email = draft().with_untracked(|d| d.email.clone());
    if let Some(cache) = STORE.with(|s| {
        s.borrow()
            .offline
            .as_ref()
            .map(|o| o.to_cache(cfg.server, &email))
    }) {
        let _ = cfg.config.save_cache(&cache);
    }
}

// SSH keys in the editor.

/// Makes a new SSH key for the draft (off the UI thread: an RSA key takes
/// a moment).
pub(crate) fn ssh_generate(kind: lisette_core::ssh_key::NewKey) {
    ssh_key_task(move || lisette_core::ssh_key::generate(kind));
}

/// Imports the pasted private key, with its passphrase if it has one.
pub(crate) fn ssh_import() {
    let (text, passphrase) =
        editor().with_untracked(|e| (e.ssh_text.clone(), e.ssh_passphrase.clone()));
    ssh_key_task(move || lisette_core::ssh_key::import(&text, &passphrase));
}

fn ssh_key_task(
    work: impl FnOnce() -> Result<lisette_core::ssh_key::SshKey, lisette_core::ssh_key::SshKeyError>
    + Send
    + 'static,
) {
    if editor()
        .with_untracked(|e| !e.open || e.ssh_task.is_some() || e.draft.kind != Some(Kind::SshKey))
    {
        return;
    }
    let task = STORE.with(|s| {
        let mut s = s.borrow_mut();
        s.ssh_tasks += 1;
        s.ssh_tasks
    });
    editor().update(|e| {
        e.ssh_task = Some(task);
        e.error = None;
    });
    on_root(move || {
        spawn(async move {
            let made = blocking(work).await;
            // Only into the draft that asked (not one opened since, after a
            // cancel), and only while it is still an SSH key.
            if editor().with_untracked(|e| e.ssh_task != Some(task)) {
                return;
            }
            editor().update(|e| {
                e.ssh_task = None;
                if e.draft.kind != Some(Kind::SshKey) {
                    return;
                }
                match made {
                    Ok(Ok(k)) => {
                        e.draft.parts = vec![
                            k.private_key,
                            Zeroizing::new(k.public_key),
                            Zeroizing::new(k.fingerprint),
                        ];
                        e.ssh_replaced = !e.new;
                        e.ssh_import = false;
                        e.ssh_text = Zeroizing::default();
                        e.ssh_passphrase = Zeroizing::default();
                    }
                    Ok(Err(why)) => e.error = Some(why.to_string()),
                    Err(_) => e.error = Some("Making the key stopped unexpectedly.".into()),
                }
            });
        });
    });
}
