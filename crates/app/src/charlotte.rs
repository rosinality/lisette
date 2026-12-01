//! lisette's rows in Charlotte's panel ("pw github"), over Charlotte's
//! provider socket (the `charlotte-provider` crate).
//!
//! Off unless turned on in Settings. When on, lisette listens on
//! `~/Library/Application Support/lisette/charlotte.sock` and installs
//! Charlotte's manifest. Only Charlotte signed by lisette's own team may
//! connect (a debug build trusts any process of this user).
//!
//! The server answers on its own connection threads; the vault lives on the
//! engine thread. So each request goes there over a channel with a reply
//! sender, and the connection thread waits for the answer. Rows carry no
//! secret: lisette copies the password or code itself, writes the clipboard
//! before it answers, and clears it as any copy. Nothing here logs names
//! or queries.

use std::{
    sync::{Arc, Mutex, mpsc},
    time::Duration,
};

#[cfg(not(debug_assertions))]
use charlotte_provider::CHARLOTTE_ID;
use charlotte_provider::{Action, Manifest, Row, Server, Trust};
pub use charlotte_provider::{Handler, Status, Then};
use lisette_client::items::Kind;
use nsh_core::prelude::*;

use crate::{
    provider,
    state::{self, Field, Page},
};

/// The manifest's name, and the folder the socket is in.
const NAME: &str = "lisette";
/// The most rows a search returns.
const MAX_ROWS: usize = 20;
/// How long a connection thread waits for the engine thread: a search
/// slower than this is dropped by Charlotte anyway.
const QUICK: Duration = Duration::from_millis(250);
/// How long it waits for an action (a copy waits for the pasteboard).
const SLOW: Duration = Duration::from_secs(10);

/// The special rows' ids. Item ids are UUIDs, so they never collide.
const UNLOCK: &str = "unlock";
const SIGN_IN: &str = "sign-in";
const BUSY: &str = "busy";

/// The server while the integration is on.
static SERVER: Mutex<Option<Server>> = Mutex::new(None);

/// A request handed to the engine thread, with where to answer.
enum Job {
    Status(mpsc::SyncSender<Status>),
    Search(String, mpsc::SyncSender<Vec<Row>>),
    Run(String, String, mpsc::SyncSender<Result<Then, String>>),
}

/// What the server calls, on its connection threads.
struct Bridge {
    jobs: tokio::sync::mpsc::UnboundedSender<Job>,
}

impl Bridge {
    fn ask<T>(&self, job: impl FnOnce(mpsc::SyncSender<T>) -> Job, wait: Duration) -> Option<T> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.jobs.send(job(tx)).ok()?;
        rx.recv_timeout(wait).ok()
    }
}

impl Handler for Bridge {
    fn status(&self) -> Status {
        self.ask(Job::Status, QUICK).unwrap_or(Status::Busy)
    }

    fn search(&self, query: &str) -> Vec<Row> {
        let query = query.to_owned();
        self.ask(|tx| Job::Search(query, tx), QUICK)
            .unwrap_or_default()
    }

    fn run(&self, row: &str, action: &str) -> Result<Then, String> {
        let (row, action) = (row.to_owned(), action.to_owned());
        self.ask(|tx| Job::Run(row, action, tx), SLOW)
            .unwrap_or_else(|| Err("lisette did not answer in time.".into()))
    }

    fn rejected(&self, reason: &str) {
        eprintln!("lisette: refused a Charlotte connection: {reason}");
    }
}

/// The handler bridged to the engine thread, made when the app starts.
static BRIDGE: Mutex<Option<Arc<Bridge>>> = Mutex::new(None);

/// The handler the server answers with (tests call it directly, without a
/// socket). None before the app started.
pub fn handler() -> Option<Arc<dyn Handler>> {
    BRIDGE
        .lock()
        .unwrap()
        .clone()
        .map(|b| b as Arc<dyn Handler>)
}

/// At launch, on the engine thread: starts the task that answers the
/// handler, then the server if the integration was left on.
pub(crate) fn mount() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Job>();
    // Under the root owner, for the app's lifetime.
    state::on_root(move || {
        spawn(async move {
            while let Some(job) = rx.recv().await {
                match job {
                    Job::Status(answer) => {
                        let _ = answer.send(status());
                    }
                    Job::Search(query, answer) => {
                        let _ = answer.send(rows(&query));
                    }
                    Job::Run(row, action, answer) => {
                        let _ = answer.send(run(&row, &action).await);
                    }
                }
            }
        });
    });
    *BRIDGE.lock().unwrap() = Some(Arc::new(Bridge { jobs: tx }));
    resume();
}

fn status() -> Status {
    match provider::status() {
        provider::Status::SignedOut => Status::SignedOut,
        provider::Status::Busy => Status::Busy,
        provider::Status::Locked => Status::Locked,
        provider::Status::Unlocked => Status::Ready,
    }
}

fn action(id: &str, title: &str, shortcut: Option<&str>) -> Action {
    Action {
        id: id.into(),
        title: title.into(),
        shortcut: shortcut.map(Into::into),
    }
}

/// What a row offers, in order: the first is what Return does.
fn actions(row: &provider::Row, website: bool) -> Vec<Action> {
    let mut a = Vec::new();
    if row.has_password {
        a.push(action("password", "Copy Password", None));
    }
    if row.has_username {
        a.push(action("username", "Copy Username", Some("cmd+u")));
    }
    if row.has_totp {
        a.push(action("totp", "Copy Code", Some("cmd+t")));
    }
    if website {
        a.push(action("open", "Open Website", Some("cmd+o")));
    }
    a.push(action("edit", "Show in lisette", Some("cmd+e")));
    a
}

fn icon(kind: Kind) -> &'static str {
    match kind {
        Kind::Login => "key-round",
        Kind::Note => "sticky-note",
        Kind::Card => "credit-card",
        Kind::Identity => "id-card",
        Kind::SshKey => "terminal",
        Kind::Other => "file",
    }
}

fn special(id: &str, title: &str, subtitle: &str, icon: &str, act: Action) -> Row {
    Row {
        id: id.into(),
        title: title.into(),
        subtitle: subtitle.into(),
        icon: Some(icon.into()),
        actions: vec![act],
    }
}

/// The rows for `query`: the best items, or the one row the state allows.
fn rows(query: &str) -> Vec<Row> {
    match status() {
        Status::Ready => provider::search_limit(query, MAX_ROWS)
            .into_iter()
            .map(|r| Row {
                actions: actions(&r, provider::website(&r.id).is_some()),
                icon: Some(icon(r.kind).into()),
                id: r.id,
                title: r.name,
                subtitle: r.detail,
            })
            .collect(),
        Status::Locked => vec![special(
            UNLOCK,
            "Unlock lisette",
            if state::touch_id_ready() {
                "With Touch ID"
            } else {
                "In lisette's quick access"
            },
            "lock",
            action("unlock", "Unlock", None),
        )],
        Status::SignedOut => vec![special(
            SIGN_IN,
            "Sign in to lisette",
            "Opens lisette",
            "log-in",
            action("open", "Open lisette", None),
        )],
        Status::Busy => vec![special(
            BUSY,
            "lisette is busy",
            "Unlocking or signing in",
            "loader",
            action("open", "Show lisette", None),
        )],
    }
}

/// Carries out `action` on `row`, if the row offers it now.
async fn run(row: &str, action: &str) -> Result<Then, String> {
    let now = status();
    let refuse = || Err(format!("No action {action:?} on that row."));
    match (row, action) {
        (UNLOCK, "unlock") => Ok(match now {
            // One unlock at a time: one is running already.
            Status::Busy => Then::Refresh,
            Status::Locked if state::touch_id_ready() => {
                state::unlock_touch_id();
                if state::ui().with_untracked(|u| u.page) != Page::Working {
                    // It did not start after all: say so at once.
                    push(status());
                }
                Then::Refresh
            }
            Status::Locked => {
                state::open_quick();
                Then::Hide
            }
            Status::Ready => {
                push(Status::Ready);
                Then::Refresh
            }
            Status::SignedOut => {
                state::show_item(None);
                Then::Hide
            }
        }),
        (SIGN_IN | BUSY, "open") => {
            state::show_item(None);
            Ok(Then::Hide)
        }
        (UNLOCK | SIGN_IN | BUSY, _) => refuse(),
        _ => {
            if now != Status::Ready {
                return Err("lisette is locked.".into());
            }
            let Some(r) = provider::row(row) else {
                return Err("No such item.".into());
            };
            let website = provider::website(row);
            if !actions(&r, website.is_some())
                .iter()
                .any(|a| a.id == action)
            {
                return refuse();
            }
            // An item with the master password re-prompt: lisette asks in
            // its own window, and copies once it is given.
            let secret = match action {
                "password" => Some(Field::Password),
                "totp" => Some(Field::Totp),
                _ => None,
            };
            if let Some(field) = secret
                && state::needs_master(row)
            {
                state::ask_master(row, state::Pending::Copy(field));
                state::show_item(Some(row));
                return Ok(Then::Hide);
            }
            match action {
                "password" => state::copy_now(Field::Password, row)
                    .await
                    .map(|()| Then::Close),
                "username" => state::copy_now(Field::Username, row)
                    .await
                    .map(|()| Then::Close),
                "totp" => state::copy_now(Field::Totp, row)
                    .await
                    .map(|()| Then::Close),
                "open" => {
                    let url = website.unwrap_or_default();
                    if open_url(url).await {
                        // The browser comes to the front: give no focus back.
                        Ok(Then::Hide)
                    } else {
                        Err("The website did not open.".into())
                    }
                }
                "edit" => {
                    state::show_item(Some(row));
                    Ok(Then::Hide)
                }
                _ => refuse(),
            }
        }
    }
}

/// Tells every connected Charlotte the status, off the engine thread.
fn push(status: Status) {
    if SERVER.lock().unwrap().is_none() {
        return;
    }
    drop(blocking(move || {
        if let Some(s) = SERVER.lock().unwrap().as_ref() {
            s.notify(status);
        }
    }));
}

/// The page changed: a settled one (locked, open, signed out) is pushed,
/// even when it is the status Charlotte last heard (an unlock that failed
/// ends locked, as it began).
/// Runs in an effect on the page alone: it must read no other signal (a
/// tracked read of `ui()` would push again on every notice or sync).
pub(crate) fn page_changed(page: Page) {
    let status = match page {
        Page::SignIn => Status::SignedOut,
        Page::Locked => Status::Locked,
        Page::Vault => Status::Ready,
        Page::Working | Page::Code => return,
    };
    push(status);
}

fn manifest() -> Manifest {
    let mut m = Manifest::new(
        NAME,
        "lisette",
        "com.lisette.app",
        charlotte_provider::default_socket(NAME),
        "pw",
    );
    m.description = "Passwords and codes".into();
    m
}

fn trust() -> Trust {
    #[cfg(debug_assertions)]
    {
        Trust::same_user_for_development()
    }
    #[cfg(not(debug_assertions))]
    {
        Trust::same_team(CHARLOTTE_ID)
    }
}

/// Starts listening (and installs the manifest), unless it is already on.
fn start() -> Result<(), String> {
    if SERVER.lock().unwrap().is_some() {
        return Ok(());
    }
    let handler = handler().ok_or("lisette has not started")?;
    let server = Server::start(&manifest(), trust(), handler).map_err(|e| match e.kind() {
        std::io::ErrorKind::AddrInUse => "another lisette is already serving Charlotte".into(),
        _ => e.to_string(),
    })?;
    *SERVER.lock().unwrap() = Some(server);
    Ok(())
}

/// Stops listening and removes the manifest, so Charlotte forgets lisette.
fn stop() -> Result<(), String> {
    drop(SERVER.lock().unwrap().take());
    Manifest::uninstall(NAME).map_err(|e| e.to_string())
}

/// What the Settings line says while it is on.
const ON: &str = "On: type “pw ” in Charlotte's panel.";

/// At launch: starts the server if the integration was left on.
fn resume() {
    let cfg = state::app_config();
    if !cfg.charlotte || !cfg.config.charlotte() {
        return;
    }
    let note = match start() {
        Ok(()) => ON.to_owned(),
        Err(e) => format!("On, but not reachable: {e}."),
    };
    state::settings().update(|s| s.charlotte_note = Some(note));
}

/// Turns the integration on or off (Settings).
pub(crate) fn set_enabled(on: bool) {
    let cfg = state::app_config();
    let note = match cfg.config.save_charlotte(on) {
        Err(e) => format!("Not saved: {e}"),
        Ok(()) if !cfg.charlotte => {
            if on {
                ON.to_owned()
            } else {
                "Off.".to_owned()
            }
        }
        Ok(()) => match (on, if on { start() } else { stop() }) {
            (true, Ok(())) => ON.to_owned(),
            (true, Err(e)) => format!("On, but not reachable: {e}."),
            (false, Ok(())) => "Off. Charlotte no longer lists lisette.".to_owned(),
            (false, Err(e)) => format!("Off, but the manifest stays: {e}."),
        },
    };
    state::settings().update(|s| {
        s.charlotte_note = Some(note);
        s.version += 1;
    });
}

/// Whether the integration is on (the saved setting).
pub(crate) fn enabled() -> bool {
    state::app_config().config.charlotte()
}
