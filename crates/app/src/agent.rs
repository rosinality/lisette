//! lisette's SSH agent: `ssh`, `git` and any OpenSSH client list the SSH
//! key items and have them sign, over a Unix socket, without the private
//! key ever being a file.
//!
//! Off unless turned on in Settings. When on, lisette listens on
//! `~/Library/Application Support/lisette/ssh-agent.sock` (mode 0600),
//! and answers only processes of this user (the peer's uid, checked on
//! every connection). Any of them may connect, as with OpenSSH's own agent, so every
//! signature is approved first: with Touch ID when the Mac has it,
//! otherwise in lisette's window. By default each signature is asked; in
//! Settings an allowed key can be remembered for the asking app until
//! lisette locks. Listing the keys never asks, never opens a window and
//! never takes the focus.
//!
//! What is offered: the SSH key items of the open vault, except those that
//! ask for the master password. Locked or signed out, the list is empty
//! and signing fails. A private key is decrypted only for the signature it
//! makes. The protocol is lisette-core's `ssh_agent`.
//!
//! As in [`crate::charlotte`], connections are served on their own threads
//! and the vault lives on the engine thread: requests go there over a
//! channel. Each signature runs as its own task there, so a pending
//! approval holds back no other client.

use std::{
    cell::{Cell, RefCell},
    collections::HashSet,
    io::Write,
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use lisette_core::ssh_agent::{self as protocol, Request};
use nsh_core::prelude::*;

use crate::state::{self, Page};

/// How long a list waits for the engine thread.
const LIST_WAIT: Duration = Duration::from_secs(2);
/// How long a connection may sit idle before it is closed.
const IDLE: Duration = Duration::from_secs(300);

/// Who connected: a hint for the person, never a check (any program of
/// this user may connect).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Client {
    /// The program's name ("ssh", "git").
    pub name: String,
    /// Its executable's path, when the system says.
    pub path: Option<String>,
}

enum Job {
    List(mpsc::SyncSender<Vec<(Vec<u8>, String)>>),
    Sign {
        key: Vec<u8>,
        data: Vec<u8>,
        flags: u32,
        client: Client,
        answer: mpsc::SyncSender<Option<Vec<u8>>>,
    },
}

/// Hands requests to the engine thread, once the app has started.
static JOBS: Mutex<Option<tokio::sync::mpsc::UnboundedSender<Job>>> = Mutex::new(None);

/// The listener while the agent is on.
static SERVER: Mutex<Option<Running>> = Mutex::new(None);

struct Running {
    stop: Arc<AtomicBool>,
    path: PathBuf,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::fs::remove_file(&self.path);
    }
}

/// A signature waiting for the person's answer in lisette's window.
#[derive(Clone, Default, PartialEq)]
pub(crate) struct Ask {
    /// The request asked about (0: none).
    pub request: u64,
    /// The key's item name.
    pub key: String,
    /// The asking program.
    pub client: String,
    /// Its executable's path, when known.
    pub path: Option<String>,
}

pub(crate) fn ask() -> Signal<Ask> {
    global::<Ask>()
}

thread_local! {
    /// Numbers the signature requests.
    static REQUESTS: Cell<u64> = const { Cell::new(0) };
    /// A request is being asked about (in the window or with Touch ID):
    /// one at a time.
    static ASKING: Cell<bool> = const { Cell::new(false) };
    /// The answer to the request in the window.
    static ANSWER: Cell<Option<(u64, bool)>> = const { Cell::new(None) };
    /// When the question showed: an answer right after it (a double click
    /// meant for the one before) is not taken.
    static SHOWN_AT: Cell<Option<Instant>> = const { Cell::new(None) };
    /// Keys allowed for a program until lisette locks: (item id,
    /// program path).
    static REMEMBERED: RefCell<HashSet<(String, String)>> = RefCell::new(HashSet::new());
}

/// At launch, on the engine thread: the task that answers the requests,
/// then the listener if the agent was left on.
pub(crate) fn mount() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Job>();
    state::on_root(move || {
        spawn(async move {
            while let Some(job) = rx.recv().await {
                match job {
                    Job::List(answer) => {
                        let _ = answer.send(listed());
                    }
                    Job::Sign {
                        key,
                        data,
                        flags,
                        client,
                        answer,
                    } => {
                        // Its own task: an approval waits for a person.
                        state::on_root(move || {
                            spawn(async move {
                                let _ = answer.send(signed(key, data, flags, client).await);
                            });
                        });
                    }
                }
            }
        });
    });
    *JOBS.lock().unwrap() = Some(tx);
    resume();
}

/// The keys offered now: public blob and comment (the item's name).
fn listed() -> Vec<(Vec<u8>, String)> {
    if state::ui().with_untracked(|u| u.page) != Page::Vault {
        return Vec::new();
    }
    state::with_vault(|v| v.agent_keys())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|k| Some((protocol::public_blob(&k.public_key)?, k.name)))
        .collect()
}

/// A signature, once the person allowed it; `None` refused.
async fn signed(key: Vec<u8>, data: Vec<u8>, flags: u32, client: Client) -> Option<Vec<u8>> {
    if state::ui().with_untracked(|u| u.page) != Page::Vault {
        return None;
    }
    let generation = state::session_generation();
    // Which item: an unknown key fails at once, asking nothing.
    let item = state::with_vault(|v| v.agent_keys())
        .unwrap_or_default()
        .into_iter()
        .find(|k| protocol::public_blob(&k.public_key).as_deref() == Some(key.as_slice()))?;
    // Remembered only for a program whose path is known: unknown ones
    // would all share one approval.
    let who = client
        .path
        .clone()
        .filter(|_| state::app_config().config.ssh_agent_remember());
    let known = who
        .as_ref()
        .is_some_and(|w| REMEMBERED.with(|r| r.borrow().contains(&(item.id.clone(), w.clone()))));
    if !known {
        if !approve(&item.name, &client).await {
            return None;
        }
        if let Some(w) = who {
            REMEMBERED.with(|r| r.borrow_mut().insert((item.id.clone(), w)));
        }
    }
    // Still the session it was asked in, still unlocked.
    if state::session_generation() != generation
        || state::ui().with_untracked(|u| u.page) != Page::Vault
    {
        return None;
    }
    let private = state::with_vault(|v| v.agent_private_key(&item.id)).flatten()?;
    blocking(move || protocol::sign(&private, &key, &data, flags).ok())
        .await
        .ok()
        .flatten()
}

/// Asks the person: Touch ID when the Mac has it, otherwise lisette's
/// window. One request at a time; a lock or sign-out answers no.
async fn approve(key: &str, client: &Client) -> bool {
    let cfg = state::app_config();
    let generation = state::session_generation();
    let deadline = Instant::now() + cfg.agent_ask_timeout;
    let current = |deadline: Instant| {
        Instant::now() < deadline
            && state::session_generation() == generation
            && state::ui().with_untracked(|u| u.page) == Page::Vault
    };
    while ASKING.with(Cell::get) {
        if !current(deadline) {
            return false;
        }
        timer(Duration::from_millis(50)).await;
    }
    ASKING.with(|a| a.set(true));
    let reason = format!("allow “{}” to use the SSH key “{key}”", client.name);
    let bio = cfg.biometrics.clone();
    let mut answer = None;
    if bio.available() {
        match blocking(move || bio.authenticate(&reason)).await {
            Ok(Ok(_)) => answer = Some(true),
            Ok(Err(crate::biometrics::BioError::Unavailable(_))) => {}
            _ => answer = Some(false),
        }
    }
    let allowed = match answer {
        Some(a) => a && current(deadline),
        None => {
            let request = REQUESTS.with(|r| {
                r.set(r.get() + 1);
                r.get()
            });
            SHOWN_AT.with(|t| t.set(Some(Instant::now())));
            ask().set(Ask {
                request,
                key: key.to_owned(),
                client: client.name.clone(),
                path: client.path.clone(),
            });
            if cfg.return_focus {
                state::show_main();
                spawn(crate::focus::activate_self());
            }
            let mut allowed = false;
            while current(deadline) {
                if let Some((r, yes)) = ANSWER.with(Cell::get)
                    && r == request
                {
                    allowed = yes;
                    break;
                }
                timer(Duration::from_millis(50)).await;
            }
            ANSWER.with(|a| a.set(None));
            if ask().with_untracked(|a| a.request == request) {
                ask().set(Ask::default());
            }
            allowed && current(deadline)
        }
    };
    ASKING.with(|a| a.set(false));
    allowed
}

/// Dev only: the question as it shows, for screenshots.
#[cfg(feature = "shots")]
pub(crate) fn demo_ask(key: &str, client: &str) {
    ask().set(Ask {
        request: u64::MAX,
        key: key.to_owned(),
        client: client.to_owned(),
        path: Some(format!("/usr/bin/{client}")),
    });
}

/// The window's Allow.
pub(crate) fn allow() {
    answer(true);
}

/// The window's Deny.
pub(crate) fn deny() {
    answer(false);
}

/// How soon after a question shows its answer is taken.
const SETTLE: Duration = Duration::from_millis(400);

fn answer(yes: bool) {
    let request = ask().with_untracked(|a| a.request);
    if SHOWN_AT
        .with(Cell::get)
        .is_some_and(|t| t.elapsed() < SETTLE)
    {
        return;
    }
    if request != 0 {
        ANSWER.with(|a| a.set(Some((request, yes))));
        ask().set(Ask::default());
    }
}

/// A lock or sign-out: allowed keys are forgotten, a question goes.
pub(crate) fn forget() {
    REMEMBERED.with(|r| r.borrow_mut().clear());
    if ask().with_untracked(|a| a.request != 0) {
        ask().set(Ask::default());
    }
}

// The socket.

/// Starts listening, unless it already is.
fn start() -> Result<(), String> {
    let mut server = SERVER.lock().unwrap();
    if server.is_some() {
        return Ok(());
    }
    let path = state::app_config().ssh_agent_socket.clone();
    let listener = bind(&path)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stopping = stop.clone();
    std::thread::Builder::new()
        .name("lisette ssh agent".into())
        .spawn(move || accept(listener, stopping))
        .map_err(|e| e.to_string())?;
    *server = Some(Running { stop, path });
    Ok(())
}

/// Binds `path`, the socket 0600 (its folder is left as it is: a client
/// of another user that connects before the mode is set is turned away
/// by the peer check). A socket there that answers is another agent's and
/// is left alone; one that does not is left over, and goes.
fn bind(path: &Path) -> Result<UnixListener, String> {
    use std::os::unix::fs::PermissionsExt;
    let dir = path.parent().ok_or("the socket has no folder")?;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    if path.exists() {
        if UnixStream::connect(path).is_ok() {
            return Err("another SSH agent already listens there".into());
        }
        std::fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    let listener = UnixListener::bind(path).map_err(|e| e.to_string())?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    Ok(listener)
}

fn accept(listener: UnixListener, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((conn, _)) => {
                let stop = stop.clone();
                let _ = std::thread::Builder::new()
                    .name("lisette ssh agent client".into())
                    .spawn(move || serve(conn, stop));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

/// One client: only a process of this user, then its requests in turn.
fn serve(mut conn: UnixStream, stop: Arc<AtomicBool>) {
    if conn.set_nonblocking(false).is_err() || !same_user(&conn) {
        return;
    }
    let client = client_of(&conn);
    let _ = conn.set_read_timeout(Some(IDLE));
    let jobs = JOBS.lock().unwrap().clone();
    let Some(jobs) = jobs else { return };
    let wait_sign = state::app_config().agent_ask_timeout + Duration::from_secs(10);
    while let Ok(Some(body)) = protocol::read_frame(&mut conn) {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let reply = match protocol::parse(&body) {
            Some(Request::Identities) => {
                let (tx, rx) = mpsc::sync_channel(1);
                let keys = jobs
                    .send(Job::List(tx))
                    .ok()
                    .and_then(|()| rx.recv_timeout(LIST_WAIT).ok())
                    .unwrap_or_default();
                protocol::identities_answer(&keys)
            }
            Some(Request::Sign { key, data, flags }) => {
                let (tx, rx) = mpsc::sync_channel(1);
                let job = Job::Sign {
                    key,
                    data,
                    flags,
                    client: client.clone(),
                    answer: tx,
                };
                match jobs
                    .send(job)
                    .ok()
                    .and_then(|()| rx.recv_timeout(wait_sign).ok())
                    .flatten()
                {
                    Some(signature) => protocol::sign_response(&signature),
                    None => protocol::failure(),
                }
            }
            Some(Request::Other(_)) => protocol::failure(),
            None => {
                let _ = conn.write_all(&protocol::failure());
                return;
            }
        };
        if conn.write_all(&reply).is_err() {
            return;
        }
    }
}

fn same_user(conn: &UnixStream) -> bool {
    use std::os::fd::AsRawFd;
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: a connected socket's descriptor and two out-parameters.
    let ok = unsafe { libc::getpeereid(conn.as_raw_fd(), &mut uid, &mut gid) } == 0;
    // SAFETY: no arguments.
    ok && uid == unsafe { libc::geteuid() }
}

fn client_of(conn: &UnixStream) -> Client {
    use std::os::fd::AsRawFd;
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: LOCAL_PEERPID writes a pid_t of `len` bytes.
    let got = unsafe {
        libc::getsockopt(
            conn.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast(),
            &mut len,
        )
    } == 0;
    let path = got.then(|| {
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: the buffer is as long as said.
        let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        (n > 0).then(|| String::from_utf8_lossy(&buf[..n as usize]).into_owned())
    });
    let path = path.flatten();
    let name = path
        .as_deref()
        .and_then(|p| Path::new(p).file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "a program".into());
    Client { name, path }
}

/// Stops listening and removes the socket.
fn stop() {
    drop(SERVER.lock().unwrap().take());
}

/// What Settings says while the agent is on.
fn on_note() -> String {
    "On.".to_owned()
}

/// At launch: listens if the agent was left on.
fn resume() {
    let cfg = state::app_config();
    if !cfg.ssh_agent || !cfg.config.ssh_agent() {
        return;
    }
    let note = match start() {
        Ok(()) => on_note(),
        Err(e) => format!("On, but not listening: {e}."),
    };
    state::settings().update(|s| s.ssh_agent_note = Some(note));
}

/// Turns the agent on or off (Settings).
pub(crate) fn set_enabled(on: bool) {
    let cfg = state::app_config();
    let note = match cfg.config.save_ssh_agent(on) {
        Err(e) => format!("Not saved: {e}"),
        Ok(()) if !cfg.ssh_agent => if on { "On." } else { "Off." }.to_owned(),
        Ok(()) if on => match start() {
            Ok(()) => on_note(),
            Err(e) => format!("On, but not listening: {e}."),
        },
        Ok(()) => {
            stop();
            forget();
            "Off: nothing listens.".to_owned()
        }
    };
    state::settings().update(|s| {
        s.ssh_agent_note = Some(note);
        s.version += 1;
    });
}

/// Whether the agent is on (the saved setting).
pub(crate) fn enabled() -> bool {
    state::app_config().config.ssh_agent()
}

/// Chooses whether an allowed key is remembered for its app until lock.
pub(crate) fn set_remember(on: bool) {
    let _ = state::app_config().config.save_ssh_agent_remember(on);
    if !on {
        REMEMBERED.with(|r| r.borrow_mut().clear());
    }
    state::settings().update(|s| s.version += 1);
}

/// Whether allowed keys are remembered until lock.
pub(crate) fn remembers() -> bool {
    state::app_config().config.ssh_agent_remember()
}

/// The socket's path, as Settings shows it.
pub(crate) fn socket_path() -> PathBuf {
    state::app_config().ssh_agent_socket.clone()
}
