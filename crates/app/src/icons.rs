//! Website icons for the list, the details and quick access.
//!
//! While the vault is open, the icons of its items' websites come from the
//! cache sealed with the user key; hosts it does not know, or knew more
//! than 30 days ago, are fetched from the server's icon service in the
//! background, a few at a time, and the cache is sealed again as they
//! arrive. Locking forgets them in memory; signing out, or turning icons
//! off in Settings, deletes the cache.

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use lisette_client::icons::{self, IconCache};
use nsh_core::prelude::*;

use crate::state::{self, app_config, on_root, with_vault};

/// How many icons are fetched at once (a site the service cannot reach
/// holds one for about 15 s).
const WORKERS: usize = 8;
/// How many arrivals between two saves of the cache.
const SAVE_EVERY: usize = 16;

#[derive(Default)]
struct Icons {
    /// The cache, once opened in this unlock.
    cache: Option<IconCache>,
    /// Each host's icon as a data URI.
    uris: HashMap<String, String>,
    /// Whether a fetch is running, and whether another should follow it.
    running: bool,
    again: bool,
}

thread_local! {
    static ICONS: RefCell<Icons> = RefCell::default();
}

/// Moves on at every lock, sign-out and turning off: a running fetch
/// stops, and what it still brings is dropped.
static GENERATION: AtomicU64 = AtomicU64::new(0);

/// Changes when icons arrive or go, for the views that show them.
#[derive(Clone, Copy, Default, PartialEq)]
struct Version(u64);

fn version() -> Signal<Version> {
    global::<Version>()
}

fn bump() {
    version().update(|v| v.0 += 1);
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Whether icons are wanted: this build may fetch them and Settings has
/// them on.
pub(crate) fn enabled() -> bool {
    let cfg = app_config();
    cfg.website_icons && cfg.config.website_icons()
}

/// The icon of `host` as an image source, if there is one (reading it
/// subscribes to icons arriving).
pub(crate) fn uri(host: &str) -> Option<String> {
    version().with(|_| ());
    ICONS.with(|i| i.borrow().uris.get(host).cloned())
}

/// The open vault's hosts that may be fetched, each once, in the list's
/// order (favorites, then by name): what shows first is fetched first.
fn vault_hosts() -> Vec<String> {
    with_vault(|v| {
        let mut seen = HashSet::new();
        v.entries()
            .iter()
            .filter_map(|e| e.host.clone())
            .filter(|h| icons::fetchable(h) && seen.insert(h.clone()))
            .collect()
    })
    .unwrap_or_default()
}

/// Opens the cache if needed and fetches what it lacks. Called when the
/// vault opens and after each sync or save.
pub(crate) fn refresh() {
    if !enabled() || with_vault(|_| ()).is_none() {
        return;
    }
    let cfg = app_config();
    let opened = ICONS.with(|i| i.borrow().cache.is_some());
    if !opened {
        let cache = cfg
            .config
            .icon_cache()
            .and_then(|t| with_vault(|v| IconCache::open(&t, v)))
            .unwrap_or_default();
        let uris = cache.uris().map(|(h, u)| (h.to_owned(), u)).collect();
        ICONS.with(|i| {
            let mut i = i.borrow_mut();
            i.cache = Some(cache);
            i.uris = uris;
        });
        bump();
    }
    let at = now();
    let wanted: Vec<String> = ICONS.with(|i| {
        let i = i.borrow();
        let cache = i.cache.as_ref().expect("opened above");
        vault_hosts()
            .into_iter()
            .filter(|h| cache.needs(h, at))
            .collect()
    });
    if wanted.is_empty() {
        return;
    }
    let busy = ICONS.with(|i| {
        let mut i = i.borrow_mut();
        if i.running {
            i.again = true;
        } else {
            i.running = true;
        }
        i.running && i.again
    });
    if busy {
        return;
    }
    fetch(wanted, cfg.endpoints.icons.clone());
}

/// Fetches `hosts` from the service at `base` in the background.
fn fetch(hosts: Vec<String>, base: String) {
    let generation = GENERATION.load(Ordering::SeqCst);
    let (tx, mut rx) =
        tokio::sync::mpsc::unbounded_channel::<(String, Result<Option<Vec<u8>>, String>)>();
    on_root(move || {
        spawn(async move {
            let mut since_save = 0;
            while let Some((host, result)) = rx.recv().await {
                if GENERATION.load(Ordering::SeqCst) != generation {
                    return;
                }
                // A failure (no network, the service unable to reach the
                // site) is asked again after a day, not at every sync.
                ICONS.with(|i| {
                    let mut i = i.borrow_mut();
                    let Some(cache) = i.cache.as_mut() else {
                        return;
                    };
                    match &result {
                        Ok(image) => cache.put(&host, image.as_deref(), now()),
                        Err(_) => cache.put_failed(&host, now()),
                    }
                    if let Some(u) = cache.uri(&host) {
                        i.uris.insert(host.clone(), u);
                    }
                });
                bump();
                since_save += 1;
                if since_save >= SAVE_EVERY {
                    since_save = 0;
                    save();
                }
            }
            if GENERATION.load(Ordering::SeqCst) != generation {
                return;
            }
            save();
            let again = ICONS.with(|i| {
                let mut i = i.borrow_mut();
                i.running = false;
                std::mem::take(&mut i.again)
            });
            if again {
                refresh();
            }
        });
        spawn(async move {
            let _ = blocking(move || {
                // Taken from the end: reversed, the list's first come first.
                let queue = Arc::new(Mutex::new(hosts.into_iter().rev().collect::<Vec<_>>()));
                let agent = icons::agent();
                let workers: Vec<_> = (0..WORKERS)
                    .map(|_| {
                        let queue = queue.clone();
                        let agent = agent.clone();
                        let tx = tx.clone();
                        let base = base.clone();
                        std::thread::spawn(move || {
                            loop {
                                if GENERATION.load(Ordering::SeqCst) != generation {
                                    return;
                                }
                                let Some(host) = queue.lock().unwrap().pop() else {
                                    return;
                                };
                                let result = icons::fetch(&agent, &base, &host);
                                if tx.send((host, result)).is_err() {
                                    return;
                                }
                            }
                        })
                    })
                    .collect();
                for w in workers {
                    let _ = w.join();
                }
            })
            .await;
        });
    });
}

/// Seals the cache with the open vault's key and writes it.
fn save() {
    let text = ICONS.with(|i| {
        let i = i.borrow();
        let cache = i.cache.as_ref()?;
        with_vault(|v| cache.seal(v).ok()).flatten()
    });
    if let Some(text) = text {
        let _ = app_config().config.save_icon_cache(&text);
    }
}

/// Forgets the icons in memory and stops a running fetch (lock).
pub(crate) fn forget() {
    GENERATION.fetch_add(1, Ordering::SeqCst);
    ICONS.with(|i| *i.borrow_mut() = Icons::default());
    bump();
}

/// [`forget`], and deletes the cache (sign-out, turning icons off).
pub(crate) fn delete() {
    forget();
    let _ = app_config().config.remove_icon_cache();
}

/// Turns icons on or off from Settings.
pub(crate) fn set_enabled(on: bool) {
    let _ = app_config().config.save_website_icons(on);
    if on {
        refresh();
    } else {
        delete();
    }
    state::settings().update(|s| s.version += 1);
}
