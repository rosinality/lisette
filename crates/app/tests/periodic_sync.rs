//! The periodic check and "Sync now": the check asks only for the revision
//! date and downloads the vault only when it changed; "Sync now" always
//! downloads; the access token is reused; nothing is asked while locked.
//! The fake server answers by path from state the test changes, so the
//! timer's requests cannot get out of step with a script.
//! (Its own test binary: the app's configuration is process-wide.)

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use lisette_app::{App, AppConfig, clipboard::Clipboard, configure, tokens::TokenStore};
use lisette_client::{Endpoints, config::Config};
use lisette_core::{EncString, Kdf, MasterKey, unlock::decrypt_user_key};
use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;
use serde_json::json;

fn fixtures() -> HashMap<String, String> {
    include_str!("../../core/tests/fixtures/sdk_accounts.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let (k, v) = l.split_once('=').unwrap();
            (k.to_owned(), v.to_owned())
        })
        .collect()
}

#[derive(Default)]
struct Server {
    token: String,
    sync: String,
    revision: i64,
    /// (path, authorization header) of each request.
    seen: Vec<(String, String)>,
}

fn routed_server(state: Arc<Mutex<Server>>) -> Endpoints {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", server.server_addr().to_ip().unwrap());
    thread::spawn(move || {
        for mut req in server.incoming_requests() {
            let mut body = String::new();
            req.as_reader().read_to_string(&mut body).unwrap();
            let auth = req
                .headers()
                .iter()
                .find(|h| h.field.equiv("Authorization"))
                .map(|h| h.value.to_string())
                .unwrap_or_default();
            let mut s = state.lock().unwrap();
            let path = req.url().to_owned();
            s.seen.push((path.clone(), auth));
            let answer = if path.ends_with("/connect/token") && body.contains("grant_type=password")
            {
                s.token.clone()
            } else if path.ends_with("/connect/token") {
                let n = s
                    .seen
                    .iter()
                    .filter(|(p, _)| p.ends_with("/connect/token"))
                    .count();
                json!({ "access_token": format!("tok-{n}"), "expires_in": 3600 }).to_string()
            } else if path.ends_with("/accounts/revision-date") {
                s.revision.to_string()
            } else if path.starts_with("/api/sync") {
                s.sync.clone()
            } else {
                String::new()
            };
            drop(s);
            let _ = req.respond(tiny_http::Response::from_string(answer));
        }
    });
    Endpoints::self_hosted(&base)
}

fn wait(app: &mut Headless, what: &str) {
    app.wait_for(what)
        .unwrap_or_else(|e| panic!("{e}: {:?}", app.screen().texts()));
}

/// Pumps the app for `d`, so timers fire.
fn idle(app: &mut Headless, d: Duration) {
    let until = Instant::now() + d;
    while Instant::now() < until {
        thread::sleep(Duration::from_millis(50));
        app.first_render().unwrap();
    }
}

fn count(state: &Arc<Mutex<Server>>, suffix: &str) -> usize {
    state
        .lock()
        .unwrap()
        .seen
        .iter()
        .filter(|(p, _)| p.contains(suffix))
        .count()
}

#[test]
fn periodic_check_downloads_only_changes_and_sync_now_always() {
    let f = fixtures();
    let kdf = Kdf::Pbkdf2 {
        iterations: 600_000,
    };
    let master = MasterKey::derive(b"asdfasdfasdf", "test@bitwarden.com", &kdf).unwrap();
    let user_key = decrypt_user_key(&f["v1.protected_user_key"].parse().unwrap(), &master).unwrap();
    let profile = json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });
    let vault_of = |n: usize| {
        let ciphers: Vec<_> = (0..n)
            .map(|i| {
                let name = EncString::encrypt(format!("Item {i}").as_bytes(), &user_key).unwrap();
                json!({ "id": format!("id-{i}"), "type": 2, "name": name.to_string() })
            })
            .collect();
        json!({ "profile": profile, "ciphers": ciphers }).to_string()
    };

    let state = Arc::new(Mutex::new(Server {
        token: json!({ "access_token": "tok-0", "refresh_token": "ref-1",
                       "Key": f["v1.protected_user_key"] })
        .to_string(),
        sync: vault_of(2),
        revision: 1000,
        ..Default::default()
    }));
    let endpoints = routed_server(state.clone());
    let dir = std::env::temp_dir().join(format!(
        "lisette-app-test-{}",
        lisette_client::new_device_id()
    ));
    let mut cfg = AppConfig::new(endpoints, "test", Config::new(&dir));
    cfg.clipboard = Clipboard::memory();
    cfg.tokens = TokenStore::memory();
    cfg.sync_interval = Duration::from_secs(1);
    configure(cfg);

    let mut engine = EngineConfig::new(Root::of::<App>());
    engine.viewport =
        nsh_core::prelude::size(nsh_core::prelude::px(1080.0), nsh_core::prelude::px(640.0));
    let mut app = Headless::start(engine).unwrap();
    wait(&mut app, "text:Sign in to Bitwarden");
    app.type_text("id:email", "test@bitwarden.com").unwrap();
    app.type_text("id:kdf", "pbkdf2:600000").unwrap();
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    wait(&mut app, "text:2 of 2 items · synced just now");

    // The first check after sign-in does not know the revision yet: it
    // downloads once. Later checks see the same revision and do not.
    state.lock().unwrap().sync = vault_of(3);
    wait(&mut app, "text:3 of 3 items · synced just now");
    let syncs = count(&state, "/api/sync");
    assert_eq!(syncs, 2, "sign-in and the first check");
    idle(&mut app, Duration::from_millis(3500));
    assert!(count(&state, "/accounts/revision-date") >= 3);
    assert_eq!(count(&state, "/api/sync"), syncs, "unchanged: no download");
    // The access token from the one refresh is reused for every check.
    assert_eq!(
        count(&state, "/connect/token"),
        2,
        "sign-in and one refresh"
    );
    assert!(
        state
            .lock()
            .unwrap()
            .seen
            .iter()
            .filter(|(p, _)| p.contains("revision-date"))
            .all(|(_, auth)| auth == "Bearer tok-2")
    );
    // Quiet: the periodic check shows no "syncing…".
    assert!(!app.screen().shows("syncing…"));

    // A change the revision does not show is picked up only by "Sync now".
    state.lock().unwrap().sync = vault_of(4);
    idle(&mut app, Duration::from_millis(1500));
    assert!(app.screen().shows("3 of 3 items · synced just now"));
    app.press("role:button[Sync now]").unwrap();
    wait(&mut app, "text:4 of 4 items · synced just now");

    // A new revision: the next check downloads.
    {
        let mut s = state.lock().unwrap();
        s.sync = vault_of(5);
        s.revision = 2000;
    }
    wait(&mut app, "text:5 of 5 items · synced just now");

    // Locked: no requests at all.
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:Lisette is locked");
    idle(&mut app, Duration::from_millis(300));
    let before = state.lock().unwrap().seen.len();
    idle(&mut app, Duration::from_millis(2500));
    assert_eq!(
        state.lock().unwrap().seen.len(),
        before,
        "requests while locked"
    );
    let _ = std::fs::remove_dir_all(dir);
}
