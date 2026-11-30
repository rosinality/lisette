//! Background sync after unlock: the saved refresh token gets a new access
//! token (and a rotated refresh token), the newer sync replaces the vault
//! without losing the query, the selected item or a revealed password, and
//! the cache is re-sealed. Sign-out deletes the saved session.
//! (Its own test binary: the app's configuration is process-wide.)

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, mpsc},
    thread,
};

use lisette_app::{App, AppConfig, clipboard::Clipboard, configure, tokens::TokenStore};
use lisette_client::{Endpoints, config::Config, session::Offline};
use lisette_core::{EncString, Kdf, MasterKey, unlock::decrypt_user_key};
use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;
use serde_json::json;
use zeroize::Zeroizing;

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

type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// Answers `script` in order, recording (path, body). Before answering
/// request number `gate_at` it waits for the gate to open.
fn gated_server(script: Vec<(u16, String)>, gate_at: usize) -> (Endpoints, Seen, mpsc::Sender<()>) {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", server.server_addr().to_ip().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let (open, gate) = mpsc::channel::<()>();
    thread::spawn(move || {
        for (i, (status, body)) in script.into_iter().enumerate() {
            let Ok(mut req) = server.recv() else { return };
            let mut text = String::new();
            req.as_reader().read_to_string(&mut text).unwrap();
            log.lock().unwrap().push((req.url().to_owned(), text));
            if i == gate_at {
                let _ = gate.recv();
            }
            let _ = req.respond(tiny_http::Response::from_string(body).with_status_code(status));
        }
    });
    (Endpoints::self_hosted(&base), seen, open)
}

fn wait(app: &mut Headless, what: &str) {
    app.wait_for(what)
        .unwrap_or_else(|e| panic!("{e}: {:?}", app.screen().texts()));
}

#[test]
fn unlock_syncs_in_the_background_and_keeps_the_view() {
    let f = fixtures();
    let kdf = Kdf::Pbkdf2 {
        iterations: 600_000,
    };
    let master = MasterKey::derive(b"asdfasdfasdf", "test@bitwarden.com", &kdf).unwrap();
    let user_key = decrypt_user_key(&f["v1.protected_user_key"].parse().unwrap(), &master).unwrap();
    let enc = |s: &str| {
        EncString::encrypt(s.as_bytes(), &user_key)
            .unwrap()
            .to_string()
    };
    let item = |id: &str, name: &str| json!({ "id": id, "type": 1, "name": enc(name), "login": { "password": enc("hunter2") } });
    let profile = json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });

    let token = json!({ "access_token": "tok-1", "refresh_token": "ref-1",
                        "Key": f["v1.protected_user_key"] });
    let sync1 = json!({ "profile": profile, "ciphers": [item("a", "Alpha"), item("b", "Beta")] });
    let refreshed = json!({ "access_token": "tok-2", "refresh_token": "ref-2" });
    // The newer sync adds an item sorted before both.
    let sync2 = json!({ "profile": profile,
        "ciphers": [item("a", "Alpha"), item("b", "Beta"), item("c", "Aardvark")] });
    let (endpoints, seen, open_gate) = gated_server(
        vec![
            (200, token.to_string()),
            (200, sync1.to_string()),
            (200, refreshed.to_string()),
            (200, sync2.to_string()),
        ],
        3,
    );

    let dir = std::env::temp_dir().join(format!(
        "lisette-app-test-{}",
        lisette_client::new_device_id()
    ));
    let config = Config::new(&dir);
    let tokens = TokenStore::memory();
    let mut cfg = AppConfig::new(endpoints, "test", config.clone());
    cfg.clipboard = Clipboard::memory();
    cfg.tokens = tokens.clone();
    configure(cfg);

    let mut engine = EngineConfig::new(Root::of::<App>());
    engine.viewport =
        nsh_core::prelude::size(nsh_core::prelude::px(900.0), nsh_core::prelude::px(600.0));
    let mut app = Headless::start(engine).unwrap();
    wait(&mut app, "text:Sign in to Bitwarden");
    app.type_text("id:email", "test@bitwarden.com").unwrap();
    app.type_text("id:kdf", "pbkdf2:600000").unwrap();
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    wait(&mut app, "text:2 of 2 items · synced just now");
    // Sign-in saved the session; nothing synced again.
    assert_eq!(
        tokens.memory_token(),
        Some(("test test@bitwarden.com".into(), "ref-1".into()))
    );
    assert!(!app.screen().shows("syncing…"));

    // Lock and unlock: the sync starts, and is held at the server.
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:lisette is locked");
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    wait(&mut app, "text:syncing…");

    // Meanwhile: search, pick Beta, reveal its password.
    app.type_text("id:search", "a").unwrap();
    app.press_key("down").unwrap();
    wait(&mut app, "id:detail-name");
    assert_eq!(
        app.screen().count("text:Beta"),
        Ok(2),
        "listed and in the details: {:?}",
        app.screen().texts()
    );
    app.press("id:reveal-password").unwrap();
    wait(&mut app, "text:hunter2");

    // The rotated token is saved before the sync is asked for.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while tokens.memory_token().map(|t| t.1) != Some("ref-2".into()) {
        assert!(
            std::time::Instant::now() < deadline,
            "rotated token not saved"
        );
        thread::sleep(std::time::Duration::from_millis(20));
    }
    open_gate.send(()).unwrap();
    wait(&mut app, "text:3 of 3 items · synced just now");
    assert!(!app.screen().shows("syncing…"));

    // Same query, same item, password still revealed.
    assert_eq!(app.screen().input_text("id:search").unwrap(), Some("a"));
    assert_eq!(
        app.screen().count("text:Beta"),
        Ok(2),
        "{:?}",
        app.screen().texts()
    );
    assert!(app.screen().shows("hunter2"));
    assert!(app.screen().shows("Aardvark"));

    // The refresh grant carried the saved token; the sync the new access token.
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 4);
        assert_eq!(seen[2].0, "/identity/connect/token");
        assert!(seen[2].1.contains("grant_type=refresh_token"));
        assert!(seen[2].1.contains("refresh_token=ref-1"));
        assert!(seen[3].0.starts_with("/api/sync"));
    }

    // The cache now holds the newer vault, and still unlocks offline.
    let (cached, _, _) = Offline::from_cache(&config.cache().unwrap()).unwrap();
    let vault = cached
        .unlock(&Zeroizing::new("asdfasdfasdf".into()))
        .unwrap();
    assert_eq!(vault.entries().len(), 3);

    // Signing out deletes the saved session too.
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:lisette is locked");
    app.press("role:button[Sign out]").unwrap();
    wait(&mut app, "text:Sign in to Bitwarden");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while tokens.memory_token().is_some() {
        assert!(std::time::Instant::now() < deadline, "session not deleted");
        thread::sleep(std::time::Duration::from_millis(20));
        app.first_render().unwrap();
    }
    let _ = std::fs::remove_dir_all(dir);
}
