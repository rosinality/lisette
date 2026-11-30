//! A sync that started before a save and answers after it holds the item as
//! it was: it is not taken, and a new sync runs instead, so the save stays
//! on screen. (Its own test binary: the app's configuration is
//! process-wide.)

mod routed;

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use lisette_app::{App, AppConfig, clipboard::Clipboard, configure, tokens::TokenStore};
use lisette_client::config::Config;
use lisette_core::EncString;
use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;
use routed::{Server, desktop, fixtures, routed_server, sign_in, user_key, wait};
use serde_json::{Value, json};

#[test]
fn a_sync_older_than_a_save_is_not_taken() {
    let f = fixtures();
    let key = user_key(&f);
    let enc = |s: &str| EncString::encrypt(s.as_bytes(), &key).unwrap().to_string();
    let profile = json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });
    let item = Arc::new(Mutex::new(json!({
        "id": "mail", "type": 1, "name": enc("Mail"), "revisionDate": "2026-11-30T10:00:00.000Z",
        "edit": true, "viewPassword": true, "login": { "username": enc("ada") } })));
    let held = item.clone();
    let mut server = Server::new(&f, String::new());
    server.extra = Some(Box::new(move |r| {
        let mut item = held.lock().unwrap();
        if r.path.starts_with("/api/sync") {
            // The vault as it is when asked.
            return Some((
                200,
                json!({ "profile": profile, "ciphers": [*item] }).to_string(),
            ));
        }
        if r.method == "PUT" {
            let mut saved: Value = serde_json::from_str(&r.body).unwrap();
            saved
                .as_object_mut()
                .unwrap()
                .remove("lastKnownRevisionDate");
            saved["id"] = json!("mail");
            saved["revisionDate"] = json!("2026-11-30T10:00:01.000Z");
            *item = saved.clone();
            return Some((200, saved.to_string()));
        }
        None
    }));
    let state = Arc::new(Mutex::new(server));
    let endpoints = routed_server(state.clone());
    let dir = std::env::temp_dir().join(format!(
        "lisette-app-test-{}",
        lisette_client::new_device_id()
    ));
    let mut cfg = AppConfig::new(endpoints, "test", Config::new(&dir));
    cfg.clipboard = Clipboard::memory();
    cfg.tokens = TokenStore::memory();
    configure(cfg);
    let mut engine = EngineConfig::new(Root::of::<App>());
    desktop(&mut engine);
    let mut app = Headless::start(engine).unwrap();
    sign_in(&mut app);
    wait(&mut app, "text:1 of 1 items · synced just now");
    routed::idle(&mut app, Duration::from_millis(500));

    // A sync asks now (getting "Mail") and answers late; meanwhile a save.
    state.lock().unwrap().sync_delay_once = Some(Duration::from_millis(1500));
    app.press_key("mod+r").unwrap();
    routed::idle(&mut app, Duration::from_millis(200));
    app.press("id:edit-item").unwrap();
    wait(&mut app, "id:edit-name");
    app.clear("id:edit-name").unwrap();
    app.type_text("id:edit-name", "Mail renamed").unwrap();
    app.press("id:edit-save").unwrap();
    app.wait_for_gone("id:edit-name", Duration::from_secs(5))
        .unwrap();
    wait(&mut app, "text:Mail renamed");

    // The late answer arrives and is not taken; the next sync agrees.
    routed::idle(&mut app, Duration::from_millis(2500));
    assert!(
        app.screen().shows("Mail renamed"),
        "the old sync was taken: {:?}",
        app.screen().texts()
    );
    let syncs = state
        .lock()
        .unwrap()
        .seen
        .iter()
        .filter(|r| r.path.starts_with("/api/sync"))
        .count();
    assert!(
        syncs >= 3,
        "sign-in sync, the late one, and one more: {syncs}"
    );
    let _ = std::fs::remove_dir_all(dir);
}
