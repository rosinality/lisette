//! Password history in the details pane: "Password updated" in local time,
//! the old passwords only after Show (newest first, each with when it was
//! replaced), Copy clears like any secret, and an item with the master
//! password re-prompt shows none of it before the password is given.
//! (Its own test binary: the app's configuration is process-wide.)

mod routed;

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use lisette_app::{
    App, AppConfig, biometrics::Biometrics, clipboard::Clipboard, configure, tokens::TokenStore,
};
use lisette_client::config::Config;
use lisette_core::EncString;
use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;
use routed::{Server, desktop, fixtures, routed_server, sign_in, user_key, wait};
use serde_json::json;

#[test]
fn history_shows_on_demand_and_respects_reprompt() {
    let f = fixtures();
    let key = user_key(&f);
    let enc = |s: &str| EncString::encrypt(s.as_bytes(), &key).unwrap().to_string();
    let profile = json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });
    // Mid-month at noon UTC: the same month and year in every time zone.
    let ciphers = json!([
        { "id": "bank", "type": 1, "name": enc("Bank"), "revisionDate": "2026-11-15T12:00:00.000Z",
          "login": { "username": enc("ada"), "password": enc("current-pw"),
                     "passwordRevisionDate": "2026-11-15T12:00:00.000Z" },
          "passwordHistory": [
              { "password": enc("second-pw"), "lastUsedDate": "2026-11-15T12:00:00.000Z" },
              { "password": enc("first-pw"), "lastUsedDate": null },
          ] },
        { "id": "vault", "type": 1, "reprompt": 1, "name": enc("Vault door"),
          "revisionDate": "2026-11-15T12:00:00.000Z",
          "login": { "password": enc("door-pw"), "passwordRevisionDate": "2026-10-15T12:00:00.000Z" },
          "passwordHistory": [{ "password": enc("old-door"), "lastUsedDate": "2026-10-15T12:00:00.000Z" }] },
        { "id": "wiki", "type": 1, "name": enc("Wiki"), "revisionDate": "2026-11-15T12:00:00.000Z",
          "login": { "password": enc("wiki-pw") } },
    ]);
    let sync = json!({ "profile": profile, "ciphers": ciphers }).to_string();
    let endpoints = routed_server(Arc::new(Mutex::new(Server::new(&f, sync))));
    let dir = std::env::temp_dir().join(format!(
        "lisette-app-test-{}",
        lisette_client::new_device_id()
    ));
    let clipboard = Clipboard::memory();
    let mut cfg = AppConfig::new(endpoints, "test", Config::new(&dir));
    cfg.clipboard = clipboard.clone();
    cfg.clipboard_clear = Duration::from_secs(1);
    cfg.tokens = TokenStore::memory();
    cfg.biometrics = Biometrics::none();
    configure(cfg);
    let mut engine = EngineConfig::new(Root::of::<App>());
    desktop(&mut engine);
    let mut app = Headless::start(engine).unwrap();
    sign_in(&mut app);
    wait(&mut app, "text:3 of 3 items · synced just now");

    // Bank: when the password changed, and the history closed.
    wait(&mut app, "id:password-updated");
    let texts = app.screen().texts();
    let updated = texts
        .iter()
        .find(|t| t.starts_with("Password updated "))
        .expect("the line shows");
    assert!(
        updated.starts_with("Password updated ") && updated.contains("Nov 2026"),
        "{updated}"
    );
    assert!(app.screen().shows("Password history (2)"));
    for pw in ["second-pw", "first-pw"] {
        assert!(!app.screen().shows(pw));
    }

    // Show: newest first, with when each was replaced.
    app.press("id:show-history").unwrap();
    wait(&mut app, "id:old-password-0");
    let s = app.screen();
    let texts = s.texts();
    let at = |t: &str| {
        texts
            .iter()
            .position(|x| *x == t)
            .unwrap_or_else(|| panic!("{t}"))
    };
    assert!(at("second-pw") < at("first-pw"));
    assert_eq!(s.count("id:old-password-1"), Ok(1));
    assert!(
        s.texts()
            .iter()
            .any(|t| t.starts_with("Replaced ") && t.contains("Nov 2026"))
    );
    assert!(s.shows("Replaced at an unknown time"));

    // Copy: on the clipboard as a secret, cleared again.
    app.press("id:copy-old-1").unwrap();
    app.wait_until("old password copied", Duration::from_secs(5), |_| {
        clipboard.memory_text().as_deref() == Some("first-pw")
    })
    .unwrap();
    assert!(clipboard.memory_concealed());
    wait(&mut app, "text:Clipboard cleared.");

    // Another item hides it again; an item without history shows no line.
    app.press_key("down").unwrap(); // Vault door
    wait(&mut app, "id:reprompt");
    let s = app.screen();
    assert!(!s.shows("second-pw") && !s.shows("old-door"));
    assert_eq!(s.count("id:show-history"), Ok(0));
    assert_eq!(s.count("id:password-updated"), Ok(0));
    app.press_key("down").unwrap(); // Wiki
    wait(&mut app, "text:Wiki");
    app.wait_until("wiki selected", Duration::from_secs(5), |s| {
        s.count("text:Wiki") == Ok(2)
    })
    .unwrap();
    let s = app.screen();
    assert_eq!(s.count("id:show-history"), Ok(0));
    assert_eq!(s.count("id:password-updated"), Ok(0));

    // The re-prompt item's history after the master password.
    app.press_key("up").unwrap();
    wait(&mut app, "id:reprompt");
    app.press("id:reprompt-start").unwrap();
    wait(&mut app, "id:reprompt-password");
    app.type_text("id:reprompt-password", "asdfasdfasdf")
        .unwrap();
    app.submit("id:reprompt-password").unwrap();
    wait(&mut app, "id:show-history");
    assert!(app.screen().shows("Password history (1)"));
    app.press("id:show-history").unwrap();
    wait(&mut app, "text:old-door");

    let _ = std::fs::remove_dir_all(dir);
}
