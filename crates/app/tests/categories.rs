//! The sidebar: categories filter the list, a search looks at every item
//! whatever is chosen, Escape keeps the category, and a sync that removes
//! the chosen folder falls back to all items.
//! (Its own test binary: the app's configuration is process-wide.)

mod routed;

use std::sync::{Arc, Mutex};

use lisette_app::{App, AppConfig, clipboard::Clipboard, configure, tokens::TokenStore};
use lisette_client::config::Config;
use lisette_core::EncString;
use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;
use routed::{Server, desktop, fixtures, routed_server, sign_in, user_key, wait};
use serde_json::json;

#[test]
fn sidebar_filters_and_search_spans_everything() {
    let f = fixtures();
    let key = user_key(&f);
    let enc = |s: &str| EncString::encrypt(s.as_bytes(), &key).unwrap().to_string();
    let profile = json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });
    let vault = |with_work: bool| {
        let mut folders = vec![json!({ "id": "home", "name": enc("Home") })];
        if with_work {
            folders.push(json!({ "id": "work", "name": enc("Work") }));
        }
        json!({
            "profile": profile,
            "folders": folders,
            "ciphers": [
                { "id": "gitlab", "type": 1, "folderId": "work", "name": enc("GitLab") },
                { "id": "router", "type": 1, "folderId": "home", "name": enc("Router admin") },
                { "id": "visa", "type": 3, "favorite": true, "name": enc("Visa card") },
                { "id": "wifi", "type": 2, "folderId": "home", "name": enc("Wi-Fi notes") },
            ],
        })
        .to_string()
    };
    let state = Arc::new(Mutex::new(Server::new(&f, vault(true))));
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
    wait(&mut app, "text:4 of 4 items · synced just now");

    // The sidebar: all, favorites, the kinds present, the folders.
    for id in [
        "cat-all",
        "cat-favorites",
        "cat-logins",
        "cat-notes",
        "cat-cards",
        "cat-folder-home",
        "cat-folder-work",
        "cat-no-folder",
    ] {
        assert_eq!(app.screen().count(&format!("id:{id}")), Ok(1), "{id}");
    }
    assert_eq!(app.screen().count("id:cat-identities"), Ok(0));

    // A folder filters the list.
    app.press("id:cat-folder-home").unwrap();
    wait(&mut app, "text:2 of 4 items · synced just now");
    assert!(app.screen().shows("Router admin"));
    assert!(!app.screen().shows("GitLab"));

    // A search looks at every item, and says so.
    app.type_text("id:search", "git").unwrap();
    wait(&mut app, "text:GitLab");
    wait(&mut app, "text:Searching all items");
    wait(&mut app, "text:1 of 4 items · synced just now");
    // Escape clears the search; the folder stays chosen.
    app.press_key("escape").unwrap();
    wait(&mut app, "text:2 of 4 items · synced just now");
    assert!(!app.screen().shows("Searching all items"));

    // A sync that removes the chosen folder falls back to all items.
    app.press("id:cat-folder-work").unwrap();
    wait(&mut app, "text:1 of 4 items · synced just now");
    state.lock().unwrap().sync = vault(false);
    app.press_key("mod+r").unwrap();
    routed::idle(&mut app, std::time::Duration::from_millis(500));
    wait(&mut app, "text:4 of 4 items · synced just now");
    assert_eq!(app.screen().count("id:cat-folder-work"), Ok(0));
    let _ = std::fs::remove_dir_all(dir);
}
