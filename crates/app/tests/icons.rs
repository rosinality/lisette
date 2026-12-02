//! Website icons: fetched once per public host from the server's icon
//! service (never an IP address), shown in the list and the details,
//! cached encrypted (no host name in the clear), back from the cache after
//! an unlock without asking again, gone and deleted when turned off in
//! Settings, asked again when turned on, and deleted at sign-out.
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

/// An ICO header: what the service answers for github.com.
const ICON: &str = "\0\0\u{1}\0\u{1}\0fake-icon";

fn icon_requests(server: &Arc<Mutex<Server>>) -> Vec<String> {
    server
        .lock()
        .unwrap()
        .seen
        .iter()
        .filter(|r| r.path.starts_with("/icons/"))
        .map(|r| r.path.clone())
        .collect()
}

#[test]
fn icons_are_fetched_once_cached_sealed_and_removed() {
    let f = fixtures();
    let key = user_key(&f);
    let enc = |s: &str| EncString::encrypt(s.as_bytes(), &key).unwrap().to_string();
    let profile = json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });
    let login = |id: &str, name: &str, uri: &str| {
        json!({ "id": id, "type": 1, "name": enc(name), "revisionDate": "2026-11-30T10:00:00.000Z",
                "login": { "username": enc("ada"), "password": enc("pw"),
                           "uris": [{ "uri": enc(uri) }] } })
    };
    let sync = json!({ "profile": profile, "ciphers": [
        login("gh", "GitHub", "https://github.com/login"),
        login("router", "Router admin", "http://192.168.0.1"),
        login("wiki", "Wiki", "https://wiki.example.org/start"),
    ] })
    .to_string();
    let server = Arc::new(Mutex::new(Server::new(&f, sync)));
    server.lock().unwrap().extra = Some(Box::new(|r| {
        if r.path == "/icons/github.com/icon.png" {
            Some((200, ICON.to_owned()))
        } else if r.path.starts_with("/icons/") {
            Some((404, String::new()))
        } else {
            None
        }
    }));
    let endpoints = routed_server(server.clone());
    let dir = std::env::temp_dir().join(format!(
        "lisette-app-test-{}",
        lisette_client::new_device_id()
    ));
    let config = Config::new(&dir);
    let mut cfg = AppConfig::new(endpoints, "test", config.clone());
    cfg.clipboard = Clipboard::memory();
    cfg.tokens = TokenStore::memory();
    cfg.biometrics = Biometrics::none();
    cfg.website_icons = true;
    configure(cfg);
    let mut engine = EngineConfig::new(Root::of::<App>());
    desktop(&mut engine);
    engine.environment.os = nsh_core::platform::Os::MacOs;
    let mut app = Headless::start(engine).unwrap();
    sign_in(&mut app);
    wait(&mut app, "text:3 of 3 items · synced just now");

    // GitHub's icon in its row and its details (it is selected); the
    // others keep their letter tiles. The IP address was never sent.
    app.wait_until("icon shown", Duration::from_secs(10), |s| {
        s.count("id:icon-github.com") == Ok(2)
    })
    .unwrap();
    app.wait_until("both asked", Duration::from_secs(10), |_| {
        icon_requests(&server).len() == 2
    })
    .unwrap();
    let mut asked = icon_requests(&server);
    asked.sort();
    assert_eq!(
        asked,
        [
            "/icons/github.com/icon.png",
            "/icons/wiki.example.org/icon.png"
        ]
    );
    assert_eq!(app.screen().count("id:icon-wiki.example.org"), Ok(0));

    // The cache is sealed: no host name in it.
    let cached = || std::fs::read_to_string(dir.join("icons.json")).ok();
    app.wait_until("cache written", Duration::from_secs(5), |_| {
        cached().is_some()
    })
    .unwrap();
    let text = cached().unwrap();
    assert!(!text.contains("github") && !text.contains("wiki"), "{text}");

    // Locked, the icons are forgotten; unlocked, they come from the cache
    // without asking again (the service had no icon for the wiki: that is
    // kept too).
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:Lisette is locked");
    assert_eq!(app.screen().count("id:icon-github.com"), Ok(0));
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    app.wait_until("icon from the cache", Duration::from_secs(10), |s| {
        s.count("id:icon-github.com") == Ok(2)
    })
    .unwrap();
    routed::idle(&mut app, Duration::from_millis(500));
    assert_eq!(icon_requests(&server).len(), 2, "asked again");

    // Off in Settings: the icons go and the cache is deleted.
    app.press_key("mod+,").unwrap();
    wait(&mut app, "id:icons-toggle");
    app.press("id:icons-toggle").unwrap();
    app.wait_until("icons off", Duration::from_secs(5), |s| {
        s.count("id:icon-github.com") == Ok(0)
    })
    .unwrap();
    assert!(!config.website_icons());
    assert!(cached().is_none());
    // On again: asked again.
    app.press("id:icons-toggle").unwrap();
    app.wait_until("icons on", Duration::from_secs(10), |s| {
        s.count("id:icon-github.com") == Ok(2)
    })
    .unwrap();
    assert!(config.website_icons());
    app.wait_until("asked again", Duration::from_secs(10), |_| {
        icon_requests(&server).len() == 4 && cached().is_some()
    })
    .unwrap();

    // Signing out deletes the cache.
    app.press_window_close("settings").unwrap();
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:Lisette is locked");
    app.press("role:button[Sign out]").unwrap();
    wait(&mut app, "text:Sign in to Bitwarden");
    assert!(cached().is_none());

    let _ = std::fs::remove_dir_all(dir);
}
