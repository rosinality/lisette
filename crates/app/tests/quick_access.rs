//! The quick-access window, headless as a macOS desktop app (so it is a
//! window of its own): opened while locked it asks to unlock, then searches;
//! Enter copies the password and closes it; ⌘U the username; Escape closes;
//! the main window's selection and keys are left alone; with Touch ID on it
//! unlocks with one touch and shows the search.
//! (Its own test binary: the app's configuration is process-wide.)

#[path = "../../client/tests/common/mod.rs"]
mod common;

use std::collections::HashMap;

use common::fake_server;
use lisette_app::{
    App, AppConfig, biometrics::Biometrics, clipboard::Clipboard, configure, tokens::TokenStore,
};
use lisette_client::{Api, LISETTE_MACOS, config::Config, session};
use lisette_core::{EncString, Kdf, MasterKey, unlock::decrypt_user_key};
use nsh_core::platform::Os;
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

struct NoPrompts;
impl session::Prompts for NoPrompts {
    fn choose_two_factor(
        &mut self,
        _: &[lisette_client::TwoFactorProvider],
    ) -> Result<lisette_client::TwoFactorProvider, String> {
        Err("none".into())
    }
    fn code(&mut self, _: &str) -> Result<Zeroizing<String>, String> {
        Err("none".into())
    }
    fn note(&mut self, _: &str) {}
}

fn wait(app: &mut Headless, what: &str) {
    app.wait_for(what)
        .unwrap_or_else(|e| panic!("{e}: {:?}", app.screen().texts()));
}

fn windows(app: &mut Headless) -> Vec<String> {
    app.window_ids().unwrap()
}

fn open_quick(app: &mut Headless) {
    app.send_host_event("lisette.quick-access", nsh_core::JsonValue::Null)
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !windows(app).contains(&"quick".to_owned()) {
        assert!(
            std::time::Instant::now() < deadline,
            "quick access did not open"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
        app.first_render().unwrap();
    }
}

const EMAIL: &str = "test@bitwarden.com";

#[test]
fn quick_access_unlocks_searches_and_copies() {
    let f = fixtures();
    let kdf = Kdf::Pbkdf2 {
        iterations: 600_000,
    };
    let master = MasterKey::derive(b"asdfasdfasdf", EMAIL, &kdf).unwrap();
    let user_key = decrypt_user_key(&f["v1.protected_user_key"].parse().unwrap(), &master).unwrap();
    let enc = |s: &str| {
        EncString::encrypt(s.as_bytes(), &user_key)
            .unwrap()
            .to_string()
    };
    let profile = json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });
    let sync = json!({ "profile": profile, "ciphers": [
        { "id": "bank", "type": 1, "name": enc("Bank"),
          "login": { "username": enc("ada"), "password": enc("s3cret") } },
        { "id": "mail", "type": 1, "name": enc("Mail"),
          "login": { "username": enc("lovelace"), "password": enc("hunter2") } },
    ]})
    .to_string();
    let token = json!({ "access_token": "tok", "Key": f["v1.protected_user_key"] }).to_string();
    let (seed_server, _) = fake_server(vec![
        (200, Box::leak(token.into_boxed_str()), None),
        (200, Box::leak(sync.into_boxed_str()), None),
    ]);
    let api = Api::new(
        seed_server,
        LISETTE_MACOS,
        "6f1c2b9e-0000-4000-8000-0000000000ee".into(),
    );
    let session::Opened { offline, .. } = session::open(
        &api,
        EMAIL,
        &Zeroizing::new("asdfasdfasdf".into()),
        Some(kdf),
        &mut NoPrompts,
    )
    .unwrap();
    let dir = std::env::temp_dir().join(format!(
        "lisette-app-test-{}",
        lisette_client::new_device_id()
    ));
    let config = Config::new(&dir);
    config.save_cache(&offline.to_cache("test", EMAIL)).unwrap();

    let (endpoints, _) = fake_server(vec![]);
    let clipboard = Clipboard::memory();
    let bio = Biometrics::fake();
    let mut cfg = AppConfig::new(endpoints, "test", config.clone());
    cfg.clipboard = clipboard.clone();
    cfg.tokens = TokenStore::memory();
    cfg.biometrics = bio.clone();
    configure(cfg);

    let mut engine = EngineConfig::new(Root::of::<App>());
    engine.environment.os = Os::MacOs;
    let mut app = Headless::start(engine).unwrap();
    wait(&mut app, "text:Lisette is locked");
    assert_eq!(windows(&mut app), ["main"]);

    // Locked: quick access asks for the master password, then searches.
    open_quick(&mut app);
    wait(&mut app, "id:quick-password");
    app.type_text("id:quick-password", "asdfasdfasdf").unwrap();
    app.submit("id:quick-password").unwrap();
    wait(&mut app, "id:quick-search");
    assert!(windows(&mut app).contains(&"quick".to_owned()));

    // Search, Enter: the password is copied and the window closes.
    app.type_text("id:quick-search", "bank").unwrap();
    wait(&mut app, "text:ada");
    app.press_key("enter").unwrap();
    wait(
        &mut app,
        "text:Password copied. The clipboard clears in 30 s.",
    );
    assert_eq!(clipboard.memory_text().as_deref(), Some("s3cret"));
    assert_eq!(windows(&mut app), ["main"]);

    // Again: a fresh search; down to the second item, ⌘U copies its username.
    open_quick(&mut app);
    wait(&mut app, "id:quick-search");
    assert_eq!(
        app.screen().input_text("id:quick-search").unwrap(),
        Some("")
    );
    app.press_key("down").unwrap();
    app.press_key("mod+u").unwrap();
    wait(&mut app, "text:Username copied.");
    assert_eq!(clipboard.memory_text().as_deref(), Some("lovelace"));
    assert_eq!(windows(&mut app), ["main"]);
    // The main window's search was not touched.
    assert_eq!(app.screen().input_text("id:search").unwrap(), Some(""));

    // An item without the field: nothing copied, the window stays and says so.
    clipboard.memory_replace("before");
    open_quick(&mut app);
    wait(&mut app, "id:quick-search");
    app.press_key("mod+t").unwrap();
    wait(&mut app, "text:This item has no verification code.");
    assert!(windows(&mut app).contains(&"quick".to_owned()));
    assert_eq!(clipboard.memory_text().as_deref(), Some("before"));
    app.press_key("escape").unwrap();
    app.first_render().unwrap();

    // Escape closes without copying.
    clipboard.memory_replace("untouched");
    open_quick(&mut app);
    wait(&mut app, "id:quick-search");
    app.press_key("escape").unwrap();
    app.first_render().unwrap();
    assert_eq!(windows(&mut app), ["main"]);
    assert_eq!(clipboard.memory_text().as_deref(), Some("untouched"));

    // Touch ID on: quick access on a locked vault unlocks with one touch.
    app.press("id:touch-id-toggle").unwrap();
    wait(&mut app, "text:Touch ID unlock is on.");
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:Lisette is locked");
    let prompts = bio.fake_state().unwrap().prompts;
    open_quick(&mut app);
    wait(&mut app, "id:quick-search");
    assert_eq!(bio.fake_state().unwrap().prompts, prompts + 1);
    app.type_text("id:quick-search", "mail").unwrap();
    app.press_key("enter").unwrap();
    wait(
        &mut app,
        "text:Password copied. The clipboard clears in 30 s.",
    );
    assert_eq!(clipboard.memory_text().as_deref(), Some("hunter2"));
    let _ = std::fs::remove_dir_all(dir);
}
