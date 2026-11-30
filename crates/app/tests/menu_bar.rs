//! Closing the main window keeps lisette running in the menu bar: quick
//! access still opens, auto-lock still counts, and reopening (the Dock)
//! brings the window back, locked by then.
//! (Its own test binary: the app's configuration is process-wide.)

#[path = "../../client/tests/common/mod.rs"]
mod common;

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use common::fake_server;
use lisette_app::{App, AppConfig, clipboard::Clipboard, configure, tokens::TokenStore};
use lisette_client::{Api, LISETTE_MACOS, config::Config, session};
use lisette_core::Kdf;
use nsh_core::platform::Os;
use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;
use serde_json::json;
use zeroize::Zeroizing;

fn fixtures() -> HashMap<String, String> {
    include_str!("../../core/tests/fixtures/sdk_accounts.txt")
        .lines()
        .chain(include_str!("../../client/tests/fixtures/sdk_items.txt").lines())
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

fn wait_windows(app: &mut Headless, want: &[&str]) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let ids = app.window_ids().unwrap();
        if ids == want {
            return;
        }
        assert!(Instant::now() < deadline, "windows {ids:?}, want {want:?}");
        std::thread::sleep(Duration::from_millis(20));
        app.first_render().unwrap();
    }
}

#[test]
fn closing_the_window_keeps_lisette_running() {
    let f = fixtures();
    let profile = json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });
    let token = json!({ "access_token": "tok", "Key": f["v1.protected_user_key"] }).to_string();
    let sync = json!({ "profile": profile,
        "ciphers": [{ "id": "user", "type": 1, "name": f["user_item.name"] }] })
    .to_string();
    let (seed_server, _) = fake_server(vec![
        (200, Box::leak(token.into_boxed_str()), None),
        (200, Box::leak(sync.into_boxed_str()), None),
    ]);
    let api = Api::new(
        seed_server,
        LISETTE_MACOS,
        "6f1c2b9e-0000-4000-8000-0000000000ff".into(),
    );
    let session::Opened { offline, .. } = session::open(
        &api,
        "test@bitwarden.com",
        &Zeroizing::new("asdfasdfasdf".into()),
        Some(Kdf::Pbkdf2 {
            iterations: 600_000,
        }),
        &mut NoPrompts,
    )
    .unwrap();
    let dir = std::env::temp_dir().join(format!(
        "lisette-app-test-{}",
        lisette_client::new_device_id()
    ));
    let config = Config::new(&dir);
    config
        .save_cache(&offline.to_cache("test", "test@bitwarden.com"))
        .unwrap();

    let (endpoints, _) = fake_server(vec![]);
    let mut cfg = AppConfig::new(endpoints, "test", config);
    cfg.clipboard = Clipboard::memory();
    cfg.tokens = TokenStore::memory();
    cfg.auto_lock = Duration::from_secs(3);
    configure(cfg);

    let mut engine = EngineConfig::new(Root::of::<App>());
    engine.environment.os = Os::MacOs;
    let mut app = Headless::start(engine).unwrap();
    wait(&mut app, "text:lisette is locked");
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    wait(&mut app, "text:1 of 1 items · synced just now");

    // Close the window: lisette keeps running.
    app.press_window_close("main").unwrap();
    wait_windows(&mut app, &[]);
    // Quick access still works while the window is closed.
    app.send_host_event("lisette.quick-access", nsh_core::JsonValue::Null)
        .unwrap();
    wait_windows(&mut app, &["quick"]);
    wait(&mut app, "id:quick-search");
    app.press_key("escape").unwrap();
    wait_windows(&mut app, &[]);

    // Auto-lock counts on with no window, then the Dock brings it back.
    let until = Instant::now() + Duration::from_secs(4);
    while Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
        app.first_render().unwrap();
    }
    app.reopen().unwrap();
    wait_windows(&mut app, &["main"]);
    wait(&mut app, "text:lisette is locked");
}
