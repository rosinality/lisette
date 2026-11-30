//! Signing out while a background sync is in flight: the late worker must not
//! save the rotated session it gets back, nor bring back the cache.
//! (Its own test binary: the app's configuration is process-wide.)

#[path = "../../client/tests/common/mod.rs"]
mod common;
mod gate;

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use common::fake_server;
use gate::gated_server;
use lisette_app::{App, AppConfig, clipboard::Clipboard, configure, tokens::TokenStore};
use lisette_client::{Api, LISETTE_MACOS, config::Config, session};
use lisette_core::Kdf;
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

#[test]
fn a_sync_finishing_after_sign_out_saves_nothing() {
    let f = fixtures();
    let profile = json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });
    let token = json!({ "access_token": "tok", "Key": f["v1.protected_user_key"] }).to_string();
    let sync = json!({ "profile": profile,
        "ciphers": [{ "id": "user", "type": 1, "name": f["user_item.name"] }] })
    .to_string();
    let (seed_server, _) = fake_server(vec![
        (200, Box::leak(token.into_boxed_str()), None),
        (200, Box::leak(sync.clone().into_boxed_str()), None),
    ]);
    let api = Api::new(
        seed_server,
        LISETTE_MACOS,
        "6f1c2b9e-0000-4000-8000-0000000000cc".into(),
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
    let tokens = TokenStore::memory();
    tokens
        .set(&TokenStore::account("test", "test@bitwarden.com"), "ref-1")
        .unwrap();

    // The refresh answer (with a rotated token) is held until after sign-out.
    let (endpoints, seen, open_gate) = gated_server(
        vec![
            (
                200,
                r#"{"access_token":"tok-2","refresh_token":"ref-rotated"}"#.into(),
            ),
            (200, sync),
        ],
        0,
    );
    let mut cfg = AppConfig::new(endpoints, "test", config.clone());
    cfg.clipboard = Clipboard::memory();
    cfg.tokens = tokens.clone();
    configure(cfg);

    let mut app = Headless::start(EngineConfig::new(Root::of::<App>())).unwrap();
    wait(&mut app, "text:lisette is locked");
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    wait(&mut app, "text:syncing…");
    // The refresh request is at the server (held there).
    let deadline = Instant::now() + Duration::from_secs(5);
    while seen.lock().unwrap().is_empty() {
        assert!(Instant::now() < deadline, "no refresh request");
        std::thread::sleep(Duration::from_millis(20));
    }

    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:lisette is locked");
    app.press("role:button[Sign out]").unwrap();
    wait(&mut app, "text:Sign in to Bitwarden");
    let deadline = Instant::now() + Duration::from_secs(5);
    while tokens.memory_token().is_some() {
        assert!(Instant::now() < deadline, "session not deleted");
        std::thread::sleep(Duration::from_millis(20));
        app.first_render().unwrap();
    }

    // Now the server answers the refresh.
    open_gate.send(()).unwrap();
    let until = Instant::now() + Duration::from_secs(2);
    while Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
        app.first_render().unwrap();
    }
    assert_eq!(tokens.memory_token(), None, "a late worker saved a session");
    assert_eq!(config.cache(), None, "a late worker wrote the cache");
    assert_eq!(seen.lock().unwrap().len(), 1, "no sync after sign-out");
    assert!(app.screen().shows("Sign in to Bitwarden"));
    let _ = std::fs::remove_dir_all(dir);
}
