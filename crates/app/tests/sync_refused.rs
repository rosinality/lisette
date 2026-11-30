//! Background syncs that must change nothing: a refused session (deleted,
//! and no further requests), no saved session, and a sync that does not
//! decrypt with the vault's key (the vault and the cache stay as they were,
//! the session is kept). (Its own test binary: the app's configuration is
//! process-wide.)

#[path = "../../client/tests/common/mod.rs"]
mod common;

use std::collections::HashMap;

use common::fake_server;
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

fn leak(v: serde_json::Value) -> &'static str {
    Box::leak(v.to_string().into_boxed_str())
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

fn lock_and_unlock(app: &mut Headless) {
    app.press_key("mod+l").unwrap();
    wait(app, "text:lisette is locked");
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    wait(app, "text:1 of 1 items · synced just now");
}

#[test]
fn refused_and_undecryptable_syncs_change_nothing() {
    let f = fixtures();
    let profile = json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });
    let token = leak(json!({ "access_token": "tok", "Key": f["v1.protected_user_key"] }));
    let sync = leak(json!({ "profile": profile,
        "ciphers": [{ "id": "user", "type": 1, "name": f["user_item.name"] }] }));
    let (seed_server, _) = fake_server(vec![(200, token, None), (200, sync, None)]);
    let api = Api::new(
        seed_server,
        LISETTE_MACOS,
        "6f1c2b9e-0000-4000-8000-0000000000bb".into(),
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
    let cache_before = config.cache().unwrap();

    let account = TokenStore::account("test", "test@bitwarden.com");
    let tokens = TokenStore::memory();
    tokens.set(&account, "ref-old").unwrap();

    // A sync whose private key is another account's.
    let foreign = leak(json!({
        "profile": { "key": f["v1.protected_user_key"], "privateKey": f["legacy.private_key"] },
        "ciphers": [],
    }));
    let (endpoints, seen) = fake_server(vec![
        (400, r#"{"error":"invalid_grant"}"#, None),
        (200, r#"{"access_token":"tok-2"}"#, None),
        (200, "1000", None),
        (200, foreign, None),
    ]);
    let mut cfg = AppConfig::new(endpoints, "test", config.clone());
    cfg.clipboard = Clipboard::memory();
    cfg.tokens = tokens.clone();
    configure(cfg);

    let mut app = Headless::start(EngineConfig::new(Root::of::<App>())).unwrap();
    wait(&mut app, "text:lisette is locked");
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    wait(&mut app, "text:1 of 1 items · synced just now");

    // 1. The server refuses the session: it is deleted, nothing else changes.
    wait(
        &mut app,
        "text:not syncing: the session expired; sign out and in again",
    );
    assert_eq!(tokens.memory_token(), None);
    assert_eq!(config.cache().unwrap(), cache_before);
    assert_eq!(seen.lock().unwrap().len(), 1);

    // 2. No session: no request at all.
    lock_and_unlock(&mut app);
    wait(
        &mut app,
        "text:not syncing: sign out and in once to turn sync on",
    );
    assert_eq!(seen.lock().unwrap().len(), 1);

    // 3. A sync that does not decrypt: the vault and the cache stay, and so
    //    does the session (the server may answer properly next time).
    tokens.set(&account, "ref-new").unwrap();
    lock_and_unlock(&mut app);
    wait(
        &mut app,
        "text:not synced: the new sync does not decrypt with this vault's key (private key)",
    );
    assert_eq!(seen.lock().unwrap().len(), 4);
    assert!(app.screen().shows("234234"));
    assert_eq!(config.cache().unwrap(), cache_before);
    assert_eq!(tokens.memory_token().map(|t| t.1), Some("ref-new".into()));
    let _ = std::fs::remove_dir_all(dir);
}
