//! Starting from the sealed cache: the app opens on the lock page and
//! unlocks without any request. (Its own test binary: the app's
//! configuration is process-wide.)

#[path = "../../client/tests/common/mod.rs"]
mod common;

use std::collections::HashMap;

use common::fake_server;
use lisette_app::{App, AppConfig, clipboard::Clipboard, configure};
use lisette_client::{Api, LISETTE_MACOS, config::Config, session};
use lisette_core::Kdf;
use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;
use serde_json::json;
use zeroize::Zeroizing;

fn fixtures() -> HashMap<String, String> {
    [
        include_str!("../../core/tests/fixtures/sdk_accounts.txt"),
        include_str!("../../client/tests/fixtures/sdk_items.txt"),
    ]
    .iter()
    .flat_map(|f| f.lines())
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

#[test]
fn opens_locked_from_the_cache_and_unlocks_offline() {
    // Seed the cache the way a sign-in does, through the client.
    let f = fixtures();
    let token = leak(json!({ "access_token": "tok", "Key": f["v1.protected_user_key"] }));
    let sync = leak(json!({
        "profile": {
            "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"],
            "organizations": [{ "id": f["org_item.org_id"], "key": f["v1.org_key"] }],
        },
        "ciphers": [
            { "id": "org", "type": 1, "organizationId": f["org_item.org_id"], "name": f["org_item.name"] },
            { "id": "user", "type": 1, "name": f["user_item.name"] },
        ],
    }));
    let (seed_server, _) = fake_server(vec![(200, token, None), (200, sync, None)]);
    let api = Api::new(
        seed_server,
        LISETTE_MACOS,
        "6f1c2b9e-0000-4000-8000-0000000000aa".into(),
    );
    let kdf = Some(Kdf::Pbkdf2 {
        iterations: 600_000,
    });
    let session::Opened { offline, .. } = session::open(
        &api,
        "test@bitwarden.com",
        &Zeroizing::new("asdfasdfasdf".into()),
        kdf,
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

    // The app's server answers nothing: any request would show up here.
    let (endpoints, seen) = fake_server(vec![]);
    let mut app_config = AppConfig::new(endpoints, "test", config.clone());
    app_config.clipboard = Clipboard::memory();
    configure(app_config);

    let mut app = Headless::start(EngineConfig::new(Root::of::<App>())).unwrap();
    app.wait_for("text:Lisette is locked").unwrap();
    app.wait_for("text:Vault synced just now. Unlocking works offline.")
        .unwrap();

    app.type_text("id:password", "wrong").unwrap();
    app.submit("id:password").unwrap();
    app.wait_for("text:Wrong master password.").unwrap();
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    app.wait_for("text:2 of 2 items · synced just now").unwrap();
    assert!(app.screen().shows("Test item"));
    // No session was saved (the cache came from elsewhere), so no sync: the
    // app says how to turn it on, and makes no request at all.
    app.wait_for("text:not syncing: sign out and in once to turn sync on")
        .unwrap();
    assert!(seen.lock().unwrap().is_empty(), "no request at all");

    // Signing out deletes the cache, and the form keeps the email.
    app.press_key("mod+l").unwrap();
    app.wait_for("text:Lisette is locked").unwrap();
    app.press("role:button[Sign out]").unwrap();
    app.wait_for("text:Sign in to Bitwarden").unwrap();
    assert_eq!(config.cache(), None);
    assert_eq!(
        app.screen().input_text("id:email").unwrap(),
        Some("test@bitwarden.com")
    );
    let _ = std::fs::remove_dir_all(dir);
}
