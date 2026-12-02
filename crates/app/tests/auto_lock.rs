//! Choosing the auto-lock in Settings applies at once to the open vault,
//! and is kept. (Its own test binary: the app's configuration is
//! process-wide.)

#[path = "../../client/tests/common/mod.rs"]
mod common;

use std::{collections::HashMap, time::Duration};

use common::fake_server;
use lisette_app::{App, AppConfig, clipboard::Clipboard, configure};
use lisette_client::{
    Api, LISETTE_MACOS,
    config::{AutoLock, Config},
    session,
};
use lisette_core::Kdf;
use nsh_core::platform::Os;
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
fn auto_lock_choice_applies_to_the_open_vault() {
    let f = fixtures();
    let token = leak(json!({ "access_token": "tok", "Key": f["v1.protected_user_key"] }));
    let sync = leak(json!({
        "profile": { "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] },
        "ciphers": [{ "id": "user", "type": 1, "name": f["user_item.name"] }],
    }));
    let (seed_server, _) = fake_server(vec![(200, token, None), (200, sync, None)]);
    let api = Api::new(
        seed_server,
        LISETTE_MACOS,
        "6f1c2b9e-0000-4000-8000-0000000000aa".into(),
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
    let mut cfg = AppConfig::new(endpoints, "test", config.clone());
    cfg.clipboard = Clipboard::memory();
    // The default here is short, so a lock would show within the test.
    cfg.auto_lock = Duration::from_secs(3);
    configure(cfg);

    let mut engine = EngineConfig::new(Root::of::<App>());
    engine.environment.os = Os::MacOs;
    let mut app = Headless::start(engine).unwrap();
    app.wait_for("text:Lisette is locked").unwrap();
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    app.wait_for("text:1 of 1 items · synced just now").unwrap();

    // Never: the running ticker stops at once.
    app.press_key("mod+,").unwrap();
    app.wait_for("id:auto-lock-never").unwrap();
    app.press("id:auto-lock-never").unwrap();
    app.wait_for("text:Lisette locks only when the Mac sleeps, on Lock (⌘L), or on quit.")
        .unwrap();
    assert_eq!(config.auto_lock(), Some(AutoLock::Never));
    app.wait(Duration::from_secs(5)).unwrap();
    assert!(
        app.screen().shows("1 of 1 items · synced just now"),
        "locked although Never was chosen: {:?}",
        app.screen().texts()
    );

    // A duration is saved and named.
    app.press("id:auto-lock-60").unwrap();
    app.wait_for("text:Lisette locks after 1 hour without use of the Mac.")
        .unwrap();
    assert_eq!(config.auto_lock(), Some(AutoLock::Minutes(60)));
    let _ = std::fs::remove_dir_all(dir);
}
