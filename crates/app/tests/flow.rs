//! The app end to end, headless, against the fake server with
//! bitwarden/sdk-internal's test@bitwarden.com sample account.
//!
//! One test function: the app's configuration is process-wide.

#[path = "../../client/tests/common/mod.rs"]
mod common;

use std::collections::HashMap;

use common::fake_server;
use lisette_app::{App, AppConfig, configure};
use lisette_client::config::Config;
use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;
use serde_json::json;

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

#[test]
fn sign_in_search_select_lock_and_unlock_locally() {
    let f = fixtures();
    let token = leak(json!({
        "access_token": "tok", "Key": f["v1.protected_user_key"],
        "UserDecryptionOptions": { "MasterPasswordUnlock": {
            "Kdf": { "KdfType": 0, "Iterations": 600000 },
            "MasterKeyEncryptedUserKey": f["v1.protected_user_key"], "Salt": null,
        }},
    }));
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
    let (endpoints, seen) = fake_server(vec![(200, token, None), (200, sync, None)]);
    let dir = std::env::temp_dir().join(format!(
        "lisette-app-test-{}",
        lisette_client::new_device_id()
    ));
    let config = Config::new(&dir);
    let mut app_config = AppConfig::new(endpoints, "test", config.clone());
    // Never the real pasteboard in tests.
    app_config.clipboard = lisette_app::clipboard::Clipboard::memory();
    configure(app_config);

    // The desktop window's size: the default viewport is phone-sized and
    // culls the details pane.
    let mut engine = EngineConfig::new(Root::of::<App>());
    engine.viewport =
        nsh_core::prelude::size(nsh_core::prelude::px(1080.0), nsh_core::prelude::px(640.0));
    let mut app = Headless::start(engine).unwrap();
    app.wait_for("text:Sign in to Bitwarden").unwrap();

    // Sign in with the KDF given, so no prelogin request is made.
    app.type_text("id:email", "test@bitwarden.com").unwrap();
    app.type_text("id:kdf", "pbkdf2:600000").unwrap();
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    app.wait_for("text:2 of 2 items · synced just now").unwrap();
    assert_eq!(seen.lock().unwrap().len(), 2, "token and sync only");
    // The confirmed KDF and the email were saved.
    assert_eq!(config.email().as_deref(), Some("test@bitwarden.com"));
    assert!(
        config.cache().is_some_and(|c| !c.contains("ciphers")),
        "sealed cache written"
    );
    assert_eq!(
        config.kdf("test", "test@bitwarden.com"),
        Some(lisette_core::Kdf::Pbkdf2 {
            iterations: 600_000
        })
    );

    // Sorted by name; the first is selected and shown in the details.
    assert_eq!(
        app.screen().count("text:234234").unwrap(),
        2,
        "list row and details"
    );
    app.press_key("down").unwrap();
    app.wait_for("text:Test item").unwrap();
    assert_eq!(app.screen().count("text:Test item").unwrap(), 2);

    // Search.
    app.type_text("id:search", "234").unwrap();
    app.wait_for("text:1 of 2 items · synced just now").unwrap();
    assert!(!app.screen().shows("Test item"));

    // Lock, then a wrong password: refused locally, nothing sent.
    app.press_key("mod+l").unwrap();
    app.wait_for("text:lisette is locked").unwrap();
    assert!(!app.screen().shows("234234"));
    app.type_text("id:password", "wrong").unwrap();
    app.submit("id:password").unwrap();
    app.wait_for("text:Wrong master password.").unwrap();
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    app.wait_for("text:2 of 2 items · synced just now").unwrap();
    assert_eq!(seen.lock().unwrap().len(), 2, "unlocking sent nothing");

    // Sign out forgets the vault; the form keeps the saved email and KDF.
    app.press_key("mod+l").unwrap();
    app.wait_for("text:lisette is locked").unwrap();
    app.press("role:button[Sign out]").unwrap();
    app.wait_for("text:Sign in to Bitwarden").unwrap();
    assert_eq!(config.cache(), None, "sign-out deletes the cache");
    assert_eq!(
        app.screen().input_text("id:email").unwrap(),
        Some("test@bitwarden.com")
    );
    assert_eq!(
        app.screen().input_text("id:kdf").unwrap(),
        Some("pbkdf2:600000")
    );

    let _ = std::fs::remove_dir_all(dir);
}
