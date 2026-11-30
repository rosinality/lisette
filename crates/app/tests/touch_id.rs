//! Touch ID unlock with a fake Touch ID (no prompt, no Keychain): only after
//! the master password unlocked once since launch; turning it on and off;
//! cancelling; a change of enrolled fingerprints turns it off; sign-out
//! deletes the key. (Its own test binary: the app's configuration is
//! process-wide.)

#[path = "../../client/tests/common/mod.rs"]
mod common;

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use common::fake_server;
use lisette_app::{
    App, AppConfig,
    biometrics::{Biometrics, Stored},
    clipboard::Clipboard,
    configure,
    tokens::TokenStore,
};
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

fn wait_until(app: &mut Headless, what: &str, ok: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !ok() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(20));
        app.first_render().unwrap();
    }
}

const EMAIL: &str = "test@bitwarden.com";

#[test]
fn touch_id_unlock() {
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
        "6f1c2b9e-0000-4000-8000-0000000000dd".into(),
    );
    let session::Opened { vault, offline, .. } = session::open(
        &api,
        EMAIL,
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
    config.save_cache(&offline.to_cache("test", EMAIL)).unwrap();

    // Touch ID was turned on in an earlier run.
    let account = TokenStore::account("test", EMAIL);
    let bio = Biometrics::fake();
    bio.store(
        &account,
        &Stored {
            key: vault.user_key_bytes(),
            state: b"enrolled-1".to_vec(),
        },
    )
    .unwrap();
    drop(vault);
    config.set_touch_id("test", EMAIL, true).unwrap();

    let (endpoints, _) = fake_server(vec![]);
    let mut cfg = AppConfig::new(endpoints, "test", config.clone());
    cfg.clipboard = Clipboard::memory();
    cfg.biometrics = bio.clone();
    configure(cfg);
    let mut engine = EngineConfig::new(Root::of::<App>());
    engine.viewport =
        nsh_core::prelude::size(nsh_core::prelude::px(1080.0), nsh_core::prelude::px(640.0));
    let mut app = Headless::start(engine).unwrap();

    // 1. Right after launch: master password first.
    wait(&mut app, "text:lisette is locked");
    wait(
        &mut app,
        "text:Touch ID unlock works after the first unlock with the master password.",
    );
    assert!(!app.screen().shows("Unlock with Touch ID"));
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    wait(&mut app, "text:1 of 1 items · synced just now");
    wait(&mut app, "text:Touch ID: on");

    // 2. Now Touch ID unlocks, with no master password.
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:lisette is locked");
    app.press("role:button[Unlock with Touch ID]").unwrap();
    wait(&mut app, "text:1 of 1 items · synced just now");
    assert!(app.screen().shows("234234"));
    assert_eq!(bio.fake_state().unwrap().prompts, 1);

    // 3. Turn it off: the key is deleted, the button gone.
    app.press("id:touch-id-toggle").unwrap();
    wait(&mut app, "text:Touch ID unlock is off.");
    wait_until(&mut app, "key not deleted", || {
        bio.fake_state().unwrap().item.is_none()
    });
    assert!(!config.touch_id("test", EMAIL));
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:lisette is locked");
    assert!(!app.screen().shows("Unlock with Touch ID"));

    // 4. Turn it on again (asks Touch ID first; a cancel keeps it off).
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    wait(&mut app, "text:Touch ID: off");
    bio.fake_state().unwrap().approve = false;
    app.press("id:touch-id-toggle").unwrap();
    wait(&mut app, "text:Touch ID unlock stays off.");
    assert!(bio.fake_state().unwrap().item.is_none());
    bio.fake_state().unwrap().approve = true;
    app.press("id:touch-id-toggle").unwrap();
    wait(&mut app, "text:Touch ID unlock is on.");
    assert!(config.touch_id("test", EMAIL));
    assert_eq!(
        bio.fake_state().unwrap().item.as_ref().map(|i| i.0.clone()),
        Some(account.clone())
    );

    // 5. Cancelling at the lock page keeps it locked, and on.
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:lisette is locked");
    bio.fake_state().unwrap().approve = false;
    app.press("role:button[Unlock with Touch ID]").unwrap();
    wait(&mut app, "text:Touch ID cancelled.");
    assert!(app.screen().shows("Unlock with Touch ID"));

    // 6. Fingerprints changed: refused, and Touch ID unlock turned off.
    {
        let mut b = bio.fake_state().unwrap();
        b.approve = true;
        b.state = b"enrolled-2".to_vec();
    }
    app.press("role:button[Unlock with Touch ID]").unwrap();
    wait(&mut app, "text:lisette is locked");
    wait(
        &mut app,
        "text:Touch ID unlock failed: the enrolled fingerprints changed since Touch ID unlock was turned on. Unlock with the master password and turn it on again",
    );
    assert!(bio.fake_state().unwrap().item.is_none());
    assert!(!config.touch_id("test", EMAIL));
    assert!(!app.screen().shows("Unlock with Touch ID"));

    // 7. Sign-out deletes a kept key.
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    wait(&mut app, "text:Touch ID: off");
    app.press("id:touch-id-toggle").unwrap();
    wait(&mut app, "text:Touch ID unlock is on.");
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:lisette is locked");
    app.press("role:button[Sign out]").unwrap();
    wait(&mut app, "text:Sign in to Bitwarden");
    wait_until(&mut app, "key kept after sign-out", || {
        bio.fake_state().unwrap().item.is_none()
    });
    assert!(!config.touch_id("test", EMAIL));
    let _ = std::fs::remove_dir_all(dir);
}
