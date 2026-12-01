//! The details pane: reveal, copy with clearing, TOTP, notes, and
//! auto-lock. Uses an in-memory clipboard and short timings.
//! (Its own test binary: the app's configuration is process-wide.)

#[path = "../../client/tests/common/mod.rs"]
mod common;

use std::{collections::HashMap, time::Duration};

use common::fake_server;
use lisette_app::{App, AppConfig, clipboard::Clipboard, configure};
use lisette_client::config::Config;
use lisette_core::{EncString, Kdf, MasterKey, totp::Totp, unlock::decrypt_user_key};
use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;
use serde_json::json;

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

fn leak(v: serde_json::Value) -> &'static str {
    Box::leak(v.to_string().into_boxed_str())
}

const SECRET: &str = "WQIQ25BRKZYCJVYP";

fn wait(app: &mut Headless, what: &str) {
    app.wait_for(what).unwrap_or_else(|e| panic!("{e}"));
}

#[test]
fn reveal_copy_clear_totp_notes_and_auto_lock() {
    let f = fixtures();
    let kdf = Kdf::Pbkdf2 {
        iterations: 600_000,
    };
    let master = MasterKey::derive(b"asdfasdfasdf", "test@bitwarden.com", &kdf).unwrap();
    let user_key = decrypt_user_key(&f["v1.protected_user_key"].parse().unwrap(), &master).unwrap();
    let enc = |s: &str| {
        EncString::encrypt(s.as_bytes(), &user_key)
            .unwrap()
            .to_string()
    };

    let token = leak(json!({ "access_token": "tok", "Key": f["v1.protected_user_key"] }));
    let sync = leak(json!({
        "profile": { "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] },
        "ciphers": [
            { "id": "mail", "type": 1, "favorite": true, "name": enc("Mail"), "notes": enc("recovery codes"),
              "login": { "username": enc("ada"), "password": enc("hunter2"), "totp": enc(SECRET),
                         "uris": [{ "uri": enc("https://mail.example.com") }] } },
            { "id": "note", "type": 2, "name": enc("Plain note") },
        ],
    }));
    let (endpoints, _) = fake_server(vec![(200, token, None), (200, sync, None)]);
    let dir = std::env::temp_dir().join(format!(
        "lisette-app-test-{}",
        lisette_client::new_device_id()
    ));
    let clipboard = Clipboard::memory();
    let mut cfg = AppConfig::new(endpoints, "test", Config::new(&dir));
    cfg.clipboard = clipboard.clone();
    cfg.clipboard_clear = Duration::from_secs(1);
    cfg.auto_lock = Duration::from_secs(3);
    configure(cfg);

    // The desktop window's size: the default viewport is phone-sized and
    // culls the details pane's buttons.
    let mut engine = EngineConfig::new(Root::of::<App>());
    engine.viewport =
        nsh_core::prelude::size(nsh_core::prelude::px(1080.0), nsh_core::prelude::px(640.0));
    let mut app = Headless::start(engine).unwrap();
    wait(&mut app, "text:Sign in to Bitwarden");
    app.type_text("id:email", "test@bitwarden.com").unwrap();
    app.type_text("id:kdf", "pbkdf2:600000").unwrap();
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    wait(&mut app, "text:2 of 2 items · synced just now");

    // The favorite is first and selected; the password is hidden.
    wait(&mut app, "text:ada");
    wait(&mut app, "text:mail.example.com");
    assert!(
        app.screen().shows("••••••••••"),
        "{:?}",
        app.screen().texts()
    );
    assert!(!app.screen().shows("hunter2"));

    // Reveal, then another item hides it again.
    app.press("id:reveal-password").unwrap();
    wait(&mut app, "text:hunter2");
    app.press_key("down").unwrap();
    wait(&mut app, "text:Plain note");
    app.press_key("up").unwrap();
    wait(&mut app, "text:••••••••••");
    assert!(!app.screen().shows("hunter2"));

    // Copy the password; it clears after the configured time.
    app.press("id:copy-password").unwrap();
    wait(
        &mut app,
        "text:Password copied. The clipboard clears in 1 s.",
    );
    assert_eq!(clipboard.memory_text().as_deref(), Some("hunter2"));
    wait(&mut app, "text:Clipboard cleared.");
    assert_eq!(clipboard.memory_text(), None);

    // Something copied since is never cleared.
    app.press_key("enter").unwrap();
    wait(
        &mut app,
        "text:Password copied. The clipboard clears in 1 s.",
    );
    clipboard.memory_replace("something else");
    std::thread::sleep(Duration::from_millis(1500));
    app.first_render().unwrap();
    assert_eq!(clipboard.memory_text().as_deref(), Some("something else"));

    // TOTP: the code shown and copied is the current one.
    let totp = Totp::parse(SECRET).unwrap();
    // Shown in two groups of three ("123 456"), beside the seconds left.
    let grouped = |c: &str| format!("{} {}", &c[..3], &c[3..]);
    let before = totp.code_now().code;
    let shown = app
        .screen()
        .texts()
        .into_iter()
        .find(|t| {
            t.len() == 7 && t.as_bytes()[3] == b' ' && t.replace(' ', "").parse::<u32>().is_ok()
        })
        .map(str::to_owned);
    let shown = shown.expect("the code");
    let after = totp.code_now().code;
    // The code may turn over between the two readings of the clock.
    assert!(
        shown == grouped(&before) || shown == grouped(&after),
        "{shown} vs {before}/{after}"
    );
    assert!(
        app.screen().texts().iter().any(|t| t.ends_with(" s")
            && t.trim_end_matches(" s")
                .parse::<u32>()
                .is_ok_and(|n| n <= 30)),
        "seconds left"
    );
    app.press("id:copy-totp").unwrap();
    wait(
        &mut app,
        "text:Verification code copied. The clipboard clears in 1 s.",
    );
    let copied = clipboard.memory_text().unwrap();
    assert_eq!(copied.len(), 6);
    assert!(
        shown == grouped(&copied) || copied == totp.code_now().code,
        "{copied} vs {shown}"
    );

    // The website's button opens it in the browser.
    assert!(app.screen().opened_urls().is_empty());
    app.press("id:open-website").unwrap();
    app.wait_until("website opened", Duration::from_secs(5), |s| {
        !s.opened_urls().is_empty()
    })
    .unwrap();
    assert_eq!(app.screen().opened_urls(), ["https://mail.example.com"]);

    // Notes on demand.
    assert!(!app.screen().shows("recovery codes"));
    app.press("id:show-notes").unwrap();
    wait(&mut app, "text:recovery codes");

    // Locking clears a copied secret at once.
    app.press("id:copy-password").unwrap();
    wait(
        &mut app,
        "text:Password copied. The clipboard clears in 1 s.",
    );
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:lisette is locked");
    app.first_render().unwrap();
    assert_eq!(clipboard.memory_text(), None);

    // Auto-lock after the idle time.
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    wait(&mut app, "text:2 of 2 items · synced just now");
    std::thread::sleep(Duration::from_millis(4500));
    wait(&mut app, "text:lisette is locked");

    let _ = std::fs::remove_dir_all(dir);
}
