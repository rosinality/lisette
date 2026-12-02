//! Bitwarden's "Master password re-prompt" on an item: before the master
//! password is given again, nothing of its password, code or notes shows
//! or reaches the clipboard, by any path (Return and ⌘T in the list, the
//! details pane, Edit, quick access, Charlotte); a wrong password is
//! refused; the right one does what was asked. It holds for that item
//! until another is selected or lisette locks. An item without the flag
//! is not asked about.
//! (Its own test binary: the app's configuration is process-wide.)

mod routed;

use std::{
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

#[cfg(feature = "charlotte")]
use lisette_app::charlotte::{self, Handler, Then};
use lisette_app::{
    App, AppConfig, biometrics::Biometrics, clipboard::Clipboard, configure, tokens::TokenStore,
};
use lisette_client::config::Config;
use lisette_core::EncString;
use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;
use routed::{Server, desktop, fixtures, routed_server, sign_in, user_key, wait};
use serde_json::json;

const MASTER: &str = "asdfasdfasdf";

/// Calls Charlotte's handler from another thread while this one runs the app.
#[cfg(feature = "charlotte")]
fn ask<T: Send + 'static>(
    app: &mut Headless,
    f: impl FnOnce(&dyn Handler) -> T + Send + 'static,
) -> T {
    let h = charlotte::handler().expect("the app made the handler");
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(f(&*h));
    });
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(v) = rx.try_recv() {
            return v;
        }
        assert!(Instant::now() < until, "no answer");
        app.first_render().unwrap();
        thread::sleep(Duration::from_millis(5));
    }
}

fn windows(app: &mut Headless) -> Vec<String> {
    app.window_ids().unwrap()
}

fn open_quick(app: &mut Headless) {
    app.send_host_event("lisette.quick-access", nsh_core::JsonValue::Null)
        .unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    while !windows(app).contains(&"quick".to_owned()) {
        assert!(Instant::now() < until, "quick access did not open");
        thread::sleep(Duration::from_millis(20));
        app.first_render().unwrap();
    }
}

/// Pumps the app for `d`.
fn idle_pump(app: &mut Headless, d: Duration) {
    let until = Instant::now() + d;
    while Instant::now() < until {
        app.first_render().unwrap();
        thread::sleep(Duration::from_millis(10));
    }
}

fn give(app: &mut Headless, password: &str) {
    wait(app, "id:reprompt-password");
    app.type_text("id:reprompt-password", password).unwrap();
    app.submit("id:reprompt-password").unwrap();
}

fn secrets_hidden(app: &Headless) {
    let s = app.screen();
    for id in [
        "detail-password",
        "detail-totp",
        "show-notes",
        "copy-password",
    ] {
        assert_eq!(s.count(&format!("id:{id}")), Ok(0), "{id} shows");
    }
    assert!(!s.shows("hunter2") && !s.shows("recovery codes"));
}

#[test]
fn reprompt_guards_every_path() {
    let f = fixtures();
    let key = user_key(&f);
    let enc = |s: &str| EncString::encrypt(s.as_bytes(), &key).unwrap().to_string();
    let profile = json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });
    let ciphers = json!([
        { "id": "mail", "type": 1, "reprompt": 1, "name": enc("Mail"), "notes": enc("recovery codes"),
          "revisionDate": "2026-11-30T10:00:00.000Z", "edit": true, "viewPassword": true,
          "login": { "username": enc("ada"), "password": enc("hunter2"), "totp": enc("JBSWY3DPEHPK3PXP") } },
        { "id": "plain", "type": 1, "reprompt": 0, "name": enc("Plain"),
          "revisionDate": "2026-11-30T10:00:00.000Z",
          "login": { "username": enc("bob"), "password": enc("pw2") } },
    ]);
    let sync = json!({ "profile": profile, "ciphers": ciphers }).to_string();
    let endpoints = routed_server(Arc::new(Mutex::new(Server::new(&f, sync))));
    let dir = std::env::temp_dir().join(format!(
        "lisette-app-test-{}",
        lisette_client::new_device_id()
    ));
    let clipboard = Clipboard::memory();
    let mut cfg = AppConfig::new(endpoints, "test", Config::new(&dir));
    cfg.clipboard = clipboard.clone();
    cfg.tokens = TokenStore::memory();
    cfg.biometrics = Biometrics::none();
    configure(cfg);
    let mut engine = EngineConfig::new(Root::of::<App>());
    desktop(&mut engine);
    engine.environment.os = nsh_core::platform::Os::MacOs;
    let mut app = Headless::start(engine).unwrap();
    sign_in(&mut app);
    wait(&mut app, "text:2 of 2 items · synced just now");

    // Mail is selected: its name and username show, its secrets do not.
    wait(&mut app, "id:reprompt");
    assert!(app.screen().shows("ada"));
    secrets_hidden(&app);
    idle_pump(&mut app, Duration::from_millis(1200)); // the code's refresh
    secrets_hidden(&app);

    // Return and ⌘T copy nothing; they ask.
    app.press_key("mod+t").unwrap();
    wait(&mut app, "id:reprompt-password");
    app.press("text:Cancel").unwrap();
    app.wait_until("asking stopped", Duration::from_secs(5), |s| {
        s.count("id:reprompt-password") == Ok(0)
    })
    .unwrap();
    app.press_key("enter").unwrap();
    // A wrong password is refused, and still nothing is copied.
    give(&mut app, "wrong password");
    wait(&mut app, "text:Wrong master password.");
    assert_eq!(clipboard.memory_text(), None);
    secrets_hidden(&app);
    // The right one copies what was asked, and the secrets show.
    app.clear("id:reprompt-password").unwrap();
    give(&mut app, MASTER);
    wait(&mut app, "id:detail-totp");
    assert_eq!(clipboard.memory_text().as_deref(), Some("hunter2"));
    assert_eq!(app.screen().count("id:reprompt"), Ok(0));
    app.press("id:show-notes").unwrap();
    wait(&mut app, "text:recovery codes");

    // Another item: not asked about. Back to Mail: asked again.
    app.press_key("down").unwrap();
    wait(&mut app, "id:copy-password");
    app.press_key("enter").unwrap();
    app.wait_until("plain copied", Duration::from_secs(5), |_| {
        clipboard.memory_text().as_deref() == Some("pw2")
    })
    .unwrap();
    app.press_key("up").unwrap();
    wait(&mut app, "id:reprompt");
    secrets_hidden(&app);

    // Edit asks first, then opens.
    app.press("id:edit-item").unwrap();
    assert_eq!(app.screen().count("id:edit-name"), Ok(0));
    give(&mut app, MASTER);
    wait(&mut app, "id:edit-name");
    app.press("id:edit-cancel").unwrap();
    wait(&mut app, "id:edit-item");
    // The approval holds while Mail stays selected.
    app.press("id:copy-totp").unwrap();
    app.wait_until("code copied", Duration::from_secs(5), |_| {
        clipboard.memory_text().is_some_and(|c| c.len() == 6)
    })
    .unwrap();

    // Locking forgets it.
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:Lisette is locked");
    app.type_text("id:password", MASTER).unwrap();
    app.submit("id:password").unwrap();
    wait(&mut app, "id:reprompt");
    secrets_hidden(&app);
    let before = clipboard.memory_text();

    // Quick access copies nothing, and asks in the main window.
    open_quick(&mut app);
    wait(&mut app, "id:quick-search");
    app.type_text("id:quick-search", "mail").unwrap();
    app.press_key("enter").unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    while windows(&mut app) != ["main"] {
        assert!(Instant::now() < until, "{:?}", windows(&mut app));
        app.first_render().unwrap();
        thread::sleep(Duration::from_millis(20));
    }
    wait(&mut app, "id:reprompt-password");
    assert_eq!(clipboard.memory_text(), before);
    give(&mut app, MASTER);
    app.wait_until("copied after quick access", Duration::from_secs(5), |_| {
        clipboard.memory_text().as_deref() == Some("hunter2")
    })
    .unwrap();

    // Charlotte (with the `charlotte` feature).
    #[cfg(feature = "charlotte")]
    {
        // Charlotte: the password and code copy nothing and hand over to
        // lisette's window; the username needs no master password.
        app.press_key("down").unwrap();
        wait(&mut app, "id:copy-password");
        app.press_key("up").unwrap();
        wait(&mut app, "id:reprompt");
        let before = clipboard.memory_text();
        for action in ["password", "totp"] {
            assert_eq!(
                ask(&mut app, move |h| h.run("mail", action)),
                Ok(Then::Hide)
            );
            wait(&mut app, "id:reprompt-password");
            assert_eq!(clipboard.memory_text(), before, "{action}");
            app.press("text:Cancel").unwrap();
        }
        assert_eq!(
            ask(&mut app, |h| h.run("mail", "username")),
            Ok(Then::Close)
        );
        assert_eq!(clipboard.memory_text().as_deref(), Some("ada"));
        assert_eq!(
            ask(&mut app, |h| h.run("plain", "password")),
            Ok(Then::Close)
        );
        assert_eq!(clipboard.memory_text().as_deref(), Some("pw2"));

        // An approval ends when the window closes: a copy from outside asks again.
        app.press("id:reprompt-start").unwrap();
        give(&mut app, MASTER);
        wait(&mut app, "id:copy-password");
        assert_eq!(
            ask(&mut app, |h| h.run("mail", "password")),
            Ok(Then::Close)
        );
        assert_eq!(clipboard.memory_text().as_deref(), Some("hunter2"));
        app.press_window_close("main").unwrap();
        app.wait_until("window closed", Duration::from_secs(5), |_| true)
            .unwrap();
        assert_eq!(ask(&mut app, |h| h.run("mail", "password")), Ok(Then::Hide));
        wait(&mut app, "id:reprompt-password");
    }

    let _ = std::fs::remove_dir_all(dir);
}
