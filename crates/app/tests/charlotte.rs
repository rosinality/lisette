//! What Charlotte gets from lisette, through the provider handler (the
//! socket's own checks are the charlotte-provider crate's): one row for a
//! signed-out or locked lisette, ranked rows with only the actions an item
//! has, copies on the clipboard before the answer (a secret concealed, a
//! username not), unknown rows and actions refused, and one Touch ID unlock
//! at a time. No socket and no manifest: tests leave `AppConfig::charlotte`
//! off.
//! (Its own test binary: the app's configuration is process-wide.)

mod routed;

use std::{
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

use lisette_app::{
    App, AppConfig,
    biometrics::Biometrics,
    charlotte::{self, Handler, Status, Then},
    clipboard::Clipboard,
    configure,
    tokens::TokenStore,
};
use lisette_client::config::Config;
use lisette_core::EncString;
use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;
use routed::{Server, desktop, fixtures, routed_server, sign_in, user_key, wait};
use serde_json::json;

/// Calls the handler from another thread (as the socket does) while this
/// one runs the app, and returns the answer.
fn ask<T: Send + 'static>(
    app: &mut Headless,
    f: impl FnOnce(&dyn Handler) -> T + Send + 'static,
) -> T {
    let h = charlotte::handler().expect("the app made the handler");
    let (tx, rx) = mpsc::channel();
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

fn ids(row: &charlotte_provider::Row) -> Vec<&str> {
    row.actions.iter().map(|a| a.id.as_str()).collect()
}

#[test]
fn rows_actions_copies_and_unlock() {
    let f = fixtures();
    let key = user_key(&f);
    let enc = |s: &str| EncString::encrypt(s.as_bytes(), &key).unwrap().to_string();
    let profile = json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });
    let ciphers = json!([
        { "id": "mail", "type": 1, "name": enc("Mail"), "revisionDate": "2026-11-30T10:00:00.000Z",
          "login": { "username": enc("ada"), "password": enc("hunter2"),
                     "totp": enc("JBSWY3DPEHPK3PXP"),
                     "uris": [{ "uri": enc("androidapp://com.mail"), "match": null },
                              { "uri": enc("https://mail.example.com/login"), "match": null }] } },
        { "id": "mailbox", "type": 1, "name": enc("Old mailbox"), "revisionDate": "2026-11-30T10:00:00.000Z",
          "login": { "password": enc("pw"), "uris": [{ "uri": enc("javascript:alert(1)"), "match": null }] } },
        { "id": "wifi", "type": 2, "name": enc("Wi-Fi notes"), "revisionDate": "2026-11-30T10:00:00.000Z",
          "secureNote": { "type": 0 }, "notes": enc("router") },
    ]);
    let sync = json!({ "profile": profile, "ciphers": ciphers }).to_string();
    let endpoints = routed_server(Arc::new(Mutex::new(Server::new(&f, sync))));
    let dir = std::env::temp_dir().join(format!(
        "lisette-app-test-{}",
        lisette_client::new_device_id()
    ));
    let clipboard = Clipboard::memory();
    let bio = Biometrics::fake();
    let mut cfg = AppConfig::new(endpoints, "test", Config::new(&dir));
    cfg.clipboard = clipboard.clone();
    cfg.tokens = TokenStore::memory();
    cfg.biometrics = bio.clone();
    configure(cfg);
    let mut engine = EngineConfig::new(Root::of::<App>());
    desktop(&mut engine);
    engine.environment.os = nsh_core::platform::Os::MacOs;
    let mut app = Headless::start(engine).unwrap();
    wait(&mut app, "text:Sign in to Bitwarden");

    // Signed out: one row that opens lisette.
    assert_eq!(ask(&mut app, |h| h.status()), Status::SignedOut);
    let rows = ask(&mut app, |h| h.search("mail"));
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].id.as_str(), ids(&rows[0])),
        ("sign-in", vec!["open"])
    );
    assert_eq!(ask(&mut app, |h| h.run("sign-in", "open")), Ok(Then::Hide));
    assert!(ask(&mut app, |h| h.run("sign-in", "unlock")).is_err());
    assert!(ask(&mut app, |h| h.run("mail", "password")).is_err());

    sign_in(&mut app);
    wait(&mut app, "text:3 of 3 items · synced just now");
    assert_eq!(ask(&mut app, |h| h.status()), Status::Ready);

    // Ranked rows; each offers only what the item has, the password first.
    let rows = ask(&mut app, |h| h.search("mail"));
    assert_eq!(
        rows.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        ["mail", "mailbox"]
    );
    let mail = &rows[0];
    assert_eq!(
        (mail.title.as_str(), mail.subtitle.as_str()),
        ("Mail", "ada")
    );
    assert_eq!(mail.icon.as_deref(), Some("key-round"));
    assert_eq!(ids(mail), ["password", "username", "totp", "open", "edit"]);
    let shortcuts: Vec<_> = mail.actions.iter().map(|a| a.shortcut.as_deref()).collect();
    assert_eq!(
        shortcuts,
        [
            None,
            Some("cmd+u"),
            Some("cmd+t"),
            Some("cmd+o"),
            Some("cmd+e")
        ]
    );
    // No username, no code, and a website no browser should open.
    assert_eq!(ids(&rows[1]), ["password", "edit"]);
    for r in &rows {
        assert!(r.problem().is_none(), "{:?}", r.problem());
    }
    let all = ask(&mut app, |h| h.search(""));
    assert_eq!(all.len(), 3);
    let note = all.iter().find(|r| r.id == "wifi").unwrap();
    assert_eq!(
        (ids(note), note.icon.as_deref()),
        (vec!["edit"], Some("sticky-note"))
    );

    // Copies are on the clipboard when the answer comes.
    let copied = clipboard.clone();
    let seen = ask(&mut app, move |h| {
        (
            h.run("mail", "password"),
            copied.memory_text(),
            copied.memory_concealed(),
        )
    });
    assert_eq!(seen, (Ok(Then::Close), Some("hunter2".into()), true));
    let copied = clipboard.clone();
    let seen = ask(&mut app, move |h| {
        (
            h.run("mail", "username"),
            copied.memory_text(),
            copied.memory_concealed(),
        )
    });
    assert_eq!(seen, (Ok(Then::Close), Some("ada".into()), false));
    assert_eq!(ask(&mut app, |h| h.run("mail", "totp")), Ok(Then::Close));
    let code = clipboard.memory_text().unwrap();
    assert!(
        code.len() == 6 && code.chars().all(|c| c.is_ascii_digit()),
        "{code}"
    );
    assert!(clipboard.memory_concealed());

    // Only what the row offered; unknown rows and actions are errors.
    for (row, action) in [
        ("wifi", "password"),
        ("mailbox", "username"),
        ("mailbox", "totp"),
        ("mailbox", "open"),
        ("mail", "delete"),
        ("mail", ""),
        ("nope", "password"),
        ("unlock", "unlock-all"),
    ] {
        let r = ask(&mut app, move |h| h.run(row, action));
        assert!(r.is_err(), "{row} {action}: {r:?}");
    }
    assert_eq!(clipboard.memory_text().as_deref(), Some(code.as_str()));

    // Open Website opens the first one a browser opens, and gives no
    // focus back.
    assert_eq!(ask(&mut app, |h| h.run("mail", "open")), Ok(Then::Hide));
    assert_eq!(
        app.screen().opened_urls(),
        ["https://mail.example.com/login"]
    );

    // Show in lisette selects the item.
    assert_eq!(ask(&mut app, |h| h.run("wifi", "edit")), Ok(Then::Hide));
    app.wait_until("Wi-Fi notes selected", Duration::from_secs(5), |s| {
        s.count("text:Wi-Fi notes") == Ok(2)
    })
    .unwrap();

    // Locked without Touch ID: the Unlock row opens quick access.
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:Lisette is locked");
    assert_eq!(ask(&mut app, |h| h.status()), Status::Locked);
    let rows = ask(&mut app, |h| h.search("mail"));
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].id.as_str(), ids(&rows[0])),
        ("unlock", vec!["unlock"])
    );
    assert_eq!(rows[0].subtitle, "In Lisette's quick access");
    assert!(ask(&mut app, |h| h.run("mail", "password")).is_err());
    assert_eq!(ask(&mut app, |h| h.run("unlock", "unlock")), Ok(Then::Hide));
    wait(&mut app, "id:quick-password");
    app.type_text("id:quick-password", "asdfasdfasdf").unwrap();
    app.submit("id:quick-password").unwrap();
    wait(&mut app, "id:quick-search");
    app.press_key("escape").unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    while app.window_ids().unwrap() != ["main"] {
        assert!(Instant::now() < until, "{:?}", app.window_ids());
        app.first_render().unwrap();
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(ask(&mut app, |h| h.status()), Status::Ready);

    // With Touch ID: it starts, answers Refresh at once, and a second
    // request starts no other prompt.
    app.press("id:touch-id-toggle").unwrap();
    wait(&mut app, "text:Touch ID unlock is on.");
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:Lisette is locked");
    let rows = ask(&mut app, |h| h.search(""));
    assert_eq!(rows[0].subtitle, "With Touch ID");
    let prompts = bio.fake_state().unwrap().prompts;
    bio.fake_state().unwrap().delay = Duration::from_millis(800);
    assert_eq!(
        ask(&mut app, |h| h.run("unlock", "unlock")),
        Ok(Then::Refresh)
    );
    assert_eq!(ask(&mut app, |h| h.status()), Status::Busy);
    let busy = ask(&mut app, |h| h.search("mail"));
    assert_eq!(busy[0].id, "busy");
    assert_eq!(
        ask(&mut app, |h| h.run("unlock", "unlock")),
        Ok(Then::Refresh)
    );
    wait(&mut app, "text:3 of 3 items · synced just now");
    assert_eq!(bio.fake_state().unwrap().prompts, prompts + 1);
    assert_eq!(ask(&mut app, |h| h.status()), Status::Ready);

    let _ = std::fs::remove_dir_all(dir);
}
