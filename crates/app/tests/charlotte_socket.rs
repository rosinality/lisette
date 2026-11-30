//! Charlotte over the real socket: "Show in Charlotte" left on starts the
//! server at launch and installs the manifest; a client (as Charlotte
//! connects, with the debug build's same-user trust) searches and runs;
//! status is pushed on sign-in, on lock and after a Touch ID unlock that
//! failed (still locked); turning it off removes the socket and the
//! manifest.
//! HOME points at a short temporary folder for the whole binary, so
//! nothing touches this Mac's Charlotte setup.
//! (Its own test binary: HOME and the app's configuration are
//! process-wide.)

mod routed;

use std::{
    path::PathBuf,
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

use charlotte_provider::{Client, Status, Then, Trust, default_socket, manifests_dir};
use lisette_app::{
    App, AppConfig, biometrics::Biometrics, clipboard::Clipboard, configure, tokens::TokenStore,
};
use lisette_client::config::Config;
use lisette_core::EncString;
use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;
use routed::{Server, desktop, fixtures, routed_server, sign_in, user_key, wait};
use serde_json::json;

const T: Duration = Duration::from_secs(5);

/// Runs `f` on another thread while this one runs the app.
fn off_thread<T: Send + 'static>(app: &mut Headless, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(f());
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

/// Pumps the app for `d`.
fn idle_pump(app: &mut Headless, d: Duration) {
    let until = Instant::now() + d;
    while Instant::now() < until {
        app.first_render().unwrap();
        thread::sleep(Duration::from_millis(10));
    }
}

/// Pumps the app until `ok`.
fn pump_until(app: &mut Headless, what: &str, ok: impl Fn() -> bool) {
    let until = Instant::now() + Duration::from_secs(10);
    while !ok() {
        assert!(Instant::now() < until, "{what}");
        app.first_render().unwrap();
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn socket_manifest_pushes_and_off() {
    let home = PathBuf::from(format!("/tmp/lz-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    // SAFETY: set before any other thread of this test binary starts.
    unsafe { std::env::set_var("HOME", &home) };
    let socket = default_socket("lisette");
    let manifest = manifests_dir().join("lisette.json");
    assert!(socket.starts_with(&home) && manifest.starts_with(&home));

    let f = fixtures();
    let key = user_key(&f);
    let enc = |s: &str| EncString::encrypt(s.as_bytes(), &key).unwrap().to_string();
    let profile = json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });
    let ciphers = json!([
        { "id": "mail", "type": 1, "name": enc("Mail"), "revisionDate": "2026-11-30T10:00:00.000Z",
          "login": { "username": enc("ada"), "password": enc("hunter2") } },
    ]);
    let sync = json!({ "profile": profile, "ciphers": ciphers }).to_string();
    let endpoints = routed_server(Arc::new(Mutex::new(Server::new(&f, sync))));
    let config = Config::new(home.join("Library/Application Support/lisette"));
    config.save_charlotte(true).unwrap();
    let clipboard = Clipboard::memory();
    let bio = Biometrics::fake();
    let mut cfg = AppConfig::new(endpoints, "test", config.clone());
    cfg.clipboard = clipboard.clone();
    cfg.tokens = TokenStore::memory();
    cfg.biometrics = bio.clone();
    cfg.charlotte = true;
    configure(cfg);
    let mut engine = EngineConfig::new(Root::of::<App>());
    desktop(&mut engine);
    engine.environment.os = nsh_core::platform::Os::MacOs;
    let mut app = Headless::start(engine).unwrap();
    wait(&mut app, "text:Sign in to Bitwarden");

    // Left on: listening, the manifest installed, the socket 600 in a 700
    // folder.
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert!(socket.exists() && manifest.exists());
    assert_eq!(
        (mode(&socket), mode(socket.parent().unwrap())),
        (0o600, 0o700)
    );
    let m = charlotte_provider::Manifest::read(&manifest).unwrap();
    assert_eq!(
        (m.name.as_str(), m.bundle_id.as_str(), m.keyword.as_str()),
        ("lisette", "com.lisette.app", "pw")
    );

    let pushes = Arc::new(Mutex::new(Vec::<Status>::new()));
    let seen = pushes.clone();
    let s = socket.clone();
    let client = off_thread(&mut app, move || {
        Client::connect(&s, &Trust::same_user_for_development(), T, move |st| {
            seen.lock().unwrap().push(st)
        })
    })
    .unwrap();
    let client = Arc::new(client);
    assert_eq!(client.status(), Status::SignedOut);
    let c = client.clone();
    let rows = off_thread(&mut app, move || c.search("mail", T)).unwrap();
    assert_eq!(rows[0].id, "sign-in");

    // Signing in is pushed; then rows and a copy.
    sign_in(&mut app);
    wait(&mut app, "text:1 of 1 items · synced just now");
    pump_until(&mut app, "ready pushed", || {
        pushes.lock().unwrap().last() == Some(&Status::Ready)
    });
    // One push per change: notices and the sync time push nothing more.
    idle_pump(&mut app, Duration::from_millis(500));
    assert_eq!(*pushes.lock().unwrap(), [Status::Ready]);
    let c = client.clone();
    let rows = off_thread(&mut app, move || c.search("mail", T)).unwrap();
    assert_eq!(rows[0].id, "mail");
    let c = client.clone();
    let then = off_thread(&mut app, move || c.run("mail", "password", T)).unwrap();
    assert_eq!(then, Then::Close);
    assert_eq!(clipboard.memory_text().as_deref(), Some("hunter2"));
    let c = client.clone();
    assert!(off_thread(&mut app, move || c.run("mail", "delete", T)).is_err());

    // Lock is pushed.
    app.press("id:touch-id-toggle").unwrap();
    wait(&mut app, "text:Touch ID unlock is on.");
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:lisette is locked");
    pump_until(&mut app, "locked pushed", || {
        pushes.lock().unwrap().last() == Some(&Status::Locked)
    });
    idle_pump(&mut app, Duration::from_millis(300));
    assert_eq!(*pushes.lock().unwrap(), [Status::Ready, Status::Locked]);

    // A Touch ID unlock that fails ends locked, as it began: pushed anyway.
    let before = pushes.lock().unwrap().len();
    bio.fake_state().unwrap().approve = false;
    let c = client.clone();
    let then = off_thread(&mut app, move || c.run("unlock", "unlock", T)).unwrap();
    assert_eq!(then, Then::Refresh);
    wait(&mut app, "text:Touch ID cancelled.");
    pump_until(&mut app, "pushed after the failed unlock", || {
        let p = pushes.lock().unwrap();
        p.len() > before && p.last() == Some(&Status::Locked)
    });
    // Once, at the end: nothing as it started.
    idle_pump(&mut app, Duration::from_millis(300));
    assert_eq!(pushes.lock().unwrap().len(), before + 1);

    // Off: the socket and the manifest go, and the connection closes.
    app.press_key("mod+,").unwrap();
    wait(&mut app, "id:charlotte-toggle");
    assert!(app.screen().shows("On: type “pw ” in Charlotte's panel."));
    app.press("id:charlotte-toggle").unwrap();
    wait(&mut app, "text:Off. Charlotte no longer lists lisette.");
    assert!(!socket.exists() && !manifest.exists());
    assert!(!config.charlotte());
    let c = client.clone();
    pump_until(&mut app, "connection closed", move || !c.is_alive());

    // And on again.
    app.press("id:charlotte-toggle").unwrap();
    wait(&mut app, "text:On: type “pw ” in Charlotte's panel.");
    assert!(socket.exists() && manifest.exists());

    drop(app);
    let _ = std::fs::remove_dir_all(&home);
}
