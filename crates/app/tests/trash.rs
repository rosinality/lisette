//! Choosing several items (⌘-click, Shift-click, Escape) and moving them to
//! the trash: nothing is sent before the confirmation, only items the list
//! shows are sent, exactly once; the master password is asked when one of
//! them asks for it; a refusal keeps the items; the trashed items stay gone
//! from the sealed copy.
//! (Its own test binary: the app's configuration is process-wide.)

mod routed;

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use lisette_app::{
    App, AppConfig, biometrics::Biometrics, clipboard::Clipboard, configure, tokens::TokenStore,
};
use lisette_client::config::Config;
use lisette_core::EncString;
use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;
use routed::{Server, desktop, fixtures, routed_server, sign_in, user_key, wait};
use serde_json::{Value, json};

/// The ids of each move to the trash the server was asked for.
fn trash_requests(server: &Arc<Mutex<Server>>) -> Vec<Vec<String>> {
    server
        .lock()
        .unwrap()
        .seen
        .iter()
        .filter(|r| r.method == "PUT" && r.path == "/api/ciphers/delete")
        .map(|r| {
            let body: Value = serde_json::from_str(&r.body).unwrap();
            let mut ids: Vec<String> = body["ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i.as_str().unwrap().to_owned())
                .collect();
            ids.sort();
            ids
        })
        .collect()
}

fn cmd_press(app: &mut Headless, selector: &str) {
    app.hold_keys("mod", true).unwrap();
    app.press(selector).unwrap();
    app.hold_keys("mod", false).unwrap();
}

fn shift_press(app: &mut Headless, selector: &str) {
    app.hold_keys("shift", true).unwrap();
    app.press(selector).unwrap();
    app.hold_keys("shift", false).unwrap();
}

/// `n` items, once the sync that follows a move to the trash is over.
fn status(app: &mut Headless, n: usize) {
    wait(app, &format!("text:{n} of {n} items · synced just now"));
    app.wait_until("synced", Duration::from_secs(5), |s| {
        s.count("text:syncing…") == Ok(0)
    })
    .unwrap();
}

#[test]
fn chosen_items_move_to_the_trash() {
    let f = fixtures();
    let key = user_key(&f);
    let enc = |s: &str| EncString::encrypt(s.as_bytes(), &key).unwrap().to_string();
    let profile = json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });
    let login = |id: &str, name: &str, reprompt: u64| {
        json!({ "id": id, "type": 1, "name": enc(name), "reprompt": reprompt,
                "revisionDate": "2026-11-30T10:00:00.000Z",
                "login": { "username": enc("ada"), "password": enc("pw") } })
    };
    let items = [
        login("alpha", "Alpha", 0),
        login("bravo", "Bravo", 0),
        login("charlie", "Charlie", 0),
        login("delta", "Delta", 1),
        login("echo", "Echo", 0),
    ];
    // The server's side: what was trashed comes back with a deletedDate, as
    // bitwarden.com's sync sends it.
    let trashed = Arc::new(Mutex::new(Vec::<String>::new()));
    let refuse = Arc::new(AtomicBool::new(false));
    let sync_fails = Arc::new(AtomicBool::new(false));
    let sync_of = {
        let trashed = trashed.clone();
        move || {
            let gone = trashed.lock().unwrap();
            let ciphers: Vec<Value> = items
                .iter()
                .map(|c| {
                    let mut c = c.clone();
                    if gone.iter().any(|g| c["id"] == **g) {
                        c["deletedDate"] = json!("2026-12-02T10:00:00.000Z");
                    }
                    c
                })
                .collect();
            json!({ "profile": profile, "ciphers": ciphers }).to_string()
        }
    };
    let server = Arc::new(Mutex::new(Server::new(&f, sync_of())));
    {
        let (trashed, refuse, sync_fails) = (trashed.clone(), refuse.clone(), sync_fails.clone());
        server.lock().unwrap().extra = Some(Box::new(move |r| {
            if r.method == "PUT" && r.path == "/api/ciphers/delete" {
                if refuse.load(Ordering::SeqCst) {
                    return Some((400, json!({ "message": "nope" }).to_string()));
                }
                let body: Value = serde_json::from_str(&r.body).unwrap();
                for id in body["ids"].as_array().unwrap() {
                    trashed
                        .lock()
                        .unwrap()
                        .push(id.as_str().unwrap().to_owned());
                }
                return Some((200, String::new()));
            }
            if r.path.starts_with("/api/sync") {
                if sync_fails.load(Ordering::SeqCst) {
                    return Some((500, String::new()));
                }
                return Some((200, sync_of()));
            }
            None
        }));
    }
    let endpoints = routed_server(server.clone());
    let dir = std::env::temp_dir().join(format!(
        "lisette-app-test-{}",
        lisette_client::new_device_id()
    ));
    let mut cfg = AppConfig::new(endpoints, "test", Config::new(&dir));
    cfg.clipboard = Clipboard::memory();
    cfg.tokens = TokenStore::memory();
    cfg.biometrics = Biometrics::none();
    configure(cfg);
    let mut engine = EngineConfig::new(Root::of::<App>());
    desktop(&mut engine);
    engine.environment.os = nsh_core::platform::Os::MacOs;
    let mut app = Headless::start(engine).unwrap();
    sign_in(&mut app);
    status(&mut app, 5);
    // The list: Alpha, Bravo, Charlie, Delta, Echo; Alpha selected.
    wait(&mut app, "id:detail-name");

    // ⌘-click adds Bravo to Alpha; Shift-click chooses Bravo to Delta;
    // Escape lets go, back to one item.
    cmd_press(&mut app, "id:row-bravo");
    wait(&mut app, "text:2 items selected");
    shift_press(&mut app, "id:row-delta");
    wait(&mut app, "text:3 items selected");
    // ⌘-click takes one out again.
    cmd_press(&mut app, "id:row-charlie");
    wait(&mut app, "text:2 items selected");
    app.press_key("escape").unwrap();
    wait(&mut app, "id:detail-name");
    assert_eq!(app.screen().count("id:chosen-count"), Ok(0));

    // Asked, then cancelled: nothing is sent.
    cmd_press(&mut app, "id:row-bravo");
    wait(&mut app, "text:2 items selected");
    app.press("id:trash-chosen").unwrap();
    wait(&mut app, "text:Move 2 items to the Trash?");
    app.press("id:trash-cancel").unwrap();
    app.wait_until("question gone", Duration::from_secs(5), |s| {
        s.count("id:trash-box") == Ok(0)
    })
    .unwrap();
    routed::idle(&mut app, Duration::from_millis(300));
    assert!(trash_requests(&server).is_empty());

    // Asked about one item, which a search then hides: the question goes,
    // and nothing is sent.
    app.press("id:row-echo").unwrap();
    app.press("id:trash-item").unwrap();
    wait(&mut app, "id:trash-box");
    app.type_text("id:search", "alpha").unwrap();
    app.wait_until("question gone", Duration::from_secs(5), |s| {
        s.count("id:trash-box") == Ok(0)
    })
    .unwrap();
    app.press_key("escape").unwrap();
    wait(&mut app, "id:row-echo");
    assert!(trash_requests(&server).is_empty());

    // Alpha to Charlie chosen, then a search that hides Bravo: only the
    // shown ones are still chosen, and only they are sent.
    app.press("id:row-alpha").unwrap();
    shift_press(&mut app, "id:row-charlie");
    wait(&mut app, "text:3 items selected");
    app.type_text("id:search", "ha").unwrap();
    wait(&mut app, "text:2 items selected");
    app.press("id:trash-chosen").unwrap();
    wait(&mut app, "text:Move 2 items to the Trash?");
    app.press("id:trash-confirm").unwrap();
    wait(&mut app, "text:Moved 2 items to the Trash.");
    assert_eq!(trash_requests(&server), [vec!["alpha", "charlie"]]);
    app.press_key("escape").unwrap();
    // After the sync that follows: three left.
    status(&mut app, 3);
    assert_eq!(app.screen().count("id:row-alpha"), Ok(0));

    // Delta asks for the master password: asked for, checked, then sent.
    app.press("id:row-delta").unwrap();
    wait(&mut app, "id:reprompt");
    app.press("id:trash-item").unwrap();
    wait(&mut app, "text:Move \u{201c}Delta\u{201d} to the Trash?");
    app.press("id:trash-confirm").unwrap();
    wait(&mut app, "text:Enter your master password.");
    app.type_text("id:trash-password", "wrong").unwrap();
    app.submit("id:trash-password").unwrap();
    wait(&mut app, "text:Wrong master password.");
    assert_eq!(trash_requests(&server).len(), 1);
    app.clear("id:trash-password").unwrap();
    app.type_text("id:trash-password", "asdfasdfasdf").unwrap();
    app.submit("id:trash-password").unwrap();
    wait(&mut app, "text:Moved to the Trash.");
    assert_eq!(trash_requests(&server)[1], ["delta"]);
    status(&mut app, 2);

    // Refused: Echo stays.
    refuse.store(true, Ordering::SeqCst);
    app.press("id:row-echo").unwrap();
    app.press("id:trash-item").unwrap();
    app.press("id:trash-confirm").unwrap();
    wait(&mut app, "text:The server refused the change: nope");
    assert_eq!(app.screen().count("id:row-echo"), Ok(1));
    app.press("id:trash-cancel").unwrap();
    refuse.store(false, Ordering::SeqCst);

    // The sealed copy no longer holds the trashed items: unlocked with the
    // server's sync failing, the list comes from it.
    sync_fails.store(true, Ordering::SeqCst);
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:Lisette is locked");
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    wait(&mut app, "id:row-echo");
    routed::idle(&mut app, Duration::from_millis(500));
    for gone in ["alpha", "charlie", "delta"] {
        assert_eq!(
            app.screen().count(&format!("id:row-{gone}")),
            Ok(0),
            "{gone}"
        );
    }
    assert_eq!(app.screen().count("id:row-bravo"), Ok(1));

    let _ = std::fs::remove_dir_all(dir);
}
