//! Dragging items onto a folder in the sidebar (the chosen ones when the
//! dragged row is one of them), onto No folder or Favorites; the star in
//! the details; dragging folders to another place, and Move Up / Move Down.
//! A short move stays a click; a drop on nothing sends nothing; nothing
//! moves while the editor is open.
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
use nsh_core::geometry::{Point, Points, point};
use nsh_engine::{EngineConfig, Root};
use nsh_testing::{DragOptions, Headless};
use routed::{Server, desktop, fixtures, routed_server, sign_in, user_key, wait};
use serde_json::{Value, json};

/// Each item's folder and favorite, as the server keeps them.
struct Item {
    id: &'static str,
    name: String,
    folder: Option<String>,
    favorite: bool,
}

fn centre(app: &mut Headless, selector: &str) -> Point<Points> {
    app.screen()
        .layout(selector)
        .unwrap()
        .unwrap_or_else(|| panic!("{selector} is not on screen"))
        .bounds
        .center()
}

/// How far from `from`'s middle to `to`'s.
fn between(app: &mut Headless, from: &str, to: &str) -> Point<Points> {
    let (a, b) = (centre(app, from), centre(app, to));
    point(b.x - a.x, b.y - a.y)
}

fn drag_onto(app: &mut Headless, from: &str, to: &str) {
    let by = between(app, from, to);
    app.drag(from, by, DragOptions::default()).unwrap();
}

fn cmd_press(app: &mut Headless, selector: &str) {
    app.hold_keys("mod", true).unwrap();
    app.press(selector).unwrap();
    app.hold_keys("mod", false).unwrap();
}

/// Waits until the sync that follows a change is over.
fn synced(app: &mut Headless) {
    routed::idle(app, Duration::from_millis(200));
    app.wait_until("synced", Duration::from_secs(5), |s| {
        s.count("text:syncing…") == Ok(0)
    })
    .unwrap();
}

#[test]
fn items_move_to_folders_and_favorites_and_folders_reorder() {
    let f = fixtures();
    let key = user_key(&f);
    let enc = |s: &str| EncString::encrypt(s.as_bytes(), &key).unwrap().to_string();
    let profile = json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });
    let login = enc("ada");
    let folders = [("home", enc("Home")), ("work", enc("Work"))];
    let model = Arc::new(Mutex::new(vec![
        Item {
            id: "gh",
            name: enc("GitHub"),
            folder: Some("work".into()),
            favorite: false,
        },
        Item {
            id: "mail",
            name: enc("Mail"),
            folder: None,
            favorite: false,
        },
        Item {
            id: "wiki",
            name: enc("Wiki"),
            folder: None,
            favorite: false,
        },
    ]));
    let cipher = {
        let login = login.clone();
        move |i: &Item| {
            json!({ "id": i.id, "type": 1, "name": i.name, "folderId": i.folder,
                    "favorite": i.favorite,
                    "revisionDate": "2026-11-30T10:00:00.000Z",
                    "login": { "username": login, "password": login } })
        }
    };
    let sync_of = {
        let (model, cipher) = (model.clone(), cipher.clone());
        move || {
            let m = model.lock().unwrap();
            let ciphers: Vec<Value> = m.iter().map(&cipher).collect();
            let folders: Vec<Value> = folders
                .iter()
                .map(|(id, name)| json!({ "id": id, "name": name }))
                .collect();
            json!({ "profile": profile, "folders": folders, "ciphers": ciphers }).to_string()
        }
    };
    let server = Arc::new(Mutex::new(Server::new(&f, sync_of())));
    // A move refused, or answered late.
    let refuse = Arc::new(AtomicBool::new(false));
    let slow = Arc::new(AtomicBool::new(false));
    {
        let model = model.clone();
        let (refuse, slow) = (refuse.clone(), slow.clone());
        server.lock().unwrap().extra = Some(Box::new(move |r| {
            let body = || serde_json::from_str::<Value>(&r.body).unwrap();
            if r.method == "PUT" && r.path == "/api/ciphers/move" {
                if refuse.load(Ordering::SeqCst) {
                    return Some((400, json!({ "message": "nope" }).to_string()));
                }
                if slow.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(800));
                }
                let b = body();
                let folder = b["folderId"].as_str().map(str::to_owned);
                let mut m = model.lock().unwrap();
                for id in b["ids"].as_array().unwrap() {
                    if let Some(i) = m.iter_mut().find(|i| i.id == id.as_str().unwrap()) {
                        i.folder = folder.clone();
                    }
                }
                return Some((200, String::new()));
            }
            if r.method == "PUT"
                && let Some(id) = r
                    .path
                    .strip_prefix("/api/ciphers/")
                    .and_then(|p| p.strip_suffix("/partial"))
            {
                let b = body();
                let mut m = model.lock().unwrap();
                let i = m.iter_mut().find(|i| i.id == id).unwrap();
                i.folder = b["folderId"].as_str().map(str::to_owned);
                i.favorite = b["favorite"].as_bool().unwrap();
                let mut c = cipher(i);
                c["revisionDate"] = json!("2026-12-02T11:00:00.000Z");
                return Some((200, c.to_string()));
            }
            if r.path.starts_with("/api/sync") {
                return Some((200, sync_of()));
            }
            None
        }));
    }
    let sent = |method: &str, path: &str| -> Vec<Value> {
        server
            .lock()
            .unwrap()
            .seen
            .iter()
            .filter(|r| r.method == method && r.path == path)
            .map(|r| serde_json::from_str(&r.body).unwrap())
            .collect()
    };
    let moves = || sent("PUT", "/api/ciphers/move");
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
    wait(&mut app, "text:3 of 3 items · synced just now");
    // GitHub is selected.
    wait(&mut app, "text:GitHub");
    assert_eq!(app.screen().count("id:detail-name"), Ok(1));

    // A short move is still a click: Wiki is selected, nothing dragged.
    app.drag(
        "id:row-wiki",
        point(Points(0.0), Points(2.0)),
        DragOptions::default(),
    )
    .unwrap();
    app.wait_until("wiki shown", Duration::from_secs(5), |s| {
        !s.texts().contains(&"Login · Work") && s.count("id:drag-badge") == Ok(0)
    })
    .unwrap();
    assert!(moves().is_empty());

    // Wiki dragged onto Work: shown on its way, then moved there.
    let by = between(&mut app, "id:row-wiki", "id:cat-folder-work");
    app.drag_and_hold("id:row-wiki", by, DragOptions::default())
        .unwrap();
    wait(&mut app, "id:drag-badge");
    app.drop_held().unwrap();
    wait(&mut app, "text:Moved to \u{201c}Work\u{201d}.");
    assert_eq!(moves(), [json!({ "ids": ["wiki"], "folderId": "work" })]);
    assert_eq!(app.screen().count("id:drag-badge"), Ok(0));
    synced(&mut app);

    // Released over nothing (the details): nothing sent.
    drag_onto(&mut app, "id:row-mail", "id:detail-name");
    routed::idle(&mut app, Duration::from_millis(300));
    assert_eq!(moves().len(), 1);

    // Mail and Wiki chosen; dragging Mail takes both to Home, and the
    // chosen rows stay chosen (the drag is no click).
    app.press("id:row-mail").unwrap();
    cmd_press(&mut app, "id:row-wiki");
    wait(&mut app, "text:2 items selected");
    drag_onto(&mut app, "id:row-mail", "id:cat-folder-home");
    wait(&mut app, "text:Moved 2 items to \u{201c}Home\u{201d}.");
    let last = moves().pop().unwrap();
    let mut ids: Vec<&str> = last["ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i.as_str().unwrap())
        .collect();
    ids.sort();
    assert_eq!(ids, ["mail", "wiki"]);
    assert_eq!(last["folderId"], "home");
    synced(&mut app);
    // Still both chosen: the release pressed no row.
    assert_eq!(app.screen().count("text:2 items selected"), Ok(1));

    // A row not chosen is dragged alone: GitHub to No folder.
    drag_onto(&mut app, "id:row-gh", "id:cat-no-folder");
    wait(&mut app, "text:Moved to No folder.");
    assert_eq!(
        moves().pop().unwrap(),
        json!({ "ids": ["gh"], "folderId": null })
    );
    synced(&mut app);
    // Into the folder it is already in: nothing to send.
    drag_onto(&mut app, "id:row-gh", "id:cat-no-folder");
    routed::idle(&mut app, Duration::from_millis(300));
    assert_eq!(moves().len(), 3);

    // The star: Wiki (in Home) becomes a favorite, keeping its folder.
    app.press_key("escape").unwrap();
    app.press("id:row-wiki").unwrap();
    wait(&mut app, "text:Login · Home");
    app.press("id:favorite-item").unwrap();
    wait(&mut app, "text:Added to Favorites.");
    assert_eq!(
        sent("PUT", "/api/ciphers/wiki/partial"),
        [json!({ "folderId": "home", "favorite": true })]
    );
    synced(&mut app);
    // Favorites come first: Wiki is still the one shown.
    wait(&mut app, "text:Login · Home");
    // Mail dragged onto Favorites (the notice reads as before: wait for
    // the request).
    drag_onto(&mut app, "id:row-mail", "id:cat-favorites");
    let until = std::time::Instant::now() + Duration::from_secs(5);
    while sent("PUT", "/api/ciphers/mail/partial").is_empty() {
        assert!(
            std::time::Instant::now() < until,
            "mail was not made a favorite"
        );
        routed::idle(&mut app, Duration::from_millis(100));
    }
    assert_eq!(
        sent("PUT", "/api/ciphers/mail/partial"),
        [json!({ "folderId": "home", "favorite": true })]
    );
    synced(&mut app);
    // The star again: no longer a favorite.
    app.press("id:row-wiki").unwrap();
    app.press("id:favorite-item").unwrap();
    wait(&mut app, "text:Removed from Favorites.");
    assert_eq!(
        sent("PUT", "/api/ciphers/wiki/partial")[1],
        json!({ "folderId": "home", "favorite": false })
    );
    synced(&mut app);

    // While an item is edited nothing is dragged.
    app.press("id:edit-item").unwrap();
    wait(&mut app, "id:edit-save");
    drag_onto(&mut app, "id:row-gh", "id:cat-folder-work");
    routed::idle(&mut app, Duration::from_millis(300));
    assert_eq!(moves().len(), 3);
    app.press("id:edit-cancel").unwrap();

    // A move on its way: Edit waits for it (its draft would undo it).
    slow.store(true, Ordering::SeqCst);
    drag_onto(&mut app, "id:row-gh", "id:cat-folder-work");
    app.press("id:edit-item").unwrap();
    wait(
        &mut app,
        "text:A change is on its way; edit again in a moment.",
    );
    assert_eq!(app.screen().count("id:edit-save"), Ok(0));
    wait(&mut app, "text:Moved to \u{201c}Work\u{201d}.");
    slow.store(false, Ordering::SeqCst);
    synced(&mut app);

    // Refused: said so, GitHub stays in Work, and the next drag works.
    refuse.store(true, Ordering::SeqCst);
    drag_onto(&mut app, "id:row-gh", "id:cat-no-folder");
    wait(&mut app, "text:The server refused the change: nope");
    synced(&mut app);
    app.press("id:row-gh").unwrap();
    wait(&mut app, "text:Login · Work");
    refuse.store(false, Ordering::SeqCst);
    drag_onto(&mut app, "id:row-gh", "id:cat-no-folder");
    wait(&mut app, "text:Moved to No folder.");
    synced(&mut app);
    wait(&mut app, "text:Login");

    // Unstarred while Favorites is shown: it leaves the list.
    app.press("id:cat-favorites").unwrap();
    wait(&mut app, "text:1 of 3 items · synced just now");
    app.press("id:row-mail").unwrap();
    app.press("id:favorite-item").unwrap();
    wait(&mut app, "text:Removed from Favorites.");
    wait(&mut app, "text:No items here");
    synced(&mut app);
    app.press("id:cat-all").unwrap();
    wait(&mut app, "text:3 of 3 items · synced just now");

    // Folders: Home above Work, by name; Work dragged above Home. (Home's
    // row shown again after a rename let go of: it comes after Work among
    // the rows a drag measures, not on screen.)
    app.right_click("id:cat-folder-home").unwrap();
    app.choose_menu_item("Rename…").unwrap();
    wait(&mut app, "id:rename-folder-home");
    app.press_key("escape").unwrap();
    wait(&mut app, "id:cat-folder-home");
    let y = |app: &mut Headless, sel: &str| centre(app, sel).y;
    assert!(y(&mut app, "id:cat-folder-home") < y(&mut app, "id:cat-folder-work"));
    let mut by = between(&mut app, "id:cat-folder-work", "id:cat-folder-home");
    by.y -= Points(8.0);
    app.drag_and_hold("id:cat-folder-work", by, DragOptions::default())
        .unwrap();
    wait(&mut app, "id:drop-line");
    app.drop_held().unwrap();
    app.wait_until("work first", Duration::from_secs(5), |s| {
        let at = |sel: &str| s.layout(sel).unwrap().unwrap().bounds.center().y;
        at("id:cat-folder-work") < at("id:cat-folder-home")
    })
    .unwrap();
    // Nothing went to the server: the order is lisette's own.
    assert!(
        server
            .lock()
            .unwrap()
            .seen
            .iter()
            .all(|r| !r.path.starts_with("/api/folders"))
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("folder-order")).unwrap(),
        "work\nhome\n"
    );
    // The editor offers them in that order too.
    app.press("id:edit-item").unwrap();
    wait(&mut app, "id:edit-save");
    let at = |app: &mut Headless, sel: &str| centre(app, sel);
    let (w, h) = (
        at(&mut app, "id:edit-folder-work"),
        at(&mut app, "id:edit-folder-home"),
    );
    assert!(
        (w.y, w.x) < (h.y, h.x),
        "editor order: work {w:?}, home {h:?}"
    );
    app.press("id:edit-cancel").unwrap();

    // The order outlasts a lock and a sync.
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:lisette is locked");
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    wait(&mut app, "id:cat-folder-work");
    synced(&mut app);
    assert!(y(&mut app, "id:cat-folder-work") < y(&mut app, "id:cat-folder-home"));

    // Move Down from the right click: back to Home, Work.
    app.right_click("id:cat-folder-work").unwrap();
    app.choose_menu_item("Move Down").unwrap();
    app.wait_until("home first", Duration::from_secs(5), |s| {
        let at = |sel: &str| s.layout(sel).unwrap().unwrap().bounds.center().y;
        at("id:cat-folder-home") < at("id:cat-folder-work")
    })
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.join("folder-order")).unwrap(),
        "home\nwork\n"
    );

    // Locked mid-drag: the drag ends with the page.
    let by = between(&mut app, "id:row-gh", "id:cat-folder-home");
    app.drag_and_hold("id:row-gh", by, DragOptions::default())
        .unwrap();
    wait(&mut app, "id:drag-badge");
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:lisette is locked");
    let _ = app.drop_held();
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    wait(&mut app, "id:cat-folder-home");
    synced(&mut app);
    assert_eq!(app.screen().count("id:drag-badge"), Ok(0));
    let n = moves().len();
    routed::idle(&mut app, Duration::from_millis(300));
    assert_eq!(moves().len(), n, "nothing dropped");

    let _ = std::fs::remove_dir_all(dir);
}
