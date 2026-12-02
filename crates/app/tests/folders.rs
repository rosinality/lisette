//! Folders from the sidebar: added with "+" (the name sent encrypted, the
//! new folder shown), renamed and deleted from a right click (deleting asks
//! first, and its items go to No folder); an empty name is refused. And the
//! details show when an item was created and last updated.
//! (Its own test binary: the app's configuration is process-wide.)

mod routed;

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use lisette_app::{
    App, AppConfig, biometrics::Biometrics, clipboard::Clipboard, configure, tokens::TokenStore,
};
use lisette_client::config::Config;
use lisette_core::{EncString, SymmetricKey};
use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;
use routed::{Server, desktop, fixtures, routed_server, sign_in, user_key, wait};
use serde_json::{Value, json};

/// The server's folders (id, sealed name) and each item's folder.
#[derive(Default)]
struct Model {
    folders: Vec<(String, String)>,
    item_folder: Vec<(String, Option<String>)>,
}

fn open(key: &SymmetricKey, sealed: &str) -> String {
    let enc: EncString = sealed.parse().unwrap();
    enc.decrypt_to_string(key).unwrap().to_string()
}

fn text_starting(app: &mut Headless, start: &str) -> String {
    app.screen()
        .texts()
        .into_iter()
        .find(|t| t.starts_with(start))
        .unwrap_or_else(|| panic!("no text starts with {start}"))
        .to_string()
}

#[test]
fn folders_are_added_renamed_and_deleted() {
    let f = fixtures();
    let key = user_key(&f);
    let enc = |s: &str| EncString::encrypt(s.as_bytes(), &key).unwrap().to_string();
    let profile = json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });
    let names = [("gh", enc("GitHub")), ("wiki", enc("Wiki"))];
    let login = enc("ada");
    let model = Arc::new(Mutex::new(Model {
        folders: vec![("work".into(), enc("Work"))],
        item_folder: vec![("gh".into(), Some("work".into())), ("wiki".into(), None)],
    }));
    let sync_of = {
        let model = model.clone();
        move || {
            let m = model.lock().unwrap();
            let ciphers: Vec<Value> = m
                .item_folder
                .iter()
                .map(|(id, folder)| {
                    let name = &names.iter().find(|(i, _)| i == id).unwrap().1;
                    json!({ "id": id, "type": 1, "name": name, "folderId": folder,
                            "creationDate": "2024-03-05T08:00:00.000Z",
                            "revisionDate": "2026-11-30T10:00:00.000Z",
                            "login": { "username": login, "password": login } })
                })
                .collect();
            let folders: Vec<Value> = m
                .folders
                .iter()
                .map(|(id, name)| json!({ "id": id, "name": name }))
                .collect();
            json!({ "profile": profile, "folders": folders, "ciphers": ciphers }).to_string()
        }
    };
    let server = Arc::new(Mutex::new(Server::new(&f, sync_of())));
    {
        let model = model.clone();
        server.lock().unwrap().extra = Some(Box::new(move |r| {
            let mut m = model.lock().unwrap();
            let folder = |id: &str, name: &str| {
                json!({ "object": "folder", "id": id, "name": name,
                        "revisionDate": "2026-12-02T10:00:00.000Z" })
                .to_string()
            };
            let body = || serde_json::from_str::<Value>(&r.body).unwrap();
            match (r.method.as_str(), r.path.as_str()) {
                ("POST", "/api/folders") => {
                    let name = body()["name"].as_str().unwrap().to_owned();
                    let id = if m.folders.iter().any(|(i, _)| i == "f-new") {
                        "f-later"
                    } else {
                        "f-new"
                    };
                    m.folders.push((id.into(), name.clone()));
                    Some((200, folder(id, &name)))
                }
                ("PUT", "/api/folders/work") => {
                    let name = body()["name"].as_str().unwrap().to_owned();
                    m.folders[0].1 = name.clone();
                    Some((200, folder("work", &name)))
                }
                ("DELETE", "/api/folders/work") => {
                    m.folders.retain(|(id, _)| id != "work");
                    for (_, folder) in &mut m.item_folder {
                        if folder.as_deref() == Some("work") {
                            *folder = None;
                        }
                    }
                    Some((200, String::new()))
                }
                _ if r.path.starts_with("/api/sync") => {
                    drop(m);
                    Some((200, sync_of()))
                }
                _ => None,
            }
        }));
    }
    let sent = |method: &str, path: &str| -> Vec<String> {
        server
            .lock()
            .unwrap()
            .seen
            .iter()
            .filter(|r| r.method == method && r.path == path)
            .map(|r| r.body.clone())
            .collect()
    };
    let endpoints = routed_server(server.clone());
    let dir = std::env::temp_dir().join(format!(
        "lisette-app-test-{}",
        lisette_client::new_device_id()
    ));
    let mut cfg = AppConfig::new(endpoints, "test", Config::new(&dir));
    let clipboard = Clipboard::memory();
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

    // GitHub is selected: when it was created and last updated.
    wait(&mut app, "id:detail-created");
    let created = text_starting(&mut app, "Created ");
    assert!(created.contains("Mar 2024"), "{created}");
    let updated = text_starting(&mut app, "Updated ");
    assert!(updated.contains("Nov 2026"), "{updated}");

    // An empty name is refused; Escape stops.
    app.press("id:new-folder").unwrap();
    wait(&mut app, "id:new-folder-name");
    app.submit("id:new-folder-name").unwrap();
    wait(&mut app, "text:Give the folder a name.");
    app.press_key("escape").unwrap();
    app.wait_until("field gone", Duration::from_secs(5), |s| {
        s.count("id:new-folder-name") == Ok(0)
    })
    .unwrap();
    assert!(sent("POST", "/api/folders").is_empty());

    // Added: sent encrypted, then shown (empty).
    app.press("id:new-folder").unwrap();
    app.type_text("id:new-folder-name", "Travel").unwrap();
    app.submit("id:new-folder-name").unwrap();
    wait(&mut app, "text:Folder added.");
    let posted = sent("POST", "/api/folders");
    assert_eq!(posted.len(), 1);
    assert!(!posted[0].contains("Travel"), "{}", posted[0]);
    let name: Value = serde_json::from_str(&posted[0]).unwrap();
    assert_eq!(open(&key, name["name"].as_str().unwrap()), "Travel");
    wait(&mut app, "id:cat-folder-f-new");
    wait(&mut app, "text:No items here");

    // Renamed from a right click; Return there saves, it copies nothing.
    app.right_click("id:cat-folder-work").unwrap();
    app.choose_menu_item("Rename…").unwrap();
    wait(&mut app, "id:rename-folder-work");
    app.clear("id:rename-folder-work").unwrap();
    app.type_text("id:rename-folder-work", "Office").unwrap();
    // The key itself (`submit` would skip the app's shortcuts).
    app.press_key("enter").unwrap();
    wait(&mut app, "text:Folder renamed.");
    let put = sent("PUT", "/api/folders/work");
    assert_eq!(put.len(), 1);
    let name: Value = serde_json::from_str(&put[0]).unwrap();
    assert_eq!(open(&key, name["name"].as_str().unwrap()), "Office");
    wait(&mut app, "text:Office");
    assert_eq!(clipboard.memory_text(), None, "Return copied the password");

    // Deleting asks first; cancelled, nothing is sent.
    app.right_click("id:cat-folder-work").unwrap();
    app.choose_menu_item("Delete…").unwrap();
    wait(&mut app, "text:Delete \u{201c}Office\u{201d}?");
    wait(&mut app, "text:Its item moves to No folder.");
    app.press("id:folder-cancel").unwrap();
    app.wait_until("question gone", Duration::from_secs(5), |s| {
        s.count("id:folder-delete-box") == Ok(0)
    })
    .unwrap();
    assert!(sent("DELETE", "/api/folders/work").is_empty());

    // Deleted: its item is in No folder.
    app.press("id:cat-folder-work").unwrap();
    wait(&mut app, "text:1 of 2 items · synced just now");
    app.right_click("id:cat-folder-work").unwrap();
    app.choose_menu_item("Delete…").unwrap();
    app.press("id:folder-delete-confirm").unwrap();
    wait(&mut app, "text:Folder deleted; its items are in No folder.");
    assert_eq!(sent("DELETE", "/api/folders/work").len(), 1);
    app.wait_until("folder gone", Duration::from_secs(5), |s| {
        s.count("id:cat-folder-work") == Ok(0)
    })
    .unwrap();
    // The deleted folder was shown: back to all items.
    wait(&mut app, "text:2 of 2 items · synced just now");
    app.press("id:cat-no-folder").unwrap();
    wait(&mut app, "text:2 of 2 items · synced just now");

    // While an item is edited: Escape in the folder's name field stops
    // only that; a folder added there is offered in the editor at once.
    app.press("id:row-gh").unwrap();
    app.press("id:edit-item").unwrap();
    wait(&mut app, "id:edit-save");
    assert_eq!(app.screen().count("id:edit-folder-f-later"), Ok(0));
    app.press("id:new-folder").unwrap();
    app.type_text("id:new-folder-name", "Later").unwrap();
    app.press_key("escape").unwrap();
    app.wait_until("field gone", Duration::from_secs(5), |s| {
        s.count("id:new-folder-name") == Ok(0)
    })
    .unwrap();
    assert_eq!(app.screen().count("id:edit-save"), Ok(1), "the edit stays");
    app.press("id:new-folder").unwrap();
    app.type_text("id:new-folder-name", "Later").unwrap();
    app.submit("id:new-folder-name").unwrap();
    wait(&mut app, "text:Folder added.");
    wait(&mut app, "id:edit-folder-f-later");
    app.press("id:edit-cancel").unwrap();

    let _ = std::fs::remove_dir_all(dir);
}
