//! Editing in the app: edit with the generator, save, edit again (the
//! second save carries the server's new revision date), a change made
//! elsewhere is refused and the editor keeps the draft, a new item, a
//! read-only item says why, and locking drops the draft.
//! The fake server keeps the items, refuses a stale `lastKnownRevisionDate`
//! as bitwarden.com does, and answers syncs from what it holds.
//! (Its own test binary: the app's configuration is process-wide.)

mod routed;

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use lisette_app::{App, AppConfig, clipboard::Clipboard, configure, tokens::TokenStore};
use lisette_client::config::Config;
use lisette_core::{EncString, SymmetricKey};
use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;
use routed::{Request, Server, desktop, fixtures, routed_server, sign_in, user_key, wait};
use serde_json::{Value, json};

#[derive(Default)]
struct Items {
    by_id: BTreeMap<String, Value>,
    next: u32,
    writes: Vec<Value>,
    syncs: u32,
}

fn stamp(n: u32) -> String {
    format!("2026-11-30T10:00:{n:02}.000Z")
}

fn dec(key: &SymmetricKey, v: &Value) -> String {
    v.as_str()
        .unwrap()
        .parse::<EncString>()
        .unwrap()
        .decrypt_to_string(key)
        .unwrap()
        .to_string()
}

/// Answers saves and syncs from `items`.
fn handler(
    items: Arc<Mutex<Items>>,
    profile: Value,
) -> impl FnMut(&Request) -> Option<(u16, String)> {
    move |r| {
        let mut it = items.lock().unwrap();
        if r.path.starts_with("/api/sync") {
            it.syncs += 1;
            let ciphers: Vec<Value> = it.by_id.values().cloned().collect();
            return Some((
                200,
                json!({ "profile": profile, "ciphers": ciphers }).to_string(),
            ));
        }
        let is_put = r.method == "PUT" && r.path.starts_with("/api/ciphers/");
        let is_post = r.method == "POST" && r.path == "/api/ciphers";
        if !is_put && !is_post {
            return None;
        }
        let body: Value = serde_json::from_str(&r.body).unwrap();
        it.writes.push(body.clone());
        let id = if is_put {
            let id = r.path.trim_start_matches("/api/ciphers/").to_owned();
            let held = it.by_id[&id]["revisionDate"].clone();
            if body["lastKnownRevisionDate"] != held {
                return Some((
                    400,
                    json!({ "message": "The cipher you are updating is out of date. Please save your work, sync your vault, and try again." })
                        .to_string(),
                ));
            }
            id
        } else {
            format!("new-{}", it.by_id.len())
        };
        it.next += 1;
        let mut saved = body;
        let o = saved.as_object_mut().unwrap();
        o.remove("lastKnownRevisionDate");
        o.remove("attachments2");
        saved["id"] = json!(id);
        saved["revisionDate"] = json!(stamp(it.next));
        saved["edit"] = json!(true);
        saved["viewPassword"] = json!(true);
        it.by_id.insert(id, saved.clone());
        Some((200, saved.to_string()))
    }
}

fn input(app: &Headless, id: &str) -> String {
    app.screen()
        .input_text(&format!("id:{id}"))
        .unwrap()
        .unwrap_or_default()
        .to_owned()
}

#[test]
fn edit_save_conflict_new_item_and_lock() {
    let f = fixtures();
    let key = user_key(&f);
    let enc = |s: &str| EncString::encrypt(s.as_bytes(), &key).unwrap().to_string();
    let profile = json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });
    let items = Arc::new(Mutex::new(Items::default()));
    {
        let mut it = items.lock().unwrap();
        for item in [
            json!({ "id": "mail", "type": 1, "name": enc("Mail"), "revisionDate": stamp(0),
                    "edit": true, "viewPassword": true, "passwordHistory": null,
                    "login": { "username": enc("ada"), "password": enc("hunter2") } }),
            json!({ "id": "shared", "type": 2, "name": enc("Shared doc"), "revisionDate": stamp(0),
                    "edit": false, "viewPassword": true, "secureNote": { "type": 0 } }),
            json!({ "id": "wifi", "type": 2, "name": enc("Wi-Fi notes"), "revisionDate": stamp(0),
                    "edit": true, "viewPassword": true, "secureNote": { "type": 0 } }),
        ] {
            it.by_id
                .insert(item["id"].as_str().unwrap().to_owned(), item);
        }
    }
    let mut server = Server::new(&f, String::new());
    server.extra = Some(Box::new(handler(items.clone(), profile)));
    let state = Arc::new(Mutex::new(server));
    let endpoints = routed_server(state.clone());
    let dir = std::env::temp_dir().join(format!(
        "lisette-app-test-{}",
        lisette_client::new_device_id()
    ));
    let mut cfg = AppConfig::new(endpoints, "test", Config::new(&dir));
    cfg.clipboard = Clipboard::memory();
    cfg.tokens = TokenStore::memory();
    configure(cfg);
    let mut engine = EngineConfig::new(Root::of::<App>());
    desktop(&mut engine);
    let mut app = Headless::start(engine).unwrap();
    sign_in(&mut app);
    wait(&mut app, "text:3 of 3 items · synced just now");

    // A read-only item says why it cannot be edited.
    app.press_key("down").unwrap();
    wait(&mut app, "text:Shared doc");
    app.press("id:edit-item").unwrap();
    wait(&mut app, "text:You can view this item but not change it.");
    assert_eq!(app.screen().count("id:edit-name"), Ok(0));
    app.press_key("up").unwrap();

    // Edit Mail: a generated password.
    app.press("id:edit-item").unwrap();
    wait(&mut app, "id:edit-name");
    assert_eq!(input(&app, "edit-name"), "Mail");
    assert_eq!(input(&app, "edit-username"), "ada");
    // The list keys do nothing while editing.
    app.press_key("down").unwrap();
    assert_eq!(input(&app, "edit-name"), "Mail");
    app.press("id:edit-generate").unwrap();
    wait(&mut app, "id:gen-use");
    app.press("id:gen-use").unwrap();
    app.wait_until("password used", Duration::from_secs(5), |s| {
        s.input_text("id:edit-password")
            .ok()
            .flatten()
            .is_some_and(|p| p.chars().count() == 20)
    })
    .unwrap();
    let generated = input(&app, "edit-password");
    app.press("id:edit-save").unwrap();
    wait(&mut app, "text:Saved.");
    assert_eq!(app.screen().count("id:edit-name"), Ok(0), "editor closed");
    {
        let it = items.lock().unwrap();
        let w = &it.writes[0];
        assert_eq!(w["lastKnownRevisionDate"], json!(stamp(0)));
        assert_eq!(dec(&key, &w["login"]["password"]), generated);
        assert_eq!(dec(&key, &w["passwordHistory"][0]["password"]), "hunter2");
        assert!(w.get("data").is_none());
    }
    // The details show the new password.
    wait(&mut app, "text:Mail");
    app.press("id:reveal-password").unwrap();
    wait(&mut app, &format!("text:{generated}"));

    // A second edit carries the server's new revision date.
    app.press("id:edit-item").unwrap();
    wait(&mut app, "id:edit-username");
    app.clear("id:edit-username").unwrap();
    app.type_text("id:edit-username", "ada@example.com")
        .unwrap();
    app.press("id:edit-save").unwrap();
    app.wait_for_gone("id:edit-name", Duration::from_secs(5))
        .unwrap();
    wait(&mut app, "id:detail-username");
    assert!(app.screen().shows("ada@example.com"));
    assert_eq!(
        items.lock().unwrap().writes[1]["lastKnownRevisionDate"],
        json!(stamp(1))
    );

    // Changed elsewhere meanwhile: the server refuses, the draft stays,
    // and a sync brings the new version.
    items.lock().unwrap().by_id.get_mut("mail").unwrap()["revisionDate"] = json!(stamp(42));
    let syncs = items.lock().unwrap().syncs;
    app.press("id:edit-item").unwrap();
    wait(&mut app, "id:edit-name");
    app.clear("id:edit-name").unwrap();
    app.type_text("id:edit-name", "Mail (mine)").unwrap();
    app.press("id:edit-save").unwrap();
    wait(&mut app, "id:edit-error");
    assert!(app.screen().shows(
        "Not saved: this item was changed elsewhere since you began editing. Your changes are still here; lisette syncs the new version. Cancel and edit again to start from it."
    ));
    assert_eq!(input(&app, "edit-name"), "Mail (mine)");
    app.wait_until("synced after the refusal", Duration::from_secs(5), |s| {
        items.lock().unwrap().syncs > syncs && s.count("text:syncing…") == Ok(0)
    })
    .unwrap();
    app.press("id:edit-cancel").unwrap();
    wait(&mut app, "id:edit-item");
    // Edited again from the new version, it saves.
    app.press("id:edit-item").unwrap();
    wait(&mut app, "id:edit-name");
    let writes = items.lock().unwrap().writes.len();
    app.press("id:edit-save").unwrap();
    app.wait_until("saved", Duration::from_secs(5), |s| {
        items.lock().unwrap().writes.len() > writes && s.count("id:edit-name") == Ok(0)
    })
    .unwrap();
    assert_eq!(
        items.lock().unwrap().writes.last().unwrap()["lastKnownRevisionDate"],
        json!(stamp(42))
    );

    // New is refused over an open draft, which stays.
    app.press("id:edit-item").unwrap();
    wait(&mut app, "id:edit-name");
    app.clear("id:edit-name").unwrap();
    app.type_text("id:edit-name", "Half done").unwrap();
    app.press_key("mod+n").unwrap();
    wait(
        &mut app,
        "text:Save or cancel this item before starting another.",
    );
    assert_eq!(input(&app, "edit-name"), "Half done");
    app.press("id:edit-cancel").unwrap();
    wait(&mut app, "id:edit-item");
    // The list keys are back once the editor closes.
    app.press_key("down").unwrap();
    app.wait_until("Shared doc selected", Duration::from_secs(5), |s| {
        s.count("text:Shared doc") == Ok(2)
    })
    .unwrap();
    app.press_key("up").unwrap();

    // A new login.
    app.press_key("mod+n").unwrap();
    wait(&mut app, "text:New login");
    app.type_text("id:edit-name", "Router").unwrap();
    app.type_text("id:edit-password", "p4ss").unwrap();
    app.press("id:edit-add-uri").unwrap();
    wait(&mut app, "id:edit-uri-0");
    app.type_text("id:edit-uri-0", "http://192.168.0.1")
        .unwrap();
    app.press("id:edit-save").unwrap();
    wait(&mut app, "text:4 of 4 items · synced just now");
    wait(&mut app, "text:Router");
    {
        let it = items.lock().unwrap();
        let w = it.writes.last().unwrap();
        assert_eq!(w["organizationId"], Value::Null);
        assert_eq!(
            dec(&key, &w["login"]["uris"][0]["uri"]),
            "http://192.168.0.1"
        );
    }

    // Locking drops a draft; the saves survive in the sealed vault.
    app.press("id:edit-item").unwrap();
    wait(&mut app, "id:edit-name");
    app.clear("id:edit-name").unwrap();
    app.type_text("id:edit-name", "Secret draft").unwrap();
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:lisette is locked");
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    wait(&mut app, "text:4 of 4 items · synced just now");
    assert_eq!(app.screen().count("id:edit-name"), Ok(0));
    assert!(!app.screen().shows("Secret draft"));
    assert!(app.screen().shows("Router"));
    assert!(app.screen().shows("ada@example.com"));
    let _ = std::fs::remove_dir_all(dir);
}
