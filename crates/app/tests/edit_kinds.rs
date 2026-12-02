//! Editing cards, identities and SSH keys in the app: a card's code and
//! a hidden custom field changed and a field added (what was not changed
//! keeps its ciphertext), a new identity, an SSH key renamed with its key
//! carried as it was.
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
fn cards_identities_and_ssh_keys_are_edited() {
    let f = fixtures();
    let key = user_key(&f);
    let enc = |s: &str| EncString::encrypt(s.as_bytes(), &key).unwrap().to_string();
    let profile = json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });
    let items = Arc::new(Mutex::new(Items::default()));
    let card = json!({ "id": "visa", "type": 3, "name": enc("Visa card"), "revisionDate": stamp(0),
        "edit": true, "viewPassword": true,
        "card": { "cardholderName": enc("Ada Lovelace"), "brand": enc("Visa"),
                  "number": enc("4111111111111111"), "expMonth": enc("3"),
                  "expYear": enc("2029"), "code": enc("123") },
        "fields": [{ "type": 1, "name": enc("PIN"), "value": enc("1234"), "linkedId": null }] });
    let ssh = json!({ "id": "deploy", "type": 5, "name": enc("Deploy"), "revisionDate": stamp(0),
        "edit": true, "viewPassword": true,
        "sshKey": { "privateKey": enc("-----BEGIN-----"), "publicKey": enc("ssh-ed25519 AAAA"),
                    "keyFingerprint": enc("SHA256:x") } });
    {
        let mut it = items.lock().unwrap();
        for item in [card.clone(), ssh.clone()] {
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
    engine.environment.os = nsh_core::platform::Os::MacOs;
    let mut app = Headless::start(engine).unwrap();
    sign_in(&mut app);
    wait(&mut app, "text:2 of 2 items · synced just now");
    let last_write = || items.lock().unwrap().writes.last().cloned().unwrap();
    let writes = || items.lock().unwrap().writes.len();
    let editor_gone = |app: &mut Headless| {
        app.wait_until("editor closed", Duration::from_secs(10), |s| {
            s.count("id:edit-save") == Ok(0)
        })
        .unwrap();
    };

    // The card: the code and the PIN changed, a field added.
    app.press("id:row-visa").unwrap();
    app.press("id:edit-item").unwrap();
    wait(&mut app, "id:edit-part-number");
    assert_eq!(input(&app, "edit-part-number"), "4111111111111111");
    assert_eq!(input(&app, "edit-part-expMonth"), "3");
    assert_eq!(input(&app, "edit-field-name-0"), "PIN");
    app.clear("id:edit-part-code").unwrap();
    app.type_text("id:edit-part-code", "999").unwrap();
    app.clear("id:edit-field-value-0").unwrap();
    app.type_text("id:edit-field-value-0", "5678").unwrap();
    app.press("id:edit-add-field-text").unwrap();
    wait(&mut app, "id:edit-field-name-1");
    app.type_text("id:edit-field-name-1", "Branch").unwrap();
    app.type_text("id:edit-field-value-1", "Soho").unwrap();
    app.press("id:edit-add-field-boolean").unwrap();
    wait(&mut app, "id:edit-field-toggle-2");
    app.type_text("id:edit-field-name-2", "Business").unwrap();
    app.press("id:edit-field-toggle-2").unwrap();
    app.press("id:edit-save").unwrap();
    editor_gone(&mut app);
    let w = last_write();
    for k in ["cardholderName", "brand", "number", "expMonth", "expYear"] {
        assert_eq!(w["card"][k], card["card"][k], "{k} kept its ciphertext");
    }
    assert_eq!(dec(&key, &w["card"]["code"]), "999");
    assert_eq!(w["fields"][0]["name"], card["fields"][0]["name"]);
    assert_eq!(dec(&key, &w["fields"][0]["value"]), "5678");
    assert_eq!(dec(&key, &w["fields"][1]["name"]), "Branch");
    assert_eq!(dec(&key, &w["fields"][2]["value"]), "true");
    assert_eq!(w["fields"][2]["type"], 2);
    assert_eq!(dec(&key, &w["passwordHistory"][0]["password"]), "PIN: 1234");
    // The details show what was saved.
    wait(&mut app, "text:Soho");
    wait(&mut app, "text:Yes");

    // A new identity.
    app.press_key("mod+n").unwrap();
    wait(&mut app, "id:edit-kind-identity");
    app.press("id:edit-kind-identity").unwrap();
    wait(&mut app, "id:edit-part-firstName");
    app.type_text("id:edit-name", "Me").unwrap();
    app.type_text("id:edit-part-firstName", "Ada").unwrap();
    app.type_text("id:edit-part-lastName", "Lovelace").unwrap();
    app.type_text("id:edit-part-passportNumber", "P1234567")
        .unwrap();
    app.press("id:edit-save").unwrap();
    editor_gone(&mut app);
    let w = last_write();
    assert_eq!(w["type"], 4);
    assert_eq!(dec(&key, &w["identity"]["firstName"]), "Ada");
    assert_eq!(dec(&key, &w["identity"]["passportNumber"]), "P1234567");
    wait(&mut app, "text:Ada Lovelace");

    // An SSH key: renamed, its key carried as it was.
    app.press("id:row-deploy").unwrap();
    app.press("id:edit-item").unwrap();
    wait(&mut app, "text:ssh-ed25519 AAAA");
    app.clear("id:edit-name").unwrap();
    app.type_text("id:edit-name", "Deploy key").unwrap();
    let before = writes();
    app.press("id:edit-save").unwrap();
    editor_gone(&mut app);
    assert_eq!(writes(), before + 1);
    let w = last_write();
    assert_eq!(dec(&key, &w["name"]), "Deploy key");
    assert_eq!(w["sshKey"], ssh["sshKey"]);

    // Its key replaced by a new one: the public key and fingerprint go
    // with it.
    app.press("id:edit-item").unwrap();
    wait(&mut app, "id:edit-ssh-new-ed25519");
    app.press("id:edit-ssh-new-ed25519").unwrap();
    app.wait_until("new key", Duration::from_secs(10), |s| {
        s.texts()
            .iter()
            .any(|t| t.starts_with("ssh-ed25519 AAAAC3"))
    })
    .unwrap();
    app.press("id:edit-save").unwrap();
    editor_gone(&mut app);
    let w = last_write();
    let public = dec(&key, &w["sshKey"]["publicKey"]);
    assert!(public.starts_with("ssh-ed25519 AAAAC3"), "{public}");
    let made = lisette_core::ssh_key::import(&dec(&key, &w["sshKey"]["privateKey"]), "").unwrap();
    assert_eq!(made.public_key, public);
    assert_eq!(made.fingerprint, dec(&key, &w["sshKey"]["keyFingerprint"]));

    // A key still being made when its edit is cancelled goes nowhere: not
    // into the next edit of the item, which is not left waiting either.
    app.press("id:edit-item").unwrap();
    wait(&mut app, "id:edit-ssh-new-rsa");
    wait(&mut app, "text:Replace with a new RSA key (3072 bits)");
    app.press("id:edit-ssh-new-rsa").unwrap();
    wait(&mut app, "id:edit-ssh-busy");
    app.press("id:edit-cancel").unwrap();
    editor_gone(&mut app);
    app.press("id:edit-item").unwrap();
    wait(&mut app, &format!("text:{public}"));
    routed::idle(&mut app, Duration::from_secs(8));
    assert_eq!(app.screen().count("id:edit-ssh-busy"), Ok(0));
    assert_eq!(app.screen().count("id:edit-ssh-replaced"), Ok(0));
    assert!(
        !app.screen()
            .texts()
            .iter()
            .any(|t| t.starts_with("ssh-rsa")),
        "the cancelled RSA key arrived"
    );
    // A key made here is marked as replacing the old one.
    app.press("id:edit-ssh-new-ed25519").unwrap();
    wait(&mut app, "id:edit-ssh-replaced");
    app.press("id:edit-cancel").unwrap();
    editor_gone(&mut app);

    // A new item switched away from SSH key while its key is made: back
    // on SSH key, a key is made again (nothing left waiting).
    app.press_key("mod+n").unwrap();
    wait(&mut app, "id:edit-kind-ssh");
    app.press("id:edit-kind-ssh").unwrap();
    app.press("id:edit-kind-login").unwrap();
    routed::idle(&mut app, Duration::from_millis(800));
    app.press("id:edit-kind-ssh").unwrap();
    app.wait_until("made again", Duration::from_secs(10), |s| {
        s.texts()
            .iter()
            .any(|t| t.starts_with("ssh-ed25519 AAAAC3"))
    })
    .unwrap();
    app.press("id:edit-cancel").unwrap();
    editor_gone(&mut app);

    // A new SSH key item starts with a new key.
    app.press_key("mod+n").unwrap();
    wait(&mut app, "id:edit-kind-ssh");
    app.press("id:edit-kind-ssh").unwrap();
    app.wait_until("made", Duration::from_secs(10), |s| {
        s.texts()
            .iter()
            .any(|t| t.starts_with("ssh-ed25519 AAAAC3"))
    })
    .unwrap();
    // Imported in its place instead: a key with a passphrase, from
    // ssh-keygen.
    let fixture = |n: &str| {
        std::fs::read_to_string(format!(
            "{}/../core/tests/fixtures/ssh/{n}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    };
    app.press("id:edit-ssh-import").unwrap();
    wait(&mut app, "id:edit-ssh-text");
    app.type_text("id:edit-ssh-text", &fixture("ed25519_pass"))
        .unwrap();
    app.press("id:edit-ssh-import-go").unwrap();
    wait(
        &mut app,
        "text:This key is protected by a passphrase: enter it to import the key.",
    );
    app.type_text("id:edit-ssh-passphrase", "wrong").unwrap();
    app.press("id:edit-ssh-import-go").unwrap();
    wait(&mut app, "text:Wrong passphrase for this key.");
    app.clear("id:edit-ssh-passphrase").unwrap();
    app.type_text("id:edit-ssh-passphrase", "correct horse")
        .unwrap();
    app.press("id:edit-ssh-import-go").unwrap();
    let fp = fixture("ed25519_pass.fp").trim().to_owned();
    wait(&mut app, &format!("text:{fp}"));
    assert_eq!(
        app.screen().count("id:edit-ssh-text"),
        Ok(0),
        "the form closes"
    );
    app.type_text("id:edit-name", "Laptop").unwrap();
    app.press("id:edit-save").unwrap();
    editor_gone(&mut app);
    let w = last_write();
    assert_eq!(w["type"], 5);
    assert_eq!(dec(&key, &w["sshKey"]["keyFingerprint"]), fp);
    assert_eq!(
        dec(&key, &w["sshKey"]["publicKey"]),
        fixture("ed25519_pass.pub").trim()
    );
    // Kept without its passphrase.
    assert!(lisette_core::ssh_key::import(&dec(&key, &w["sshKey"]["privateKey"]), "").is_ok());

    let _ = std::fs::remove_dir_all(dir);
}
