//! Editing: the request carries every field of the item as synced (passkeys,
//! custom fields, history, attachments, website match settings, the item's
//! own key), changes only what was edited, never sends `data` or the
//! legacy `login.uri`, and refuses items it could not carry whole. A saved
//! item goes into the sealed vault without a sync, and the next edit starts
//! from the server's new revision date.

use std::collections::HashMap;

use lisette_client::{
    edit::{Draft, merge_saved},
    items::Kind,
    session::Offline,
    vault::{self, Report},
};
use lisette_core::{EncString, Kdf, MasterKey, SymmetricKey};
use serde_json::{Value, json};
use zeroize::Zeroizing;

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

const KDF: Kdf = Kdf::Pbkdf2 {
    iterations: 600_000,
};

struct World {
    user: SymmetricKey,
    item_key: SymmetricKey,
    f: HashMap<String, String>,
}

impl World {
    fn new() -> Self {
        let f = fixtures();
        let master = MasterKey::derive(b"asdfasdfasdf", "test@bitwarden.com", &KDF).unwrap();
        let profile =
            json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });
        let keys = vault::unlock(
            &master,
            &f["v1.protected_user_key"],
            &profile,
            &mut Report::default(),
        )
        .unwrap();
        let mut raw = [0u8; 64];
        getrandom_fill(&mut raw);
        Self {
            user: SymmetricKey::from_bytes(&keys.user.to_bytes()).unwrap(),
            item_key: SymmetricKey::from_bytes(&raw).unwrap(),
            f,
        }
    }

    fn enc(&self, s: &str) -> String {
        EncString::encrypt(s.as_bytes(), &self.item_key)
            .unwrap()
            .to_string()
    }

    fn dec(&self, v: &Value) -> String {
        v.as_str()
            .unwrap()
            .parse::<EncString>()
            .unwrap()
            .decrypt_to_string(&self.item_key)
            .unwrap()
            .to_string()
    }

    /// A login with everything: its own key, custom fields, history, a
    /// passkey, an attachment, a website with a match setting, the legacy
    /// `uri` copy and a legacy `data` string.
    fn full_item(&self, history: usize) -> Value {
        let wrapped = EncString::encrypt(&self.item_key.to_bytes(), &self.user)
            .unwrap()
            .to_string();
        let history: Vec<Value> = (0..history)
            .map(|i| json!({ "password": self.enc(&format!("old{i}")), "lastUsedDate": "2025-01-01T00:00:00Z" }))
            .collect();
        json!({
            "object": "cipherDetails",
            "id": "full",
            "type": 1,
            "organizationId": null,
            "folderId": "work",
            "favorite": false,
            "reprompt": 0,
            "key": wrapped,
            "name": self.enc("Mail"),
            "notes": self.enc("recovery codes"),
            "fields": [{ "type": 1, "name": self.enc("PIN"), "value": self.enc("1234"), "linkedId": null }],
            "passwordHistory": history,
            "login": {
                "uri": self.enc("https://mail.example.com"),
                "uris": [{ "uri": self.enc("https://mail.example.com"),
                           "uriChecksum": self.enc("whatever"), "match": 2 }],
                "username": self.enc("ada"),
                "password": self.enc("hunter2"),
                "passwordRevisionDate": "2024-05-01T00:00:00Z",
                "totp": self.enc("WQIQ25BRKZYCJVYP"),
                "autofillOnPageLoad": true,
                "fido2Credentials": [{ "credentialId": self.enc("cred"), "keyValue": self.enc("k"),
                                       "rpId": self.enc("mail.example.com"), "counter": self.enc("0") }],
            },
            "attachments": [{ "id": "att1", "fileName": self.enc("scan.pdf"), "key": self.enc("attkey"),
                              "size": "1000", "sizeName": "1 KB", "url": "https://x/att1", "object": "attachment" }],
            "data": "{\"Name\":\"2.legacy|x|y\"}",
            "organizationUseTotp": false,
            "revisionDate": "2026-11-01T10:00:00.000Z",
            "creationDate": "2024-01-01T00:00:00.000Z",
            "deletedDate": null,
            "edit": true,
            "viewPassword": true,
            "permissions": { "delete": true, "restore": true },
            "collectionIds": [],
        })
    }

    fn sync(&self, ciphers: Vec<Value>) -> Value {
        json!({
            "profile": { "key": self.f["v1.protected_user_key"], "privateKey": self.f["v1.private_key"] },
            "folders": [{ "id": "work", "name": EncString::encrypt(b"Work", &self.user).unwrap().to_string() }],
            "ciphers": ciphers,
        })
    }

    fn offline(&self, ciphers: Vec<Value>) -> Offline {
        Offline::seal(
            &self.sync(ciphers),
            &self.user,
            self.f["v1.protected_user_key"].clone(),
            KDF,
            "test@bitwarden.com".into(),
        )
        .unwrap()
    }
}

fn getrandom_fill(buf: &mut [u8]) {
    // Through the generator's source, which is the OS's.
    use lisette_core::generator::{OsRandom, RandomSource};
    OsRandom.fill(buf).unwrap();
}

fn password() -> Zeroizing<String> {
    Zeroizing::new("asdfasdfasdf".into())
}

#[test]
fn an_unchanged_edit_carries_everything_and_sends_no_data() {
    let w = World::new();
    let item = w.full_item(2);
    let vault = w.offline(vec![item.clone()]).unlock(&password()).unwrap();
    let (original, draft) = vault.begin_edit("full").unwrap();
    assert_eq!(draft.kind, Some(Kind::Login));
    assert_eq!(
        (
            draft.name.as_str(),
            draft.username.as_str(),
            draft.password.as_str()
        ),
        ("Mail", "ada", "hunter2")
    );
    assert_eq!(draft.uris.len(), 1);

    let req = vault.edit_request(&original, &draft).unwrap();
    // Everything carried is byte for byte what was synced.
    for k in [
        "type",
        "organizationId",
        "folderId",
        "favorite",
        "reprompt",
        "key",
        "name",
        "notes",
        "fields",
        "passwordHistory",
    ] {
        assert_eq!(req[k], item[k], "{k}");
    }
    let mut login = item["login"].clone();
    login.as_object_mut().unwrap().remove("uri");
    assert_eq!(req["login"], login, "login minus the legacy uri");
    // Never sent.
    for k in [
        "data",
        "uri",
        "attachments",
        "id",
        "encryptedFor",
        "revisionDate",
    ] {
        assert!(req.get(k).is_none(), "{k} sent");
    }
    assert!(req["login"].get("uri").is_none());
    assert_eq!(
        req["attachments2"],
        json!({ "att1": { "fileName": item["attachments"][0]["fileName"],
                          "key": item["attachments"][0]["key"] } })
    );
    assert_eq!(req["lastKnownRevisionDate"], item["revisionDate"]);
}

#[test]
fn a_new_password_moves_the_old_one_into_history() {
    let w = World::new();
    let item = w.full_item(5);
    let vault = w.offline(vec![item.clone()]).unlock(&password()).unwrap();
    let (original, mut draft) = vault.begin_edit("full").unwrap();
    draft.password = Zeroizing::new("correct horse".into());
    let req = vault.edit_request(&original, &draft).unwrap();

    assert_eq!(w.dec(&req["login"]["password"]), "correct horse");
    let history = req["passwordHistory"].as_array().unwrap();
    assert_eq!(history.len(), 5, "five kept");
    assert_eq!(history[0]["password"], item["login"]["password"]);
    assert_eq!(w.dec(&history[1]["password"]), "old0");
    assert_eq!(w.dec(&history[4]["password"]), "old3");
    let stamp = req["login"]["passwordRevisionDate"].as_str().unwrap();
    assert!(stamp > "2026-01-01", "{stamp}");
    assert_eq!(history[0]["lastUsedDate"], json!(stamp));
    // Everything else as it was.
    assert_eq!(req["login"]["username"], item["login"]["username"]);
    assert_eq!(
        req["login"]["fido2Credentials"],
        item["login"]["fido2Credentials"]
    );
    assert_eq!(req["fields"], item["fields"]);
}

#[test]
fn websites_keep_their_settings_and_new_ones_get_checksums() {
    let w = World::new();
    let item = w.full_item(0);
    let vault = w.offline(vec![item.clone()]).unlock(&password()).unwrap();
    let (original, mut draft) = vault.begin_edit("full").unwrap();
    draft.uris = vec![
        Zeroizing::new("https://example.com".into()),
        Zeroizing::new("https://mail.example.com".into()),
        Zeroizing::new("   ".into()),
    ];
    draft.name = Zeroizing::new("Mail (work)".into());
    let req = vault.edit_request(&original, &draft).unwrap();
    let uris = req["login"]["uris"].as_array().unwrap();
    assert_eq!(uris.len(), 2, "the blank one dropped");
    assert_eq!(w.dec(&uris[0]["uri"]), "https://example.com");
    assert_eq!(
        w.dec(&uris[0]["uriChecksum"]),
        "EAaArVRs5qV39C9S3zO0z9ynVoWeZkuNfeMpsVDQnOk="
    );
    assert_eq!(
        uris[1], item["login"]["uris"][0],
        "unchanged entry kept whole"
    );
    assert_eq!(w.dec(&req["name"]), "Mail (work)");
    // No password change: no new history, the date kept.
    assert_eq!(req["passwordHistory"], json!([]));
    assert_eq!(
        req["login"]["passwordRevisionDate"],
        item["login"]["passwordRevisionDate"]
    );
    // An empty name is refused.
    draft.name = Zeroizing::new(" ".into());
    assert!(vault.edit_request(&original, &draft).is_err());
}

#[test]
fn items_that_cannot_be_carried_whole_are_refused() {
    let w = World::new();
    type Change = Box<dyn Fn(&mut Value)>;
    let cases: Vec<(&str, Change)> = vec![
        ("not change", Box::new(|i| i["edit"] = json!(false))),
        ("hidden", Box::new(|i| i["viewPassword"] = json!(false))),
        (
            "logins and secure notes",
            Box::new(|i| i["type"] = json!(3)),
        ),
        ("newer format", Box::new(|i| i["partialData"] = json!("{}"))),
        (
            "newer format",
            Box::new(|i| i["data"] = json!("{\"format_version\":1}")),
        ),
        (
            "newer format",
            Box::new(|i| i["fields"][0]["value"] = json!("7.AAAA")),
        ),
        ("\"brandNew\"", Box::new(|i| i["brandNew"] = json!(1))),
        (
            "\"passkeyV2\"",
            Box::new(|i| i["login"]["passkeyV2"] = json!(1)),
        ),
        (
            "\"matchV2\"",
            Box::new(|i| i["login"]["uris"][0]["matchV2"] = json!(1)),
        ),
        (
            "does not decrypt",
            Box::new(|i| i["login"]["username"] = json!("2.AAAA|AAAA|AAAA")),
        ),
    ];
    for (why, change) in cases {
        let mut item = w.full_item(0);
        change(&mut item);
        let vault = w.offline(vec![item]).unlock(&password()).unwrap();
        let err = vault.begin_edit("full").err().unwrap_or_default();
        assert!(err.contains(why), "{why}: {err}");
    }
}

#[test]
fn saves_go_into_the_sealed_vault_and_chain_revision_dates() {
    let w = World::new();
    let item = w.full_item(0);
    let offline = w.offline(vec![item.clone()]);
    let vault = offline.unlock(&password()).unwrap();

    // First save: the server answers with the item and a new revision date.
    let (original, mut draft) = vault.begin_edit("full").unwrap();
    draft.name = Zeroizing::new("Mail 2".into());
    let req = vault.edit_request(&original, &draft).unwrap();
    // The answer has the response's shape: request-only fields gone, the
    // attachments as a list again.
    let mut reply = req.clone();
    let r = reply.as_object_mut().unwrap();
    r.remove("attachments2");
    r.remove("lastKnownRevisionDate");
    reply["id"] = json!("full");
    reply["revisionDate"] = json!("2026-11-30T09:00:00.000Z");
    reply["attachments"] = item["attachments"].clone();
    reply["login"]["uri"] = Value::Null;
    let saved = merge_saved(Some(&original), &reply);
    assert_eq!(saved["collectionIds"], json!([]), "kept from the original");
    let synced_at = offline.synced_at();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let (vault, offline) = offline.with_item(&vault, &saved).unwrap();
    assert_eq!(vault.entries()[0].name, "Mail 2");
    assert_eq!(offline.synced_at(), synced_at, "a save is not a sync");

    // The second edit starts from the new revision date.
    let (original, mut draft) = vault.begin_edit("full").unwrap();
    draft.name = Zeroizing::new("Mail 3".into());
    let req = vault.edit_request(&original, &draft).unwrap();
    assert_eq!(
        req["lastKnownRevisionDate"],
        json!("2026-11-30T09:00:00.000Z")
    );

    // The sealed copy holds the save: unlocking it again shows it.
    let again = offline.unlock(&password()).unwrap();
    assert_eq!(again.entries()[0].name, "Mail 2");

    // A new item, made with the user key, joins the vault.
    let mut new = Draft::new(Kind::Login);
    new.name = Zeroizing::new("Router".into());
    new.password = Zeroizing::new("p4ss".into());
    new.uris = vec![Zeroizing::new("http://192.168.0.1".into())];
    let req = vault.create_request(&new).unwrap();
    assert_eq!(req["type"], json!(1));
    assert_eq!(req["organizationId"], Value::Null);
    let name: EncString = req["name"].as_str().unwrap().parse().unwrap();
    assert_eq!(*name.decrypt_to_string(&w.user).unwrap(), "Router");
    let mut reply = req.clone();
    reply
        .as_object_mut()
        .unwrap()
        .remove("lastKnownRevisionDate");
    reply["id"] = json!("router");
    reply["revisionDate"] = json!("2026-11-30T09:05:00.000Z");
    let (vault, _) = offline
        .with_item(&vault, &merge_saved(None, &reply))
        .unwrap();
    let names: Vec<&str> = vault.entries().iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["Mail 2", "Router"]);
    let mut note = Draft::new(Kind::Note);
    note.name = Zeroizing::new("Wi-Fi".into());
    assert_eq!(
        vault.create_request(&note).unwrap()["secureNote"],
        json!({ "type": 0 })
    );
}

#[test]
fn trashed_items_leave_the_vault_and_the_sealed_copy() {
    let w = World::new();
    let mut other = w.full_item(0);
    other["id"] = json!("other");
    let offline = w.offline(vec![w.full_item(0), other]);
    let vault = offline.unlock(&password()).unwrap();
    assert_eq!(vault.entries().len(), 2);
    let synced_at = offline.synced_at();
    let (vault, offline) = offline
        .with_deleted(
            &vault,
            &["full".to_owned(), "unknown".to_owned()],
            "2026-12-02T10:00:00.000Z",
        )
        .unwrap();
    let ids: Vec<&str> = vault.entries().iter().map(|e| e.id.as_str()).collect();
    assert_eq!(ids, ["other"]);
    assert_eq!(offline.synced_at(), synced_at, "not a sync");
    // Unlocking the sealed copy again: still gone.
    let again = offline.unlock(&password()).unwrap();
    let ids: Vec<&str> = again.entries().iter().map(|e| e.id.as_str()).collect();
    assert_eq!(ids, ["other"]);
}

#[test]
fn folders_are_added_renamed_and_deleted_in_the_sealed_copy() {
    let w = World::new();
    // `full` is in the folder "work" (World's sync has it).
    let offline = w.offline(vec![w.full_item(0)]);
    let vault = offline.unlock(&password()).unwrap();
    let names = |v: &lisette_client::items::Vault| -> Vec<String> {
        v.folders().iter().map(|f| f.name.clone()).collect()
    };
    assert_eq!(names(&vault), ["Work"]);

    let sealed = vault.seal_folder_name("Travel").unwrap();
    assert!(!sealed.contains("Travel"));
    let reply = json!({ "object": "folder", "id": "trip", "name": sealed,
                        "revisionDate": "2026-12-02T10:00:00.000Z" });
    let (vault, offline) = offline.with_folder(&vault, &reply).unwrap();
    assert_eq!(names(&vault), ["Travel", "Work"]);

    let renamed = json!({ "id": "work", "name": vault.seal_folder_name("Office").unwrap() });
    let (vault, offline) = offline.with_folder(&vault, &renamed).unwrap();
    assert_eq!(names(&vault), ["Office", "Travel"]);

    let (vault, offline) = offline.without_folder(&vault, "work").unwrap();
    assert_eq!(names(&vault), ["Travel"]);
    assert_eq!(vault.entries()[0].folder_id, None, "its item: no folder");
    let again = offline.unlock(&password()).unwrap();
    assert_eq!(names(&again), ["Travel"]);
    assert_eq!(again.entries()[0].folder_id, None);
}

#[test]
fn moved_and_favorited_items_stay_so_in_the_sealed_copy() {
    let w = World::new();
    let offline = w.offline(vec![w.full_item(0)]);
    let vault = offline.unlock(&password()).unwrap();
    let id = vault.entries()[0].id.clone();
    assert_eq!(vault.entries()[0].folder_id.as_deref(), Some("work"));
    let changes = vec![(
        id.clone(),
        vec![
            ("folderId", serde_json::Value::Null),
            ("favorite", json!(true)),
        ],
    )];
    let (vault, offline) = offline.with_fields(&vault, &changes).unwrap();
    let e = &vault.entries()[0];
    assert_eq!((e.folder_id.as_deref(), e.favorite), (None, true));
    // The rest of it as it was.
    assert_eq!(e.name, "Mail");
    let again = offline.unlock(&password()).unwrap();
    let e = &again.entries()[0];
    assert_eq!((e.folder_id.as_deref(), e.favorite), (None, true));
    // An id it does not hold changes nothing.
    let none = vec![("nope".to_owned(), vec![("favorite", json!(false))])];
    let (vault, _) = offline.with_fields(&again, &none).unwrap();
    assert!(vault.entries()[0].favorite);
}
