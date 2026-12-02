//! Editing: the request carries every field of the item as synced (passkeys,
//! custom fields, history, attachments, website match settings, the item's
//! own key), changes only what was edited, never sends `data` or the
//! legacy `login.uri`, and refuses items it could not carry whole. A saved
//! item goes into the sealed vault without a sync, and the next edit starts
//! from the server's new revision date.

use std::collections::HashMap;

use lisette_client::{
    edit::{CARD, CustomField, Draft, FieldKind, IDENTITY, merge_saved},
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
        ("this kind of item", Box::new(|i| i["type"] = json!(9))),
        (
            "This card has a field Lisette does not know (\"pin\")",
            Box::new(|i| {
                i["type"] = json!(3);
                i["card"] = json!({ "number": null, "pin": "x" });
            }),
        ),
        (
            "This SSH key has a field Lisette does not know (\"comment\")",
            Box::new(|i| {
                i["type"] = json!(5);
                i["sshKey"] = json!({ "comment": "x" });
            }),
        ),
        (
            "custom field of this item has a part",
            Box::new(|i| i["fields"][0]["vaultId"] = json!(1)),
        ),
        (
            "kind of custom field",
            Box::new(|i| i["fields"][0]["type"] = json!(4)),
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

impl World {
    /// `full_item` made another kind: a card, an identity or an SSH key,
    /// with all four kinds of custom field.
    fn kind_item(&self, kind: u64) -> Value {
        let mut item = self.full_item(1);
        let o = item.as_object_mut().unwrap();
        o.remove("login");
        o.insert("type".into(), json!(kind));
        o.insert(
            "fields".into(),
            json!([
                { "type": 0, "name": self.enc("Account"), "value": self.enc("12-34"), "linkedId": null },
                { "type": 1, "name": self.enc("PIN"), "value": self.enc("1234"), "linkedId": null },
                { "type": 2, "name": self.enc("Business"), "value": self.enc("true"), "linkedId": null },
                { "type": 3, "name": self.enc("Holder"), "value": null, "linkedId": 300 },
            ]),
        );
        match kind {
            3 => {
                o.insert(
                    "card".into(),
                    json!({ "cardholderName": self.enc("Ada Lovelace"), "brand": self.enc("Visa"),
                            "number": self.enc("4111111111111111"), "expMonth": self.enc("3"),
                            "expYear": self.enc("2029"), "code": self.enc("123") }),
                );
            }
            4 => {
                o.insert(
                    "identity".into(),
                    json!({ "title": self.enc("Dr"), "firstName": self.enc("Ada"), "middleName": null,
                            "lastName": self.enc("Lovelace"), "email": self.enc("ada@example.com"),
                            "ssn": self.enc("078-05-1120") }),
                );
            }
            _ => {
                o.insert(
                    "sshKey".into(),
                    json!({ "privateKey": self.enc("-----BEGIN-----"), "publicKey": self.enc("ssh-ed25519 AAAA"),
                            "keyFingerprint": self.enc("SHA256:x") }),
                );
            }
        }
        item
    }
}

#[test]
fn cards_identities_and_ssh_keys_carry_everything_unchanged() {
    let w = World::new();
    for (kind, object) in [(3, "card"), (4, "identity"), (5, "sshKey")] {
        let item = w.kind_item(kind);
        let vault = w.offline(vec![item.clone()]).unlock(&password()).unwrap();
        let (original, draft) = vault.begin_edit("full").unwrap();
        assert_eq!(draft.fields.len(), 4, "{object}");
        let req = vault.edit_request(&original, &draft).unwrap();
        for k in [
            "type",
            "key",
            "name",
            "notes",
            "fields",
            "passwordHistory",
            object,
        ] {
            assert_eq!(req[k], item[k], "{object}: {k}");
        }
        assert!(req.get("data").is_none() && req.get("login").is_none());
    }
    // As imports leave them: a month "03", a year "29", no brand, a
    // trailing space, a nameless field and one with no value. Carried as
    // they are, and the save is not refused.
    let mut messy = w.kind_item(3);
    messy["card"] = json!({ "cardholderName": w.enc("Ada "), "number": w.enc("4111111111111111"),
                            "expMonth": w.enc("03"), "expYear": w.enc("29") });
    messy["fields"] = json!([
        { "type": 0, "name": null, "value": w.enc("no name"), "linkedId": null },
        { "type": 1, "name": w.enc("Empty"), "value": null, "linkedId": null },
    ]);
    let vault = w.offline(vec![messy.clone()]).unlock(&password()).unwrap();
    let (original, mut draft) = vault.begin_edit("full").unwrap();
    let req = vault.edit_request(&original, &draft).unwrap();
    assert_eq!(req["card"], messy["card"]);
    assert_eq!(req["fields"], messy["fields"]);
    assert_eq!(req["passwordHistory"], messy["passwordHistory"]);
    // A rename of it is not refused either, and touches no card field.
    draft.name = Zeroizing::new("Renamed".into());
    let req = vault.edit_request(&original, &draft).unwrap();
    assert_eq!(req["card"], messy["card"]);

    // A card's draft holds its fields decrypted, in the editor's order.
    let vault = w.offline(vec![w.kind_item(3)]).unlock(&password()).unwrap();
    let (_, draft) = vault.begin_edit("full").unwrap();
    assert_eq!(draft.part("number"), "4111111111111111");
    assert_eq!(draft.part("expMonth"), "3");
    assert_eq!(draft.fields[3].kind, FieldKind::Linked);
    assert_eq!(draft.fields[2].value.as_str(), "true");
}

#[test]
fn a_card_change_touches_only_what_changed() {
    let w = World::new();
    let item = w.kind_item(3);
    let vault = w.offline(vec![item.clone()]).unlock(&password()).unwrap();
    let (original, mut draft) = vault.begin_edit("full").unwrap();
    let at = |k: &str| CARD.iter().position(|p| p.key == k).unwrap();
    draft.parts[at("code")] = Zeroizing::new("999".into());
    draft.parts[at("expMonth")] = Zeroizing::new("07".into());
    draft.parts[at("expYear")] = Zeroizing::new("31".into());
    // The hidden PIN changed; Account removed; a new text field added.
    draft.fields[1].value = Zeroizing::new("5678".into());
    draft.fields.remove(0);
    let mut added = CustomField::new(FieldKind::Text);
    added.name = Zeroizing::new("Branch".into());
    added.value = Zeroizing::new("Soho".into());
    draft.fields.push(added);
    let req = vault.edit_request(&original, &draft).unwrap();

    let card = &req["card"];
    for k in ["cardholderName", "brand", "number"] {
        assert_eq!(card[k], item["card"][k], "{k} kept its ciphertext");
    }
    assert_eq!(w.dec(&card["code"]), "999");
    assert_eq!(
        w.dec(&card["expMonth"]),
        "7",
        "a month as Bitwarden keeps it"
    );
    assert_eq!(w.dec(&card["expYear"]), "2031");

    let fields = req["fields"].as_array().unwrap();
    assert_eq!(fields.len(), 4);
    // PIN (changed), Business and Holder (carried whole), Branch (new).
    assert_eq!(fields[0]["name"], item["fields"][1]["name"]);
    assert_eq!(w.dec(&fields[0]["value"]), "5678");
    assert_eq!(fields[1], item["fields"][2]);
    assert_eq!(fields[2], item["fields"][3]);
    assert_eq!(fields[3]["type"], 0);
    assert_eq!(w.dec(&fields[3]["name"]), "Branch");
    assert_eq!(w.dec(&fields[3]["value"]), "Soho");
    // The PIN's old value went into the history, before what was there.
    let history = req["passwordHistory"].as_array().unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(w.dec(&history[0]["password"]), "PIN: 1234");
    assert_eq!(history[1], item["passwordHistory"][0]);

    // A month that is no month is refused.
    draft.parts[at("expMonth")] = Zeroizing::new("13".into());
    let err = vault.edit_request(&original, &draft).unwrap_err();
    assert!(err.contains("1 to 12"), "{err}");
}

#[test]
fn cards_and_identities_are_made_ssh_keys_are_not() {
    let w = World::new();
    let vault = w.offline(vec![]).unlock(&password()).unwrap();
    let user = |v: &Value| {
        v.as_str()
            .unwrap()
            .parse::<EncString>()
            .unwrap()
            .decrypt_to_string(&w.user)
            .unwrap()
            .to_string()
    };
    let mut card = Draft::new(Kind::Card);
    card.name = Zeroizing::new("Travel card".into());
    let at = |k: &str| CARD.iter().position(|p| p.key == k).unwrap();
    card.parts[at("number")] = Zeroizing::new("5555 5555 5555 4444".into());
    card.parts[at("expMonth")] = Zeroizing::new("12".into());
    card.parts[at("expYear")] = Zeroizing::new("2030".into());
    let mut pin = CustomField::new(FieldKind::Hidden);
    pin.name = Zeroizing::new("PIN".into());
    pin.value = Zeroizing::new("0000".into());
    card.fields.push(pin);
    let req = vault.create_request(&card).unwrap();
    assert_eq!(req["type"], 3);
    assert_eq!(user(&req["card"]["number"]), "5555 5555 5555 4444");
    assert_eq!(
        user(&req["card"]["brand"]),
        "Mastercard",
        "guessed from the number"
    );
    assert_eq!(req["card"]["code"], Value::Null);
    assert_eq!(req["fields"][0]["type"], 1);
    assert_eq!(user(&req["fields"][0]["value"]), "0000");
    // All six card fields, no more.
    assert_eq!(req["card"].as_object().unwrap().len(), 6);

    let mut me = Draft::new(Kind::Identity);
    me.name = Zeroizing::new("Me".into());
    let at = |k: &str| IDENTITY.iter().position(|p| p.key == k).unwrap();
    me.parts[at("firstName")] = Zeroizing::new("Ada".into());
    me.parts[at("passportNumber")] = Zeroizing::new("P1".into());
    let req = vault.create_request(&me).unwrap();
    assert_eq!(req["type"], 4);
    assert_eq!(req["identity"].as_object().unwrap().len(), 18);
    assert_eq!(user(&req["identity"]["firstName"]), "Ada");
    assert_eq!(user(&req["identity"]["passportNumber"]), "P1");
    assert!(req.get("fields").is_none());

    // An SSH key: without a key, refused; with one, its public key and
    // fingerprint made from it, whatever the draft said.
    let mut key = Draft::new(Kind::SshKey);
    key.name = Zeroizing::new("k".into());
    assert!(vault.create_request(&key).is_err());
    let made = lisette_core::ssh_key::generate(lisette_core::ssh_key::NewKey::Ed25519).unwrap();
    key.parts = vec![
        made.private_key.clone(),
        Zeroizing::new("ssh-ed25519 forged".into()),
        Zeroizing::new("SHA256:forged".into()),
    ];
    let req = vault.create_request(&key).unwrap();
    assert_eq!(req["type"], 5);
    assert_eq!(user(&req["sshKey"]["publicKey"]), made.public_key);
    assert_eq!(user(&req["sshKey"]["keyFingerprint"]), made.fingerprint);
    assert_eq!(user(&req["sshKey"]["privateKey"]), *made.private_key);
    key.parts[0] = Zeroizing::new("not a key".into());
    assert!(vault.create_request(&key).is_err());
}

#[test]
fn an_ssh_key_replaced_carries_its_own_public_key() {
    let w = World::new();
    let item = w.kind_item(5);
    let vault = w.offline(vec![item.clone()]).unlock(&password()).unwrap();
    let (original, mut draft) = vault.begin_edit("full").unwrap();
    assert_eq!(draft.part("publicKey"), "ssh-ed25519 AAAA");
    // Unchanged (even though "-----BEGIN-----" is no key): carried.
    let req = vault.edit_request(&original, &draft).unwrap();
    assert_eq!(req["sshKey"], item["sshKey"]);
    // Replaced: all three from the new key.
    let made = lisette_core::ssh_key::generate(lisette_core::ssh_key::NewKey::Ed25519).unwrap();
    draft.parts[0] = made.private_key.clone();
    let req = vault.edit_request(&original, &draft).unwrap();
    assert_eq!(w.dec(&req["sshKey"]["publicKey"]), made.public_key);
    assert_eq!(w.dec(&req["sshKey"]["keyFingerprint"]), made.fingerprint);
}
