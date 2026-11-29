//! The app's vault model: the list, search, and decrypting on demand.

use std::collections::HashMap;

use lisette_client::{
    items::{Kind, Vault},
    vault::{self, Report},
};
use lisette_core::{EncString, Kdf, MasterKey};
use serde_json::json;

fn fixtures() -> HashMap<String, String> {
    [
        include_str!("../../core/tests/fixtures/sdk_accounts.txt"),
        include_str!("fixtures/sdk_items.txt"),
    ]
    .iter()
    .flat_map(|f| f.lines())
    .filter(|l| !l.starts_with('#') && !l.is_empty())
    .map(|l| {
        let (k, v) = l.split_once('=').unwrap();
        (k.to_owned(), v.to_owned())
    })
    .collect()
}

#[test]
fn list_search_and_on_demand_fields() {
    let f = fixtures();
    let profile = json!({
        "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"],
        "organizations": [{ "id": f["org_item.org_id"], "key": f["v1.org_key"] }],
    });
    let master = MasterKey::derive(
        b"asdfasdfasdf",
        "test@bitwarden.com",
        &Kdf::Pbkdf2 {
            iterations: 600_000,
        },
    )
    .unwrap();
    let keys = vault::unlock(
        &master,
        &f["v1.protected_user_key"],
        &profile,
        &mut Report::default(),
    )
    .unwrap();
    let enc = |s: &str| {
        EncString::encrypt(s.as_bytes(), &keys.user)
            .unwrap()
            .to_string()
    };

    let sync = json!({ "ciphers": [
        { "id": "org", "type": 1, "organizationId": f["org_item.org_id"], "name": f["org_item.name"] },
        { "id": "user", "type": 1, "name": f["user_item.name"] },
        { "id": "mail", "type": 1, "favorite": true, "name": enc("Mail"), "notes": enc("recovery codes"),
          "login": { "username": enc("ada"), "password": enc("hunter2"),
                     "totp": enc("WQIQ25BRKZYCJVYP"), "uris": [{ "uri": enc("https://mail.example.com/inbox") }] } },
        { "id": "gone", "type": 2, "name": enc("Old note"), "deletedDate": "2024-01-01T00:00:00Z" },
    ]});
    let v = Vault::open(&sync, keys);

    // Trash left out; favorites first, then by name.
    let names: Vec<&str> = v.entries().iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["Mail", "234234", "Test item"]);
    let mail = &v.entries()[0];
    assert_eq!(
        (mail.kind, mail.username.as_deref(), mail.host.as_deref()),
        (Kind::Login, Some("ada"), Some("mail.example.com"))
    );
    assert!(mail.has_password && mail.has_totp && mail.has_notes && mail.favorite);

    // Search matches name, username and host, every word, any case.
    let hits = |q: &str| v.search(q).iter().map(|e| e.id.clone()).collect::<Vec<_>>();
    assert_eq!(hits("TEST"), ["org"]);
    assert_eq!(hits("ada"), ["mail"]);
    assert_eq!(hits("example inbox"), Vec::<String>::new());
    assert_eq!(hits("mail example"), ["mail"]);
    assert_eq!(hits("").len(), 3);

    // Secrets only on demand.
    assert_eq!(
        v.password("mail").unwrap().as_deref().map(String::as_str),
        Some("hunter2")
    );
    assert_eq!(
        v.notes("mail").unwrap().as_deref().map(String::as_str),
        Some("recovery codes")
    );
    assert_eq!(
        v.totp("mail").unwrap().unwrap().code_at(1_672_531_200).code,
        "194506"
    );
    assert!(v.password("user").unwrap().is_none());
    assert!(v.password("missing").is_err());
}
