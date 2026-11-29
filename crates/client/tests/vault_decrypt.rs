//! Decrypting a synced vault, with encrypted items from bitwarden/sdk-internal
//! for its test@bitwarden.com sample account (known plaintexts), plus an
//! item with its own key built here.

use std::collections::HashMap;

use lisette_client::vault::{self, AccountFormat, Report};
use lisette_core::{EncString, Kdf, KeyFormat, MasterKey, SymmetricKey};
use serde_json::{Value, json};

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

fn master_key() -> MasterKey {
    MasterKey::derive(
        b"asdfasdfasdf",
        "test@bitwarden.com",
        &Kdf::Pbkdf2 {
            iterations: 600_000,
        },
    )
    .unwrap()
}

fn profile(f: &HashMap<String, String>) -> Value {
    json!({
        "key": f["v1.protected_user_key"],
        "privateKey": f["v1.private_key"],
        "accountKeys": null,
        "organizations": [{ "id": f["org_item.org_id"], "key": f["v1.org_key"] }],
    })
}

#[test]
fn sdk_sample_vault_decrypts_with_the_right_keys() {
    let f = fixtures();
    let profile = profile(&f);
    let mut report = Report::default();
    let keys = vault::unlock(
        &master_key(),
        &f["v1.protected_user_key"],
        &profile,
        &mut report,
    )
    .unwrap();

    // An organization item needs the organization key; a personal one the user key.
    let org_item =
        json!({ "type": 1, "organizationId": f["org_item.org_id"], "name": f["org_item.name"] });
    let user_item = json!({ "type": 1, "organizationId": null, "name": f["user_item.name"] });
    assert_eq!(
        vault::decrypt_item_name(&org_item, &keys).unwrap(),
        f["org_item.expected_name"]
    );
    assert_eq!(
        vault::decrypt_item_name(&user_item, &keys).unwrap(),
        f["user_item.expected_name"]
    );

    // Swapping the keys fails at the MAC, so key selection really matters.
    let swapped = json!({ "type": 1, "name": f["org_item.name"] });
    assert_eq!(
        vault::decrypt_item_name(&swapped, &keys).unwrap_err(),
        lisette_core::Error::InvalidMac
    );

    // The SDK's attachment fixtures: names under the user key, and a
    // wrapped key that unwraps to a v1 key.
    let user = &keys.user;
    for k in ["attachment_legacy.file_name", "attachment_v2.file_name"] {
        assert_eq!(
            &*f[k]
                .parse::<EncString>()
                .unwrap()
                .decrypt_to_string(user)
                .unwrap(),
            "h.txt",
            "{k}"
        );
    }
    let wrapped: EncString = f["attachment_v2.key"].parse().unwrap();
    assert_eq!(
        wrapped.decrypt_key(user).unwrap().format(),
        KeyFormat::AesCbcHmac
    );

    // The report.
    let sync = json!({ "profile": profile, "ciphers": [org_item, user_item, swapped] });
    vault::check_items(&sync, &keys, &mut report);
    assert_eq!(report.account_format, Some(AccountFormat::V1));
    assert_eq!(report.user_key_format, Some(KeyFormat::AesCbcHmac));
    assert!(report.private_key_ok);
    assert_eq!((report.orgs_total, report.orgs_unwrapped), (1, 1));
    assert_eq!(report.items_by_type.get("login"), Some(&3));
    assert_eq!(report.names_ok, 2);
    assert_eq!(
        report.name_failures.get("MAC verification failed"),
        Some(&1)
    );
    assert_eq!(report.enc_string_types.get("2"), Some(&3));
}

#[test]
fn item_with_its_own_key() {
    let f = fixtures();
    let profile = profile(&f);
    let keys = vault::unlock(
        &master_key(),
        &f["v1.protected_user_key"],
        &profile,
        &mut Report::default(),
    )
    .unwrap();

    let item_key = SymmetricKey::generate().unwrap();
    let wrapped = EncString::encrypt(&item_key.to_bytes(), &keys.user)
        .unwrap()
        .to_string();
    let name = EncString::encrypt(b"Own key", &item_key)
        .unwrap()
        .to_string();
    let item = json!({ "type": 2, "key": wrapped, "name": name });
    assert_eq!(vault::decrypt_item_name(&item, &keys).unwrap(), "Own key");

    // Without its key the name does not decrypt.
    let bare = json!({ "type": 2, "name": name });
    assert!(vault::decrypt_item_name(&bare, &keys).is_err());

    let mut report = Report::default();
    vault::check_items(&json!({ "ciphers": [item, bare] }), &keys, &mut report);
    assert_eq!(report.items_with_item_key, 1);
    assert_eq!(report.items_by_type.get("secure note"), Some(&2));
}

#[test]
fn v2_account_and_items_are_reported_not_misread() {
    assert_eq!(vault::account_format(None), AccountFormat::V1);
    assert_eq!(
        vault::account_format(Some(
            &json!({ "signatureKeyPair": null, "securityState": null })
        )),
        AccountFormat::V1
    );
    assert_eq!(
        vault::account_format(Some(
            &json!({ "signatureKeyPair": { "verifyingKey": "x" } })
        )),
        AccountFormat::V2
    );
    assert_eq!(
        vault::account_format(Some(&json!({ "securityState": { "securityState": "x" } }))),
        AccountFormat::V2
    );

    let f = fixtures();
    let keys = vault::unlock(
        &master_key(),
        &f["v1.protected_user_key"],
        &profile(&f),
        &mut Report::default(),
    )
    .unwrap();
    let v2_item = json!({ "type": 1, "name": f["v2.private_key"], "revisionDate": "2024-05-31T09:35:55.12Z" });
    let mut report = Report::default();
    vault::check_items(&json!({ "ciphers": [v2_item] }), &keys, &mut report);
    assert_eq!(
        report
            .name_failures
            .get("unsupported format: v2 (COSE) encryption"),
        Some(&1)
    );
    // The date is not counted as an encrypted string.
    assert_eq!(report.enc_string_types, [("7".to_owned(), 1)].into());
}
