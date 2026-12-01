//! The whole `lisette diag` flow, end to end against the fake server, with
//! bitwarden/sdk-internal's test@bitwarden.com sample account: prelogin, a
//! new-device challenge, login, sync, unlock and the item check.

mod common;

use std::collections::HashMap;

use common::fake_server;
use lisette_client::{
    Api, LISETTE_MACOS, TwoFactorProvider,
    session::{self, Prompts},
    vault::AccountFormat,
};
use lisette_core::{Kdf, KeyFormat, MasterKey};
use serde_json::json;
use zeroize::Zeroizing;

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

fn leak(v: serde_json::Value) -> &'static str {
    Box::leak(v.to_string().into_boxed_str())
}

/// Answers each prompt from a script and records the notes.
#[derive(Default)]
struct Scripted {
    codes: Vec<&'static str>,
    asked: Vec<String>,
}

impl Prompts for Scripted {
    fn choose_two_factor(&mut self, p: &[TwoFactorProvider]) -> Result<TwoFactorProvider, String> {
        Ok(p[0])
    }
    fn code(&mut self, label: &str) -> Result<Zeroizing<String>, String> {
        self.asked.push(label.to_owned());
        Ok(Zeroizing::new(self.codes.remove(0).to_owned()))
    }
    fn note(&mut self, _: &str) {}
}

const EMAIL: &str = "Test@Bitwarden.com";
const PASSWORD: &str = "asdfasdfasdf";

#[test]
fn diag_end_to_end_with_new_device_check() {
    let f = fixtures();
    let prelogin = leak(json!({
        "kdfSettings": { "kdfType": 0, "iterations": 600000 }, "salt": "test@bitwarden.com"
    }));
    let new_device =
        r#"{"error":"device_error","ErrorModel":{"Message":"new device verification required"}}"#;
    let token = leak(json!({
        "access_token": "tok-xyz", "token_type": "Bearer", "expires_in": 3600,
        "Key": f["v1.protected_user_key"], "PrivateKey": f["v1.private_key"], "AccountKeys": null,
        "UserDecryptionOptions": { "MasterPasswordUnlock": {
            "Kdf": { "KdfType": 0, "Iterations": 600000 },
            "MasterKeyEncryptedUserKey": f["v1.protected_user_key"],
            "Salt": "test@bitwarden.com",
        }},
    }));
    let sync = leak(json!({
        "profile": {
            "key": f["v1.protected_user_key"],
            "privateKey": f["v1.private_key"],
            "organizations": [{ "id": f["org_item.org_id"], "key": f["v1.org_key"] }],
        },
        "ciphers": [
            { "type": 1, "organizationId": f["org_item.org_id"], "name": f["org_item.name"], "deletedDate": null },
            { "type": 1, "organizationId": null, "name": f["user_item.name"], "deletedDate": "2024-06-01T00:00:00Z" },
        ],
    }));
    let (ep, seen) = fake_server(vec![
        (200, prelogin, None),
        (400, new_device, None),
        (200, token, None),
        (200, sync, None),
    ]);

    let api = Api::new(
        ep,
        LISETTE_MACOS,
        "6f1c2b9e-0000-4000-8000-000000000002".into(),
    );
    let mut prompts = Scripted {
        codes: vec!["123456"],
        ..Default::default()
    };
    let d = session::diagnose(
        &api,
        EMAIL,
        &Zeroizing::new(PASSWORD.into()),
        None,
        &mut prompts,
    )
    .unwrap();

    assert_eq!(prompts.asked, ["Device verification code: "]);
    assert_eq!(d.login_path, Some("new-device"));
    assert_eq!(d.login_account_format, Some(AccountFormat::V1));
    assert_eq!(
        d.wrapped_key_source,
        Some("login userDecryptionOptions.masterPasswordUnlock")
    );
    assert_eq!(
        (d.wrapped_key_type, d.private_key_type),
        (Some('2'), Some('2'))
    );
    assert_eq!(d.kdf_source, Some("prelogin"));
    assert_eq!(d.kdf_matches_login, Some(true));
    assert_eq!(
        d.login_kdf,
        Some(Kdf::Pbkdf2 {
            iterations: 600_000
        })
    );
    let r = &d.report;
    assert_eq!(r.user_key_format, Some(KeyFormat::AesCbcHmac));
    assert!(r.private_key_ok);
    assert_eq!((r.orgs_total, r.orgs_unwrapped), (1, 1));
    assert_eq!((r.names_ok, r.items_deleted), (2, 1));
    assert!(r.name_failures.is_empty());

    // What the server received: the SDK's hash for this password, the code.
    let expected_hash = MasterKey::derive(
        PASSWORD.as_bytes(),
        EMAIL,
        &Kdf::Pbkdf2 {
            iterations: 600_000,
        },
    )
    .unwrap()
    .server_hash(PASSWORD.as_bytes());
    let seen = seen.lock().unwrap();
    let paths: Vec<&str> = seen.iter().map(|s| s.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/identity/accounts/prelogin/password",
            "/identity/connect/token",
            "/identity/connect/token",
            "/api/sync?excludeDomains=true",
        ]
    );
    assert_eq!(seen[1].form()["password"], expected_hash);
    assert_eq!(seen[2].form()["newDeviceOtp"], "123456");
    assert_eq!(seen[3].headers["authorization"], "Bearer tok-xyz");
}

#[test]
fn wrong_salt_is_explained_not_reported_as_a_bad_password() {
    let f = fixtures();
    // The server accepts the login but its prelogin salt is not the one the
    // key was wrapped with.
    let prelogin = leak(
        json!({ "kdfSettings": { "kdfType": 0, "iterations": 600000 }, "salt": "someone-else" }),
    );
    let token = leak(json!({ "access_token": "t", "Key": f["v1.protected_user_key"] }));
    let sync = leak(json!({ "profile": { "key": f["v1.protected_user_key"] }, "ciphers": [] }));
    let (ep, _) = fake_server(vec![
        (200, prelogin, None),
        (200, token, None),
        (200, sync, None),
    ]);
    let api = Api::new(
        ep,
        LISETTE_MACOS,
        "6f1c2b9e-0000-4000-8000-000000000003".into(),
    );
    let (msg, d) = *session::diagnose(
        &api,
        EMAIL,
        &Zeroizing::new(PASSWORD.into()),
        None,
        &mut Scripted::default(),
    )
    .unwrap_err();
    assert!(msg.contains("KDF settings or salt"), "{msg}");
    assert_eq!(d.login_path, Some("direct"));
    assert_eq!(d.kdf_matches_login, None);
}

#[test]
fn empty_password_is_refused_before_any_request() {
    let (ep, seen) = fake_server(vec![]);
    let api = Api::new(
        ep,
        LISETTE_MACOS,
        "6f1c2b9e-0000-4000-8000-000000000004".into(),
    );
    assert!(
        session::diagnose(
            &api,
            EMAIL,
            &Zeroizing::new(String::new()),
            None,
            &mut Scripted::default()
        )
        .is_err()
    );
    assert!(
        session::diagnose(
            &api,
            " ",
            &Zeroizing::new("pw".into()),
            None,
            &mut Scripted::default()
        )
        .is_err()
    );
    assert!(seen.lock().unwrap().is_empty());
}

/// The token answer for the sample account, with the unlock block naming
/// `kdf` and a null salt, as bitwarden.com sends it.
fn token_with_unlock_kdf(f: &HashMap<String, String>, kdf: serde_json::Value) -> &'static str {
    leak(json!({
        "access_token": "tok", "refresh_token": "refresh-1", "Key": f["v1.protected_user_key"],
        "UserDecryptionOptions": { "MasterPasswordUnlock": {
            "Kdf": kdf, "MasterKeyEncryptedUserKey": f["v1.protected_user_key"], "Salt": null,
        }},
    }))
}

fn sample_sync(f: &HashMap<String, String>) -> &'static str {
    leak(json!({
        "profile": { "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] },
        "ciphers": [{ "type": 1, "name": f["user_item.name"] }],
    }))
}

#[test]
fn given_kdf_skips_prelogin_and_is_checked_against_the_login_answer() {
    let f = fixtures();
    let token = token_with_unlock_kdf(
        &f,
        json!({ "KdfType": 0, "Iterations": 600000, "Memory": null, "Parallelism": null }),
    );
    let (ep, seen) = fake_server(vec![(200, token, None), (200, sample_sync(&f), None)]);
    let api = Api::new(
        ep,
        LISETTE_MACOS,
        "6f1c2b9e-0000-4000-8000-000000000005".into(),
    );
    let given = Some(Kdf::Pbkdf2 {
        iterations: 600_000,
    });
    let d = session::diagnose(
        &api,
        EMAIL,
        &Zeroizing::new(PASSWORD.into()),
        given,
        &mut Scripted::default(),
    )
    .unwrap();
    assert_eq!(d.kdf_source, Some("given"));
    // A null salt means the email, so this matches.
    assert_eq!(d.kdf_matches_login, Some(true));
    assert_eq!(d.report.names_ok, 1);
    let paths: Vec<String> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|s| s.path.clone())
        .collect();
    assert_eq!(
        paths,
        ["/identity/connect/token", "/api/sync?excludeDomains=true"]
    );
}

#[test]
fn a_different_kdf_in_the_login_answer_is_reported() {
    let f = fixtures();
    let token = token_with_unlock_kdf(
        &f,
        json!({ "KdfType": 1, "Iterations": 3, "Memory": 64, "Parallelism": 4 }),
    );
    let (ep, _) = fake_server(vec![(200, token, None), (200, sample_sync(&f), None)]);
    let api = Api::new(
        ep,
        LISETTE_MACOS,
        "6f1c2b9e-0000-4000-8000-000000000006".into(),
    );
    let given = Some(Kdf::Pbkdf2 {
        iterations: 600_000,
    });
    let d = session::diagnose(
        &api,
        EMAIL,
        &Zeroizing::new(PASSWORD.into()),
        given,
        &mut Scripted::default(),
    )
    .unwrap();
    assert_eq!(d.kdf_matches_login, Some(false));
    assert_eq!(
        d.login_kdf,
        Some(Kdf::Argon2id {
            iterations: 3,
            memory_mib: 64,
            parallelism: 4
        })
    );
}

#[test]
fn rejected_login_after_prelogin_suggests_decoy_settings() {
    let prelogin = r#"{"kdf":0,"kdfIterations":600000,"kdfMemory":null,"kdfParallelism":null}"#;
    let rejected =
        r#"{"error":"invalid_grant","error_description":"invalid_username_or_password"}"#;
    let (ep, _) = fake_server(vec![(200, prelogin, None), (400, rejected, None)]);
    let api = Api::new(
        ep,
        LISETTE_MACOS,
        "6f1c2b9e-0000-4000-8000-000000000007".into(),
    );
    let (msg, d) = *session::diagnose(
        &api,
        EMAIL,
        &Zeroizing::new(PASSWORD.into()),
        None,
        &mut Scripted::default(),
    )
    .unwrap_err();
    assert!(
        msg.contains("decoy KDF") && msg.contains("pbkdf2:600000") && msg.contains("--kdf"),
        "{msg}"
    );
    assert_eq!(d.kdf_source, Some("prelogin"));

    // With given settings there is no such hint: the settings are not in doubt.
    let (ep, _) = fake_server(vec![(400, rejected, None)]);
    let api = Api::new(
        ep,
        LISETTE_MACOS,
        "6f1c2b9e-0000-4000-8000-000000000008".into(),
    );
    let given = Some(Kdf::Pbkdf2 {
        iterations: 600_000,
    });
    let (msg, _) = *session::diagnose(
        &api,
        EMAIL,
        &Zeroizing::new(PASSWORD.into()),
        given,
        &mut Scripted::default(),
    )
    .unwrap_err();
    assert_eq!(msg, "login: invalid email or master password");
}

#[test]
fn offline_unlock_after_login_needs_no_server() {
    let f = fixtures();
    let token = token_with_unlock_kdf(&f, json!({ "KdfType": 0, "Iterations": 600000 }));
    let (ep, seen) = fake_server(vec![(200, token, None), (200, sample_sync(&f), None)]);
    let api = Api::new(
        ep,
        LISETTE_MACOS,
        "6f1c2b9e-0000-4000-8000-000000000009".into(),
    );
    let given = Some(Kdf::Pbkdf2 {
        iterations: 600_000,
    });
    let session::Opened { vault, offline, .. } = session::open(
        &api,
        EMAIL,
        &Zeroizing::new(PASSWORD.into()),
        given,
        &mut Scripted::default(),
    )
    .unwrap();
    assert_eq!(vault.entries()[0].name, "234234");
    drop(vault); // Locking drops the keys.

    // A wrong password is caught locally; the right one unlocks.
    assert_eq!(
        offline.unlock(&Zeroizing::new("wrong".into())).err(),
        Some(lisette_client::session::UnlockError::WrongPassword)
    );
    let again = offline.unlock(&Zeroizing::new(PASSWORD.into())).unwrap();
    assert_eq!(again.entries()[0].name, "234234");
    // The re-prompt check: the same answer, without opening the vault.
    let check = offline.password_check();
    assert_eq!(
        check.verify(&Zeroizing::new("wrong".into())),
        Err(lisette_client::session::UnlockError::WrongPassword)
    );
    assert_eq!(check.verify(&Zeroizing::new(PASSWORD.into())), Ok(()));
    // Only the one login and sync reached the server.
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[test]
fn sealed_cache_round_trip() {
    let f = fixtures();
    let token = token_with_unlock_kdf(&f, json!({ "KdfType": 0, "Iterations": 600000 }));
    let (ep, _) = fake_server(vec![(200, token, None), (200, sample_sync(&f), None)]);
    let api = Api::new(
        ep,
        LISETTE_MACOS,
        "6f1c2b9e-0000-4000-8000-00000000000a".into(),
    );
    let given = Some(Kdf::Pbkdf2 {
        iterations: 600_000,
    });
    let session::Opened { offline, .. } = session::open(
        &api,
        EMAIL,
        &Zeroizing::new(PASSWORD.into()),
        given,
        &mut Scripted::default(),
    )
    .unwrap();

    let text = offline.to_cache("us", EMAIL);
    // The plain parts are only what unlocking needs; the vault itself is sealed.
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["format"], 1);
    assert_eq!(v["email"], "test@bitwarden.com");
    assert_eq!(v["kdf"], "pbkdf2:600000");
    assert!(v["vault"].as_str().unwrap().starts_with("2."));
    assert!(!text.contains("ciphers") && !text.contains(&f["user_item.name"]));

    let (back, server, email) = session::Offline::from_cache(&text).unwrap();
    assert_eq!(
        (server.as_str(), email.as_str()),
        ("us", "test@bitwarden.com")
    );
    assert_eq!(back.synced_at(), offline.synced_at());
    assert_eq!(
        back.unlock(&Zeroizing::new("nope".into())).err(),
        Some(lisette_client::session::UnlockError::WrongPassword)
    );
    let vault = back.unlock(&Zeroizing::new(PASSWORD.into())).unwrap();
    assert_eq!(vault.entries()[0].name, "234234");

    // Damaged or unknown caches are refused, not guessed at.
    for bad in [
        "",
        "{",
        r#"{"format":2}"#,
        &text.replace("\"format\":1", "\"format\":9"),
    ] {
        assert!(session::Offline::from_cache(bad).is_err(), "{bad:.40}");
    }
    let tampered = text.replace("\"vault\":\"2.", "\"vault\":\"2.AAAA");
    if let Ok((t, _, _)) = session::Offline::from_cache(&tampered) {
        assert!(t.unlock(&Zeroizing::new(PASSWORD.into())).is_err());
    }
}

fn open_sample(f: &HashMap<String, String>) -> session::Opened {
    let token = token_with_unlock_kdf(f, json!({ "KdfType": 0, "Iterations": 600000 }));
    let (ep, _) = fake_server(vec![(200, token, None), (200, sample_sync(f), None)]);
    let api = Api::new(
        ep,
        LISETTE_MACOS,
        "6f1c2b9e-0000-4000-8000-00000000000b".into(),
    );
    session::open(
        &api,
        EMAIL,
        &Zeroizing::new(PASSWORD.into()),
        Some(Kdf::Pbkdf2 {
            iterations: 600_000,
        }),
        &mut Scripted::default(),
    )
    .unwrap()
}

#[test]
fn sign_in_hands_over_the_refresh_token_but_never_in_the_diagnosis() {
    let f = fixtures();
    let opened = open_sample(&f);
    assert_eq!(
        opened.refresh_token.as_deref().map(String::as_str),
        Some("refresh-1")
    );
    assert!(!format!("{:?}", opened.diagnosis).contains("refresh-1"));
}

#[test]
fn resync_takes_a_newer_sync_of_the_same_account() {
    let f = fixtures();
    let session::Opened { vault, offline, .. } = open_sample(&f);
    let newer: serde_json::Value = json!({
        "profile": { "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] },
        "ciphers": [
            { "id": "a", "type": 1, "name": f["user_item.name"] },
            { "id": "b", "type": 2, "name": f["user_item.name"] },
        ],
    });
    let (v2, sealed) = offline.resync(&vault, &newer).unwrap();
    assert_eq!(v2.entries().len(), 2);
    assert!(sealed.synced_at() >= offline.synced_at());
    // The re-sealed vault still unlocks with the same password, offline.
    let again = sealed.unlock(&Zeroizing::new(PASSWORD.into())).unwrap();
    assert_eq!(again.entries().len(), 2);
    assert_eq!(sealed.kdf(), offline.kdf());
}

#[test]
fn resync_refuses_changed_keys_and_undecryptable_syncs() {
    let f = fixtures();
    let session::Opened { vault, offline, .. } = open_sample(&f);
    // Another wrapped user key: a new master password or KDF elsewhere.
    let rewrapped = json!({
        "profile": { "key": f["legacy.protected_user_key"], "privateKey": f["v1.private_key"] },
        "ciphers": [],
    });
    assert_eq!(
        offline.resync(&vault, &rewrapped).err(),
        Some(session::ResyncError::KeysChanged)
    );
    let missing = json!({ "profile": {}, "ciphers": [] });
    assert_eq!(
        offline.resync(&vault, &missing).err(),
        Some(session::ResyncError::KeysChanged)
    );
    // Same wrapped key, but a private key from another account.
    let foreign_private = json!({
        "profile": { "key": f["v1.protected_user_key"], "privateKey": f["legacy.private_key"] },
        "ciphers": [],
    });
    assert!(matches!(
        offline.resync(&vault, &foreign_private),
        Err(session::ResyncError::Undecryptable(_))
    ));
    // An own item that does not open.
    let bad_item = json!({
        "profile": { "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] },
        "ciphers": [{ "id": "x", "type": 1, "name": f["org_item.name"] }],
    });
    assert!(matches!(
        offline.resync(&vault, &bad_item),
        Err(session::ResyncError::Undecryptable(_))
    ));
}

#[test]
fn unlock_with_the_user_key_alone() {
    let f = fixtures();
    let session::Opened { vault, offline, .. } = open_sample(&f);
    let key = vault.user_key_bytes();
    drop(vault);
    let again = offline.unlock_with_user_key(&key).unwrap();
    assert_eq!(again.entries()[0].name, "234234");
    // Another key of the right length does not open it.
    let mut wrong = key.to_vec();
    wrong[0] ^= 1;
    assert!(offline.unlock_with_user_key(&wrong).is_err());
    assert!(offline.unlock_with_user_key(b"short").is_err());
}

/// A fake server's answer: status, body, and a header.
type Answer = (u16, &'static str, Option<(&'static str, &'static str)>);

/// Signs in to a fake server answering `answers`, and returns the error.
fn sign_in_error(answers: Vec<Answer>) -> String {
    let (ep, _) = fake_server(answers);
    let api = Api::new(
        ep,
        LISETTE_MACOS,
        "6f1c2b9e-0000-4000-8000-0000000000c2".into(),
    );
    match session::open(
        &api,
        EMAIL,
        &Zeroizing::new(PASSWORD.into()),
        Some(Kdf::Pbkdf2 {
            iterations: 600_000,
        }),
        &mut Scripted::default(),
    ) {
        Ok(_) => panic!("signed in"),
        Err(e) => e.0,
    }
}

#[test]
fn unsupported_two_step_and_v2_accounts_say_so() {
    let f = fixtures();
    // Only Duo and a passkey: named, with what would work instead.
    let duo = r#"{"error":"invalid_grant","error_description":"Two factor required.",
        "TwoFactorProviders":["2","7"],"TwoFactorProviders2":{"2":{},"7":{}}}"#;
    let e = sign_in_error(vec![(400, duo, None)]);
    assert!(
        e.contains("Duo") && e.contains("WebAuthn") && e.contains("authenticator app"),
        "{e}"
    );

    // v2 in the login answer, or only in the sync profile.
    let v2_token = leak(json!({
        "access_token": "tok", "Key": f["v1.protected_user_key"],
        "AccountKeys": { "SignatureKeyPair": { "WrappedSigningKey": "x" } },
    }));
    let e = sign_in_error(vec![(200, v2_token, None)]);
    assert!(e.contains("newer encryption (v2)"), "{e}");
    let v1_token = token_with_unlock_kdf(&f, json!({ "KdfType": 0, "Iterations": 600000 }));
    let v2_sync = leak(json!({
        "profile": { "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"],
                     "accountKeys": { "securityState": { "securityState": "x" } } },
        "ciphers": [],
    }));
    let e = sign_in_error(vec![(200, v1_token, None), (200, v2_sync, None)]);
    assert!(e.contains("newer encryption (v2)"), "{e}");

    // Migrated while signed in: the resync says so, and the vault stays.
    let session::Opened { vault, offline, .. } = open_sample(&f);
    let migrated: serde_json::Value = serde_json::from_str(v2_sync).unwrap();
    assert_eq!(
        offline.resync(&vault, &migrated).err(),
        Some(session::ResyncError::NewFormat)
    );
}
