//! The login flows against a local fake server: prelogin, success, the
//! two-step and new-device challenges, wrong passwords, 401 and redirects.

mod common;

use common::fake_server;
use lisette_client::{
    Api, ApiError, Endpoints, LISETTE_MACOS, TwoFactorAnswer, TwoFactorProvider,
    api::TwoFactorChallenge,
};
use lisette_core::Kdf;
use zeroize::Zeroizing;

const DEVICE: &str = "6f1c2b9e-0000-4000-8000-000000000001";
const HASH: &str = "c2VjcmV0LWhhc2gtdmFsdWU=";

fn api(endpoints: Endpoints) -> Api {
    Api::new(endpoints, LISETTE_MACOS, DEVICE.into())
}

const TOKEN_OK: &str = r#"{"access_token":"tok-123","token_type":"Bearer","expires_in":3600,
  "Key":"2.AAAA|BBBB|CCCC","PrivateKey":"2.x|y|z","AccountKeys":null,
  "UserDecryptionOptions":{"HasMasterPassword":true,"MasterPasswordUnlock":{"Salt":"user@example.com","MasterKeyEncryptedUserKey":"2.NEW|KEY|HERE"}}}"#;

#[test]
fn prelogin_reads_kdf_settings_and_server_salt() {
    let (ep, seen) = fake_server(vec![(
        200,
        r#"{"kdfSettings":{"kdfType":1,"iterations":3,"memory":64,"parallelism":4},"salt":"server-salt"}"#,
        None,
    )]);
    let p = api(ep).prelogin(" User@Example.com ").unwrap();
    assert_eq!(
        p.kdf,
        Kdf::Argon2id {
            iterations: 3,
            memory_mib: 64,
            parallelism: 4
        }
    );
    assert_eq!(p.salt, "server-salt");
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].path, "/identity/accounts/prelogin/password");
    let body: serde_json::Value = serde_json::from_str(&seen[0].body).unwrap();
    assert_eq!(body, serde_json::json!({ "email": "user@example.com" }));
    assert_eq!(seen[0].headers["bitwarden-client-name"], "desktop");
    assert_eq!(seen[0].headers["device-type"], "7");
}

#[test]
fn prelogin_falls_back_to_old_endpoint_and_email_salt() {
    let (ep, seen) = fake_server(vec![
        (404, "", None),
        (200, r#"{"Kdf":0,"KdfIterations":600000}"#, None),
    ]);
    let p = api(ep).prelogin("User@Example.com").unwrap();
    assert_eq!(
        p.kdf,
        Kdf::Pbkdf2 {
            iterations: 600_000
        }
    );
    assert_eq!(p.salt, "user@example.com");
    assert_eq!(seen.lock().unwrap()[1].path, "/identity/accounts/prelogin");
}

#[test]
fn password_login_sends_the_sdk_form_and_reads_keys() {
    let (ep, seen) = fake_server(vec![(200, TOKEN_OK, None)]);
    let t = api(ep)
        .login_password("User@Example.com", HASH, None, None)
        .unwrap();
    assert_eq!(&*t.access_token, "tok-123");
    // The newer unlock block wins over the plain Key field.
    assert_eq!(
        t.master_key_wrapped_user_key.as_deref(),
        Some("2.NEW|KEY|HERE")
    );
    assert!(t.account_keys.is_none());

    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].path, "/identity/connect/token");
    let f = seen[0].form();
    assert_eq!(f["grant_type"], "password");
    assert_eq!(f["username"], "user@example.com");
    assert_eq!(f["password"], HASH);
    assert_eq!(f["scope"], "api offline_access");
    assert_eq!(f["client_id"], "desktop");
    assert_eq!(f["deviceType"], "7");
    assert_eq!(f["deviceIdentifier"], DEVICE);
    assert_eq!(f["deviceName"], "Lisette");
    assert!(!f.contains_key("twoFactorToken"));
    assert_eq!(seen[0].headers["auth-email"], "dXNlckBleGFtcGxlLmNvbQ");
}

#[test]
fn two_factor_challenge_then_retry_with_code() {
    let (ep, seen) = fake_server(vec![
        (
            400,
            r#"{"error":"invalid_grant","error_description":"Two factor required.",
               "TwoFactorProviders":["1","0"],"TwoFactorProviders2":{"0":null,"1":{"Email":"u***@example.com"}}}"#,
            None,
        ),
        (200, TOKEN_OK, None),
    ]);
    let api = api(ep);
    let err = api
        .login_password("u@example.com", HASH, None, None)
        .unwrap_err();
    assert_eq!(
        err,
        ApiError::TwoFactorRequired(TwoFactorChallenge {
            providers: vec![TwoFactorProvider::Authenticator, TwoFactorProvider::Email]
        })
    );
    let answer = TwoFactorAnswer {
        provider: TwoFactorProvider::Authenticator,
        code: Zeroizing::new("123 456".into()),
    };
    api.login_password("u@example.com", HASH, Some(&answer), None)
        .unwrap();
    let f = seen.lock().unwrap()[1].form();
    assert_eq!(f["twoFactorProvider"], "0");
    assert_eq!(f["twoFactorToken"], "123456");
    assert_eq!(f["twoFactorRemember"], "0");
}

#[test]
fn wrong_two_factor_code_is_reported_as_such() {
    let (ep, _) = fake_server(vec![(
        400,
        r#"{"error":"invalid_grant","error_description":"invalid_username_or_password"}"#,
        None,
    )]);
    let answer = TwoFactorAnswer {
        provider: TwoFactorProvider::Authenticator,
        code: Zeroizing::new("000000".into()),
    };
    assert_eq!(
        api(ep)
            .login_password("u@example.com", HASH, Some(&answer), None)
            .unwrap_err(),
        ApiError::InvalidTwoFactorCode
    );
}

#[test]
fn new_device_challenge_then_retry_with_code() {
    let (ep, seen) = fake_server(vec![
        (
            400,
            r#"{"error":"device_error","error_description":"new device verification required","ErrorModel":{"Message":"new device verification required","Object":"error"}}"#,
            None,
        ),
        (
            400,
            r#"{"error":"device_error","ErrorModel":{"Message":"invalid new device otp"}}"#,
            None,
        ),
        (200, TOKEN_OK, None),
    ]);
    let api = api(ep);
    assert_eq!(
        api.login_password("u@example.com", HASH, None, None)
            .unwrap_err(),
        ApiError::NewDeviceVerificationRequired
    );
    assert_eq!(
        api.login_password("u@example.com", HASH, None, Some("111111"))
            .unwrap_err(),
        ApiError::InvalidNewDeviceCode
    );
    api.login_password("u@example.com", HASH, None, Some(" 222 222 "))
        .unwrap();
    assert_eq!(seen.lock().unwrap()[2].form()["newDeviceOtp"], "222222");
}

#[test]
fn wrong_password_and_errors_never_show_secrets() {
    let (ep, _) = fake_server(vec![
        (
            400,
            r#"{"error":"invalid_grant","error_description":"invalid_username_or_password","ErrorModel":{"Message":"Username or password is incorrect. Try again."}}"#,
            None,
        ),
        (
            401,
            r#"{"message":"tok-123 c2VjcmV0LWhhc2gtdmFsdWU="}"#,
            None,
        ),
        (
            500,
            r#"{"error":"server_error","detail":"c2VjcmV0LWhhc2gtdmFsdWU="}"#,
            None,
        ),
    ]);
    let api = api(ep);
    let errors = [
        api.login_password("u@example.com", HASH, None, None)
            .unwrap_err(),
        api.sync("tok-123").unwrap_err(),
        api.sync("tok-123").unwrap_err(),
    ];
    assert_eq!(errors[0], ApiError::InvalidCredentials);
    assert_eq!(errors[1], ApiError::Unauthorized);
    assert_eq!(
        errors[2],
        ApiError::Status {
            status: 500,
            code: Some("server_error".into())
        }
    );
    for e in &errors {
        for shown in [e.to_string(), format!("{e:?}")] {
            assert!(
                !shown.contains(HASH) && !shown.contains("tok-123"),
                "{shown}"
            );
        }
    }
}

#[test]
fn redirects_are_not_followed() {
    let (ep, seen) = fake_server(vec![(
        302,
        "",
        Some(("Location", "http://127.0.0.1:1/steal")),
    )]);
    assert_eq!(
        api(ep)
            .login_password("u@example.com", HASH, None, None)
            .unwrap_err(),
        ApiError::Redirect
    );
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn sync_sends_the_bearer_token_and_normalizes_keys() {
    let (ep, seen) = fake_server(vec![(
        200,
        r#"{"Profile":{"Key":"2.a|b|c"},"Ciphers":[{"Name":"2.x|y|z","Type":1}]}"#,
        None,
    )]);
    let v = api(ep).sync("tok-123").unwrap();
    assert_eq!(v["profile"]["key"], "2.a|b|c");
    assert_eq!(v["ciphers"][0]["type"], 1);
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].path, "/api/sync?excludeDomains=true");
    assert_eq!(seen[0].headers["authorization"], "Bearer tok-123");
}

#[test]
fn unreachable_server_says_so_plainly() {
    // A port nothing listens on: bind one, then close it.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let base = format!("http://127.0.0.1:{port}");
    let ep = Endpoints {
        identity: base.clone(),
        icons: base.clone(),
        api: base,
    };
    let e = api(ep).prelogin("user@example.com").unwrap_err();
    assert!(matches!(e, ApiError::Network(_)), "{e:?}");
    assert!(e.to_string().starts_with("cannot reach the server"), "{e}");
}

#[test]
fn refresh_sends_the_grant_and_reads_a_rotated_token() {
    let (ep, seen) = fake_server(vec![
        (
            200,
            r#"{"access_token":"tok-new","refresh_token":"ref-2","expires_in":3600}"#,
            None,
        ),
        (200, r#"{"access_token":"tok-3"}"#, None),
    ]);
    let api = api(ep);
    let r = api.refresh("ref-1").unwrap();
    assert_eq!(r.access_token.as_str(), "tok-new");
    assert_eq!(
        r.refresh_token.as_deref().map(String::as_str),
        Some("ref-2")
    );
    assert!(!format!("{r:?}").contains("tok-new"));
    // A server that does not rotate: no new refresh token.
    assert!(api.refresh("ref-2").unwrap().refresh_token.is_none());

    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].path, "/identity/connect/token");
    assert_eq!(
        seen[0].body,
        "grant_type=refresh_token&client_id=desktop&refresh_token=ref-1"
    );
}

#[test]
fn only_invalid_grant_means_the_session_expired() {
    let (ep, _) = fake_server(vec![
        (400, r#"{"error":"invalid_grant"}"#, None),
        (400, r#"{"error":"invalid_request"}"#, None),
        (500, "oops", None),
        (429, "", None),
    ]);
    let api = api(ep);
    assert_eq!(
        api.refresh("secret-refresh").unwrap_err(),
        ApiError::SessionExpired
    );
    for _ in 0..3 {
        let e = api.refresh("secret-refresh").unwrap_err();
        assert!(matches!(e, ApiError::Status { .. }), "{e:?}");
        assert!(!e.to_string().contains("secret-refresh"));
    }
}

#[test]
fn revision_date_is_read_with_the_bearer_token() {
    let (ep, seen) = fake_server(vec![
        (200, "1732950000123", None),
        (401, "", None),
        (200, r#""oops""#, None),
    ]);
    let api = api(ep);
    assert_eq!(api.revision_date("tok-9").unwrap(), 1_732_950_000_123);
    assert_eq!(
        api.revision_date("tok-9").unwrap_err(),
        ApiError::Unauthorized
    );
    assert!(matches!(
        api.revision_date("tok-9"),
        Err(ApiError::Protocol(_))
    ));
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].path, "/api/accounts/revision-date");
    assert!(
        seen[0]
            .headers
            .iter()
            .any(|(k, v)| k == "authorization" && v == "Bearer tok-9")
    );
}

#[test]
fn trash_sends_ids_in_requests_of_at_most_500() {
    let (ep, seen) = fake_server(vec![(200, "", None), (200, "", None)]);
    let ids: Vec<String> = (0..501).map(|i| format!("id-{i}")).collect();
    api(ep).trash_ciphers("tok", &ids).unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert!(
        seen.iter().all(|s| s.path == "/api/ciphers/delete"),
        "{:?}",
        seen[0].path
    );
    let count = |s: &common::Seen| {
        serde_json::from_str::<serde_json::Value>(&s.body).unwrap()["ids"]
            .as_array()
            .unwrap()
            .len()
    };
    assert_eq!((count(&seen[0]), count(&seen[1])), (500, 1));

    // A refusal says why; an id that is not one is never sent.
    let (ep, _) = fake_server(vec![(400, r#"{"message":"no"}"#, None)]);
    let e = api(ep).trash_ciphers("tok", &["a".into()]).unwrap_err();
    assert_eq!(e, ApiError::Refused("no".into()));
    let (ep, seen) = fake_server(vec![]);
    assert!(api(ep).trash_ciphers("tok", &["../x".into()]).is_err());
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn move_sends_ids_in_requests_of_at_most_500_and_partial_keeps_the_folder() {
    let (ep, seen) = fake_server(vec![(200, "", None), (200, "", None)]);
    let ids: Vec<String> = (0..501).map(|i| format!("id-{i}")).collect();
    api(ep).move_ciphers("tok", &ids, Some("work")).unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|s| s.path == "/api/ciphers/move"));
    let body = |s: &common::Seen| serde_json::from_str::<serde_json::Value>(&s.body).unwrap();
    assert_eq!(body(&seen[0])["ids"].as_array().unwrap().len(), 500);
    assert_eq!(body(&seen[1])["ids"].as_array().unwrap().len(), 1);
    assert!(seen.iter().all(|s| body(s)["folderId"] == "work"));
    drop(seen);

    // Out of any folder: an explicit null.
    let (ep, seen) = fake_server(vec![(200, "", None)]);
    api(ep).move_ciphers("tok", &["a".into()], None).unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&seen[0].body).unwrap(),
        serde_json::json!({ "ids": ["a"], "folderId": null })
    );
    drop(seen);

    // A bad folder or item id is never sent.
    let (ep, seen) = fake_server(vec![]);
    assert!(
        api(ep.clone())
            .move_ciphers("tok", &["a".into()], Some("../x"))
            .is_err()
    );
    assert!(
        api(ep)
            .put_cipher_partial("tok", "../x", None, true)
            .is_err()
    );
    assert!(seen.lock().unwrap().is_empty());

    // The partial update sends the folder with the favorite.
    let (ep, seen) = fake_server(vec![(200, r#"{"id":"a","favorite":true}"#, None)]);
    let reply = api(ep)
        .put_cipher_partial("tok", "a", Some("home"), true)
        .unwrap();
    assert_eq!(reply["favorite"], true);
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].path, "/api/ciphers/a/partial");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&seen[0].body).unwrap(),
        serde_json::json!({ "folderId": "home", "favorite": true })
    );
}
