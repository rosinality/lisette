//! The details of cards, identities and SSH keys, and the custom fields of
//! any item: values that are not secret show; secret ones (a card's number
//! and code, an identity's numbers, a private key, a hidden field) are
//! masked until revealed, and behind the master password re-prompt when
//! the item asks for it; copies go through the clearing clipboard. A hidden
//! field of an item whose passwords are hidden from the account is never
//! shown or copied.
//! (Its own test binary: the app's configuration is process-wide.)

mod routed;

use std::time::Duration;

use lisette_app::{
    App, AppConfig, biometrics::Biometrics, clipboard::Clipboard, configure, tokens::TokenStore,
};
use lisette_client::config::Config;
use lisette_core::EncString;
use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;
use routed::{Server, desktop, fixtures, routed_server, sign_in, user_key, wait};
use serde_json::json;
use std::sync::{Arc, Mutex};

/// The row `id` is shown, and so is `value`.
fn shows(app: &mut Headless, id: &str, value: &str) {
    wait(app, &format!("id:{id}"));
    wait(app, &format!("text:{value}"));
}

#[test]
fn cards_identities_ssh_keys_and_custom_fields_show() {
    let f = fixtures();
    let key = user_key(&f);
    let enc = |s: &str| EncString::encrypt(s.as_bytes(), &key).unwrap().to_string();
    let profile = json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });
    let at = "2026-11-30T10:00:00.000Z";
    let ciphers = json!([
        { "id": "visa", "type": 3, "name": enc("Visa card"), "revisionDate": at,
          "card": { "cardholderName": enc("Ada Lovelace"), "brand": enc("Visa"),
                    "number": enc("4111 1111 1111 4242"), "expMonth": enc("3"),
                    "expYear": enc("2029"), "code": enc("123") } },
        { "id": "amex", "type": 3, "name": enc("Work Amex"), "revisionDate": at, "reprompt": 1,
          "card": { "brand": enc("Amex"), "number": enc("378282246310005"),
                    "code": enc("4321") } },
        { "id": "me", "type": 4, "name": enc("Me"), "revisionDate": at,
          "identity": { "title": enc("Dr"), "firstName": enc("Ada"), "lastName": enc("Lovelace"),
                        "email": enc("ada@example.com"), "phone": enc("+44 20 7946 0000"),
                        "address1": enc("12 St James's Square"), "city": enc("London"),
                        "postalCode": enc("SW1Y 4JH"), "country": enc("UK"),
                        "ssn": enc("078-05-1120"), "passportNumber": enc("P1234567") } },
        { "id": "key", "type": 5, "name": enc("Deploy key"), "revisionDate": at,
          "sshKey": { "privateKey": enc("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA\n-----END OPENSSH PRIVATE KEY-----"),
                      "publicKey": enc("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 ada"),
                      "keyFingerprint": enc("SHA256:tqWf3sR1xGdk") } },
        { "id": "bank", "type": 1, "name": enc("Bank"), "revisionDate": at,
          "login": { "username": enc("ada") },
          "fields": [
              { "type": 0, "name": enc("Account"), "value": enc("12-34-56"), "linkedId": null },
              { "type": 1, "name": enc("PIN"), "value": enc("9876"), "linkedId": null },
              { "type": 2, "name": enc("Business"), "value": enc("true"), "linkedId": null },
              { "type": 3, "name": enc("Login name"), "value": null, "linkedId": 100 }
          ] },
        { "id": "shared", "type": 1, "name": enc("Shared"), "revisionDate": at,
          "viewPassword": false,
          "login": { "username": enc("team") },
          "fields": [ { "type": 1, "name": enc("Secret"), "value": enc("s3cr3t"), "linkedId": null } ] }
    ]);
    let sync = json!({ "profile": profile, "ciphers": ciphers }).to_string();
    let server = Arc::new(Mutex::new(Server::new(&f, sync)));
    let endpoints = routed_server(server);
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
    wait(&mut app, "text:6 of 6 items · synced just now");
    let secrets = [
        "4111 1111 1111 4242",
        "123",
        "378282246310005",
        "4321",
        "078-05-1120",
        "P1234567",
        "b3BlbnNzaA",
        "9876",
        "s3cr3t",
    ];
    let no_secret_shown = |app: &mut Headless| {
        let texts = app.screen().texts();
        for s in secrets {
            assert!(
                !texts.iter().any(|t| t.contains(s)),
                "{s} is on screen: {texts:?}"
            );
        }
    };

    // The list says which card: brand and last digits (not for the card
    // behind its re-prompt); an identity's name; a key's fingerprint.
    wait(&mut app, "text:Visa, *4242");
    wait(&mut app, "text:Amex");
    assert_eq!(app.screen().count("text:Amex, *0005"), Ok(0));
    wait(&mut app, "text:Ada Lovelace");
    wait(&mut app, "text:SHA256:tqWf3sR1xGdk");
    no_secret_shown(&mut app);

    // A card: its fields, the number and code masked.
    app.press("id:row-visa").unwrap();
    wait(&mut app, "id:detail-cardholderName");
    shows(&mut app, "detail-cardholderName", "Ada Lovelace");
    shows(&mut app, "detail-brand", "Visa");
    shows(&mut app, "detail-expiry", "03 / 2029");
    shows(&mut app, "detail-number", "••••••••••");
    no_secret_shown(&mut app);
    app.press("id:reveal-number").unwrap();
    wait(&mut app, "text:4111 1111 1111 4242");
    app.press("id:reveal-number").unwrap();
    app.wait_for_gone("text:4111 1111 1111 4242", Duration::from_secs(5))
        .unwrap();
    // The code copied, as a secret: cleared later.
    app.press("id:copy-code").unwrap();
    wait(
        &mut app,
        "text:Security code copied. The clipboard clears in 30 s.",
    );
    assert_eq!(clipboard.memory_text().as_deref(), Some("123"));
    // The cardholder copied as plain text.
    app.press("id:copy-cardholderName").unwrap();
    wait(&mut app, "text:Cardholder name copied.");
    assert_eq!(clipboard.memory_text().as_deref(), Some("Ada Lovelace"));

    // Revealed, then another item shown: masked again when back.
    app.press("id:reveal-number").unwrap();
    wait(&mut app, "text:4111 1111 1111 4242");
    app.press("id:row-me").unwrap();
    wait(&mut app, "id:detail-full-name");
    app.press("id:row-visa").unwrap();
    wait(&mut app, "id:detail-number");
    no_secret_shown(&mut app);

    // An identity.
    app.press("id:row-me").unwrap();
    wait(&mut app, "id:detail-full-name");
    shows(&mut app, "detail-full-name", "Dr Ada Lovelace");
    shows(&mut app, "detail-email", "ada@example.com");
    shows(
        &mut app,
        "detail-address",
        "12 St James's Square\nLondon, SW1Y 4JH\nUK",
    );
    shows(&mut app, "detail-ssn", "••••••••••");
    no_secret_shown(&mut app);
    app.press("id:copy-passportNumber").unwrap();
    wait(
        &mut app,
        "text:Passport number copied. The clipboard clears in 30 s.",
    );
    assert_eq!(clipboard.memory_text().as_deref(), Some("P1234567"));

    // An SSH key: the private key masked, the public key and fingerprint
    // shown.
    app.press("id:row-key").unwrap();
    wait(&mut app, "id:detail-publicKey");
    shows(
        &mut app,
        "detail-publicKey",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 ada",
    );
    no_secret_shown(&mut app);
    app.press("id:reveal-privateKey").unwrap();
    app.wait_until("key shown", Duration::from_secs(5), |s| {
        s.texts().iter().any(|t| t.contains("b3BlbnNzaA"))
    })
    .unwrap();

    // A login's custom fields: text, hidden, yes/no, linked.
    app.press("id:row-bank").unwrap();
    wait(&mut app, "id:detail-field-0");
    shows(&mut app, "detail-field-0", "12-34-56");
    shows(&mut app, "detail-field-1", "••••••••••");
    shows(&mut app, "detail-field-2", "Yes");
    wait(&mut app, "text:Linked to Username");
    // Nothing to copy from a yes/no or a linked field.
    assert_eq!(app.screen().count("id:copy-field-2"), Ok(0));
    assert_eq!(app.screen().count("id:copy-field-3"), Ok(0));
    app.press("id:copy-field-1").unwrap();
    wait(&mut app, "text:PIN copied. The clipboard clears in 30 s.");
    assert_eq!(clipboard.memory_text().as_deref(), Some("9876"));
    app.press("id:copy-field-0").unwrap();
    wait(&mut app, "text:Account copied.");
    no_secret_shown(&mut app);

    // A hidden field the account may not see: neither shown nor copied.
    app.press("id:row-shared").unwrap();
    wait(&mut app, "text:Hidden from you");
    assert_eq!(app.screen().count("id:copy-field-0"), Ok(0));
    assert_eq!(app.screen().count("id:reveal-field-0"), Ok(0));

    // The card behind its re-prompt: neither reveal nor copy gives the
    // number before the master password; once given, the copy is done.
    app.press("id:row-amex").unwrap();
    wait(&mut app, "id:reprompt");
    app.press("id:reveal-number").unwrap();
    wait(&mut app, "id:reprompt-password");
    no_secret_shown(&mut app);
    let before = clipboard.memory_text();
    app.press("id:copy-number").unwrap();
    wait(&mut app, "id:reprompt-password");
    assert_eq!(clipboard.memory_text(), before);
    app.type_text("id:reprompt-password", "asdfasdfasdf")
        .unwrap();
    app.submit("id:reprompt-password").unwrap();
    app.wait_until("number copied", Duration::from_secs(10), |_| {
        clipboard.memory_text().as_deref() == Some("378282246310005")
    })
    .unwrap();
    // Now it shows on request, and the list adds its last digits.
    app.press("id:reveal-number").unwrap();
    wait(&mut app, "text:378282246310005");

    // Search: the cardholder and an identity's name, a text field's value
    // and a field's name match; a hidden value, a card's digits and what
    // is not searched do not.
    let found = |app: &mut Headless, query: &str| -> Vec<&'static str> {
        app.clear("id:search").unwrap();
        app.type_text("id:search", query).unwrap();
        routed::idle(app, Duration::from_millis(150));
        ["visa", "amex", "me", "key", "bank", "shared"]
            .into_iter()
            .filter(|id| app.screen().count(&format!("id:row-{id}")) == Ok(1))
            .collect()
    };
    assert_eq!(found(&mut app, "lovelace"), ["visa", "me"]);
    assert_eq!(found(&mut app, "12-34-56"), ["bank"]);
    assert_eq!(found(&mut app, "pin"), ["bank"]);
    assert_eq!(found(&mut app, "amex"), ["amex"]);
    assert_eq!(found(&mut app, "ada@example"), ["me"]);
    assert!(found(&mut app, "9876").is_empty(), "a hidden value");
    assert!(found(&mut app, "4242").is_empty(), "a card's digits");
    assert!(found(&mut app, "078-05").is_empty(), "an SSN");
    assert!(found(&mut app, "s3cr3t").is_empty(), "a withheld field");

    let _ = std::fs::remove_dir_all(dir);
}
