//! The code page: a new-device check during sign-in, answered and cancelled.
//! (Its own test binary: the app's configuration is process-wide.)

#[path = "../../client/tests/common/mod.rs"]
mod common;

use common::fake_server;
use lisette_app::{App, AppConfig, configure};
use lisette_client::config::Config;
use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;

const NEW_DEVICE: &str =
    r#"{"error":"device_error","ErrorModel":{"Message":"new device verification required"}}"#;

#[test]
fn new_device_code_then_cancel() {
    // Sign-in 1: challenged, cancelled. Sign-in 2: challenged, code sent, rejected credentials.
    let rejected =
        r#"{"error":"invalid_grant","error_description":"invalid_username_or_password"}"#;
    let (endpoints, seen) = fake_server(vec![
        (400, NEW_DEVICE, None),
        (400, NEW_DEVICE, None),
        (400, rejected, None),
    ]);
    let dir = std::env::temp_dir().join(format!(
        "lisette-app-test-{}",
        lisette_client::new_device_id()
    ));
    let mut app_config = AppConfig::new(endpoints, "test", Config::new(&dir));
    // Never the real pasteboard in tests.
    app_config.clipboard = lisette_app::clipboard::Clipboard::memory();
    configure(app_config);
    let mut app = Headless::start(EngineConfig::new(Root::of::<App>())).unwrap();
    app.wait_for("text:Sign in to Bitwarden").unwrap();

    let sign_in = |app: &mut Headless| {
        app.type_text("id:email", "a@example.com").unwrap();
        app.type_text("id:kdf", "pbkdf2:600000").unwrap();
        app.type_text("id:password", "pw").unwrap();
        app.submit("id:password").unwrap();
    };

    sign_in(&mut app);
    app.wait_for("text:Device verification code").unwrap();
    app.press("role:button[Cancel]").unwrap();
    app.wait_for("text:Sign in to Bitwarden").unwrap();
    app.wait_for("id:error").unwrap();
    assert!(
        app.screen().shows("sign-in cancelled"),
        "{:?}",
        app.screen().texts()
    );
    // The non-secret fields survive the failed attempt.
    assert_eq!(
        app.screen().input_text("id:email").unwrap(),
        Some("a@example.com")
    );
    assert_eq!(
        app.screen().input_text("id:kdf").unwrap(),
        Some("pbkdf2:600000")
    );

    // The email stays in the form after a failure; type the rest again.
    app.type_text("id:password", "pw").unwrap();
    app.submit("id:password").unwrap();
    app.wait_for("text:Device verification code").unwrap();
    app.type_text("id:code", "123456").unwrap();
    app.submit("id:code").unwrap();
    app.wait_for("text:login: new device verification code was not accepted")
        .unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[2].form()["newDeviceOtp"], "123456");
    let _ = std::fs::remove_dir_all(dir);
}
