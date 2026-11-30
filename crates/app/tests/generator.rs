//! The generator window: opens from the menus even while signed out,
//! follows its rules, copies like a secret (cleared later), and forgets the
//! value when it closes. (Its own test binary: the app's configuration is
//! process-wide.)

#[path = "../../client/tests/common/mod.rs"]
mod common;

use std::time::Duration;

use common::fake_server;
use lisette_app::{App, AppConfig, clipboard::Clipboard, configure};
use lisette_client::config::Config;
use nsh_core::platform::Os;
use nsh_engine::{EngineConfig, Root};
use nsh_testing::{Headless, Screen};

fn wait(app: &mut Headless, what: &str) {
    app.wait_for(what)
        .unwrap_or_else(|e| panic!("{e}: {:?}", app.screen().texts()));
}

fn value(screen: &Screen) -> String {
    let texts = screen.texts();
    // The value is the line right after the mode buttons.
    let at = texts.iter().position(|t| *t == "Passphrase").unwrap();
    texts[at + 1].to_owned()
}

fn strength(screen: &Screen) -> String {
    screen
        .texts()
        .into_iter()
        .find(|t| t.starts_with("About ") || t.starts_with("Cannot"))
        .unwrap()
        .to_owned()
}

fn until(app: &mut Headless, what: &str, done: impl Fn(&Screen) -> bool) {
    app.wait_until(what, Duration::from_secs(5), done)
        .unwrap_or_else(|e| panic!("{e}"));
}

#[test]
fn generator_follows_rules_copies_and_forgets() {
    let dir = std::env::temp_dir().join(format!(
        "lisette-app-test-{}",
        lisette_client::new_device_id()
    ));
    let (endpoints, seen) = fake_server(vec![]);
    let clipboard = Clipboard::memory();
    let mut cfg = AppConfig::new(endpoints, "test", Config::new(&dir));
    cfg.clipboard = clipboard.clone();
    cfg.clipboard_clear = Duration::from_secs(1);
    configure(cfg);
    let mut engine = EngineConfig::new(Root::of::<App>());
    engine.environment.os = Os::MacOs;
    let mut app = Headless::start(engine).unwrap();
    wait(&mut app, "text:Sign in to Bitwarden");

    app.send_host_event("lisette.generator", nsh_core::JsonValue::Null)
        .unwrap();
    wait(&mut app, "id:gen-value");
    assert_eq!(app.window_ids().unwrap(), ["main", "generator"]);

    // The default: 20 characters from four classes, about 122 bits.
    let first = value(app.screen());
    assert_eq!(first.chars().count(), 20, "{first}");
    assert_eq!(strength(app.screen()), "About 122 bits · very strong");
    app.press("id:gen-again").unwrap();
    until(&mut app, "a new value", |s| value(s) != first);

    // No symbols, 32 long: the value follows.
    app.press("id:gen-symbols").unwrap();
    app.clear("id:gen-length").unwrap();
    app.type_text("id:gen-length", "32").unwrap();
    app.submit("id:gen-length").unwrap();
    until(&mut app, "32 characters", |s| {
        value(s).chars().count() == 32
    });
    for _ in 0..20 {
        let v = value(app.screen());
        assert!(v.chars().all(|c| c.is_ascii_alphanumeric()), "{v}");
        app.press("id:gen-again").unwrap();
        until(&mut app, "a new value", |s| value(s) != v);
    }
    // The length stays within bounds.
    app.clear("id:gen-length").unwrap();
    app.type_text("id:gen-length", "1000").unwrap();
    app.submit("id:gen-length").unwrap();
    until(&mut app, "128 characters", |s| {
        value(s).chars().count() == 128
    });

    // Nothing chosen: says why, makes nothing.
    for id in ["gen-lower", "gen-upper", "gen-digits"] {
        app.press(&format!("id:{id}")).unwrap();
    }
    wait(
        &mut app,
        "text:Cannot generate: choose at least one kind of character.",
    );

    // A passphrase: five words with hyphens.
    app.press("id:gen-mode-passphrase").unwrap();
    until(&mut app, "five words", |s| value(s).split('-').count() == 5);
    assert_eq!(strength(app.screen()), "About 65 bits · fair");

    // Copy, then the clipboard clears itself.
    let phrase = value(app.screen());
    app.press("id:gen-copy").unwrap();
    until(&mut app, "copied", |_| {
        clipboard.memory_text().as_deref() == Some(phrase.as_str())
    });
    until(&mut app, "cleared", |_| clipboard.memory_text().is_none());

    // Closing forgets the value; opening again draws a new one.
    app.press_window_close("generator").unwrap();
    until(&mut app, "closed", |s| !s.shows("Passphrase"));
    assert_eq!(app.window_ids().unwrap(), ["main"]);
    app.send_host_event("lisette.generator", nsh_core::JsonValue::Null)
        .unwrap();
    wait(&mut app, "id:gen-value");
    assert_ne!(value(app.screen()), phrase);
    assert!(seen.lock().unwrap().is_empty(), "no request at all");
    let _ = std::fs::remove_dir_all(dir);
}
