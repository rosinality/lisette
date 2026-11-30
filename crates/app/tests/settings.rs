//! The Settings window: no quick-access shortcut by default; recording one
//! by key press or typed name; Shift alone is refused. Headless has no
//! system to register shortcuts with: registration is checked live.
//! (Its own test binary: the app's configuration is process-wide.)

#[path = "../../client/tests/common/mod.rs"]
mod common;

use common::fake_server;
use lisette_app::{App, AppConfig, clipboard::Clipboard, configure};
use lisette_client::config::Config;
use nsh_core::platform::Os;
use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;

fn wait(app: &mut Headless, what: &str) {
    app.wait_for(what)
        .unwrap_or_else(|e| panic!("{e}: {:?}", app.screen().texts()));
}

#[test]
fn settings_shortcut_is_unset_by_default_and_recorded_from_keys() {
    let dir = std::env::temp_dir().join(format!(
        "lisette-app-test-{}",
        lisette_client::new_device_id()
    ));
    let config = Config::new(&dir);
    let (endpoints, _) = fake_server(vec![]);
    let mut cfg = AppConfig::new(endpoints, "test", config.clone());
    cfg.clipboard = Clipboard::memory();
    configure(cfg);

    let mut engine = EngineConfig::new(Root::of::<App>());
    engine.environment.os = Os::MacOs;
    let mut app = Headless::start(engine).unwrap();
    wait(&mut app, "text:Sign in to Bitwarden");
    app.press_key("mod+,").unwrap();
    wait(&mut app, "text:Quick access shortcut");
    assert_eq!(app.window_ids().unwrap(), ["main", "settings"]);
    assert_eq!(app.screen().count("text:None"), Ok(1));
    assert_eq!(config.shortcut(), None);

    app.press("id:record-shortcut").unwrap();
    wait(
        &mut app,
        "text:Press the keys, or type them and press Return",
    );
    // Shift alone is refused.
    app.type_text("id:shortcut-keys", "shift+k").unwrap();
    app.submit("id:shortcut-keys").unwrap();
    wait(
        &mut app,
        "text:Use Command, Control or Option with the key.",
    );
    assert_eq!(config.shortcut(), None);
    // Registering a proper one needs the system (checked live).
    let _ = std::fs::remove_dir_all(dir);
}
