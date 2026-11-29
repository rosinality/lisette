//! The nsh APIs the app relies on, working at run time (headless).

use std::time::{Duration, SystemTime};

use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;

#[test]
fn background_work_timeout_and_keys() {
    let mut app = Headless::start(EngineConfig::new(
        Root::of::<spike_nsh::api_check::ApiCheck>(),
    ))
    .unwrap();
    app.wait_for("text:blocking returned 42").unwrap();
    app.wait_for("text:keys timeout fired").unwrap();
    // Arrow keys reach the handler while the search box has focus.
    app.type_text("id:search", "abc").unwrap();
    app.press_key("down").unwrap();
    app.wait_for("text:keys down").unwrap();
}

#[test]
fn interval_on_a_manual_clock() {
    let mut config = EngineConfig::new(Root::of::<spike_nsh::api_check::ApiCheck>());
    config.clock = nsh_core::time::Clock::manual(SystemTime::UNIX_EPOCH);
    let mut app = Headless::start(config).unwrap();
    app.first_render().unwrap();
    app.run_for(Duration::from_millis(3500)).unwrap();
    assert!(app.screen().shows("ticks 3"), "{:?}", app.screen().texts());
}
