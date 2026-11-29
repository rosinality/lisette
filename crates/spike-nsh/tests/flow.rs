//! Drives the spike headlessly: unlock, then search.

use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;

#[test]
fn unlock_then_search_filters_the_list() {
    let mut app = Headless::start(EngineConfig::new(Root::of::<spike_nsh::App>())).unwrap();
    app.wait_for("Master password").unwrap();

    // An empty submit must not unlock.
    app.submit("id:password").unwrap();
    app.first_render().unwrap();
    assert!(app.screen().shows("Master password"));

    app.type_text("id:password", "hunter2").unwrap();
    app.submit("id:password").unwrap();
    app.wait_for("id:search").unwrap();
    assert!(!app.screen().shows("Master password"));
    app.wait_for("Item 0000 example.com").unwrap();

    app.type_text("id:search", "1234").unwrap();
    app.wait_for("Item 1234 example.com").unwrap();
    assert!(!app.screen().shows("Item 0000 example.com"));
}
