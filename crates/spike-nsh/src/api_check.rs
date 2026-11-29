//! Compile check of the nsh APIs lisette's app will use (milestone 3).
//! `ApiCheck` is a component that touches each one; `lisette-spike
//! --api-check` shows it.

use std::time::Duration;

use nsh_base::{input, theme};
use nsh_core::prelude::*;

/// Touches every API: background work, timers, keys, focus, wake count and
/// the main-thread escape hatch.
#[component]
pub fn ApiCheck() -> impl IntoElement {
    let status = signal(String::from("waiting"));
    let ticks = signal(0u32);
    let keys = signal(String::new());
    let search = element_ref();

    // Background work, then a signal update on the engine thread.
    spawn(async move {
        let out = blocking(|| {
            std::thread::sleep(Duration::from_millis(50));
            21 * 2
        })
        .await;
        status.set(format!("blocking returned {}", out.unwrap_or(0)));
    });

    // Timers.
    set_interval(Duration::from_secs(1), move || ticks.update(|t| *t += 1));
    let _once = set_timeout(Duration::from_millis(200), move || {
        keys.set("timeout fired".into())
    });

    // Keys that fire even while the search box has focus.
    let always = nsh_core::element::KeyOptions {
        when: nsh_core::keymap::When::Always,
        ..Default::default()
    };
    on_key_with("down", always, move |_| keys.set("down".into()));
    on_key("mod+l", move |_| keys.set("lock".into()));

    // The main-thread escape hatch with objc2 (pasteboard change count).
    spawn(async move {
        let count = run_on_main_thread(|| {
            nsh_platform_macos::objc2_app_kit::NSPasteboard::generalPasteboard().changeCount()
        })
        .await;
        if let Ok(c) = count {
            eprintln!("api-check: changeCount {c} read on the main thread");
            status.update(|s| s.push_str(&format!("; changeCount {c}")));
        }
    });

    view()
        .flex_1()
        .p_4()
        .gap_2()
        .bg(move || theme().background)
        .child(
            input()
                .element_ref(&search)
                .auto_focus(true)
                .test_id("search")
                .placeholder("Search"),
        )
        .child(text(move || status.get()).test_id("status"))
        .child(text(move || format!("ticks {}", ticks.get())))
        .child(text(move || format!("keys {}", keys.get())).test_id("keys"))
        .child(text(move || format!("wakes {}", wake_count())))
}
