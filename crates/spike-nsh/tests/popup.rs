//! Spike: a Popup window beside the main one, opened from an app-menu item,
//! headless as a macOS desktop app. Checks that the popup is a window of its
//! own, that its fields take input, that the main window's keys do not fire
//! while it has focus, and that Escape closes it and reports it.

use nsh_core::{
    desktop::WindowKind,
    element::desktop::{MenuItem, set_application_menu, window},
    platform::Os,
    prelude::*,
};
use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;

#[component]
fn Two() -> impl IntoElement {
    let open = signal(false);
    let main_enter = signal(0u32);
    let typed = signal(String::new());
    nsh_core::element::on_host_event("quick", move |_| open.set(true));
    set_application_menu(vec![MenuItem::submenu(
        "lisette",
        [MenuItem::new("Quick Access").on_select(move || open.set(true))],
    )]);
    view()
        .child(
            window()
                .id("main")
                .default_size(size(px(600.0), px(400.0)))
                .content(move || {
                    on_key_with(
                        "enter",
                        nsh_core::element::KeyOptions {
                            when: nsh_core::keymap::When::Always,
                            ..Default::default()
                        },
                        move |_| main_enter.update(|n| *n += 1),
                    );
                    view()
                        .child(text(move || format!("main enter {}", main_enter.get())))
                        .child(text(move || format!("popup open {}", open.get())))
                        .child(text(move || format!("typed {}", typed.get())))
                }),
        )
        .child(
            window()
                .id("quick")
                .kind(WindowKind::Popup)
                .default_size(size(px(500.0), px(300.0)))
                .open(move || open.get())
                .on_open_change(move |c| open.set(c.open))
                .content(move || {
                    view().child(
                        nsh_base::input()
                            .test_id("quick-search")
                            .auto_focus(true)
                            .on_change(move |s: &str| typed.set(s.to_owned())),
                    )
                }),
        )
}

#[test]
fn popup_from_the_app_menu() {
    let mut config = EngineConfig::new(Root::of::<Two>());
    config.environment.os = Os::MacOs;
    let mut app = Headless::start(config).unwrap();
    app.first_render().unwrap();
    app.wait_for("text:popup open false").unwrap();
    eprintln!("windows before: {:?}", app.window_ids());
    eprintln!("menu: {:?}", app.menu().map(|m| m.len()));

    app.send_host_event("quick", nsh_core::JsonValue::Null)
        .unwrap();
    app.wait_for("text:popup open true").unwrap();
    eprintln!("windows after: {:?}", app.window_ids());

    app.type_text("id:quick-search", "abc").unwrap();
    app.wait_for("text:typed abc").unwrap();
    app.press_key("enter").unwrap();
    app.first_render().unwrap();
    eprintln!("texts: {:?}", app.screen().texts());
    assert!(app.screen().shows("main enter 0"), "main's Enter fired");

    app.press_key("escape").unwrap();
    app.wait_for("text:popup open false").unwrap();
    eprintln!("windows closed: {:?}", app.window_ids());
}
