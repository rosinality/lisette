//! Spike: an nsh window with a masked master-password field that "unlocks"
//! into a searchable, virtualized list of fake vault items. No real secrets.

pub mod api_check;

use nsh_base::{input, theme};
use nsh_core::{
    element::{Position, desktop::window as app_window},
    prelude::*,
};

#[derive(Clone, Default)]
struct Vault {
    unlocked: bool,
    query: String,
    items: Vec<SharedString>,
}

fn vault() -> Signal<Vault> {
    global::<Vault>()
}

fn matches() -> Vec<SharedString> {
    vault().with(|v| {
        let q = v.query.to_lowercase();
        v.items
            .iter()
            .filter(|i| i.to_lowercase().contains(&q))
            .cloned()
            .collect()
    })
}

/// The spike's root.
#[component]
pub fn App() -> impl IntoElement {
    app_window().id("main").content(|| {
        view()
            .flex_1()
            .p_4()
            .gap_3()
            .bg(move || theme().background)
            .child(when(move || vault().with(|v| v.unlocked), list_page).otherwise(lock_page))
    })
}

fn lock_page() -> impl IntoElement {
    let password = signal(String::new());
    view()
        .gap_2()
        .child(text("Master password").text_color(move || theme().foreground))
        .child(
            input()
                .test_id("password")
                .masked(true)
                .value(move || password.get())
                .on_change(move |s: &str| password.set(s.to_owned()))
                .on_submit(move |_: &str| {
                    if !password.get_untracked().is_empty() {
                        password.set(String::new());
                        vault().update(|v| {
                            v.unlocked = true;
                            v.items = (0..2000)
                                .map(|i| format!("Item {i:04} example.com").into())
                                .collect();
                        });
                    }
                })
                .placeholder("Enter to unlock")
                .px_3()
                .py_2()
                .border_1()
                .border_color(move || theme().input)
                .text_color(move || theme().foreground),
        )
}

fn list_page() -> impl IntoElement {
    view()
        .flex_1()
        .gap_2()
        .child(
            input()
                .value(move || vault().with(|v| v.query.clone()))
                .on_change(move |s: &str| vault().update(|v| v.query = s.to_owned()))
                .test_id("search")
                .placeholder("Search")
                .px_3()
                .py_2()
                .border_1()
                .border_color(move || theme().input)
                .text_color(move || theme().foreground),
        )
        .child(
            virtual_list(|| matches().len(), row)
                .keys(matches)
                .estimated_item_size(px(32.0))
                .flex_1(),
        )
}

fn row(at: Position) -> impl IntoElement {
    let item = computed(move || matches().get(at.index()).cloned());
    view()
        .p_2()
        .child(text(move || item.get().unwrap_or_default()).text_color(move || theme().foreground))
}
