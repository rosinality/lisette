//! The quick-access window: a small window over every app, opened from the
//! menu bar or a global shortcut. Search, then Enter copies the password,
//! ⌘U the username and ⌘T the code, and the window closes and gives the
//! keyboard back to the app the person came from. While locked it asks to
//! unlock first (Touch ID right away when it may), then shows the search.
//! It never shows a password.

use nsh_base::{button, input};

use crate::look::{self, Icon, color};
use nsh_core::{
    desktop::{WindowCloseCause, WindowKind},
    element::KeyOptions,
    element::desktop::window,
    keymap::When,
    prelude::*,
};

use crate::{
    provider::{self, Row, Status},
    state::{self, Copied, Field, quick, ui},
};

/// The window, open while [`state::Quick::open`] says.
pub(crate) fn quick_window() -> impl IntoElement {
    window()
        .id("quick")
        .kind(WindowKind::Popup)
        .title("lisette quick access")
        .default_size(size(px(560.0), px(380.0)))
        .open(move || quick().with(|q| q.open))
        .on_open_change(move |c| {
            if !c.open {
                // Escape gives the keyboard back to the app before; losing
                // the focus means the person already went elsewhere.
                state::close_quick(c.reason == WindowCloseCause::Escape);
            }
        })
        .content(|| {
            let status = computed(provider::status);
            view()
                .flex_1()
                .p_3()
                .gap_2()
                .bg(color::BACKGROUND)
                .on_key_down(|_: &KeyEvent| state::activity())
                .on_press_down(|_: &PressEvent| state::activity())
                .child(dynamic(move || match status.get() {
                    Status::Unlocked => search_view().into_element(),
                    Status::Locked => unlock_view().into_element(),
                    Status::Busy => muted_text(move || {
                        let m = ui().with(|u| u.message.clone());
                        if m.is_empty() { "Working…".into() } else { m }
                    })
                    .into_element(),
                    Status::SignedOut => {
                        muted_text(|| "Sign in to Bitwarden in lisette's window first.".into())
                            .into_element()
                    }
                }))
        })
}

fn muted_text(f: impl Fn() -> String + 'static) -> impl IntoElement {
    text(f).text_color(color::MUTED)
}

fn search_view() -> impl IntoElement {
    let rows = computed(move || {
        ui().with(|u| u.version);
        let q = quick().with(|q| q.query.clone());
        provider::search(&q)
    });
    let selected = computed(move || {
        let i = quick().with(|q| q.selected);
        rows.with(|r| r.get(i).cloned())
    });
    let always = || KeyOptions {
        when: When::Always,
        repeat: true,
        ..Default::default()
    };
    on_key_with("down", always(), move |_| {
        let n = rows.with(|r| r.len());
        quick().update(|q| q.selected = (q.selected + 1).min(n.saturating_sub(1)));
    });
    on_key_with("up", always(), move |_| {
        quick().update(|q| q.selected = q.selected.saturating_sub(1))
    });
    for (key, field) in [
        ("enter", Field::Password),
        ("mod+u", Field::Username),
        ("mod+t", Field::Totp),
    ] {
        let opts = KeyOptions {
            when: When::Always,
            ..Default::default()
        };
        on_key_with(key, opts, move |_| {
            if let Some(row) = selected.with_untracked(|r| r.clone()) {
                act(&row.id, field);
            }
        });
    }

    view()
        .flex_1()
        .gap_2()
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .pl_3()
                .rounded(px(8.0))
                .bg(color::FIELD)
                .child(look::icon(Icon::Search, 16.0, || color::MUTED))
                .child(
                    input()
                        .placeholder("Search the vault".to_owned())
                        .test_id("quick-search")
                        .auto_focus(true)
                        .flex_1()
                        .py_2()
                        .pr_3()
                        .text_color(color::TEXT)
                        .value(move || quick().with(|q| q.query.clone()))
                        .on_change(|s: &str| {
                            quick().update(|q| {
                                q.query = s.to_owned();
                                q.selected = 0;
                                q.note = None;
                            })
                        }),
                ),
        )
        .child(
            view()
                .flex_1()
                .min_h(px(0.0))
                .overflow_hidden()
                .child(dynamic(move || {
                    let list = rows.get();
                    let mut v = view().gap(px(2.0));
                    if list.is_empty() {
                        v = v.child(muted_text(|| "No matches.".into()));
                    }
                    for (i, row) in list.into_iter().enumerate() {
                        v = v.child(row_view(i, row));
                    }
                    v.into_element()
                })),
        )
        .child(
            text(move || quick().with(|q| q.note.clone().unwrap_or_default()))
                .test_id("quick-note")
                .text_color(color::DANGER),
        )
        .child(
            view()
                .flex_none()
                .pt_1()
                .border_t_1()
                .border_color(color::BORDER)
                .child(
                    text("Return copies the password · ⌘U the username · ⌘T the code · Esc closes")
                        .text_xs()
                        .text_color(color::MUTED),
                ),
        )
}

fn row_view(i: usize, row: Row) -> impl IntoElement {
    let is_selected = move || quick().with(|q| q.selected) == i;
    let id = row.id.clone();
    button()
        .on_press(move || act(&id, Field::Password))
        .flex_row()
        .items_center()
        .gap_3()
        .px_2()
        .py(px(6.0))
        .rounded(px(8.0))
        .bg(move || {
            if is_selected() {
                color::SELECTED
            } else {
                color::BACKGROUND
            }
        })
        .hover(|s| s.bg(color::HOVER))
        .child(look::tile(row.kind, &row.name, row.host.as_deref(), 28.0))
        .child(
            view()
                .flex_1()
                .min_w(px(0.0))
                .child(
                    text(row.name.clone())
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(color::TEXT)
                        .truncate(),
                )
                .child(
                    text(row.detail.clone())
                        .text_sm()
                        .text_color(color::MUTED)
                        .truncate(),
                ),
        )
}

/// Copies the field and closes, or, when the item has nothing there, stays
/// open and says so (closing would leave the clipboard as it was, and ⌘V
/// would paste something else).
fn act(id: &str, field: Field) {
    let copied = provider::act(id, field);
    if copied == Copied::Yes {
        state::close_quick(true);
    } else if copied == Copied::NeedsMaster {
        // The item asks for the master password: in lisette's window,
        // which copies once it is given.
        state::close_quick(false);
        state::show_item(Some(id));
    } else {
        let what = match field {
            Field::Password => "password",
            Field::Username => "username",
            Field::Totp => "verification code",
            Field::Extra { .. } => "such field",
        };
        quick().update(|q| q.note = Some(format!("This item has no {what}.")));
    }
}

fn unlock_view() -> impl IntoElement {
    let touch_id = move || ui().with(|u| u.touch_id_on && u.password_since_launch);
    // Touch ID right away when it may: one touch, then the search.
    if ui().with_untracked(|u| u.touch_id_on && u.password_since_launch && u.error.is_none()) {
        state::quick_unlock_touch_id();
    }
    view()
        .gap_2()
        .child(text("lisette is locked").text_color(color::TEXT))
        .child(
            input()
                .placeholder("Master password".to_owned())
                .test_id("quick-password")
                .masked(true)
                .auto_focus(true)
                .px_3()
                .py_2()
                .border_1()
                .border_color(color::BORDER)
                .rounded(px(7.0))
                .text_color(color::TEXT)
                .on_change(|s: &str| state::set_password(s))
                .on_submit(|_: &str| state::quick_unlock()),
        )
        .child(when(touch_id, || {
            button()
                .on_press(state::quick_unlock_touch_id)
                .test_id("quick-touch-id")
                .px_3()
                .py_2()
                .rounded(px(7.0))
                .border_1()
                .border_color(color::BORDER)
                .child(text("Unlock with Touch ID").text_color(color::TEXT))
        }))
        .child(
            text(move || ui().with(|u| u.error.clone().unwrap_or_default()))
                .test_id("quick-error")
                .text_color(color::DANGER),
        )
}
