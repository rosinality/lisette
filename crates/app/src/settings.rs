//! The Settings window: the quick-access shortcut (none by default; shortcut
//! keys are crowded, so it is the person's to choose) and when the vault
//! locks by itself.

use lisette_client::config::AutoLock;
use nsh_base::{button, input, theme};
use nsh_core::{desktop::WindowKind, element::desktop::window, prelude::*};

use crate::state::{self, settings};

pub(crate) fn settings_window() -> impl IntoElement {
    window()
        .id("settings")
        .kind(WindowKind::Dialog)
        .title("lisette Settings")
        .default_size(size(px(520.0), px(460.0)))
        .open(move || settings().with(|s| s.open))
        .on_open_change(|c| {
            if !c.open {
                settings().update(|s| {
                    s.open = false;
                    s.recording = false;
                });
            }
        })
        .content(|| {
            view()
                .flex_1()
                .p_4()
                .gap_3()
                .bg(move || theme().background)
                .child(text("Quick access shortcut").text_color(move || theme().foreground))
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(
                            text(move || {
                                settings().with(|s| {
                                    if s.recording {
                                        "Press the keys, or type them and press Return".to_owned()
                                    } else {
                                        s.shortcut
                                            .as_deref()
                                            .map(state::shortcut_label)
                                            .unwrap_or_else(|| "None".to_owned())
                                    }
                                })
                            })
                            .test_id("shortcut")
                            .flex_1()
                            .text_color(move || theme().foreground),
                        )
                        .child(recorder())
                        .child(when(
                            move || settings().with(|s| s.shortcut.is_some() && !s.recording),
                            || small("Clear", "clear-shortcut", || state::set_shortcut(None)),
                        )),
                )
                .child(
                    text(move || settings().with(|s| s.note.clone().unwrap_or_default()))
                        .test_id("shortcut-note")
                        .text_color(move || theme().muted_foreground),
                )
                .child(
                    text("It opens quick access from any app. Use Command, Control or Option.")
                        .text_color(move || theme().muted_foreground),
                )
                .child(auto_lock_section())
                .child(charlotte_section())
        })
}

/// The Record button, and while recording a field that takes the focus and
/// hears the next key press with its modifiers (the press bubbles from the
/// focused field to the view around it). The field stays empty.
fn recorder() -> impl IntoElement {
    let typed = signal(String::new());
    view()
        .flex_row()
        .gap_2()
        .child(when(
            move || settings().with(|s| s.recording),
            move || {
                view()
                    .on_key_down(|ev: &KeyEvent| {
                        if !settings().with_untracked(|s| s.recording) {
                            return;
                        }
                        if ev.code.as_ref() == "Escape" {
                            settings().update(|s| s.recording = false);
                            return;
                        }
                        match state::keystroke_of(ev) {
                            Ok(None) => {}
                            Ok(Some(k)) => state::set_shortcut(Some(k)),
                            Err(e) => settings().update(|s| s.note = Some(e)),
                        }
                    })
                    .child(
                        input()
                            .test_id("shortcut-keys")
                            .placeholder("or type alt+shift+space".to_owned())
                            .auto_focus(true)
                            .value(move || typed.get())
                            .on_change(move |t: &str| typed.set(t.to_owned()))
                            .on_submit(move |t: &str| {
                                typed.set(String::new());
                                match state::keystroke_text(t) {
                                    Ok(k) => state::set_shortcut(Some(k)),
                                    Err(e) => settings().update(|s| s.note = Some(e)),
                                }
                            })
                            .w(px(140.0))
                            .px_2()
                            .py_1()
                            .border_1()
                            .border_color(move || theme().input)
                            .rounded(move || theme().radius)
                            .text_color(move || theme().foreground),
                    )
            },
        ))
        .child(
            button()
                .on_press(|| {
                    settings().update(|s| {
                        s.recording = !s.recording;
                        s.note = None;
                    })
                })
                .test_id("record-shortcut")
                .px_3()
                .py_1()
                .rounded(move || theme().radius)
                .border_1()
                .border_color(move || theme().input)
                .child(
                    text(move || {
                        if settings().with(|s| s.recording) {
                            "Cancel".to_owned()
                        } else {
                            "Record".to_owned()
                        }
                    })
                    .text_color(move || theme().foreground),
                ),
        )
}

fn small(label: &'static str, test: &'static str, f: impl Fn() + 'static) -> impl IntoElement {
    button()
        .on_press(f)
        .test_id(test)
        .px_3()
        .py_1()
        .rounded(move || theme().radius)
        .border_1()
        .border_color(move || theme().input)
        .child(text(label).text_color(move || theme().foreground))
}

/// Auto-lock: one button per choice, the one in force marked.
fn auto_lock_section() -> impl IntoElement {
    let current = move || {
        settings().with(|s| s.version);
        state::auto_lock_choice()
    };
    let mut row = view().flex_row().flex_wrap().gap_2();
    for choice in AutoLock::CHOICES {
        let test: &'static str = match choice {
            AutoLock::Never => "auto-lock-never",
            AutoLock::Minutes(m) => Box::leak(format!("auto-lock-{m}").into_boxed_str()),
        };
        row = row.child(
            button()
                .on_press(move || state::set_auto_lock(choice))
                .test_id(test)
                .px_3()
                .py_1()
                .rounded(move || theme().radius)
                .border_1()
                .border_color(move || theme().input)
                .bg(move || {
                    if current() == Some(choice) {
                        theme().muted
                    } else {
                        theme().background
                    }
                })
                .child(text(choice.label()).text_color(move || theme().foreground)),
        );
    }
    view()
        .gap_2()
        .pt_3()
        .child(text("Lock after the Mac is idle for").text_color(move || theme().foreground))
        .child(row)
        .child(
            text(move || {
                settings()
                    .with(|s| s.auto_lock_note.clone())
                    .unwrap_or_else(|| match current() {
                        Some(c) => format!("Now: {}.", c.label()),
                        None => "Now: 15 minutes (the default).".to_owned(),
                    })
            })
            .test_id("auto-lock-note")
            .text_color(move || theme().muted_foreground),
        )
        .child(
            text("It also locks when the Mac sleeps, and on Lock (⌘L).")
                .text_color(move || theme().muted_foreground),
        )
}

/// Charlotte: lisette's rows in Charlotte's panel, off unless turned on.
fn charlotte_section() -> impl IntoElement {
    let on = move || {
        settings().with(|s| s.version);
        crate::charlotte::enabled()
    };
    view()
        .gap_2()
        .pt_3()
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    text("Show in Charlotte")
                        .flex_1()
                        .text_color(move || theme().foreground),
                )
                .child(
                    button()
                        .on_press(move || crate::charlotte::set_enabled(!on()))
                        .test_id("charlotte-toggle")
                        .px_3()
                        .py_1()
                        .rounded(move || theme().radius)
                        .border_1()
                        .border_color(move || theme().input)
                        .bg(move || {
                            if on() {
                                theme().muted
                            } else {
                                theme().background
                            }
                        })
                        .child(
                            text(move || if on() { "On" } else { "Off" })
                                .text_color(move || theme().foreground),
                        ),
                ),
        )
        .child(
            text(move || {
                settings()
                    .with(|s| s.charlotte_note.clone())
                    .unwrap_or_else(|| {
                        if on() {
                            "On.".to_owned()
                        } else {
                            "Off.".to_owned()
                        }
                    })
            })
            .test_id("charlotte-note")
            .text_color(move || theme().muted_foreground),
        )
        .child(
            text(
                "Charlotte (signed by the same developer as lisette) can then list your \
                 items and ask lisette to copy one. Passwords never leave lisette.",
            )
            .text_color(move || theme().muted_foreground),
        )
}
