//! The Settings window: the quick-access shortcut (none by default; shortcut
//! keys are crowded, so it is the person's to choose) and when the vault
//! locks by itself.

use lisette_client::config::AutoLock;
use nsh_base::{button, input};

use crate::look::color;
use nsh_core::{desktop::WindowKind, element::desktop::window, prelude::*};

use crate::state::{self, app_config, settings};

pub(crate) fn settings_window() -> impl IntoElement {
    window()
        .id("settings")
        .kind(WindowKind::Dialog)
        .title("Lisette Settings")
        .default_size(size(px(520.0), px(640.0)))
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
            // Scrolls: the sections are taller than the window. It opens
            // at the top (natively it opened scrolled down once the agent's
            // section made it taller).
            let top = element_ref();
            spawn(async move {
                timer(std::time::Duration::from_millis(100)).await;
                top.scroll_to(point(px(0.0), px(0.0)), false);
            });
            scroll()
                .element_ref(&top)
                .flex_1()
                .bg(color::BACKGROUND)
                .child(
                view()
                    .p_4()
                    .gap_3()
                    .child(text("Quick access shortcut").text_color(color::TEXT))
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(
                                text(move || {
                                    settings().with(|s| {
                                        if s.recording {
                                            "Press the keys, or type them and press Return"
                                                .to_owned()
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
                                .text_color(color::TEXT),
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
                            .text_color(color::MUTED),
                    )
                    .child(
                        text("It opens quick access from any app. Use Command, Control or Option.")
                            .text_color(color::MUTED),
                    )
                    .child(auto_lock_section())
                    .child(icons_section())
                    .child(charlotte_section())
                    .child(agent_section()),
            )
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
                            .border_color(color::BORDER)
                            .rounded(px(7.0))
                            .text_color(color::TEXT),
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
                .rounded(px(7.0))
                .border_1()
                .border_color(color::BORDER)
                .child(
                    text(move || {
                        if settings().with(|s| s.recording) {
                            "Cancel".to_owned()
                        } else {
                            "Record".to_owned()
                        }
                    })
                    .text_color(color::TEXT),
                ),
        )
}

fn small(label: &'static str, test: &'static str, f: impl Fn() + 'static) -> impl IntoElement {
    button()
        .on_press(f)
        .test_id(test)
        .px_3()
        .py_1()
        .rounded(px(7.0))
        .border_1()
        .border_color(color::BORDER)
        .child(text(label).text_color(color::TEXT))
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
                .rounded(px(7.0))
                .border_1()
                .border_color(color::BORDER)
                .bg(move || {
                    if current() == Some(choice) {
                        color::SELECTED
                    } else {
                        color::CARD
                    }
                })
                .child(text(choice.label()).text_color(color::TEXT)),
        );
    }
    view()
        .gap_2()
        .pt_3()
        .child(text("Lock after the Mac is idle for").text_color(color::TEXT))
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
            .text_color(color::MUTED),
        )
        .child(
            text("It also locks when the Mac sleeps, and on Lock (⌘L).").text_color(color::MUTED),
        )
}

/// Website icons: on unless turned off.
fn icons_section() -> impl IntoElement {
    let on = move || {
        settings().with(|s| s.version);
        app_config().config.website_icons()
    };
    view()
        .gap_2()
        .pt_3()
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(text("Show website icons").flex_1().text_color(color::TEXT))
                .child(
                    button()
                        .on_press(move || crate::icons::set_enabled(!on()))
                        .test_id("icons-toggle")
                        .px_3()
                        .py_1()
                        .rounded(px(7.0))
                        .border_1()
                        .border_color(color::BORDER)
                        .bg(move || if on() { color::SELECTED } else { color::CARD })
                        .child(
                            text(move || if on() { "On" } else { "Off" }).text_color(color::TEXT),
                        ),
                ),
        )
        .child(
            text(
                "Icons come from Bitwarden's icon service, which then learns the names of \
                 the sites in your vault (never their addresses, usernames or passwords). \
                 Lisette asks once per site and keeps them encrypted with your vault.",
            )
            .text_color(color::MUTED),
        )
}

/// Charlotte: lisette's rows in Charlotte's panel, off unless turned on.
#[cfg(not(feature = "charlotte"))]
fn charlotte_section() -> impl IntoElement {
    view()
}

#[cfg(feature = "charlotte")]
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
                .child(text("Show in Charlotte").flex_1().text_color(color::TEXT))
                .child(
                    button()
                        .on_press(move || crate::charlotte::set_enabled(!on()))
                        .test_id("charlotte-toggle")
                        .px_3()
                        .py_1()
                        .rounded(px(7.0))
                        .border_1()
                        .border_color(color::BORDER)
                        .bg(move || if on() { color::SELECTED } else { color::CARD })
                        .child(
                            text(move || if on() { "On" } else { "Off" }).text_color(color::TEXT),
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
            .text_color(color::MUTED),
        )
        .child(
            text(
                "Charlotte (signed by the same developer as Lisette) can then list your \
                 items and ask Lisette to copy one. Passwords never leave Lisette.",
            )
            .text_color(color::MUTED),
        )
}

/// The SSH agent: off unless turned on; where it listens and the lines
/// that point OpenSSH at it, to copy (lisette never edits ~/.ssh/config).
fn agent_section() -> impl IntoElement {
    let on = move || {
        settings().with(|s| s.version);
        crate::agent::enabled()
    };
    let remembers = move || {
        settings().with(|s| s.version);
        crate::agent::remembers()
    };
    let path = crate::agent::socket_path().to_string_lossy().into_owned();
    // The path has a space ("Application Support"): quoted, and with ~
    // where it is under the home folder (ssh expands it).
    let home = std::env::var("HOME").unwrap_or_default();
    let short = match path.strip_prefix(&home) {
        Some(rest) if !home.is_empty() => format!("~{rest}"),
        _ => path.clone(),
    };
    let config_line = format!("IdentityAgent \"{short}\"");
    let export_line = format!("export SSH_AUTH_SOCK=\"{path}\"");
    let line = |label: &'static str, value: String, test: &'static str| {
        let copied = value.clone();
        view()
            .gap_1()
            .child(text(label).text_xs().text_color(color::MUTED))
            .child(
                view()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(
                        text(value)
                            .test_id(test)
                            .flex_1()
                            .font_family("monospace")
                            .text_sm()
                            .text_color(color::TEXT),
                    )
                    .child(small(
                        "Copy",
                        static_test(format!("{test}-copy")),
                        move || {
                            state::copy_value(
                                "Line",
                                zeroize::Zeroizing::new(copied.clone()),
                                false,
                            )
                        },
                    )),
            )
    };
    view()
        .gap_2()
        .pt_3()
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(text("SSH agent").flex_1().text_color(color::TEXT))
                .child(
                    button()
                        .on_press(move || crate::agent::set_enabled(!on()))
                        .test_id("agent-toggle")
                        .px_3()
                        .py_1()
                        .rounded(px(7.0))
                        .border_1()
                        .border_color(color::BORDER)
                        .bg(move || if on() { color::SELECTED } else { color::CARD })
                        .child(
                            text(move || if on() { "On" } else { "Off" }).text_color(color::TEXT),
                        ),
                ),
        )
        .child(
            text(move || {
                settings()
                    .with(|s| s.ssh_agent_note.clone())
                    .unwrap_or_else(|| {
                        if on() {
                            "On.".to_owned()
                        } else {
                            "Off.".to_owned()
                        }
                    })
            })
            .test_id("agent-note")
            .text_color(color::MUTED),
        )
        .child(
            text(
                "ssh, git and other OpenSSH tools can then sign with your SSH key items, \
                 the private keys never written to disk. Every use is approved (Touch ID, \
                 or here). Items that ask for the master password are not offered.",
            )
            .text_color(color::MUTED),
        )
        .child(when(on, move || {
            view()
                .gap_2()
                .child(line(
                    "In ~/.ssh/config, under Host *:",
                    config_line.clone(),
                    "agent-config-line",
                ))
                .child(line(
                    "Or in your shell's profile:",
                    export_line.clone(),
                    "agent-export-line",
                ))
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(
                            text("Ask once per key and app, until Lisette locks")
                                .flex_1()
                                .text_color(color::TEXT),
                        )
                        .child(
                            button()
                                .on_press(move || crate::agent::set_remember(!remembers()))
                                .test_id("agent-remember")
                                .px_3()
                                .py_1()
                                .rounded(px(7.0))
                                .border_1()
                                .border_color(color::BORDER)
                                .bg(move || {
                                    if remembers() {
                                        color::SELECTED
                                    } else {
                                        color::CARD
                                    }
                                })
                                .child(
                                    text(move || if remembers() { "On" } else { "Off" })
                                        .text_color(color::TEXT),
                                ),
                        ),
                )
        }))
}

fn static_test(s: String) -> &'static str {
    crate::static_id(s)
}
