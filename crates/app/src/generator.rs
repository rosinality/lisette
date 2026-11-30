//! The password generator: a panel (random characters or EFF words, with
//! its strength in bits) shown in its own window, where Copy puts the value
//! on the clipboard and clears it later like any secret, and in the item
//! editor, where Use puts it in the password field.

use lisette_core::generator::{PASSPHRASE_WORDS, PASSWORD_LENGTHS};
use nsh_base::{button, input, theme};
use nsh_core::{desktop::WindowKind, element::desktop::window, prelude::*};
use zeroize::Zeroizing;

use crate::state::{self, Generator, generator, ui};

/// The generator window.
pub(crate) fn generator_window() -> impl IntoElement {
    window()
        .id("generator")
        .kind(WindowKind::Dialog)
        .title("Password Generator")
        .default_size(size(px(560.0), px(330.0)))
        .open(move || generator().with(|g| g.open))
        .on_open_change(|c| {
            if !c.open {
                state::forget_generated();
            }
        })
        .content(|| {
            view()
                .flex_1()
                .p_4()
                .gap_3()
                .bg(move || theme().background)
                .child(panel(view().flex_row().gap_2().child(choice(
                    || "Copy".into(),
                    "gen-copy",
                    || false,
                    || {
                        let v = generator().with_untracked(|g| g.value.clone());
                        if !v.is_empty() {
                            state::copy_value("Password", Zeroizing::new(v), true);
                        }
                    },
                ))))
                .child(
                    text(move || ui().with(|u| u.notice.clone().unwrap_or_default()))
                        .test_id("gen-notice")
                        .text_color(move || theme().muted_foreground),
                )
        })
}

/// A rough name for a strength in bits.
fn strength(bits: f64) -> &'static str {
    match bits {
        b if b < 50.0 => "weak",
        b if b < 70.0 => "fair",
        b if b < 100.0 => "strong",
        _ => "very strong",
    }
}

/// Changes the rules and draws a new value.
fn change(f: impl FnOnce(&mut Generator)) {
    generator().update(f);
    state::regenerate();
}

/// The panel: mode, the value, its strength, the rules, and `actions`
/// beside Regenerate.
pub(crate) fn panel(actions: impl IntoElement) -> impl IntoElement {
    let passphrase = move || generator().with(|g| g.passphrase);
    view()
        .gap_3()
        .child(
            view()
                .flex_row()
                .gap_2()
                .child(choice(
                    || "Password".into(),
                    "gen-mode-password",
                    move || !passphrase(),
                    || change(|g| g.passphrase = false),
                ))
                .child(choice(
                    || "Passphrase".into(),
                    "gen-mode-passphrase",
                    passphrase,
                    || change(|g| g.passphrase = true),
                )),
        )
        .child(
            text(move || generator().with(|g| g.value.clone()))
                .test_id("gen-value")
                .font_family("monospace")
                .text_color(move || theme().foreground),
        )
        .child(
            text(move || {
                generator().with(|g| {
                    let bits = if g.passphrase {
                        g.phrase.entropy_bits()
                    } else {
                        g.rules.entropy_bits()
                    };
                    match (g.passphrase, g.rules.problem()) {
                        (false, Some(p)) => format!("Cannot generate: {p}."),
                        _ => format!("About {bits:.0} bits · {}", strength(bits)),
                    }
                })
            })
            .test_id("gen-strength")
            .text_color(move || theme().muted_foreground),
        )
        .child(dynamic(move || {
            if passphrase() {
                passphrase_rules().into_element()
            } else {
                password_rules().into_element()
            }
        }))
        .child(
            view()
                .flex_row()
                .gap_2()
                .child(choice(
                    || "Regenerate".into(),
                    "gen-again",
                    || false,
                    state::regenerate,
                ))
                .child(actions),
        )
}

fn password_rules() -> impl IntoElement {
    let toggle = |label: &'static str,
                  test: &'static str,
                  get: fn(&Generator) -> bool,
                  set: fn(&mut Generator)| {
        choice(
            move || label.into(),
            test,
            move || generator().with(get),
            move || change(set),
        )
    };
    view()
        .gap_2()
        .child(stepper(
            "Length",
            ("gen-shorter", "gen-length", "gen-longer"),
            move || generator().with(|g| g.rules.length),
            |g, n| g.rules.length = n.clamp(*PASSWORD_LENGTHS.start(), *PASSWORD_LENGTHS.end()),
        ))
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(toggle(
                    "a–z",
                    "gen-lower",
                    |g| g.rules.lower,
                    |g| g.rules.lower = !g.rules.lower,
                ))
                .child(toggle(
                    "A–Z",
                    "gen-upper",
                    |g| g.rules.upper,
                    |g| g.rules.upper = !g.rules.upper,
                ))
                .child(toggle(
                    "0–9",
                    "gen-digits",
                    |g| g.rules.digits,
                    |g| g.rules.digits = !g.rules.digits,
                ))
                .child(toggle(
                    "!@#$%^&*",
                    "gen-symbols",
                    |g| g.rules.symbols,
                    |g| g.rules.symbols = !g.rules.symbols,
                ))
                .child(toggle(
                    "Avoid I l O 0 1",
                    "gen-ambiguous",
                    |g| g.rules.avoid_ambiguous,
                    |g| g.rules.avoid_ambiguous = !g.rules.avoid_ambiguous,
                )),
        )
}

fn passphrase_rules() -> impl IntoElement {
    view()
        .gap_2()
        .child(stepper(
            "Words",
            ("gen-fewer", "gen-words", "gen-more"),
            move || generator().with(|g| g.phrase.words),
            |g, n| g.phrase.words = n.clamp(*PASSPHRASE_WORDS.start(), *PASSPHRASE_WORDS.end()),
        ))
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(text("Separator").text_color(move || theme().muted_foreground))
                .child(
                    input()
                        .test_id("gen-separator")
                        .value(move || generator().with(|g| g.phrase.separator.clone()))
                        .on_change(|t: &str| {
                            // At most a few characters; an empty one is allowed.
                            let t: String = t.chars().take(3).collect();
                            change(move |g| g.phrase.separator = t);
                        })
                        .w(px(48.0))
                        .px_2()
                        .py_1()
                        .border_1()
                        .border_color(move || theme().input)
                        .rounded(move || theme().radius)
                        .text_color(move || theme().foreground),
                )
                .child(choice(
                    || "Capitalize".into(),
                    "gen-capitalize",
                    move || generator().with(|g| g.phrase.capitalize),
                    || change(|g| g.phrase.capitalize = !g.phrase.capitalize),
                ))
                .child(choice(
                    || "Add a digit".into(),
                    "gen-number",
                    move || generator().with(|g| g.phrase.number),
                    || change(|g| g.phrase.number = !g.phrase.number),
                )),
        )
}

/// − [n] + with a field that takes a typed number.
fn stepper(
    label: &'static str,
    (less, field, more): (&'static str, &'static str, &'static str),
    get: impl Fn() -> usize + Copy + 'static,
    set: fn(&mut Generator, usize),
) -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .gap_2()
        .child(text(label).text_color(move || theme().muted_foreground))
        .child(choice(
            || "−".into(),
            less,
            || false,
            move || {
                let n = get().saturating_sub(1);
                change(move |g| set(g, n))
            },
        ))
        .child(
            input()
                .test_id(field)
                .value(move || get().to_string())
                .on_submit(move |t: &str| {
                    if let Ok(n) = t.trim().parse::<usize>() {
                        change(move |g| set(g, n));
                    }
                })
                .w(px(56.0))
                .px_2()
                .py_1()
                .border_1()
                .border_color(move || theme().input)
                .rounded(move || theme().radius)
                .text_color(move || theme().foreground),
        )
        .child(choice(
            || "+".into(),
            more,
            || false,
            move || {
                let n = get() + 1;
                change(move |g| set(g, n))
            },
        ))
}

/// A small button, marked while `on` says.
pub(crate) fn choice(
    label: impl Fn() -> String + 'static,
    test: &'static str,
    on: impl Fn() -> bool + 'static,
    press: impl Fn() + 'static,
) -> impl IntoElement {
    button()
        .on_press(press)
        .test_id(test)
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
        .active(|s| s.opacity(0.6))
        .child(text(label).text_color(move || theme().foreground))
}
