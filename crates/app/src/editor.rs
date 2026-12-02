//! The item editor, in place of the details pane: name, username,
//! password (with the generator), websites, TOTP secret, notes, folder and
//! favorite. Save sends the whole item; Cancel drops the draft.

use lisette_client::{edit::Draft, items::Kind};
use nsh_base::{button, input};

use crate::look::color;
use nsh_core::prelude::*;
use zeroize::Zeroizing;

use crate::{
    generator::{choice, panel},
    state::{self, Editor, editor, generator},
    static_id,
};

fn set(f: impl FnOnce(&mut Draft)) {
    editor().update(|e| f(&mut e.draft));
}

fn field(test: &'static str, placeholder: &str) -> nsh_core::element::Input {
    input()
        .test_id(test)
        .placeholder(placeholder.to_owned())
        .px_3()
        .py_2()
        .border_1()
        .border_color(color::BORDER)
        .rounded(px(7.0))
        .text_color(color::TEXT)
}

fn label(text_: &'static str) -> impl IntoElement {
    text(text_).text_color(color::MUTED)
}

fn is_login() -> bool {
    editor().with(|e| e.draft.kind == Some(Kind::Login))
}

pub(crate) fn editor_pane() -> impl IntoElement {
    let saving = move || editor().with(|e| e.saving);
    scroll().flex_1().bg(color::DETAIL).child(
        view()
            .px_6()
            .py_5()
            .gap_3()
            .child(
                view()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .pb_1()
                    .child(
                        text(move || {
                            editor().with(|e| match (e.new, e.draft.kind) {
                                (true, Some(Kind::Note)) => "New secure note",
                                (true, _) => "New login",
                                (false, _) => "Edit item",
                            })
                        })
                        .flex_1()
                        .text_xl()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(color::TEXT),
                    )
                    .child(choice(
                        || "Cancel".into(),
                        "edit-cancel",
                        || false,
                        state::cancel_edit,
                    ))
                    .child(
                        button()
                            .on_press(state::save_edit)
                            .test_id("edit-save")
                            .px_3()
                            .py_1()
                            .rounded(px(7.0))
                            .bg(color::ACCENT)
                            .active(|s| s.opacity(0.75))
                            .child(
                                text(move || if saving() { "Saving…" } else { "Save" })
                                    .text_sm()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(color::ON_ACCENT),
                            ),
                    ),
            )
            .child(when(
                move || editor().with(|e| e.new),
                || {
                    view()
                        .flex_row()
                        .gap_2()
                        .child(choice(
                            || "Login".into(),
                            "edit-kind-login",
                            is_login,
                            || set(|d| d.kind = Some(Kind::Login)),
                        ))
                        .child(choice(
                            || "Secure note".into(),
                            "edit-kind-note",
                            move || !is_login(),
                            || set(|d| d.kind = Some(Kind::Note)),
                        ))
                },
            ))
            .child(label("Name"))
            .child(
                field("edit-name", "Name")
                    .auto_focus(true)
                    .value(move || editor().with(|e| e.draft.name.to_string()))
                    .on_change(|t: &str| set(|d| d.name = Zeroizing::new(t.to_owned()))),
            )
            .child(when(is_login, login_fields))
            .child(label("Notes"))
            .child(
                field("edit-notes", "Notes")
                    .multiline(true)
                    .h(px(90.0))
                    .value(move || editor().with(|e| e.draft.notes.to_string()))
                    .on_change(|t: &str| set(|d| d.notes = Zeroizing::new(t.to_owned()))),
            )
            .child(folder_choice())
            .child(choice(
                move || {
                    if editor().with(|e| e.draft.favorite) {
                        "★ Favorite".into()
                    } else {
                        "☆ Favorite".into()
                    }
                },
                "edit-favorite",
                move || editor().with(|e| e.draft.favorite),
                || set(|d| d.favorite = !d.favorite),
            ))
            .child(when(
                move || editor().with(|e| e.error.is_some()),
                || {
                    text(move || editor().with(|e| e.error.clone().unwrap_or_default()))
                        .test_id("edit-error")
                        .text_color(color::DANGER)
                },
            )),
    )
}

fn login_fields() -> impl IntoElement {
    let shown = move || editor().with(|e| e.show_password);
    view()
        .gap_3()
        .child(label("Username"))
        .child(
            field("edit-username", "Username")
                .value(move || editor().with(|e| e.draft.username.to_string()))
                .on_change(|t: &str| set(|d| d.username = Zeroizing::new(t.to_owned()))),
        )
        .child(label("Password"))
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    field("edit-password", "Password")
                        .flex_1()
                        .masked(move || !shown())
                        .font_family("monospace")
                        .value(move || editor().with(|e| e.draft.password.to_string()))
                        .on_change(|t: &str| set(|d| d.password = Zeroizing::new(t.to_owned()))),
                )
                .child(choice(
                    move || {
                        if shown() {
                            "Hide".into()
                        } else {
                            "Show".into()
                        }
                    },
                    "edit-show-password",
                    || false,
                    || editor().update(|e| e.show_password = !e.show_password),
                ))
                .child(choice(
                    || "Generate".into(),
                    "edit-generate",
                    move || editor().with(|e| e.show_generator),
                    || {
                        let open = !editor().with_untracked(|e| e.show_generator);
                        editor().update(|e| e.show_generator = open);
                        if open {
                            state::regenerate();
                        }
                    },
                )),
        )
        .child(when(
            move || editor().with(|e| e.show_generator),
            || {
                view()
                    .p_3()
                    .border_1()
                    .border_color(color::BORDER)
                    .rounded(px(7.0))
                    .child(panel(choice(
                        || "Use".into(),
                        "gen-use",
                        || false,
                        || {
                            let v = generator().with_untracked(|g| g.value.clone());
                            if v.is_empty() {
                                return;
                            }
                            editor().update(|e: &mut Editor| {
                                e.draft.password = Zeroizing::new(v);
                                e.show_generator = false;
                                e.show_password = true;
                            });
                        },
                    )))
            },
        ))
        .child(label("Websites"))
        .child({
            // Rebuilt only when the number of websites changes, so typing
            // keeps the focus.
            let count = computed(move || editor().with(|e| e.draft.uris.len()));
            dynamic(move || {
                let n = count.get();
                let mut col = view().gap_2();
                for i in 0..n {
                    col = col.child(
                        view()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(
                                field(static_id(format!("edit-uri-{i}")), "https://")
                                    .flex_1()
                                    .value(move || {
                                        editor().with(|e| {
                                            e.draft
                                                .uris
                                                .get(i)
                                                .map(|u| u.to_string())
                                                .unwrap_or_default()
                                        })
                                    })
                                    .on_change(move |t: &str| {
                                        set(|d| {
                                            if let Some(u) = d.uris.get_mut(i) {
                                                *u = Zeroizing::new(t.to_owned());
                                            }
                                        })
                                    }),
                            )
                            .child(choice(
                                || "Remove".into(),
                                static_id(format!("edit-remove-uri-{i}")),
                                || false,
                                move || {
                                    set(|d| {
                                        if i < d.uris.len() {
                                            d.uris.remove(i);
                                        }
                                    })
                                },
                            )),
                    );
                }
                col.into_element()
            })
        })
        .child(choice(
            || "Add website".into(),
            "edit-add-uri",
            || false,
            || set(|d| d.uris.push(Zeroizing::new(String::new()))),
        ))
        .child(label("Verification code secret (TOTP)"))
        .child(
            field("edit-totp", "Base32 secret or otpauth:// link")
                .font_family("monospace")
                .value(move || editor().with(|e| e.draft.totp.to_string()))
                .on_change(|t: &str| set(|d| d.totp = Zeroizing::new(t.to_owned()))),
        )
}

fn folder_choice() -> impl IntoElement {
    // Follows the vault: a folder added or deleted while editing.
    let row = dynamic(|| {
        state::ui().with(|u| u.version);
        folder_row().into_element()
    });
    view().gap_2().child(label("Folder")).child(row)
}

fn folder_row() -> impl IntoElement {
    let folders = state::folders();
    let current = move || editor().with(|e| e.draft.folder_id.clone());
    let mut row = view().flex_row().flex_wrap().gap_2().child(choice(
        || "No folder".into(),
        "edit-folder-none",
        move || current().is_none(),
        || set(|d| d.folder_id = None),
    ));
    for f in folders {
        let id = f.id.clone();
        let chosen = f.id.clone();
        row = row.child(choice(
            move || f.name.clone(),
            static_id(format!("edit-folder-{}", f.id)),
            move || current().as_deref() == Some(chosen.as_str()),
            move || {
                let id = id.clone();
                set(move |d| d.folder_id = Some(id))
            },
        ));
    }
    row
}
