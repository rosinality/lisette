//! The item editor, in place of the details pane: name; a login's
//! username, password (with the generator), websites and TOTP secret; a
//! card's or an identity's fields; custom fields; notes, folder and
//! favorite. Save sends the whole item; Cancel drops the draft.

use lisette_client::{
    edit::{CustomField, Draft, FieldKind, parts},
    items::Kind,
};
use lisette_core::ssh_key::NewKey;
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

fn kind_choice(label: &'static str, test: &'static str, kind: Kind) -> impl IntoElement {
    choice(
        move || label.into(),
        test,
        move || editor().with(|e| e.draft.kind == Some(kind)),
        move || {
            if editor().with_untracked(|e| e.draft.kind == Some(kind)) {
                return;
            }
            set(|d| d.set_kind(kind));
            // A new SSH key item starts with a new Ed25519 key, as
            // Bitwarden's apps do.
            if kind == Kind::SshKey {
                state::ssh_generate(NewKey::Ed25519);
            }
        },
    )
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
                                (true, Some(Kind::Card)) => "New card",
                                (true, Some(Kind::Identity)) => "New identity",
                                (true, Some(Kind::SshKey)) => "New SSH key",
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
                        .flex_wrap()
                        .gap_2()
                        .child(kind_choice("Login", "edit-kind-login", Kind::Login))
                        .child(kind_choice("Secure note", "edit-kind-note", Kind::Note))
                        .child(kind_choice("Card", "edit-kind-card", Kind::Card))
                        .child(kind_choice(
                            "Identity",
                            "edit-kind-identity",
                            Kind::Identity,
                        ))
                        .child(kind_choice("SSH key", "edit-kind-ssh", Kind::SshKey))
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
            .child(part_fields())
            .child(when(
                || editor().with(|e| e.draft.kind == Some(Kind::SshKey)),
                ssh_key_fields,
            ))
            .child(custom_fields())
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

/// A card's or an identity's fields, one input each, secret ones masked
/// until shown. Rebuilt only when the kind changes, so typing keeps the
/// focus.
fn part_fields() -> impl IntoElement {
    let kind = computed(move || editor().with(|e| e.draft.kind));
    dynamic(move || {
        let Some((_, specs)) = kind.get().filter(|k| *k != Kind::SshKey).and_then(parts) else {
            return view().into_element();
        };
        let shown = move || editor().with(|e| e.show_password);
        let mut col = view().gap_3();
        let mut any_secret = false;
        for (i, p) in specs.iter().enumerate() {
            let secret = p.secret;
            any_secret |= secret;
            col = col.child(label(p.label)).child(
                field(static_id(format!("edit-part-{}", p.key)), p.label)
                    .masked(move || secret && !shown())
                    .value(move || {
                        editor().with(|e| {
                            e.draft
                                .parts
                                .get(i)
                                .map(|v| v.to_string())
                                .unwrap_or_default()
                        })
                    })
                    .on_change(move |t: &str| {
                        set(|d| {
                            if let Some(v) = d.parts.get_mut(i) {
                                *v = Zeroizing::new(t.to_owned());
                            }
                        })
                    }),
            );
        }
        if any_secret {
            col = col.child(view().flex_row().child(choice(
                move || {
                    if shown() {
                        "Hide hidden values".into()
                    } else {
                        "Show hidden values".into()
                    }
                },
                "edit-show-parts",
                || false,
                || editor().update(|e| e.show_password = !e.show_password),
            )));
        }
        col.into_element()
    })
}

/// The custom fields: a name and a value each (a yes/no field a switch, a
/// linked one shown, not changed), and buttons to add more. Rebuilt only
/// when the number of fields changes.
fn custom_fields() -> impl IntoElement {
    let count = computed(move || editor().with(|e| e.draft.fields.len()));
    let kind_of = move |i: usize| {
        editor().with_untracked(|e| e.draft.fields.get(i).map(|f| f.kind).unwrap_or_default())
    };
    let rows = dynamic(move || {
        let n = count.get();
        let mut col = view().gap_2();
        for i in 0..n {
            let kind = kind_of(i);
            let name = field(static_id(format!("edit-field-name-{i}")), "Field name")
                .w(px(150.0))
                .value(move || {
                    editor().with(|e| {
                        e.draft
                            .fields
                            .get(i)
                            .map(|f| f.name.to_string())
                            .unwrap_or_default()
                    })
                })
                .on_change(move |t: &str| {
                    set(|d| {
                        if let Some(f) = d.fields.get_mut(i) {
                            f.name = Zeroizing::new(t.to_owned());
                        }
                    })
                });
            let value: AnyElement = match kind {
                FieldKind::Linked => text("Linked to another field")
                    .flex_1()
                    .text_color(color::MUTED)
                    .into_element(),
                FieldKind::Boolean => {
                    let on = move || {
                        editor().with(|e| {
                            e.draft
                                .fields
                                .get(i)
                                .is_some_and(|f| f.value.as_str() == "true")
                        })
                    };
                    view()
                        .flex_1()
                        .flex_row()
                        .child(choice(
                            move || if on() { "Yes".into() } else { "No".into() },
                            static_id(format!("edit-field-toggle-{i}")),
                            on,
                            move || {
                                set(|d| {
                                    if let Some(f) = d.fields.get_mut(i) {
                                        let now = if f.value.as_str() == "true" {
                                            "false"
                                        } else {
                                            "true"
                                        };
                                        f.value = Zeroizing::new(now.into());
                                    }
                                })
                            },
                        ))
                        .into_element()
                }
                FieldKind::Text | FieldKind::Hidden => {
                    let hidden = kind == FieldKind::Hidden;
                    let input = field(static_id(format!("edit-field-value-{i}")), "Value")
                        .flex_1()
                        .masked(move || hidden && !editor().with(|e| e.show_password))
                        .value(move || {
                            editor().with(|e| {
                                e.draft
                                    .fields
                                    .get(i)
                                    .map(|f| f.value.to_string())
                                    .unwrap_or_default()
                            })
                        })
                        .on_change(move |t: &str| {
                            set(|d| {
                                if let Some(f) = d.fields.get_mut(i) {
                                    f.value = Zeroizing::new(t.to_owned());
                                }
                            })
                        });
                    if hidden {
                        input.font_family("monospace").into_element()
                    } else {
                        input.into_element()
                    }
                }
            };
            col = col.child(
                view()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(name)
                    .child(value)
                    .child(choice(
                        || "Remove".into(),
                        static_id(format!("edit-remove-field-{i}")),
                        || false,
                        move || {
                            set(|d| {
                                if i < d.fields.len() {
                                    d.fields.remove(i);
                                }
                            })
                        },
                    )),
            );
        }
        col.into_element()
    });
    let add = |label_: &'static str, test: &'static str, kind: FieldKind| {
        choice(
            move || label_.into(),
            test,
            || false,
            move || set(|d| d.fields.push(CustomField::new(kind))),
        )
    };
    // Hidden values shown while typed (a card's or identity's own switch
    // does the same for theirs).
    let any_hidden = move || {
        editor().with(|e| {
            e.draft.fields.iter().any(|f| f.kind == FieldKind::Hidden)
                && !matches!(e.draft.kind, Some(Kind::Card | Kind::Identity))
        })
    };
    let show = when(any_hidden, || {
        view().flex_row().child(choice(
            move || {
                if editor().with(|e| e.show_password) {
                    "Hide hidden values".into()
                } else {
                    "Show hidden values".into()
                }
            },
            "edit-show-fields",
            || false,
            || editor().update(|e| e.show_password = !e.show_password),
        ))
    });
    view()
        .gap_2()
        .child(label("Custom fields"))
        .child(rows)
        .child(show)
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(add(
                    "Add text field",
                    "edit-add-field-text",
                    FieldKind::Text,
                ))
                .child(add(
                    "Add hidden field",
                    "edit-add-field-hidden",
                    FieldKind::Hidden,
                ))
                .child(add(
                    "Add yes/no field",
                    "edit-add-field-boolean",
                    FieldKind::Boolean,
                )),
        )
}

/// An SSH key item's key: its public key and fingerprint shown (the
/// private key is never shown here), and a new key made or a private key
/// imported in its place.
fn ssh_key_fields() -> impl IntoElement {
    let part = |i: usize| {
        move || {
            editor().with(|e| {
                e.draft
                    .parts
                    .get(i)
                    .map(|v| v.to_string())
                    .unwrap_or_default()
            })
        }
    };
    let has_key = move || editor().with(|e| e.draft.parts.first().is_some_and(|p| !p.is_empty()));
    let busy = move || editor().with(|e| e.ssh_task.is_some());
    let importing = move || editor().with(|e| e.ssh_import);
    // An item that has a key: the buttons replace it.
    let verb = move |what: &str| {
        if has_key() {
            format!("Replace with a new {what}")
        } else {
            format!("New {what}")
        }
    };
    let replaced = move || editor().with(|e| e.ssh_replaced);
    view()
        .gap_3()
        .child(label("SSH key"))
        .child(when(has_key, move || {
            view()
                .gap_2()
                .child(
                    text(part(1))
                        .test_id("edit-ssh-public")
                        .font_family("monospace")
                        .text_sm()
                        .text_color(color::TEXT),
                )
                .child(
                    text(part(2))
                        .test_id("edit-ssh-fingerprint")
                        .font_family("monospace")
                        .text_sm()
                        .text_color(color::MUTED),
                )
        }))
        .child(when(
            move || !has_key() && !busy(),
            || text("No key yet: make one or import one.").text_sm().text_color(color::MUTED),
        ))
        .child(when(busy, || text("Making the key…").test_id("edit-ssh-busy").text_sm().text_color(color::MUTED)))
        .child(when(replaced, || {
            text("A new key: saving replaces the old one, which is not kept.")
                .test_id("edit-ssh-replaced")
                .text_sm()
                .text_color(color::DANGER)
        }))
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(choice(
                    move || verb("Ed25519 key"),
                    "edit-ssh-new-ed25519",
                    || false,
                    || state::ssh_generate(NewKey::Ed25519),
                ))
                .child(choice(
                    move || verb("RSA key (3072 bits)"),
                    "edit-ssh-new-rsa",
                    || false,
                    || state::ssh_generate(NewKey::Rsa(3072)),
                ))
                .child(choice(
                    move || {
                        if has_key() {
                            "Replace from a private key…".into()
                        } else {
                            "Import a private key…".into()
                        }
                    },
                    "edit-ssh-import",
                    importing,
                    || editor().update(|e| e.ssh_import = !e.ssh_import),
                )),
        )
        .child(when(importing, || {
            view()
                .gap_2()
                .child(
                    field("edit-ssh-text", "-----BEGIN OPENSSH PRIVATE KEY-----")
                        .multiline(true)
                        .h(px(110.0))
                        .font_family("monospace")
                        .value(move || editor().with(|e| e.ssh_text.to_string()))
                        .on_change(|t: &str| editor().update(|e| e.ssh_text = Zeroizing::new(t.to_owned()))),
                )
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(
                            field("edit-ssh-passphrase", "Passphrase, if it has one")
                                .flex_1()
                                .masked(true)
                                .value(move || editor().with(|e| e.ssh_passphrase.to_string()))
                                .on_change(|t: &str| {
                                    editor().update(|e| e.ssh_passphrase = Zeroizing::new(t.to_owned()))
                                }),
                        )
                        .child(choice(|| "Import".into(), "edit-ssh-import-go", || false, state::ssh_import)),
                )
                .child(
                    text("OpenSSH, PKCS#8 or PKCS#1 PEM; Ed25519 or RSA. It is kept without its passphrase: the vault encrypts it.")
                        .text_xs()
                        .text_color(color::MUTED),
                )
        }))
}
