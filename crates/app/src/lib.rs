//! The lisette desktop app.
//!
//! Pages: sign in (email, master password, KDF settings), a code prompt for
//! two-step or new-device checks, the vault (search, list, details), and the
//! lock page, which unlocks again without the server.

pub mod biometrics;
pub mod charlotte;
pub mod clipboard;
mod editor;
mod focus;
mod generator;
mod idle;
mod provider;
mod quick;
mod settings;
mod state;
pub mod tokens;

use lisette_core::Kdf;
use nsh_base::{button, input, theme};
use nsh_core::{
    desktop::{MenuRole, QuitMode},
    element::{
        KeyOptions, Position,
        desktop::{
            MenuItem, on_reopen, set_application_menu, set_quit_mode, set_tray, tray, window,
        },
        on_host_event,
    },
    keymap::When,
    prelude::*,
};
pub use state::{AppConfig, configure};
use state::{Page, list_state, ui};

/// The app's root.
#[component]
pub fn App() -> impl IntoElement {
    state::set_root_owner(Owner::current());
    state::load_cache();
    on_key("mod+l", |_| state::lock());
    on_key("mod+r", |_| state::sync_now());
    // Waking from sleep locks: timers do not count the time asleep.
    let seen_wakes = std::cell::Cell::new(None::<u32>);
    effect(move || {
        let wakes = wake_count();
        match seen_wakes.get() {
            Some(before) if before != wakes => state::lock(),
            _ => {}
        }
        seen_wakes.set(Some(wakes));
    });
    let page = computed(move || ui().with(|u| u.page));
    effect(move || state::follow_quick(page.get()));
    // Charlotte hears every lock, unlock and sign-out.
    effect(move || charlotte::page_changed(page.get()));
    charlotte::mount();
    // Quick access from the menu bar's app menu (and from the host, for
    // tests and later the tray). It has no keyboard shortcut unless one is
    // set in Settings.
    on_host_event("lisette.quick-access", |_| state::open_quick());
    on_host_event("lisette.generator", |_| state::open_generator());
    set_application_menu(vec![
        MenuItem::submenu(
            "lisette",
            [
                MenuItem::role(MenuRole::About),
                MenuItem::separator(),
                MenuItem::new("Settings…")
                    .shortcut("mod+,")
                    .on_select(state::open_settings),
                MenuItem::separator(),
                MenuItem::new("Quick Access").on_select(state::open_quick),
                MenuItem::new("Password Generator…").on_select(state::open_generator),
                MenuItem::new("Open lisette").on_select(state::show_main),
                MenuItem::separator(),
                MenuItem::role(MenuRole::Hide),
                MenuItem::role(MenuRole::HideOthers),
                MenuItem::role(MenuRole::ShowAll),
                MenuItem::separator(),
                MenuItem::role(MenuRole::Quit),
            ],
        ),
        MenuItem::submenu(
            "Edit",
            [
                MenuItem::role(MenuRole::Undo),
                MenuItem::role(MenuRole::Redo),
                MenuItem::separator(),
                MenuItem::role(MenuRole::Cut),
                MenuItem::role(MenuRole::Copy),
                MenuItem::role(MenuRole::Paste),
                MenuItem::role(MenuRole::SelectAll),
            ],
        ),
        MenuItem::submenu(
            "Window",
            [
                MenuItem::role(MenuRole::Minimize),
                MenuItem::role(MenuRole::Zoom),
                MenuItem::separator(),
                MenuItem::role(MenuRole::Close),
            ],
        ),
    ]);
    // Closing the window keeps lisette in the menu bar; Quit quits.
    set_quit_mode(QuitMode::Explicit);
    on_reopen(state::show_main);
    effect(move || {
        let open = page.get() == Page::Vault;
        set_tray(
            tray().icon(TRAY_ICON).tooltip("lisette").menu([
                MenuItem::new("Quick Access").on_select(state::open_quick),
                MenuItem::new("Password Generator…").on_select(state::open_generator),
                MenuItem::new("Open lisette").on_select(state::show_main),
                MenuItem::separator(),
                MenuItem::new("Sync Now")
                    .disabled(!open)
                    .on_select(state::sync_now),
                MenuItem::new("Lock").disabled(!open).on_select(state::lock),
                MenuItem::separator(),
                MenuItem::new("Settings…").on_select(state::open_settings),
                MenuItem::role(MenuRole::Quit).label("Quit lisette"),
            ]),
        );
    });
    state::load_shortcut();
    view()
        .child(main_window(page))
        .child(quick::quick_window())
        .child(settings::settings_window())
        .child(generator::generator_window())
}

/// The menu bar icon: a key, drawn as a template (macOS colors it).
const TRAY_ICON: &str = "data:image/svg+xml;base64,PHN2ZyB4bWxucz0naHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmcnIHZpZXdCb3g9JzAgMCAxNiAxNicgd2lkdGg9JzE2JyBoZWlnaHQ9JzE2Jz48Y2lyY2xlIGN4PSc1JyBjeT0nOCcgcj0nMy4yJyBmaWxsPSdub25lJyBzdHJva2U9J2JsYWNrJyBzdHJva2Utd2lkdGg9JzEuNicvPjxwYXRoIGQ9J004LjIgOEgxNC41TTEyIDhWMTAuNU0xNC41IDhWMTEnIHN0cm9rZT0nYmxhY2snIHN0cm9rZS13aWR0aD0nMS42JyBzdHJva2UtbGluZWNhcD0ncm91bmQnIGZpbGw9J25vbmUnLz48L3N2Zz4=";

fn main_window(page: Memo<Page>) -> impl IntoElement {
    window()
        .id("main")
        .open(move || state::main_shown().with(|m| m.0))
        .on_open_change(|c| {
            if !c.open {
                state::main_shown().set(state::MainShown(false));
                // A re-prompt holds only while its item is on screen.
                state::forget_master();
            }
        })
        .title("lisette")
        .default_size(size(px(1080.0), px(640.0)))
        .content(move || {
            view()
                .flex_1()
                .bg(move || theme().background)
                .child(dynamic(move || match page.get() {
                    Page::SignIn => sign_in_page().into_element(),
                    Page::Working => working_page().into_element(),
                    Page::Code => code_page().into_element(),
                    Page::Locked => locked_page().into_element(),
                    Page::Vault => vault_page().into_element(),
                }))
        })
}

fn field(placeholder: &str) -> nsh_core::element::Input {
    input()
        .placeholder(placeholder.to_owned())
        .px_3()
        .py_2()
        .border_1()
        .border_color(move || theme().input)
        .rounded(move || theme().radius)
        .text_color(move || theme().foreground)
}

fn primary_button(label: &'static str, on_press: impl Fn() + 'static) -> impl IntoElement {
    button()
        .on_press(on_press)
        .px_4()
        .py_2()
        .rounded(move || theme().radius)
        .bg(move || theme().primary)
        .active(|s| s.opacity(0.6))
        .child(text(label).text_color(move || theme().primary_foreground))
}

fn plain_button(label: &'static str, on_press: impl Fn() + 'static) -> impl IntoElement {
    button()
        .on_press(on_press)
        .px_4()
        .py_2()
        .rounded(move || theme().radius)
        .border_1()
        .border_color(move || theme().input)
        .active(|s| s.opacity(0.6))
        .child(text(label).text_color(move || theme().foreground))
}

/// A muted line whose text follows the signals it reads.
fn muted_line(content: impl Fn() -> String + 'static) -> nsh_core::element::Text {
    text(content).text_color(move || theme().muted_foreground)
}

fn muted(content: impl Into<String>) -> impl IntoElement {
    text(content.into()).text_color(move || theme().muted_foreground)
}

fn error_line() -> impl IntoElement {
    when(
        move || ui().with(|u| u.error.is_some()),
        || {
            text(move || ui().with(|u| u.error.clone().unwrap_or_default()))
                .test_id("error")
                .text_color(move || theme().destructive)
        },
    )
}

fn centered(content: impl IntoElement) -> impl IntoElement {
    view()
        .flex_1()
        .items_center()
        .justify_center()
        .p_6()
        .child(view().w(px(360.0)).gap_3().child(content))
}

fn sign_in_page() -> impl IntoElement {
    let draft = state::draft();
    let submit = move || {
        let (email, text) = draft.with_untracked(|d| (d.email.clone(), d.kdf.clone()));
        let parsed = if text.trim().is_empty() {
            None
        } else {
            match text.parse::<Kdf>() {
                Ok(k) => Some(k),
                Err(e) => {
                    ui().update(|u| u.error = Some(format!("KDF settings: {e}")));
                    return;
                }
            }
        };
        state::sign_in(email, parsed);
    };
    centered(
        view()
            .gap_3()
            .child(
                text("Sign in to Bitwarden")
                    .text_color(move || theme().foreground)
                    .text_lg(),
            )
            .child(
                field("Email")
                    .test_id("email")
                    .value(move || draft.with(|d| d.email.clone()))
                    .on_change(move |s: &str| draft.update(|d| d.email = s.to_owned())),
            )
            .child(
                field("Master password")
                    .test_id("password")
                    .masked(true)
                    .auto_focus(true)
                    .on_change(|s: &str| state::set_password(s))
                    .on_submit(move |_: &str| submit()),
            )
            .child(
                field("KDF, e.g. argon2id:3:64:4")
                    .test_id("kdf")
                    .value(move || draft.with(|d| d.kdf.clone()))
                    .on_change(move |s: &str| draft.update(|d| d.kdf = s.to_owned())),
            )
            .child(muted(
                "From the web vault: Settings → Security → Keys. bitwarden.com hides an account's \
                 real settings from apps other than its website, so lisette asks for them once.",
            ))
            .child(primary_button("Sign in", submit))
            .child(error_line()),
    )
}

fn working_page() -> impl IntoElement {
    centered(
        text(move || ui().with(|u| u.message.clone())).text_color(move || theme().muted_foreground),
    )
}

fn code_page() -> impl IntoElement {
    centered(
        view()
            .gap_3()
            .child(
                text(move || ui().with(|u| u.message.clone()))
                    .text_color(move || theme().foreground),
            )
            .child(
                field("Code")
                    .test_id("code")
                    .auto_focus(true)
                    .on_change(|s: &str| state::set_code(s))
                    .on_submit(|_: &str| state::submit_code()),
            )
            .child(
                view()
                    .flex_row()
                    .gap_2()
                    .child(primary_button("Continue", state::submit_code))
                    .child(plain_button("Cancel", state::cancel_sign_in)),
            ),
    )
}

fn locked_page() -> impl IntoElement {
    centered(
        view()
            .gap_3()
            .child(
                text("lisette is locked")
                    .text_color(move || theme().foreground)
                    .text_lg(),
            )
            .child(
                text(move || {
                    ui().with(|u| u.synced_at)
                        .map(|t| {
                            format!("Vault synced {}. Unlocking works offline.", state::ago(t))
                        })
                        .unwrap_or_default()
                })
                .test_id("synced")
                .text_color(move || theme().muted_foreground),
            )
            .child(
                field("Master password")
                    .test_id("password")
                    .masked(true)
                    .auto_focus(true)
                    .on_change(|s: &str| state::set_password(s))
                    .on_submit(|_: &str| state::unlock()),
            )
            .child(
                view()
                    .flex_row()
                    .gap_2()
                    .child(primary_button("Unlock", state::unlock))
                    .child(when(
                        move || ui().with(|u| u.touch_id_on && u.password_since_launch),
                        || plain_button("Unlock with Touch ID", state::unlock_touch_id),
                    ))
                    .child(plain_button("Sign out", state::sign_out)),
            )
            .child(when(
                move || ui().with(|u| u.touch_id_on && !u.password_since_launch),
                || muted("Touch ID unlock works after the first unlock with the master password."),
            ))
            .child(error_line()),
    )
}

fn vault_page() -> impl IntoElement {
    let rows = computed(move || {
        ui().with(|u| u.version);
        let (q, c) = list_state().with(|l| (l.query.clone(), l.category.clone()));
        state::list(&c, &q)
    });
    let count = move || rows.with(|r| r.len());
    let selected = computed(move || {
        let i = list_state().with(|l| l.selected);
        rows.with(|r| r.get(i).cloned())
    });
    on_key("mod+n", |_| state::new_item());
    // The list's keys work in the search field too (When::Always), which
    // also takes them from any text field. So they exist only while the
    // editor is closed: there Return, the arrows and Escape are the
    // fields' own.
    let editing = computed(move || state::editor().with(|e| e.open));
    // Nor while an item's master password re-prompt asks: Return there
    // submits it.
    let asking = computed(move || state::reprompt().with(|r| r.asking.is_some()));
    let list_keys = when(
        move || !editing.get() && !asking.get(),
        move || {
            list_key_bindings(rows, selected);
            view()
        },
    );

    view()
        .flex_1()
        .on_key_down(|_: &KeyEvent| state::activity())
        .on_mouse_move(|_: &MouseEvent| state::activity())
        .on_press_down(|_: &PressEvent| state::activity())
        .child(list_keys)
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .p_3()
                .child(
                    field("Search")
                        .test_id("search")
                        .auto_focus(true)
                        .flex_1()
                        .value(move || list_state().with(|l| l.query.clone()))
                        .on_change(move |s: &str| {
                            list_state().update(|l| {
                                l.query = s.to_owned();
                                l.selected = 0;
                            });
                        }),
                )
                .child(when(
                    move || ui().with(|u| u.touch_id_available),
                    || {
                        button()
                            .on_press(state::toggle_touch_id)
                            .test_id("touch-id-toggle")
                            .px_4()
                            .py_2()
                            .rounded(move || theme().radius)
                            .border_1()
                            .border_color(move || theme().input)
                            .active(|s| s.opacity(0.6))
                            .child(
                                text(move || {
                                    if ui().with(|u| u.touch_id_on) {
                                        "Touch ID: on"
                                    } else {
                                        "Touch ID: off"
                                    }
                                })
                                .text_color(move || theme().foreground),
                            )
                    },
                ))
                .child(plain_button("New", state::new_item))
                .child(plain_button("Sync now", state::sync_now))
                .child(plain_button("Lock", state::lock)),
        )
        .child(
            text(move || ui().with(|u| u.notice.clone().unwrap_or_default()))
                .test_id("notice")
                .text_color(move || theme().muted_foreground)
                .px_3()
                .pb_1(),
        )
        .child(
            view()
                .flex_1()
                .flex_row()
                .child(sidebar())
                .child(
                    view()
                        .w(px(300.0))
                        .child(
                            text(move || {
                                let synced = ui()
                                    .with(|u| u.synced_at)
                                    .map(state::ago)
                                    .unwrap_or_default();
                                format!(
                                    "{} of {} items · synced {synced}",
                                    count(),
                                    state::item_count()
                                )
                            })
                            .text_color(move || theme().muted_foreground)
                            .px_3()
                            .pb_1(),
                        )
                        .child(when(
                            move || {
                                list_state().with(|l| {
                                    !l.query.trim().is_empty() && l.category != Category::All
                                })
                            },
                            || muted("Searching all items").into_element(),
                        ))
                        .child(when(
                            move || ui().with(|u| u.sync_note.is_some()),
                            move || {
                                text(move || ui().with(|u| u.sync_note.clone().unwrap_or_default()))
                                    .test_id("sync-note")
                                    .text_color(move || theme().muted_foreground)
                                    .px_3()
                                    .pb_1()
                            },
                        ))
                        .child(
                            virtual_list(count, move |at: Position| row(at, rows))
                                .keys(move || {
                                    rows.with(|r| {
                                        r.iter().map(|e| e.id.clone()).collect::<Vec<_>>()
                                    })
                                })
                                .estimated_item_size(px(48.0))
                                .flex_1(),
                        ),
                )
                .child({
                    let editing = computed(move || state::editor().with(|e| e.open));
                    dynamic(move || {
                        if editing.get() {
                            editor::editor_pane().into_element()
                        } else {
                            detail(selected).into_element()
                        }
                    })
                }),
        )
}

use lisette_client::items::Category;
use state::Field;

/// Down/Up move the selection, Escape clears the search, Return copies the
/// password, ⌘U the username, ⌘T the code: even from the search field.
fn list_key_bindings(
    rows: Memo<Vec<lisette_client::items::Entry>>,
    selected: Memo<Option<lisette_client::items::Entry>>,
) {
    let always = |repeat| KeyOptions {
        when: When::Always,
        repeat,
        ..Default::default()
    };
    on_key_with("down", always(true), move |_| {
        let n = rows.with(|r| r.len());
        list_state().update(|l| l.selected = (l.selected + 1).min(n.saturating_sub(1)));
    });
    on_key_with("up", always(true), move |_| {
        list_state().update(|l| l.selected = l.selected.saturating_sub(1))
    });
    on_key_with("escape", always(false), move |_| {
        list_state().update(|l| {
            l.query.clear();
            l.selected = 0;
        });
    });
    for (key, field) in [
        ("enter", Field::Password),
        ("mod+u", Field::Username),
        ("mod+t", Field::Totp),
    ] {
        on_key_with(key, always(false), move |_| {
            if let Some(id) = selected.with_untracked(|e| e.as_ref().map(|e| e.id.clone())) {
                state::copy(field, &id);
            }
        });
    }
}

/// A `&'static str` for a test id made at run time, made once per text.
fn static_id(text: String) -> &'static str {
    thread_local! {
        static IDS: std::cell::RefCell<std::collections::HashSet<&'static str>> =
            Default::default();
    }
    IDS.with(|ids| {
        let mut ids = ids.borrow_mut();
        if let Some(id) = ids.get(text.as_str()) {
            return *id;
        }
        let id: &'static str = Box::leak(text.into_boxed_str());
        ids.insert(id);
        id
    })
}

fn category_id(c: &Category) -> &'static str {
    use lisette_client::items::Kind;
    match c {
        Category::All => "cat-all",
        Category::Favorites => "cat-favorites",
        Category::NoFolder => "cat-no-folder",
        Category::Kind(k) => match k {
            Kind::Login => "cat-logins",
            Kind::Note => "cat-notes",
            Kind::Card => "cat-cards",
            Kind::Identity => "cat-identities",
            Kind::SshKey => "cat-ssh-keys",
            Kind::Other => "cat-other",
        },
        Category::Folder(id) => static_id(format!("cat-folder-{id}")),
        Category::Collection(id) => static_id(format!("cat-collection-{id}")),
    }
}

/// The sidebar: all items, favorites, kinds, folders, collections, each
/// with its count. Choosing one clears the search.
fn sidebar() -> impl IntoElement {
    let items = computed(move || {
        ui().with(|u| u.version);
        state::sidebar()
    });
    scroll().w(px(190.0)).child(dynamic(move || {
        let mut col = view().gap_1().p_2();
        for item in items.get() {
            if let Some(h) = item.heading {
                col = col.child(muted(h).into_element());
            }
            let c = item.category.clone();
            let chosen = c.clone();
            col = col.child(
                button()
                    .on_press(move || {
                        list_state().update(|l| {
                            l.category = c.clone();
                            l.query.clear();
                            l.selected = 0;
                        })
                    })
                    .test_id(category_id(&item.category))
                    .flex_row()
                    .justify_between()
                    .gap_2()
                    .px_2()
                    .py_1()
                    .rounded(move || theme().radius)
                    .bg(move || {
                        if list_state().with(|l| l.category == chosen) {
                            theme().muted
                        } else {
                            theme().background
                        }
                    })
                    .child(
                        text(item.label.clone())
                            .text_color(move || theme().foreground)
                            .truncate(),
                    )
                    .child(muted(item.count.to_string())),
            );
        }
        col.into_element()
    }))
}

fn row(at: Position, rows: Memo<Vec<lisette_client::items::Entry>>) -> impl IntoElement {
    let entry = computed(move || rows.with(|r| r.get(at.index()).cloned()));
    let is_selected = move || list_state().with(|l| l.selected) == at.index();
    button()
        .on_press(move || list_state().update(|l| l.selected = at.index()))
        .px_3()
        .py_2()
        .bg(move || {
            if is_selected() {
                theme().muted
            } else {
                theme().background
            }
        })
        .child(
            text(move || entry.with(|e| e.as_ref().map(|e| e.name.clone()).unwrap_or_default()))
                .text_color(move || theme().foreground)
                .truncate(),
        )
        .child(
            text(move || {
                entry.with(|e| {
                    e.as_ref()
                        .map(|e| {
                            e.username
                                .clone()
                                .or_else(|| e.host.clone())
                                .unwrap_or_else(|| e.kind.label().to_owned())
                        })
                        .unwrap_or_default()
                })
            })
            .text_color(move || theme().muted_foreground)
            .truncate(),
        )
}

/// One labelled line of the details pane, with optional buttons.
fn detail_row(
    label: &'static str,
    value: impl IntoElement,
    buttons: impl IntoElement,
) -> impl IntoElement {
    view().gap_1().child(muted(label)).child(
        view()
            .flex_row()
            .items_center()
            .justify_between()
            .gap_2()
            .child(value)
            .child(buttons),
    )
}

fn small_button(
    label: impl Fn() -> String + 'static,
    test: &'static str,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    button()
        .on_press(on_press)
        .test_id(test)
        .px_2()
        .py_1()
        .rounded(move || theme().radius)
        .border_1()
        .border_color(move || theme().input)
        .active(|s| s.opacity(0.6))
        .child(text(label).text_color(move || theme().foreground))
}

/// In place of an item's password, code and notes while it asks for the
/// master password: a button until something is asked of it, then the
/// field (which takes the focus then, not as the list moves past).
fn reprompt_box() -> impl IntoElement {
    let asking = move || state::reprompt().with(|r| r.asking.is_some());
    view()
        .gap_2()
        .test_id("reprompt")
        .child(muted(
            "This item asks for your master password before its password, code and notes show.",
        ))
        .child(when(
            move || !asking(),
            || {
                view().flex_row().child(small_button(
                    || "Enter master password".into(),
                    "reprompt-start",
                    state::ask_selected,
                ))
            },
        ))
        .child(when(asking, || {
            on_key_with(
                "escape",
                KeyOptions {
                    when: When::Always,
                    ..Default::default()
                },
                |_| state::cancel_master(),
            );
            view()
                .gap_2()
                .child(
                    field("Master password")
                        .test_id("reprompt-password")
                        .masked(true)
                        .auto_focus(true)
                        .on_change(|s: &str| state::set_reprompt_password(s))
                        .on_submit(|_: &str| state::submit_master()),
                )
                .child(
                    view()
                        .flex_row()
                        .gap_2()
                        .child(primary_button("Continue", state::submit_master))
                        .child(plain_button("Cancel", state::cancel_master)),
                )
                .child(when(
                    move || state::reprompt().with(|r| r.checking),
                    || muted("Checking…"),
                ))
                .child(when(
                    move || state::reprompt().with(|r| r.error.is_some()),
                    || {
                        text(move || {
                            state::reprompt().with(|r| r.error.clone().unwrap_or_default())
                        })
                        .test_id("reprompt-error")
                        .text_color(move || theme().destructive)
                    },
                ))
        }))
}

fn detail(selected: Memo<Option<lisette_client::items::Entry>>) -> impl IntoElement {
    let has = move |f: fn(&lisette_client::items::Entry) -> bool| {
        move || selected.with(|e| e.as_ref().is_some_and(f))
    };
    let id = move || selected.with_untracked(|e| e.as_ref().map(|e| e.id.clone()));
    let on_id = move |f: fn(&str)| {
        move || {
            if let Some(id) = id() {
                f(&id);
            }
        }
    };

    // Revealed password and shown notes: only while the same item is
    // selected, and only after an explicit press.
    let revealed = signal(None::<String>);
    let notes = signal(None::<String>);
    let history = signal(None::<Vec<(String, Option<String>)>>);
    effect(move || {
        let shown = selected.with(|e| e.as_ref().map(|e| e.id.clone()));
        state::item_shown(shown.as_deref());
        revealed.set(None);
        notes.set(None);
        history.set(None);
    });
    // The item asks for the master password before its secrets show.
    let locked = computed(move || {
        let approved = state::reprompt().with(|r| r.approved.clone());
        selected.with(|e| {
            e.as_ref()
                .is_some_and(|e| e.reprompt && approved.as_deref() != Some(e.id.as_str()))
        })
    });
    let secret = move |f: fn(&lisette_client::items::Entry) -> bool| {
        move || !locked.get() && selected.with(|e| e.as_ref().is_some_and(f))
    };
    let toggle_reveal = move || match revealed.get_untracked() {
        Some(_) => revealed.set(None),
        None => revealed.set(
            id().and_then(|i| state::password(&i))
                .map(|p| p.to_string()),
        ),
    };
    let toggle_history = move || match history.with_untracked(Option::is_some) {
        true => history.set(None),
        false => history.set(id().map(|i| state::password_history(&i))),
    };
    let toggle_notes = move || match notes.get_untracked() {
        Some(_) => notes.set(None),
        None => notes.set(id().and_then(|i| state::notes(&i)).map(|n| n.to_string())),
    };

    // The TOTP code, refreshed every second while an item with one is shown.
    let code = signal(None::<(String, u32)>);
    let refresh = move || {
        let c = if selected.with_untracked(|e| e.as_ref().is_some_and(|e| e.has_totp)) {
            id().and_then(|i| state::totp_code(&i))
                .map(|c| (c.code, c.remaining))
        } else {
            None
        };
        code.set(c);
    };
    effect(move || {
        selected.with(|_| ());
        locked.get();
        refresh();
    });
    set_interval(std::time::Duration::from_secs(1), refresh);

    let text_of = move |f: fn(&lisette_client::items::Entry) -> Option<String>| {
        move || selected.with(|e| e.as_ref().and_then(f).unwrap_or_default())
    };
    view()
        .flex_1()
        .p_4()
        .gap_3()
        .border_l_1()
        .border_color(move || theme().input)
        .child(
            view()
                .gap_1()
                .child(
                    text(text_of(|e| Some(e.name.clone())))
                        .test_id("detail-name")
                        .text_color(move || theme().foreground)
                        .text_lg(),
                )
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            text(move || {
                                selected.with(|e| {
                                    e.as_ref()
                                        .map(|e| {
                                            match e.folder_id.as_deref().and_then(state::folder_name) {
                                                Some(f) => format!("{} · {f}", e.kind.label()),
                                                None => e.kind.label().to_owned(),
                                            }
                                        })
                                        .unwrap_or_default()
                                })
                            })
                            .test_id("detail-kind")
                            .text_color(move || theme().muted_foreground),
                        )
                        .child(when(
                            move || selected.with(Option::is_some),
                            move || {
                                small_button(
                                    || "Edit".into(),
                                    "edit-item",
                                    on_id(state::begin_edit),
                                )
                            },
                        )),
                ),
        )
        .child(when(has(|e| e.username.is_some()), move || {
            detail_row(
                "Username",
                text(text_of(|e| e.username.clone()))
                    .test_id("detail-username")
                    .text_color(move || theme().foreground),
                small_button(
                    || "Copy".into(),
                    "copy-username",
                    on_id(|i| {
                        state::copy(Field::Username, i);
                    }),
                ),
            )
        }))
        .child(when(move || locked.get(), reprompt_box))
        .child(when(secret(|e| e.has_password), move || {
            detail_row(
                "Password",
                text(move || revealed.with(|r| r.clone().unwrap_or_else(|| "••••••••••".into())))
                    .test_id("detail-password")
                    .font_family("monospace")
                    .text_color(move || theme().foreground),
                view()
                    .flex_row()
                    .gap_1()
                    .child(small_button(
                        move || {
                            if revealed.with(Option::is_some) {
                                "Hide".into()
                            } else {
                                "Reveal".into()
                            }
                        },
                        "reveal-password",
                        toggle_reveal,
                    ))
                    .child(small_button(
                        || "Copy".into(),
                        "copy-password",
                        on_id(|i| {
                            state::copy(Field::Password, i);
                        }),
                    )),
            )
        }))
        .child(when(
            secret(|e| e.has_password && e.password_revised.is_some()),
            move || {
                muted_line(move || {
                    selected.with(|e| {
                        e.as_ref()
                            .and_then(|e| e.password_revised.as_deref())
                            .map(|d| format!("Password updated {}", state::local_time(d)))
                            .unwrap_or_default()
                    })
                })
                .test_id("password-updated")
            },
        ))
        .child(when(secret(|e| e.history_count > 0), move || {
            view()
                .gap_1()
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(view().flex_1().child(muted_line(move || {
                            selected.with(|e| {
                                format!(
                                    "Password history ({})",
                                    e.as_ref().map_or(0, |e| e.history_count)
                                )
                            })
                        })))
                        .child(small_button(
                            move || {
                                if history.with(Option::is_some) {
                                    "Hide".into()
                                } else {
                                    "Show".into()
                                }
                            },
                            "show-history",
                            toggle_history,
                        )),
                )
                .child(dynamic(move || {
                    let mut col = view().gap_1();
                    for (n, (password, replaced)) in history.get().unwrap_or_default().into_iter().enumerate() {
                        col = col.child(
                            view()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .gap_2()
                                .child(
                                    view()
                                        .gap_1()
                                        .child(
                                            text(password)
                                                .test_id(static_id(format!("old-password-{n}")))
                                                .font_family("monospace")
                                                .text_color(move || theme().foreground),
                                        )
                                        .child(muted(match replaced {
                                            Some(d) => format!("Replaced {d}"),
                                            None => "Replaced at an unknown time".into(),
                                        })),
                                )
                                .child(small_button(
                                    || "Copy".into(),
                                    static_id(format!("copy-old-{n}")),
                                    move || {
                                        if let Some(i) = id() {
                                            state::copy_old_password(&i, n);
                                        }
                                    },
                                )),
                        );
                    }
                    col.into_element()
                }))
        }))
        .child(when(secret(|e| e.has_totp), move || {
            detail_row(
                "Verification code (TOTP)",
                text(move || {
                    code.with(|c| match c {
                        Some((code, left)) => format!("{code}  ·  {left} s"),
                        None => "unreadable".into(),
                    })
                })
                .test_id("detail-totp")
                .font_family("monospace")
                .text_color(move || theme().foreground),
                small_button(
                    || "Copy".into(),
                    "copy-totp",
                    on_id(|i| {
                        state::copy(Field::Totp, i);
                    }),
                ),
            )
        }))
        .child(when(has(|e| e.host.is_some()), move || {
            detail_row(
                "Website",
                text(text_of(|e| e.host.clone())).text_color(move || theme().foreground),
                view(),
            )
        }))
        .child(when(secret(|e| e.has_notes), move || {
            view()
                .gap_1()
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(view().flex_1().child(muted("Notes")))
                        .child(small_button(
                            move || {
                                if notes.with(Option::is_some) {
                                    "Hide".into()
                                } else {
                                    "Show".into()
                                }
                            },
                            "show-notes",
                            toggle_notes,
                        )),
                )
                .child(when(
                    move || notes.with(Option::is_some),
                    move || {
                        text(move || notes.with(|n| n.clone().unwrap_or_default()))
                            .test_id("detail-notes")
                            .text_color(move || theme().foreground)
                    },
                ))
        }))
        .child(muted(
            "Enter copies the password · ⌘U the username · ⌘T the code · ⌘N new item · ⌘R syncs · ⌘L locks",
        ))
}
