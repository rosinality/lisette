//! The lisette desktop app.
//!
//! Pages: sign in (email, master password, KDF settings), a code prompt for
//! two-step or new-device checks, the vault (search, list, details), and the
//! lock page, which unlocks again without the server.

mod agent;
pub mod biometrics;
#[cfg(feature = "charlotte")]
pub mod charlotte;
pub mod clipboard;
mod dnd;
mod editor;
mod focus;
mod generator;
mod icons;
mod idle;
mod look;
mod provider;
mod quick;
mod settings;
mod state;
pub mod tokens;

use lisette_core::Kdf;
use look::{Icon, color};
use nsh_base::{button, input};
use nsh_core::{
    desktop::{MenuRole, QuitMode, TitleBarOptions, TitleBarStyle, WindowAttributes},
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
#[cfg(feature = "shots")]
pub use state::Demo;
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
    #[cfg(feature = "charlotte")]
    {
        effect(move || charlotte::page_changed(page.get()));
        charlotte::mount();
    }
    agent::mount();
    // Quick access from the menu bar's app menu (and from the host, for
    // tests and later the tray). It has no keyboard shortcut unless one is
    // set in Settings.
    on_host_event("lisette.quick-access", |_| state::open_quick());
    on_host_event("lisette.generator", |_| state::open_generator());
    set_application_menu(vec![
        MenuItem::submenu(
            "Lisette",
            [
                MenuItem::role(MenuRole::About),
                MenuItem::separator(),
                MenuItem::new("Settings…")
                    .shortcut("mod+,")
                    .on_select(state::open_settings),
                MenuItem::separator(),
                MenuItem::new("Quick Access").on_select(state::open_quick),
                MenuItem::new("Password Generator…").on_select(state::open_generator),
                MenuItem::new("Open Lisette").on_select(state::show_main),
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
            tray().icon(TRAY_ICON).tooltip("Lisette").menu([
                MenuItem::new("Quick Access").on_select(state::open_quick),
                MenuItem::new("Password Generator…").on_select(state::open_generator),
                MenuItem::new("Open Lisette").on_select(state::show_main),
                MenuItem::separator(),
                MenuItem::new("Sync Now")
                    .disabled(!open)
                    .on_select(state::sync_now),
                MenuItem::new("Lock").disabled(!open).on_select(state::lock),
                MenuItem::separator(),
                MenuItem::new("Settings…").on_select(state::open_settings),
                MenuItem::role(MenuRole::Quit).label("Quit Lisette"),
            ]),
        );
    });
    state::load_shortcut();
    #[cfg(feature = "shots")]
    state::run_demo();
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
        .title("Lisette")
        // The app draws the title bar: the sidebar runs up to the top, the
        // toolbar sits beside the window controls (as in Mail or 1Password).
        .attributes(|| {
            let mut bar = TitleBarOptions::default();
            bar.style = TitleBarStyle::Hidden;
            bar.height = Some(px(TITLE_BAR));
            let mut a = WindowAttributes::default();
            a.title_bar = Some(bar);
            a
        })
        .default_size(size(px(1080.0), px(640.0)))
        .content(move || {
            view()
                .flex_1()
                .bg(color::BACKGROUND)
                .child(dynamic(move || match page.get() {
                    Page::SignIn => sign_in_page().into_element(),
                    Page::Working => working_page().into_element(),
                    Page::Code => code_page().into_element(),
                    Page::Locked => locked_page().into_element(),
                    Page::Vault => vault_page().into_element(),
                }))
        })
}

/// The height of the title bar the app draws.
const TITLE_BAR: f32 = 52.0;

fn field(placeholder: &str) -> nsh_core::element::Input {
    input()
        .placeholder(placeholder.to_owned())
        .px_3()
        .py_2()
        .border_1()
        .border_color(color::BORDER)
        .bg(color::CARD)
        .rounded(px(7.0))
        .text_color(color::TEXT)
}

fn primary_button(label: &'static str, on_press: impl Fn() + 'static) -> impl IntoElement {
    look::primary(label, on_press)
}

fn plain_button(label: &'static str, on_press: impl Fn() + 'static) -> impl IntoElement {
    look::secondary(label, on_press)
}

/// A muted line whose text follows the signals it reads.
fn muted_line(content: impl Fn() -> String + 'static) -> nsh_core::element::Text {
    text(content).text_sm().text_color(color::MUTED)
}

fn muted(content: impl Into<String>) -> nsh_core::element::Text {
    text(content.into()).text_sm().text_color(color::MUTED)
}

fn error_line() -> impl IntoElement {
    when(
        move || ui().with(|u| u.error.is_some()),
        || {
            text(move || ui().with(|u| u.error.clone().unwrap_or_default()))
                .test_id("error")
                .text_sm()
                .text_color(color::DANGER)
        },
    )
}

/// lisette's icon, for the pages before the vault opens.
fn app_icon(size: f32) -> impl IntoElement {
    use base64::Engine;
    thread_local! {
        static SRC: String = format!(
            "data:image/png;base64,{}",
            base64::engine::general_purpose::STANDARD
                .encode(include_bytes!("../../../assets/icon/AppIcon_160.png"))
        );
    }
    image(SRC.with(Clone::clone))
        .w(px(size))
        .h(px(size))
        .rounded(px(size * 0.22))
}

/// A page with one thing to do: lisette's icon over a column of fields.
fn centered(content: impl IntoElement) -> impl IntoElement {
    view()
        .flex_1()
        .items_center()
        .justify_center()
        .p_6()
        .bg(color::DETAIL)
        .window_drag(true)
        .child(
            view()
                .w(px(360.0))
                .gap_3()
                .child(view().items_center().pb_2().child(app_icon(72.0)))
                .child(content),
        )
}

fn title(t: &'static str) -> impl IntoElement {
    view().items_center().child(
        text(t)
            .text_xl()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(color::TEXT),
    )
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
            .child(title("Sign in to Bitwarden"))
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
            .child(
                text(
                    "From the web vault: Settings → Security → Keys. bitwarden.com hides an \
                     account's real settings from apps other than its website, so Lisette asks \
                     for them once.",
                )
                .text_xs()
                .text_color(color::MUTED),
            )
            .child(primary_button("Sign in", submit))
            .child(error_line()),
    )
}

fn working_page() -> impl IntoElement {
    centered(
        view()
            .items_center()
            .child(text(move || ui().with(|u| u.message.clone())).text_color(color::MUTED)),
    )
}

fn code_page() -> impl IntoElement {
    centered(
        view()
            .gap_3()
            .child(
                view().items_center().child(
                    text(move || ui().with(|u| u.message.clone()))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(color::TEXT),
                ),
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
                    .child(
                        view()
                            .flex_1()
                            .child(plain_button("Cancel", state::cancel_sign_in)),
                    )
                    .child(
                        view()
                            .flex_1()
                            .child(primary_button("Continue", state::submit_code)),
                    ),
            ),
    )
}

fn locked_page() -> impl IntoElement {
    centered(
        view()
            .gap_3()
            .child(title("Lisette is locked"))
            .child(
                view().items_center().child(
                    text(move || {
                        ui().with(|u| u.synced_at)
                            .map(|t| {
                                format!("Vault synced {}. Unlocking works offline.", state::ago(t))
                            })
                            .unwrap_or_default()
                    })
                    .test_id("synced")
                    .text_sm()
                    .text_color(color::MUTED),
                ),
            )
            .child(
                field("Master password")
                    .test_id("password")
                    .masked(true)
                    .auto_focus(true)
                    .on_change(|s: &str| state::set_password(s))
                    .on_submit(|_: &str| state::unlock()),
            )
            .child(primary_button("Unlock", state::unlock))
            .child(when(
                move || ui().with(|u| u.touch_id_on && u.password_since_launch),
                || {
                    look::secondary_icon(
                        Icon::Fingerprint,
                        "Unlock with Touch ID",
                        state::unlock_touch_id,
                    )
                },
            ))
            .child(when(
                move || ui().with(|u| u.touch_id_on && !u.password_since_launch),
                || {
                    view().items_center().child(muted(
                        "Touch ID unlock works after the first unlock with the master password.",
                    ))
                },
            ))
            .child(error_line())
            .child(
                view().items_center().pt_4().child(
                    button()
                        .on_press(state::sign_out)
                        .px_2()
                        .py_1()
                        .rounded(px(6.0))
                        .hover(|s| s.bg(color::HOVER))
                        .child(text("Sign out").text_sm().text_color(color::MUTED)),
                ),
            ),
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
    // Nor while moving to the trash is asked: Escape there cancels it, and
    // Return in its password field confirms.
    let trashing = computed(move || state::trash().with(|t| !t.ids.is_empty()));
    // Nor while a folder is named or its deletion asked.
    let foldering =
        computed(move || state::folder_edit().with(|f| f.task != state::FolderTask::Nothing));
    // Nor while the SSH agent asks: Escape there denies.
    let agent_asking = computed(move || agent::ask().with(|a| a.request != 0));
    let list_keys = when(
        move || {
            !editing.get()
                && !asking.get()
                && !trashing.get()
                && !foldering.get()
                && !agent_asking.get()
        },
        move || {
            list_key_bindings(rows, selected);
            view()
        },
    );
    let agent_keys = when(
        move || agent_asking.get(),
        || {
            on_key_with(
                "escape",
                KeyOptions {
                    when: When::Always,
                    ..Default::default()
                },
                |_| agent::deny(),
            );
            view()
        },
    );
    let trash_keys = when(
        move || trashing.get(),
        || {
            on_key_with(
                "escape",
                KeyOptions {
                    when: When::Always,
                    ..Default::default()
                },
                |_| state::cancel_trash(),
            );
            view()
        },
    );
    // A drag ends with the page (a lock, a sign-out).
    cleanup(dnd::cancel);
    // Nothing keeps naming a folder that is gone.
    effect(move || {
        ui().with(|u| u.version);
        state::forget_gone_folders();
    });
    // The chosen items are only ever ones the list shows.
    effect(move || {
        let shown: Vec<String> = rows.with(|r| r.iter().map(|e| e.id.clone()).collect());
        state::prune_marks(&shown);
    });
    let choosing = computed(move || list_state().with(|l| l.marked.len() >= 2));

    view()
        .flex_1()
        .bg(color::BACKGROUND)
        .on_key_down(|_: &KeyEvent| state::activity())
        .on_mouse_move(|_: &MouseEvent| state::activity())
        .on_press_down(|_: &PressEvent| state::activity())
        .flex_row()
        .child(list_keys)
        .child(trash_keys)
        .child(agent_keys)
        .child(dnd::drag_overlay())
        .child(agent_ask())
        .child(sidebar())
        .child(
            view()
                .flex_1()
                .child(toolbar())
                .child(
                    view()
                        .flex_1()
                        .flex_row()
                        .child(
                            view()
                                .w(px(300.0))
                                .bg(color::LIST)
                                .border_r_1()
                                .border_color(color::BORDER)
                                .child(when(
                                    move || {
                                        list_state().with(|l| {
                                            !l.query.trim().is_empty()
                                                && l.category != Category::All
                                        })
                                    },
                                    || view().px_4().pt_2().child(muted("Searching all items")),
                                ))
                                .child(when(
                                    move || ui().with(|u| u.sync_note.is_some()),
                                    move || {
                                        view()
                                            .flex_row()
                                            .items_center()
                                            .gap_2()
                                            .mx_2()
                                            .mt_2()
                                            .px_3()
                                            .py_2()
                                            .rounded(px(8.0))
                                            .bg(color::WARNING_BG)
                                            .child(look::icon(Icon::Sync, 14.0, || color::DANGER))
                                            .child(
                                                text(move || {
                                                    ui().with(|u| {
                                                        u.sync_note.clone().unwrap_or_default()
                                                    })
                                                })
                                                .test_id("sync-note")
                                                .flex_1()
                                                .text_xs()
                                                .text_color(color::TEXT),
                                            )
                                    },
                                ))
                                .child(when(
                                    move || count() == 0,
                                    move || {
                                        view().items_center().p_6().child(muted(
                                            if list_state()
                                                .with_untracked(|l| l.query.trim().is_empty())
                                            {
                                                "No items here"
                                            } else {
                                                "No items match"
                                            },
                                        ))
                                    },
                                ))
                                .child(
                                    virtual_list(count, move |at: Position| row(at, rows))
                                        .keys(move || {
                                            rows.with(|r| {
                                                r.iter().map(|e| e.id.clone()).collect::<Vec<_>>()
                                            })
                                        })
                                        .estimated_item_size(px(56.0))
                                        .flex_1(),
                                ),
                        )
                        .child({
                            let editing = computed(move || state::editor().with(|e| e.open));
                            dynamic(move || {
                                if editing.get() {
                                    editor::editor_pane().into_element()
                                } else if choosing.get() {
                                    chosen_pane().into_element()
                                } else {
                                    detail(selected).into_element()
                                }
                            })
                        }),
                )
                .child(status_bar(count)),
        )
}

/// Search, then the vault's actions.
fn toolbar() -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .gap_1()
        .px_3()
        .h(px(TITLE_BAR))
        .window_drag(true)
        .border_b_1()
        .border_color(color::BORDER)
        .child(
            view()
                .flex_1()
                .flex_row()
                .items_center()
                .gap_2()
                .pl_3()
                .mr_2()
                .rounded(px(8.0))
                .bg(color::FIELD)
                .child(look::icon(Icon::Search, 16.0, || color::MUTED))
                .child(
                    input()
                        .placeholder("Search vault".to_owned())
                        .test_id("search")
                        .auto_focus(true)
                        .flex_1()
                        .py_2()
                        .pr_3()
                        .text_color(color::TEXT)
                        .value(move || list_state().with(|l| l.query.clone()))
                        .on_change(move |s: &str| {
                            list_state().update(|l| {
                                l.query = s.to_owned();
                                l.selected = 0;
                            });
                        }),
                ),
        )
        .child(
            button()
                .on_press(state::new_item)
                .test_id("new-item")
                .flex_row()
                .items_center()
                .gap_1()
                .pl_2()
                .pr_3()
                .py_1()
                .rounded(px(7.0))
                .bg(color::ACCENT)
                .active(|s| s.opacity(0.75))
                .child(look::icon(Icon::Plus, 16.0, || color::ON_ACCENT))
                .child(
                    text("New")
                        .text_sm()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(color::ON_ACCENT),
                ),
        )
        .child(look::tool(
            Icon::Sync,
            "Sync now",
            "sync-now",
            state::sync_now,
        ))
        .child(look::tool(Icon::Lock, "Lock", "lock", state::lock))
        .child(when(
            move || ui().with(|u| u.touch_id_available),
            || {
                button()
                    .on_press(state::toggle_touch_id)
                    .test_id("touch-id-toggle")
                    .flex_row()
                    .items_center()
                    .gap_1()
                    .px_2()
                    .py_1()
                    .rounded(px(6.0))
                    .hover(|s| s.bg(color::HOVER))
                    .child(look::icon(Icon::Fingerprint, 16.0, move || {
                        if ui().with(|u| u.touch_id_on) {
                            color::ACCENT
                        } else {
                            color::MUTED
                        }
                    }))
                    .child(
                        text(move || {
                            if ui().with(|u| u.touch_id_on) {
                                "Touch ID: on"
                            } else {
                                "Touch ID: off"
                            }
                        })
                        .text_sm()
                        .text_color(color::TEXT),
                    )
            },
        ))
}

/// The bottom line: how many items show and when the vault synced, a sync
/// problem, and the last notice (copied, saved, cleared).
fn status_bar(count: impl Fn() -> usize + Copy + 'static) -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .gap_3()
        .px_3()
        .py_1()
        .border_t_1()
        .border_color(color::BORDER)
        .bg(color::SIDEBAR)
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
            .text_xs()
            .text_color(color::MUTED),
        )
        .child(view().flex_1())
        .child(
            text(move || ui().with(|u| u.notice.clone().unwrap_or_default()))
                .test_id("notice")
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(color::ACCENT),
        )
}

use lisette_client::details::FieldPath;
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
        list_state().update(|l| {
            l.marked.clear();
            l.selected = (l.selected + 1).min(n.saturating_sub(1));
        });
    });
    on_key_with("up", always(true), move |_| {
        list_state().update(|l| {
            l.marked.clear();
            l.selected = l.selected.saturating_sub(1);
        })
    });
    // Escape lets go of the chosen items first, then clears the search.
    on_key_with("escape", always(false), move |_| {
        if list_state().with_untracked(|l| !l.marked.is_empty()) {
            state::clear_marks();
            return;
        }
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
            // Several items chosen: no one item to copy from.
            if list_state().with_untracked(|l| !l.marked.is_empty()) {
                return;
            }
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

fn category_icon(c: &Category) -> Icon {
    use lisette_client::items::Kind;
    match c {
        Category::All => Icon::All,
        Category::Favorites => Icon::Star,
        Category::NoFolder => Icon::NoFolder,
        Category::Kind(k) => match k {
            Kind::Login => Icon::Login,
            Kind::Note => Icon::Note,
            Kind::Card => Icon::Card,
            Kind::Identity => Icon::Identity,
            Kind::SshKey => Icon::SshKey,
            Kind::Other => Icon::Other,
        },
        Category::Folder(_) => Icon::Folder,
        Category::Collection(_) => Icon::Collection,
    }
}

/// The sidebar: all items, favorites, kinds, folders, collections, each
/// with its count. Choosing one clears the search.
fn sidebar() -> impl IntoElement {
    let items = computed(move || {
        ui().with(|u| u.version);
        state::sidebar()
    });
    view()
        .w(px(210.0))
        .bg(color::SIDEBAR)
        .border_r_1()
        .border_color(color::BORDER)
        .child(view().h(px(TITLE_BAR)).window_drag(true))
        .child(scroll().flex_1().child(dynamic(move || {
            let mut col = view().gap(px(1.0)).px_2().pb_3();
            for item in items.get() {
                if let Some(h) = item.heading {
                    let folders = h == "Folders";
                    col = col.child(
                        view()
                            .flex_row()
                            .items_center()
                            .px_2()
                            .pt_4()
                            .pb_1()
                            .child(
                                text(h)
                                    .flex_1()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(color::FAINT),
                            )
                            .child(when(
                                move || folders,
                                || {
                                    button()
                                        .on_press(state::begin_new_folder)
                                        .test_id("new-folder")
                                        .items_center()
                                        .justify_center()
                                        .w(px(20.0))
                                        .h(px(20.0))
                                        .rounded(px(5.0))
                                        .hover(|s| s.bg(color::HOVER))
                                        .child(look::icon(Icon::Plus, 14.0, || color::MUTED))
                                },
                            )),
                    );
                    if folders {
                        col = col.child(when(
                            || state::folder_edit().with(|f| f.task == state::FolderTask::New),
                            || folder_name_field("new-folder-name"),
                        ));
                    }
                }
                let folder = match &item.category {
                    Category::Folder(id) => Some(id.clone()),
                    _ => None,
                };
                let row = {
                    let item = item.clone();
                    move || {
                        let c = item.category.clone();
                        let chosen = move || list_state().with(|l| l.category == c);
                        let pick = item.category.clone();
                        let dropped = item.category.clone();
                        let droppable = matches!(
                            item.category,
                            Category::Folder(_) | Category::NoFolder | Category::Favorites
                        );
                        button()
                            .when(droppable, |b| {
                                b.element_ref(&dnd::zone(item.category.clone()))
                            })
                            .on_press(move || {
                                list_state().update(|l| {
                                    l.category = pick.clone();
                                    l.query.clear();
                                    l.selected = 0;
                                })
                            })
                            .test_id(category_id(&item.category))
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .px_2()
                            .py(px(6.0))
                            .rounded(px(6.0))
                            .bg({
                                let chosen = chosen.clone();
                                move || {
                                    if dnd::targets(&dropped) {
                                        color::DROP
                                    } else if chosen() {
                                        color::SELECTED
                                    } else {
                                        color::SIDEBAR
                                    }
                                }
                            })
                            .hover(|s| s.bg(color::HOVER))
                            .child(look::icon(category_icon(&item.category), 16.0, {
                                let chosen = chosen.clone();
                                move || {
                                    if chosen() {
                                        color::ACCENT
                                    } else {
                                        color::MUTED
                                    }
                                }
                            }))
                            .child(
                                text(item.label.clone())
                                    .flex_1()
                                    .text_sm()
                                    .text_color(color::TEXT)
                                    .truncate(),
                            )
                            .child(
                                text(item.count.to_string())
                                    .text_xs()
                                    .text_color(color::FAINT),
                            )
                    }
                };
                col = match folder {
                    Some(id) => col.child(folder_row(id, row)),
                    None => col.child(row()),
                };
            }
            col.into_element()
        })))
}

/// The star that makes the selected item (or the chosen ones) a favorite,
/// or no longer: filled in the accent while it is one.
fn favorite_button(test: &'static str, favorite: impl Fn() -> bool + 'static) -> impl IntoElement {
    button()
        .on_press(state::toggle_favorite)
        .test_id(test)
        .items_center()
        .justify_center()
        .w(px(28.0))
        .h(px(28.0))
        .rounded(px(6.0))
        .hover(|s| s.bg(color::HOVER))
        .active(|s| s.opacity(0.6))
        .child(look::icon(Icon::Star, 16.0, move || {
            if favorite() {
                color::ACCENT
            } else {
                color::MUTED
            }
        }))
}

fn row(at: Position, rows: Memo<Vec<lisette_client::items::Entry>>) -> impl IntoElement {
    let entry = computed(move || rows.with(|r| r.get(at.index()).cloned()));
    let is_selected = move || {
        list_state().with(|l| {
            if l.marked.is_empty() {
                l.selected == at.index()
            } else {
                entry.with(|e| e.as_ref().is_some_and(|e| l.marked.contains(&e.id)))
            }
        })
    };
    // A view, not a button: its press says which modifier keys are held.
    dnd::draggable(view(), move || {
        entry.with_untracked(|e| {
            e.as_ref()
                .map(|e| dnd::What::Items(state::dragged_items(&e.id)))
        })
    })
    .on_press(move |e: &PressEvent| {
        state::press_row(at.index(), e.modifiers.cmd, e.modifiers.shift)
    })
    // By item: the list keeps a row per item as rows move.
    .test_id(static_id(format!(
        "row-{}",
        entry.with_untracked(|e| e.as_ref().map(|e| e.id.clone()).unwrap_or_default())
    )))
    .px_2()
    .py(px(1.0))
    .child(
        view()
            .flex_row()
            .items_center()
            .gap_3()
            .px_2()
            .py_2()
            .rounded(px(8.0))
            .bg(move || {
                if is_selected() {
                    color::SELECTED
                } else {
                    color::LIST
                }
            })
            .child(dynamic(move || {
                entry.with(|e| match e {
                    Some(e) => look::tile(e.kind, &e.name, e.host.as_deref(), 32.0).into_element(),
                    None => view().into_element(),
                })
            }))
            .child(
                view()
                    .flex_1()
                    .min_w(px(0.0))
                    .child(
                        text(move || {
                            entry.with(|e| e.as_ref().map(|e| e.name.clone()).unwrap_or_default())
                        })
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(color::TEXT)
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
                                            .or_else(|| state::subtitle(&e.id, e.reprompt))
                                            .unwrap_or_else(|| e.kind.label().to_owned())
                                    })
                                    .unwrap_or_default()
                            })
                        })
                        .text_sm()
                        .text_color(color::MUTED)
                        .truncate(),
                    ),
            )
            .child(when(
                move || entry.with(|e| e.as_ref().is_some_and(|e| e.favorite)),
                || look::icon(Icon::Star, 14.0, || color::ACCENT),
            )),
    )
}

/// The SSH agent's question, over the window's top: a program wants a
/// key to sign (asked here when the Mac has no Touch ID).
fn agent_ask() -> impl IntoElement {
    when(
        || agent::ask().with(|a| a.request != 0),
        || {
            // Placed as the drag badge is, with left and top: with
            // inset_0, items_center and pt instead, the native window drew
            // nothing (headless saw it either way).
            overlay()
                .focusable(false)
                .style_with(|s| s.left(px(320.0)).top(px(56.0)))
                .child(
                    view()
                        .test_id("agent-ask")
                        .w(px(440.0))
                        .gap_3()
                        .p_4()
                        .rounded(px(12.0))
                        .bg(color::CARD)
                        .border_1()
                        .border_color(color::ACCENT)
                        .shadow_md()
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_3()
                                .child(look::icon(Icon::SshKey, 20.0, || color::ACCENT))
                                .child(
                                    text(move || {
                                        agent::ask().with(|a| {
                                            format!(
                                                "\u{201c}{}\u{201d} wants to use the SSH key \u{201c}{}\u{201d}.",
                                                a.client, a.key
                                            )
                                        })
                                    })
                                    .test_id("agent-ask-text")
                                    .flex_1()
                                    .text_color(color::TEXT),
                                ),
                        )
                        .child(muted_line(|| {
                            agent::ask().with(|a| {
                                a.path.clone().unwrap_or_else(|| "(its path is unknown)".into())
                            })
                        }).test_id("agent-ask-path").font_family("monospace"))
                        .child(muted(
                            "Allow it only if you just ran ssh, git or another tool that signs with this key.",
                        ))
                        .child(
                            view()
                                .flex_row()
                                .justify_end()
                                .gap_2()
                                .child(look::secondary("Deny", agent::deny).test_id("agent-deny"))
                                .child(look::primary("Allow", agent::allow).test_id("agent-allow")),
                        ),
                )
        },
    )
}

/// A card's, an identity's or an SSH key's fields, and any item's custom
/// fields: a titled card per section. Secret rows are masked until
/// revealed (after the item's re-prompt), and copied behind it.
fn sections(
    selected: Memo<Option<lisette_client::items::Entry>>,
    revealed: Signal<Vec<(FieldPath, String)>>,
) -> impl IntoElement {
    dynamic(move || {
        ui().with(|u| u.version);
        let Some(id) = selected.with(|e| e.as_ref().map(|e| e.id.clone())) else {
            return view().into_element();
        };
        let mut col = view().gap_4();
        for section in state::sections(&id) {
            let mut card = look::card();
            for row in section.rows {
                card = card.child(section_row(&id, row, revealed));
            }
            col = col.child(
                view()
                    .gap_2()
                    .child(
                        text(section.title)
                            .px_1()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(color::FAINT),
                    )
                    .child(card),
            );
        }
        col.into_element()
    })
}

fn section_row(
    id: &str,
    row: lisette_client::details::Row,
    revealed: Signal<Vec<(FieldPath, String)>>,
) -> impl IntoElement {
    let slug = row.path.slug();
    let path = row.path;
    let value_id = static_id(format!("detail-{slug}"));
    let mono = row.mono;
    let styled = move |t: nsh_core::element::Text| {
        let t = t.test_id(value_id).text_color(color::TEXT);
        if mono { t.font_family("monospace") } else { t }
    };
    let actions = view().flex_row().gap_1();
    let field = Field::Extra {
        path,
        secret: row.secret,
    };
    let copy = {
        let id = id.to_owned();
        look::action(Icon::Copy, static_id(format!("copy-{slug}")), move || {
            state::copy(field, &id);
        })
    };
    let (value, actions) = if row.withheld {
        (muted("Hidden from you").into_element(), actions)
    } else if let Some(to) = row.linked {
        (muted(format!("Linked to {to}")).into_element(), actions)
    } else if row.secret {
        let shown =
            move || revealed.with(|r| r.iter().find(|(p, _)| *p == path).map(|(_, v)| v.clone()));
        let toggle = {
            let id = id.to_owned();
            move || {
                if revealed.with_untracked(|r| r.iter().any(|(p, _)| *p == path)) {
                    revealed.update(|r| r.retain(|(p, _)| *p != path));
                } else if state::needs_master(&id) {
                    state::ask_master(&id, state::Pending::Show);
                } else if let Some(v) = state::extra_value(&id, path) {
                    revealed.update(|r| r.push((path, v.to_string())));
                }
            }
        };
        let reveal_id = static_id(format!("reveal-{slug}"));
        let reveal = dynamic(move || {
            let glyph = if shown().is_some() {
                Icon::EyeOff
            } else {
                Icon::Eye
            };
            look::action(glyph, reveal_id, toggle.clone()).into_element()
        });
        (
            styled(text(move || shown().unwrap_or_else(|| "••••••••••".into()))).into_element(),
            actions.child(reveal).child(copy),
        )
    } else {
        let value = row.value.unwrap_or_default();
        let actions = if row.boolean {
            actions
        } else {
            actions.child(copy)
        };
        (styled(text(value)).into_element(), actions)
    };
    look::field_row(row.label, value, actions)
}

/// In place of an item's password, code and notes while it asks for the
/// master password: a button until something is asked of it, then the
/// field (which takes the focus then, not as the list moves past).
fn reprompt_box() -> impl IntoElement {
    let asking = move || state::reprompt().with(|r| r.asking.is_some());
    look::card()
        .py_3()
        .gap_3()
        .test_id("reprompt")
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_3()
                .child(look::icon(Icon::Shield, 20.0, || color::ACCENT))
                .child(view().flex_1().child(muted(
                    "This item asks for your master password before its secrets show.",
                ))),
        )
        .child(when(
            move || !asking(),
            || {
                view().flex_row().child(look::chip(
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
                        .text_sm()
                        .text_color(color::DANGER)
                    },
                ))
        }))
}

/// A folder's line in the sidebar: a right click offers Rename and Delete;
/// while renamed, a field in its place; while deleting is asked, the
/// question under it.
fn folder_row(id: String, row: impl Fn() -> nsh_base::ButtonElement + 'static) -> impl IntoElement {
    let renaming = {
        let id = id.clone();
        move || state::folder_edit().with(|f| f.task == state::FolderTask::Rename(id.clone()))
    };
    let deleting = {
        let id = id.clone();
        move || state::folder_edit().with(|f| f.task == state::FolderTask::Delete(id.clone()))
    };
    let menu_id = id.clone();
    let rename_test = static_id(format!("rename-folder-{id}"));
    view()
        .child(when(
            {
                let renaming = renaming.clone();
                move || !renaming()
            },
            move || {
                let id = menu_id.clone();
                let dragged = menu_id.clone();
                dnd::draggable(view(), move || Some(dnd::What::Folder(dragged.clone())))
                    .child(row())
                    .on_context_menu(move |_: &ContextMenuEvent| {
                        let (rename, delete) = (id.clone(), id.clone());
                        let (up, down) = (id.clone(), id.clone());
                        let (at, n) = state::folder_place(&id).unwrap_or((0, 0));
                        // Its answer (the menu closed) is not needed.
                        drop(nsh_core::element::desktop::popup_menu(vec![
                            MenuItem::new("Rename…")
                                .on_select(move || state::begin_rename_folder(&rename)),
                            MenuItem::new("Move Up")
                                .disabled(at == 0)
                                .on_select(move || state::shift_folder(&up, -1)),
                            MenuItem::new("Move Down")
                                .disabled(at + 1 >= n)
                                .on_select(move || state::shift_folder(&down, 1)),
                            MenuItem::new("Delete…")
                                .on_select(move || state::ask_delete_folder(&delete)),
                        ]));
                    })
            },
        ))
        .child(when(renaming, move || folder_name_field(rename_test)))
        .child(when(deleting, move || folder_delete_box(id.clone())))
}

/// The field a new or renamed folder's name is typed in: Return saves,
/// Escape stops.
fn folder_name_field(test: &'static str) -> impl IntoElement {
    on_key_with(
        "escape",
        KeyOptions {
            when: When::Always,
            ..Default::default()
        },
        |_| state::cancel_folder(),
    );
    view()
        .gap_1()
        .py_1()
        .child(
            input()
                .placeholder("Folder name".to_owned())
                .test_id(test)
                .auto_focus(true)
                .px_2()
                .py_1()
                .text_sm()
                .border_1()
                .border_color(color::ACCENT)
                .bg(color::CARD)
                .rounded(px(6.0))
                .text_color(color::TEXT)
                .value(move || state::folder_edit().with(|f| f.name.clone()))
                .on_change(|s: &str| state::set_folder_name(s))
                .on_submit(|_: &str| state::submit_folder()),
        )
        .child(when(
            move || state::folder_edit().with(|f| f.working),
            || muted("Saving…"),
        ))
        .child(folder_error())
}

fn folder_error() -> impl IntoElement {
    when(
        move || state::folder_edit().with(|f| f.error.is_some()),
        || {
            text(move || state::folder_edit().with(|f| f.error.clone().unwrap_or_default()))
                .test_id("folder-error")
                .text_xs()
                .text_color(color::DANGER)
        },
    )
}

/// Asks before deleting a folder; its items stay, in no folder.
fn folder_delete_box(id: String) -> impl IntoElement {
    on_key_with(
        "escape",
        KeyOptions {
            when: When::Always,
            ..Default::default()
        },
        |_| state::cancel_folder(),
    );
    let name = state::folder_name(&id).unwrap_or_default();
    let n = state::folder_count(&id);
    let items = match n {
        0 => "It is empty.".to_owned(),
        1 => "Its item moves to No folder.".to_owned(),
        n => format!("Its {n} items move to No folder."),
    };
    view()
        .gap_2()
        .mx_1()
        .my_1()
        .p_2()
        .rounded(px(8.0))
        .border_1()
        .border_color(color::BORDER)
        .bg(color::CARD)
        .test_id("folder-delete-box")
        .child(
            text(format!("Delete \u{201c}{name}\u{201d}?"))
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(color::TEXT),
        )
        .child(text(items).text_xs().text_color(color::MUTED))
        .child(folder_error())
        .child(
            view()
                .flex_row()
                .gap_2()
                .child(
                    button()
                        .on_press(state::submit_folder)
                        .test_id("folder-delete-confirm")
                        .px_3()
                        .py_1()
                        .rounded(px(6.0))
                        .bg(color::DANGER)
                        .active(|s| s.opacity(0.75))
                        .child(
                            text(move || {
                                if state::folder_edit().with(|f| f.working) {
                                    "Deleting…"
                                } else {
                                    "Delete"
                                }
                            })
                            .text_sm()
                            .text_color(color::ON_ACCENT),
                        ),
                )
                .child(
                    button()
                        .on_press(state::cancel_folder)
                        .test_id("folder-cancel")
                        .px_3()
                        .py_1()
                        .rounded(px(6.0))
                        .border_1()
                        .border_color(color::BORDER)
                        .hover(|s| s.bg(color::HOVER))
                        .child(text("Cancel").text_sm().text_color(color::TEXT)),
                ),
        )
}

/// The details pane while several items are chosen: how many, which, and
/// what can be done with them.
fn chosen_pane() -> impl IntoElement {
    const NAMED: usize = 8;
    let names = move || {
        let l = list_state().with(|l| l.clone());
        state::list(&l.category, &l.query)
            .into_iter()
            .filter(|e| l.marked.contains(&e.id))
            .collect::<Vec<_>>()
    };
    scroll().flex_1().bg(color::DETAIL).child(
        view()
            .px_6()
            .py_5()
            .gap_4()
            .child(
                text(move || format!("{} items selected", list_state().with(|l| l.marked.len())))
                    .test_id("chosen-count")
                    .text_xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(color::TEXT),
            )
            .child(dynamic(move || {
                let entries = names();
                let more = entries.len().saturating_sub(NAMED);
                let mut card = look::card().py_2();
                for e in entries.into_iter().take(NAMED) {
                    card = card.child(
                        view()
                            .flex_row()
                            .items_center()
                            .gap_3()
                            .py_1()
                            .child(look::tile(e.kind, &e.name, e.host.as_deref(), 24.0))
                            .child(
                                text(e.name.clone())
                                    .flex_1()
                                    .text_color(color::TEXT)
                                    .truncate(),
                            ),
                    );
                }
                if more > 0 {
                    card = card.child(view().py_1().child(muted(format!("and {more} more"))));
                }
                card.into_element()
            }))
            .child(when(
                move || state::trash().with(|t| t.ids.is_empty()),
                || {
                    view()
                        .flex_row()
                        .flex_wrap()
                        .gap_2()
                        .child(
                            look::secondary_icon(
                                Icon::Trash,
                                "Move to Trash",
                                state::ask_trash_chosen,
                            )
                            .test_id("trash-chosen"),
                        )
                        .child(dynamic(|| {
                            ui().with(|u| u.version);
                            let all =
                                list_state().with(|l| state::chosen_favorite(&l.marked, None));
                            let label = if all {
                                "Remove from Favorites"
                            } else {
                                "Add to Favorites"
                            };
                            look::secondary_icon(Icon::Star, label, state::toggle_favorite)
                                .test_id("favorite-chosen")
                        }))
                        .child(look::secondary("Select all", state::mark_all).test_id("mark-all"))
                        .child(
                            look::secondary("Clear selection", state::clear_marks)
                                .test_id("clear-marks"),
                        )
                },
            ))
            .child(when(
                move || state::trash().with(|t| !t.ids.is_empty()),
                trash_box,
            ))
            .child(muted(
                "⌘-click adds or removes an item, Shift-click chooses a range, Escape lets go.",
            )),
    )
}

/// Asks before moving items to the trash (and for the master password when
/// one of them asks for it).
fn trash_box() -> impl IntoElement {
    let t = state::trash;
    look::card()
        .py_3()
        .gap_3()
        .test_id("trash-box")
        .child(
            text(move || {
                t().with(|t| match t.names.as_slice() {
                    [one] => format!("Move \u{201c}{one}\u{201d} to the Trash?"),
                    names => format!("Move {} items to the Trash?", names.len()),
                })
            })
            .test_id("trash-question")
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(color::TEXT),
        )
        .child(muted(
            "Items in the Trash can be restored from the Bitwarden web vault; \
             it deletes them for good after 30 days.",
        ))
        .child(when(
            move || t().with(|t| t.needs_master),
            move || {
                view()
                    .gap_2()
                    .child(muted_line(move || {
                        if t().with(|t| t.names.len() == 1) {
                            "This item asks for your master password first.".into()
                        } else {
                            "One of them asks for your master password first.".into()
                        }
                    }))
                    .child(
                        field("Master password")
                            .test_id("trash-password")
                            .masked(true)
                            .auto_focus(true)
                            .on_change(|s: &str| state::set_trash_password(s))
                            .on_submit(|_: &str| state::confirm_trash()),
                    )
            },
        ))
        .child(when(
            move || t().with(|t| t.error.is_some()),
            move || {
                text(move || t().with(|t| t.error.clone().unwrap_or_default()))
                    .test_id("trash-error")
                    .text_sm()
                    .text_color(color::DANGER)
            },
        ))
        .child(
            view()
                .flex_row()
                .gap_2()
                .child(
                    button()
                        .on_press(state::confirm_trash)
                        .test_id("trash-confirm")
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .px_4()
                        .py_2()
                        .rounded(px(7.0))
                        .bg(color::DANGER)
                        .active(|s| s.opacity(0.75))
                        .child(look::icon(Icon::Trash, 16.0, || color::ON_ACCENT))
                        .child(
                            text(move || {
                                if t().with(|t| t.working) {
                                    "Moving…"
                                } else {
                                    "Move to Trash"
                                }
                            })
                            .text_color(color::ON_ACCENT)
                            .font_weight(FontWeight::MEDIUM),
                        ),
                )
                .child(look::secondary("Cancel", state::cancel_trash).test_id("trash-cancel")),
        )
}

/// The details pane with nothing selected: what the keys do.
fn nothing_selected() -> impl IntoElement {
    let line = |keys: &'static str, what: &'static str| {
        view()
            .flex_row()
            .gap_3()
            .child(
                view().w(px(70.0)).items_end().child(
                    text(keys)
                        .text_sm()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(color::TEXT),
                ),
            )
            .child(muted(what))
    };
    view()
        .flex_1()
        .items_center()
        .justify_center()
        .gap_4()
        .child(look::icon(Icon::Lock, 40.0, || color::FAINT))
        .child(muted("No item selected"))
        .child(
            view()
                .gap_1()
                .child(line("Return", "copies the password"))
                .child(line("⌘U", "copies the username"))
                .child(line("⌘T", "copies the code"))
                .child(line("⌘N", "makes a new item"))
                .child(line("⌘R", "syncs"))
                .child(line("⌘L", "locks")),
        )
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
    // The card's, identity's or SSH key's secret rows revealed.
    let extra_revealed = signal(Vec::<(FieldPath, String)>::new());
    effect(move || {
        let shown = selected.with(|e| e.as_ref().map(|e| e.id.clone()));
        state::item_shown(shown.as_deref());
        revealed.set(None);
        notes.set(None);
        history.set(None);
        extra_revealed.set(Vec::new());
    });
    #[cfg(feature = "shots")]
    effect(move || {
        let shown = selected.with(|e| e.as_ref().map(|e| e.id.clone()));
        if state::demo_shows_history() {
            history.set(shown.map(|i| state::password_history(&i)));
        }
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

    view()
        .flex_1()
        .bg(color::DETAIL)
        .child(when(
            move || selected.with(Option::is_none),
            nothing_selected,
        ))
        .child(when(
            move || selected.with(Option::is_some),
            move || {
                let text_of = move |f: fn(&lisette_client::items::Entry) -> Option<String>| {
                    move || selected.with(|e| e.as_ref().and_then(f).unwrap_or_default())
                };
                let header = view()
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .child(dynamic(move || {
                        selected.with(|e| match e {
                            Some(e) => {
                                look::tile(e.kind, &e.name, e.host.as_deref(), 48.0).into_element()
                            }
                            None => view().into_element(),
                        })
                    }))
                    .child(
                        view()
                            .flex_1()
                            .min_w(px(0.0))
                            .gap(px(1.0))
                            .child(
                                text(text_of(|e| Some(e.name.clone())))
                                    .test_id("detail-name")
                                    .text_xl()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(color::TEXT),
                            )
                            .child(
                                text(move || {
                                    selected.with(|e| {
                                        e.as_ref()
                                            .map(|e| {
                                                match e
                                                    .folder_id
                                                    .as_deref()
                                                    .and_then(state::folder_name)
                                                {
                                                    Some(f) => format!("{} · {f}", e.kind.label()),
                                                    None => e.kind.label().to_owned(),
                                                }
                                            })
                                            .unwrap_or_default()
                                    })
                                })
                                .test_id("detail-kind")
                                .text_sm()
                                .text_color(color::MUTED),
                            ),
                    )
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .child(favorite_button("favorite-item", move || {
                                selected.with(|e| e.as_ref().is_some_and(|e| e.favorite))
                            }))
                            .child(look::action(
                                Icon::Trash,
                                "trash-item",
                                state::ask_trash_chosen,
                            ))
                            .child(
                                look::with_icon(Icon::Edit, "Edit", on_id(state::begin_edit))
                                    .test_id("edit-item"),
                            ),
                    );

                let username = move || {
                    when(has(|e| e.username.is_some()), move || {
                        look::field_row(
                            "username",
                            text(text_of(|e| e.username.clone()))
                                .test_id("detail-username")
                                .text_color(color::TEXT)
                                .truncate(),
                            look::action(
                                Icon::Copy,
                                "copy-username",
                                on_id(|i| {
                                    state::copy(Field::Username, i);
                                }),
                            ),
                        )
                    })
                };
                let password = move || {
                    when(secret(|e| e.has_password), move || {
                        look::field_row(
                            "password",
                            view()
                                .gap_1()
                                .child(
                                    text(move || {
                                        revealed.with(|r| {
                                            r.clone().unwrap_or_else(|| "••••••••••".into())
                                        })
                                    })
                                    .test_id("detail-password")
                                    .font_family("monospace")
                                    .text_color(color::TEXT),
                                )
                                .child(when(secret(|e| e.password_revised.is_some()), move || {
                                    text(move || {
                                        selected.with(|e| {
                                            e.as_ref()
                                                .and_then(|e| e.password_revised.as_deref())
                                                .map(|d| {
                                                    format!(
                                                        "Password updated {}",
                                                        state::local_time(d)
                                                    )
                                                })
                                                .unwrap_or_default()
                                        })
                                    })
                                    .test_id("password-updated")
                                    .text_xs()
                                    .text_color(color::MUTED)
                                })),
                            view()
                                .flex_row()
                                .gap_1()
                                .child(dynamic(move || {
                                    let glyph = if revealed.with(Option::is_some) {
                                        Icon::EyeOff
                                    } else {
                                        Icon::Eye
                                    };
                                    look::action(glyph, "reveal-password", toggle_reveal)
                                        .into_element()
                                }))
                                .child(look::action(
                                    Icon::Copy,
                                    "copy-password",
                                    on_id(|i| {
                                        state::copy(Field::Password, i);
                                    }),
                                )),
                        )
                    })
                };
                let totp = move || {
                    when(secret(|e| e.has_totp), move || {
                        look::field_row(
                            "verification code",
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(
                                    text(move || {
                                        code.with(|c| match c {
                                            Some((code, _)) if code.len() == 6 => {
                                                format!("{} {}", &code[..3], &code[3..])
                                            }
                                            Some((code, _)) => code.clone(),
                                            None => "unreadable".into(),
                                        })
                                    })
                                    .test_id("detail-totp")
                                    .font_family("monospace")
                                    .text_lg()
                                    .text_color(color::TEXT),
                                )
                                .child(
                                    view().px_2().rounded(px(10.0)).bg(color::FIELD).child(
                                        text(move || {
                                            code.with(|c| c.as_ref().map(|c| format!("{} s", c.1)))
                                                .unwrap_or_default()
                                        })
                                        .test_id("totp-left")
                                        .text_xs()
                                        .text_color(color::MUTED),
                                    ),
                                ),
                            look::action(
                                Icon::Copy,
                                "copy-totp",
                                on_id(|i| {
                                    state::copy(Field::Totp, i);
                                }),
                            ),
                        )
                    })
                };
                let main_card = when(
                    move || {
                        selected.with(|e| {
                            e.as_ref().is_some_and(|e| {
                                e.username.is_some()
                                    || (!locked.get() && (e.has_password || e.has_totp))
                            })
                        })
                    },
                    move || {
                        look::card()
                            .child(username())
                            .child(password())
                            .child(totp())
                    },
                );

                let website = when(has(|e| e.host.is_some()), move || {
                    look::card().child(look::field_row(
                        "website",
                        text(text_of(|e| e.host.clone()))
                            .text_color(color::TEXT)
                            .truncate(),
                        look::action(Icon::Open, "open-website", move || {
                            if let Some(url) = id().and_then(|i| provider::website(&i)) {
                                spawn(async move {
                                    let _ = open_url(url).await;
                                });
                            }
                        }),
                    ))
                });

                // When the item was made and last changed.
                let dates = view()
                    .gap(px(2.0))
                    .px_1()
                    .child(
                        text(move || {
                            selected.with(|e| {
                                e.as_ref()
                                    .and_then(|e| e.created.as_deref())
                                    .map(|d| format!("Created {}", state::local_time(d)))
                                    .unwrap_or_default()
                            })
                        })
                        .test_id("detail-created")
                        .text_xs()
                        .text_color(color::FAINT),
                    )
                    .child(
                        text(move || {
                            selected.with(|e| {
                                e.as_ref()
                                    .and_then(|e| e.revised.as_deref())
                                    .map(|d| format!("Updated {}", state::local_time(d)))
                                    .unwrap_or_default()
                            })
                        })
                        .test_id("detail-updated")
                        .text_xs()
                        .text_color(color::FAINT),
                    );

                let history_card = when(secret(|e| e.history_count > 0), move || {
                    look::card()
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .py_2()
                                .child(look::icon(Icon::Clock, 16.0, || color::MUTED))
                                .child(view().flex_1().child(muted_line(move || {
                                    selected.with(|e| {
                                        format!(
                                            "Password history ({})",
                                            e.as_ref().map_or(0, |e| e.history_count)
                                        )
                                    })
                                })))
                                .child(look::chip(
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
                            let mut col = view();
                            for (n, (password, replaced)) in
                                history.get().unwrap_or_default().into_iter().enumerate()
                            {
                                col = col.child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .gap_2()
                                        .py_2()
                                        .border_t_1()
                                        .border_color(color::BORDER)
                                        .child(
                                            view()
                                                .flex_1()
                                                .min_w(px(0.0))
                                                .gap_1()
                                                .child(
                                                    text(password)
                                                        .test_id(static_id(format!(
                                                            "old-password-{n}"
                                                        )))
                                                        .font_family("monospace")
                                                        .text_color(color::TEXT),
                                                )
                                                .child(
                                                    text(match replaced {
                                                        Some(d) => format!("Replaced {d}"),
                                                        None => {
                                                            "Replaced at an unknown time".into()
                                                        }
                                                    })
                                                    .text_xs()
                                                    .text_color(color::MUTED),
                                                ),
                                        )
                                        .child(look::action(
                                            Icon::Copy,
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
                });

                let notes_card = when(secret(|e| e.has_notes), move || {
                    look::card()
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .py_2()
                                .child(
                                    view().flex_1().child(
                                        text("notes")
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(color::ACCENT),
                                    ),
                                )
                                .child(look::chip(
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
                                view().pb_3().child(
                                    text(move || notes.with(|n| n.clone().unwrap_or_default()))
                                        .test_id("detail-notes")
                                        .text_color(color::TEXT),
                                )
                            },
                        ))
                });

                scroll().flex_1().child(
                    view()
                        .px_6()
                        .py_5()
                        .gap_4()
                        .child(header)
                        .child(when(
                            move || state::trash().with(|t| !t.ids.is_empty()),
                            trash_box,
                        ))
                        .child(main_card)
                        .child(when(move || locked.get(), reprompt_box))
                        .child(website)
                        .child(sections(selected, extra_revealed))
                        .child(notes_card)
                        .child(history_card)
                        .child(dates),
                )
            },
        ))
}
