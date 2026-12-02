//! Dragging in the sidebar's direction: list rows onto a folder, No folder
//! or Favorites (the chosen items when the row is one of them), and a
//! folder to another place among the folders.
//!
//! As nsh-base's dock tabs do: a view claims the gesture's touches once it
//! has moved [`SLOP`] (a shorter move stays a click), the sidebar's rows
//! are measured in the root view's coordinates when the drag begins, each
//! move finds what is under the pointer, and the release applies it; a
//! gesture the system takes away drops nothing.

use std::{cell::RefCell, rc::Rc};

use lisette_client::items::Category;
use nsh_core::{
    geometry::{Bounds, Point, Points},
    prelude::*,
};

use crate::{
    look::{self, Icon, color},
    state,
};

/// How far the pointer moves on a view before it drags it.
const SLOP: f32 = 4.0;

/// What is dragged.
#[derive(Clone, PartialEq, Debug)]
pub(crate) enum What {
    /// Items, by id.
    Items(Vec<String>),
    /// A folder, by id.
    Folder(String),
}

/// Where a drag would land.
#[derive(Clone, PartialEq, Debug)]
pub(crate) enum Target {
    /// Into a folder (`None`: No folder).
    Folder(Option<String>),
    /// Into Favorites.
    Favorites,
    /// A folder to this place among the others (0: first), with the line
    /// that shows it (left, top, width, in the root view).
    Place(usize, (Points, Points, Points)),
}

#[derive(Clone, Default, PartialEq)]
pub(crate) struct Drag {
    pub what: Option<What>,
    pub pointer: Point<Points>,
    pub target: Option<Target>,
}

pub(crate) fn drag() -> Signal<Drag> {
    global::<Drag>()
}

thread_local! {
    /// The sidebar's rows, for drags to measure.
    static ROWS: RefCell<Vec<(Category, ElementRef)>> = const { RefCell::new(Vec::new()) };
    /// Their bounds, measured when the drag began.
    static ZONES: RefCell<Vec<(Category, Bounds<Points>)>> = const { RefCell::new(Vec::new()) };
}

/// A ref for the sidebar's row of `category`, registered for drags to
/// measure while the view making it lives.
pub(crate) fn zone(category: Category) -> ElementRef {
    let me = element_ref();
    ROWS.with(|r| r.borrow_mut().push((category.clone(), me)));
    cleanup(move || {
        ROWS.with(|r| {
            r.borrow_mut()
                .retain(|(c, e)| !(*c == category && *e == me))
        });
    });
    me
}

/// Whether the drag would land on the sidebar's row of `category`
/// (tracked), to highlight it.
pub(crate) fn targets(category: &Category) -> bool {
    drag().with(|d| match (&d.target, category) {
        (Some(Target::Folder(Some(f))), Category::Folder(c)) => f == c,
        (Some(Target::Folder(None)), Category::NoFolder) => true,
        (Some(Target::Favorites), Category::Favorites) => true,
        _ => false,
    })
}

/// Makes `el` drag what `what` says (asked when the drag begins; `None`:
/// nothing to drag).
pub(crate) fn draggable<E: Interactive>(el: E, what: impl Fn() -> Option<What> + 'static) -> E {
    let what = Rc::new(what);
    el.claim_touches(TouchClaim::on_move().ask(move |request: &ClaimRequest| {
        if !state::can_change() {
            return;
        }
        let moved = request.event.gesture.delta;
        if moved.x.0.hypot(moved.y.0) >= SLOP {
            request.claim();
        }
    }))
    .keep_touches(true)
    .on_responder_grant(move |e: &ResponderEvent| {
        if let Some(w) = what() {
            start(w, e.page);
        }
    })
    .on_responder_move(|e: &ResponderEvent| drag_to(e.page))
    .on_responder_release(|e: &ResponderEvent| drop_at(e.page))
    .on_responder_terminate(|_: &ResponderEvent| cancel())
}

/// Dev only: a drag of `what` held over the sidebar's row of `over` (its
/// upper part), for screenshots.
#[cfg(feature = "shots")]
pub(crate) fn demo(what: What, over: Category) {
    drag().set(Drag {
        what: Some(what),
        ..Drag::default()
    });
    spawn(async move {
        // Once the sidebar is laid out.
        for _ in 0..100 {
            measure().await;
            let at = ZONES.with(|z| {
                z.borrow().iter().find(|(c, _)| *c == over).map(|(_, b)| {
                    nsh_core::geometry::point(
                        b.origin.x + b.size.width * 0.6,
                        b.origin.y + b.size.height * 0.3,
                    )
                })
            });
            if let Some(at) = at {
                drag_to(at);
                return;
            }
            timer(std::time::Duration::from_millis(50)).await;
        }
    });
}

/// A drag began at `pointer`: the sidebar's rows are measured.
fn start(what: What, pointer: Point<Points>) {
    drag().set(Drag {
        what: Some(what),
        pointer,
        target: None,
    });
    ZONES.with(|z| z.borrow_mut().clear());
    spawn(async move {
        measure().await;
        let pointer = drag().with_untracked(|d| d.what.is_some().then_some(d.pointer));
        if let Some(pointer) = pointer {
            drag_to(pointer);
        }
    });
}

/// Measures the sidebar's rows, in the root view's coordinates.
async fn measure() {
    let rows: Vec<(Category, ElementRef)> = ROWS.with(|r| r.borrow().clone());
    let pending: Vec<_> = rows.iter().map(|(c, e)| (c.clone(), e.measure())).collect();
    let mut zones = Vec::with_capacity(pending.len());
    for (category, m) in pending {
        if let Some(m) = m.await {
            zones.push((
                category,
                Bounds {
                    origin: m.page,
                    size: m.frame.size,
                },
            ));
        }
    }
    ZONES.with(|z| *z.borrow_mut() = zones);
}

fn contains(b: &Bounds<Points>, p: Point<Points>) -> bool {
    p.x >= b.origin.x
        && p.x < b.origin.x + b.size.width
        && p.y >= b.origin.y
        && p.y < b.origin.y + b.size.height
}

/// What is under `pointer` for what is dragged.
fn resolve(what: &What, pointer: Point<Points>) -> Option<Target> {
    ZONES.with(|z| {
        let zones = z.borrow();
        match what {
            What::Items(_) => zones.iter().find_map(|(c, b)| {
                if !contains(b, pointer) {
                    return None;
                }
                match c {
                    Category::Folder(id) => Some(Target::Folder(Some(id.clone()))),
                    Category::NoFolder => Some(Target::Folder(None)),
                    Category::Favorites => Some(Target::Favorites),
                    _ => None,
                }
            }),
            What::Folder(dragged) => {
                let mut folders: Vec<(&String, &Bounds<Points>)> = zones
                    .iter()
                    .filter_map(|(c, b)| match c {
                        Category::Folder(id) => Some((id, b)),
                        _ => None,
                    })
                    .collect();
                // As shown, top to bottom: a row shown again (after a
                // rename) registers after the others.
                folders.sort_by(|a, b| a.1.origin.y.0.total_cmp(&b.1.origin.y.0));
                let (first, last) = (folders.first()?.1, folders.last()?.1);
                // Over the folders, or a row's height above or below them.
                let reach = first.size.height;
                let inside = pointer.x >= first.origin.x
                    && pointer.x < first.origin.x + first.size.width
                    && pointer.y >= first.origin.y - reach
                    && pointer.y < last.origin.y + last.size.height + reach;
                if !inside {
                    return None;
                }
                let from = folders.iter().position(|(id, _)| *id == dragged)?;
                let mut others = folders.clone();
                others.remove(from);
                let centre = |b: &Bounds<Points>| b.origin.y + b.size.height * 0.5;
                let place = others.iter().filter(|(_, b)| centre(b) < pointer.y).count();
                if place == from {
                    // Where it is already.
                    return None;
                }
                let y = match place {
                    0 => others.first().map_or(first.origin.y, |(_, b)| b.origin.y),
                    n => {
                        let b = others[n - 1].1;
                        b.origin.y + b.size.height
                    }
                };
                Some(Target::Place(place, (first.origin.x, y, first.size.width)))
            }
        }
    })
}

/// The pointer moved to `pointer`.
fn drag_to(pointer: Point<Points>) {
    let Some(what) = drag().with_untracked(|d| d.what.clone()) else {
        return;
    };
    let target = resolve(&what, pointer);
    drag().update(|d| {
        d.pointer = pointer;
        d.target = target;
    });
}

/// The pointer lifted at `pointer`: what was dragged goes where it lands.
fn drop_at(pointer: Point<Points>) {
    drag_to(pointer);
    let Drag { what, target, .. } = drag().get_untracked();
    cancel();
    match (what, target) {
        (Some(What::Items(ids)), Some(Target::Folder(folder))) => state::move_items(&ids, folder),
        (Some(What::Items(ids)), Some(Target::Favorites)) => state::set_favorite(&ids, true),
        (Some(What::Folder(id)), Some(Target::Place(place, _))) => state::place_folder(&id, place),
        _ => {}
    }
}

/// Ends a drag without dropping (a lock, the page going).
pub(crate) fn cancel() {
    ZONES.with(|z| z.borrow_mut().clear());
    if drag().with_untracked(|d| d.what.is_some()) {
        drag().set(Drag::default());
    }
}

/// While a drag goes on: what is dragged, at the pointer, and for a
/// folder the line where it would go.
pub(crate) fn drag_overlay() -> impl IntoElement {
    let dragging = move || drag().with(|d| d.what.is_some());
    when(dragging, move || {
        let line = move || {
            drag().with(|d| match d.target {
                Some(Target::Place(_, line)) => Some(line),
                _ => None,
            })
        };
        let label = move || {
            drag().with(|d| match &d.what {
                Some(What::Items(ids)) if ids.len() == 1 => {
                    state::entry(&ids[0]).map(|e| e.name).unwrap_or_default()
                }
                Some(What::Items(ids)) => format!("{} items", ids.len()),
                Some(What::Folder(id)) => state::folder_name(id).unwrap_or_default(),
                None => String::new(),
            })
        };
        let icon = drag().with_untracked(|d| match d.what {
            Some(What::Folder(_)) => Icon::Folder,
            _ => Icon::Login,
        });
        view()
            .child(
                overlay()
                    .pointer_events(PointerEvents::None)
                    .focusable(false)
                    .style_with(move |s| {
                        let at = drag().with(|d| d.pointer);
                        s.left(at.x + Points(12.0)).top(at.y + Points(8.0))
                    })
                    .test_id("drag-badge")
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .px_3()
                            .py_1()
                            .rounded(px(8.0))
                            .bg(color::ACCENT)
                            .shadow_md()
                            .child(look::icon(icon, 14.0, || color::ON_ACCENT))
                            .child(
                                text(label)
                                    .text_sm()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(color::ON_ACCENT),
                            ),
                    ),
            )
            .child(when(
                move || line().is_some(),
                move || {
                    overlay()
                        .pointer_events(PointerEvents::None)
                        .focusable(false)
                        .test_id("drop-line")
                        .style_with(move |s| match line() {
                            Some((x, y, w)) => s
                                .left(x)
                                .top(y - Points(1.0))
                                .w(w)
                                .h(px(2.0))
                                .bg(color::ACCENT),
                            None => s,
                        })
                },
            ))
    })
}
