//! What quick access asks of the vault: its status, a search that returns
//! rows without secrets, and actions that lisette carries out itself (the
//! password is copied here; it never leaves through this layer). The
//! quick-access window uses only this, so another client (a launcher
//! talking over a local socket, later) can be put in its place.

use lisette_client::items::Kind;

use crate::state::{self, Field, Page};

/// Whether the vault can be searched.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Status {
    /// Signed out: sign in in lisette's window first.
    SignedOut,
    /// Signing in or unlocking.
    Busy,
    /// Locked: unlock first.
    Locked,
    /// Open.
    Unlocked,
}

/// One search result: what to show, never a secret.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Row {
    pub id: String,
    pub kind: Kind,
    pub name: String,
    /// The username, else the website.
    pub detail: String,
    pub has_password: bool,
    pub has_username: bool,
    pub has_totp: bool,
    /// The first website's host.
    pub host: Option<String>,
}

impl Row {
    fn of(e: lisette_client::items::Entry) -> Self {
        Row {
            detail: e.username.clone().or(e.host.clone()).unwrap_or_default(),
            has_username: e.username.as_deref().is_some_and(|u| !u.is_empty()),
            kind: e.kind,
            host: e.host.clone(),
            id: e.id,
            name: e.name,
            has_password: e.has_password,
            has_totp: e.has_totp,
        }
    }
}

/// How many rows a search returns.
const MAX_ROWS: usize = 8;

pub(crate) fn status() -> Status {
    match state::ui().with(|u| u.page) {
        Page::SignIn => Status::SignedOut,
        Page::Working | Page::Code => Status::Busy,
        Page::Locked => Status::Locked,
        Page::Vault => Status::Unlocked,
    }
}

/// The best matches for `query`, empty while locked.
pub(crate) fn search(query: &str) -> Vec<Row> {
    search_limit(query, MAX_ROWS)
}

/// The best `limit` matches for `query`, empty while locked.
pub(crate) fn search_limit(query: &str, limit: usize) -> Vec<Row> {
    state::search_top(query, limit)
        .into_iter()
        .map(Row::of)
        .collect()
}

/// The item `id` as a row, if the open vault has it.
#[cfg_attr(not(feature = "charlotte"), allow(dead_code))]
pub(crate) fn row(id: &str) -> Option<Row> {
    state::entry(id).map(Row::of)
}

/// The item's first website that opens in a browser.
pub(crate) fn website(id: &str) -> Option<String> {
    state::website(id)
}

/// Copies a field of the item (cleared again as any copy is), or says why
/// nothing was copied.
pub(crate) fn act(id: &str, field: Field) -> state::Copied {
    state::copy(field, id)
}
