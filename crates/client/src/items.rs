//! The unlocked vault as the app shows it.
//!
//! Only what the list needs is decrypted up front: each item's name and
//! username, for display and search. Passwords, notes and TOTP secrets stay
//! encrypted in memory and are decrypted only when asked for, into values
//! that wipe themselves.

use lisette_core::{EncString, Error, totp::Totp};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{
    json::str_field,
    vault::{self, Keys},
};

/// What kind of item it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A website or app login.
    Login,
    /// A secure note.
    Note,
    /// A payment card.
    Card,
    /// An identity.
    Identity,
    /// An SSH key.
    SshKey,
    /// Anything newer.
    Other,
}

impl Kind {
    pub(crate) fn from_type(n: u64) -> Self {
        match n {
            1 => Self::Login,
            2 => Self::Note,
            3 => Self::Card,
            4 => Self::Identity,
            5 => Self::SshKey,
            _ => Self::Other,
        }
    }

    /// The kinds, in the order the sidebar lists them.
    pub const ALL: [Kind; 6] = [
        Kind::Login,
        Kind::Note,
        Kind::Card,
        Kind::Identity,
        Kind::SshKey,
        Kind::Other,
    ];

    /// The plural label, for the sidebar.
    pub fn plural(self) -> &'static str {
        match self {
            Self::Login => "Logins",
            Self::Note => "Secure notes",
            Self::Card => "Cards",
            Self::Identity => "Identities",
            Self::SshKey => "SSH keys",
            Self::Other => "Other items",
        }
    }

    /// A short label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Login => "Login",
            Self::Note => "Secure note",
            Self::Card => "Card",
            Self::Identity => "Identity",
            Self::SshKey => "SSH key",
            Self::Other => "Item",
        }
    }
}

/// One row of the list. Not secret: names and usernames are shown anyway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The item's id.
    pub id: String,
    /// Its kind.
    pub kind: Kind,
    /// Decrypted name ("(undecryptable)" when it fails).
    pub name: String,
    /// Decrypted username, for logins.
    pub username: Option<String>,
    /// The first website's host, for logins.
    pub host: Option<String>,
    /// Whether it has a password.
    pub has_password: bool,
    /// Whether it has a TOTP secret.
    pub has_totp: bool,
    /// Whether it has notes.
    pub has_notes: bool,
    /// Whether it is a favorite.
    pub favorite: bool,
    /// Its folder, if it is in one.
    pub folder_id: Option<String>,
    /// The collections it is in (organization items).
    pub collection_ids: Vec<String>,
    /// How many old passwords its history holds.
    pub history_count: usize,
    /// When the password last changed (the server's ISO 8601 date), if it
    /// ever did.
    pub password_revised: Option<String>,
    /// Bitwarden's "Master password re-prompt": its secrets (password,
    /// code, notes) and editing need the master password again.
    pub reprompt: bool,
    /// When it was made (ISO 8601), if the server says.
    pub created: Option<String>,
    /// When it last changed (ISO 8601), if the server says.
    pub revised: Option<String>,
    lower: String,
    name_lower: String,
}

/// One entry of an item's password history.
pub struct OldPassword {
    /// The old password, wiped when dropped.
    pub password: Zeroizing<String>,
    /// When it was replaced (ISO 8601), if the server says.
    pub replaced: Option<String>,
}

/// A folder or a collection, with its decrypted name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// Its id.
    pub id: String,
    /// Decrypted name ("(undecryptable)" when it fails).
    pub name: String,
}

/// Where the list looks when nothing is searched for. A search always
/// looks at every item: finding an item should not depend on where one
/// happens to be.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub enum Category {
    /// Every item.
    #[default]
    All,
    /// Favorites.
    Favorites,
    /// One kind of item.
    Kind(Kind),
    /// One folder.
    Folder(String),
    /// Items in no folder.
    NoFolder,
    /// One collection.
    Collection(String),
}

impl Category {
    fn holds(&self, e: &Entry) -> bool {
        match self {
            Category::All => true,
            Category::Favorites => e.favorite,
            Category::Kind(k) => e.kind == *k,
            Category::Folder(id) => e.folder_id.as_deref() == Some(id.as_str()),
            Category::NoFolder => e.folder_id.is_none(),
            Category::Collection(id) => e.collection_ids.iter().any(|c| c == id),
        }
    }
}

/// The unlocked vault: the encrypted items, the keys, and the list.
pub struct Vault {
    pub(crate) items: Vec<Value>,
    pub(crate) keys: Keys,
    entries: Vec<Entry>,
    folders: Vec<Group>,
    collections: Vec<Group>,
}

/// Decrypts the names of a sync's folders (user key) or collections (their
/// organization's key), sorted by name.
fn groups(sync: &Value, list: &str, keys: &Keys) -> Vec<Group> {
    let mut out: Vec<Group> = sync
        .get(list)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|g| {
            let id = str_field(g, "id")?.to_owned();
            let key = match str_field(g, "organizationId") {
                Some(org) => keys.orgs.get(org),
                None => Some(&keys.user),
            };
            let name = key
                .zip(str_field(g, "name").and_then(|n| n.parse::<EncString>().ok()))
                .and_then(|(k, n)| n.decrypt_to_string(k).ok())
                .map(|n| n.to_string())
                .unwrap_or_else(|| "(undecryptable)".into());
            Some(Group { id, name })
        })
        .collect();
    out.sort_by_key(|g| g.name.to_lowercase());
    out
}

/// How well an entry matches the query's words: lower is better, `None`
/// is no match. Every word must appear in the name, username, host or the
/// other fields a search covers ([`crate::details`]); the name counts
/// most, its start most of all.
fn rank(e: &Entry, words: &[String]) -> Option<u8> {
    if !words.iter().all(|w| e.lower.contains(w.as_str())) {
        return None;
    }
    let first = &words[0];
    let whole = words.join(" ");
    Some(if e.name_lower == whole {
        0
    } else if e.name_lower.starts_with(first.as_str()) {
        1
    } else if e
        .name_lower
        .split(|c: char| !c.is_alphanumeric())
        .any(|part| part.starts_with(first.as_str()))
    {
        2
    } else if e.name_lower.contains(first.as_str()) {
        3
    } else {
        4
    })
}

fn decrypt_field(
    item: &Value,
    keys: &Keys,
    path: &[&str],
) -> Result<Option<Zeroizing<String>>, Error> {
    let mut v = item;
    for p in path {
        match v.get(*p) {
            Some(x) if !x.is_null() => v = x,
            _ => return Ok(None),
        }
    }
    let Some(s) = v.as_str() else { return Ok(None) };
    let key = vault::item_key(item, keys)?;
    let enc: EncString = s.parse()?;
    enc.decrypt_to_string(key.as_ref()).map(Some)
}

/// `uri` as a link a browser opens: http(s) as it is, a bare host with
/// https; anything else (an app id, `file:`, `javascript:`) is not offered.
fn launchable(uri: &str) -> Option<String> {
    if uri.is_empty() || uri.contains(char::is_whitespace) {
        return None;
    }
    let lower = uri.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") {
        return host_of(uri).map(|_| uri.to_owned());
    }
    // No scheme: a host, maybe with a port and path ("example.com:8443/x").
    // Before any ':' there must be a dotted host, so "mailto:a@b.c" and
    // "javascript:…" stay out.
    let head = uri.split(['/', '?', '#']).next().unwrap_or("");
    let host = head.split(':').next().unwrap_or("");
    if uri.contains("://") || !host.contains('.') || host.contains('@') {
        return None;
    }
    Some(format!("https://{uri}"))
}

fn host_of(uri: &str) -> Option<String> {
    let rest = uri.split_once("://").map(|(_, r)| r).unwrap_or(uri);
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    let host = host.split(':').next()?.trim().to_lowercase();
    (!host.is_empty()).then_some(host)
}

impl Vault {
    /// Builds the list from a sync's `ciphers`, skipping items in the trash.
    /// Items are sorted by name, favorites first.
    pub fn open(sync: &Value, keys: Keys) -> Self {
        let items: Vec<Value> = sync
            .get("ciphers")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter(|c| c.get("deletedDate").is_none_or(Value::is_null))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let mut entries: Vec<Entry> = items
            .iter()
            .map(|item| {
                let present = |path: &[&str]| {
                    let mut v = item;
                    for p in path {
                        match v.get(*p) {
                            Some(x) if !x.is_null() => v = x,
                            _ => return false,
                        }
                    }
                    true
                };
                let name = vault::decrypt_item_name(item, &keys)
                    .unwrap_or_else(|_| "(undecryptable)".into());
                let username = decrypt_field(item, &keys, &["login", "username"])
                    .ok()
                    .flatten()
                    .map(|s| s.to_string());
                let host = item
                    .get("login")
                    .and_then(|l| l.get("uris"))
                    .and_then(Value::as_array)
                    .and_then(|u| u.first())
                    .and_then(|u| str_field(u, "uri"))
                    .and_then(|enc| enc.parse::<EncString>().ok())
                    .and_then(|enc| {
                        let key = vault::item_key(item, &keys).ok()?;
                        enc.decrypt_to_string(key.as_ref()).ok()
                    })
                    .and_then(|u| host_of(&u));
                let name_lower = name.to_lowercase();
                let lower = format!(
                    "{} {} {} {}",
                    name_lower,
                    username.as_deref().unwrap_or("").to_lowercase(),
                    host.as_deref().unwrap_or(""),
                    crate::details::search_text(item, &keys),
                );
                Entry {
                    id: str_field(item, "id").unwrap_or("").to_owned(),
                    kind: Kind::from_type(item.get("type").and_then(Value::as_u64).unwrap_or(0)),
                    name,
                    username,
                    host,
                    has_password: present(&["login", "password"]),
                    has_totp: present(&["login", "totp"]),
                    has_notes: present(&["notes"]),
                    favorite: item
                        .get("favorite")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    folder_id: str_field(item, "folderId").map(str::to_owned),
                    collection_ids: item
                        .get("collectionIds")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(|c| c.as_str().map(str::to_owned))
                        .collect(),
                    history_count: item
                        .get("passwordHistory")
                        .and_then(Value::as_array)
                        .map_or(0, Vec::len),
                    password_revised: item
                        .get("login")
                        .and_then(|l| str_field(l, "passwordRevisionDate"))
                        .map(str::to_owned),
                    reprompt: item.get("reprompt").and_then(Value::as_u64) == Some(1),
                    created: str_field(item, "creationDate").map(str::to_owned),
                    revised: str_field(item, "revisionDate").map(str::to_owned),
                    lower,
                    name_lower,
                }
            })
            .collect();
        entries.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        let folders = groups(sync, "folders", &keys);
        let collections = groups(sync, "collections", &keys);
        Self {
            items,
            keys,
            entries,
            folders,
            collections,
        }
    }

    /// A folder's name as the server stores it: encrypted with the user key.
    pub fn seal_folder_name(&self, name: &str) -> Result<String, Error> {
        Ok(EncString::encrypt(name.as_bytes(), &self.keys.user)?.to_string())
    }

    /// The folders, by name.
    pub fn folders(&self) -> &[Group] {
        &self.folders
    }

    /// The collections, by name.
    pub fn collections(&self) -> &[Group] {
        &self.collections
    }

    /// How many entries a category holds.
    pub fn count(&self, category: &Category) -> usize {
        self.entries.iter().filter(|e| category.holds(e)).count()
    }

    /// What the list shows: with a query, the matches among **all** items,
    /// best first ([`Vault::search`]); without one, the category's entries
    /// in display order.
    pub fn list(&self, category: &Category, query: &str) -> Vec<&Entry> {
        if query.split_whitespace().next().is_some() {
            return self.search(query);
        }
        self.entries.iter().filter(|e| category.holds(e)).collect()
    }

    /// The user key the vault was opened with.
    pub(crate) fn user_key(&self) -> &lisette_core::SymmetricKey {
        &self.keys.user
    }

    /// The user key's bytes, to keep behind Touch ID. Wiped when dropped.
    pub fn user_key_bytes(&self) -> Zeroizing<Vec<u8>> {
        self.keys.user.to_bytes()
    }

    /// All entries, in display order.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Entries whose name, username, host or other searched fields (a
    /// card's cardholder, an identity's name and contact, custom fields:
    /// [`crate::details`]) contain every word of `query`
    /// (case-insensitive), best match first: the name matching the query,
    /// then names starting with it, then a word of the name starting with
    /// it, then anywhere in the name, then the username or host. Ties keep
    /// display order. An empty query gives every entry.
    pub fn search(&self, query: &str) -> Vec<&Entry> {
        let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
        if words.is_empty() {
            return self.entries.iter().collect();
        }
        let mut hits: Vec<(u8, &Entry)> = self
            .entries
            .iter()
            .filter_map(|e| rank(e, &words).map(|r| (r, e)))
            .collect();
        hits.sort_by_key(|(r, _)| *r);
        hits.into_iter().map(|(_, e)| e).collect()
    }

    pub(crate) fn item_value(&self, id: &str) -> Option<&Value> {
        self.items.iter().find(|i| str_field(i, "id") == Some(id))
    }

    /// The item's password, decrypted now.
    pub fn password(&self, id: &str) -> Result<Option<Zeroizing<String>>, Error> {
        let item = self.item_value(id).ok_or(Error::InvalidKey)?;
        decrypt_field(item, &self.keys, &["login", "password"])
    }

    /// The item's notes, decrypted now.
    pub fn notes(&self, id: &str) -> Result<Option<Zeroizing<String>>, Error> {
        let item = self.item_value(id).ok_or(Error::InvalidKey)?;
        decrypt_field(item, &self.keys, &["notes"])
    }

    /// The item's first website that opens in a browser (http or https; a
    /// bare host gets https), decrypted now.
    pub fn website(&self, id: &str) -> Option<String> {
        let item = self.item_value(id)?;
        let uris = item.get("login")?.get("uris")?.as_array()?;
        let key = vault::item_key(item, &self.keys).ok()?;
        uris.iter().find_map(|u| {
            let enc = str_field(u, "uri")?.parse::<EncString>().ok()?;
            let uri = enc.decrypt_to_string(key.as_ref()).ok()?;
            launchable(uri.trim())
        })
    }

    /// The item's old passwords, newest first, each with when it was
    /// replaced (ISO 8601), decrypted now. One that does not decrypt is
    /// left out.
    pub fn password_history(&self, id: &str) -> Result<Vec<OldPassword>, Error> {
        let item = self.item_value(id).ok_or(Error::InvalidKey)?;
        let Some(list) = item.get("passwordHistory").and_then(Value::as_array) else {
            return Ok(Vec::new());
        };
        let key = vault::item_key(item, &self.keys)?;
        Ok(list
            .iter()
            .filter_map(|h| {
                let enc: EncString = str_field(h, "password")?.parse().ok()?;
                Some(OldPassword {
                    password: enc.decrypt_to_string(key.as_ref()).ok()?,
                    replaced: str_field(h, "lastUsedDate").map(str::to_owned),
                })
            })
            .collect())
    }

    /// The item's TOTP generator, decrypted now.
    pub fn totp(&self, id: &str) -> Result<Option<Totp>, Error> {
        let item = self.item_value(id).ok_or(Error::InvalidKey)?;
        Ok(decrypt_field(item, &self.keys, &["login", "totp"])?.and_then(|s| Totp::parse(&s)))
    }
}

#[cfg(test)]
mod tests {
    use super::{host_of, launchable};

    #[test]
    fn launchable_websites() {
        let l = |u| launchable(u);
        assert_eq!(
            l("https://example.com/a").as_deref(),
            Some("https://example.com/a")
        );
        assert_eq!(
            l("HTTP://example.com").as_deref(),
            Some("HTTP://example.com")
        );
        assert_eq!(l("example.com").as_deref(), Some("https://example.com"));
        assert_eq!(
            l("192.168.0.1:8080/x").as_deref(),
            Some("https://192.168.0.1:8080/x")
        );
        for bad in [
            "",
            "androidapp://com.example.app",
            "iosapp://x",
            "javascript:alert(1)",
            "mailto:a@b.co",
            "file:///etc/passwd",
            "localhost",
            "https://",
            "a b.com",
        ] {
            assert_eq!(l(bad), None, "{bad}");
        }
    }

    #[test]
    fn hosts() {
        assert_eq!(
            host_of("https://User@Example.com:8443/login?x=1").as_deref(),
            Some("example.com")
        );
        assert_eq!(host_of("example.org/path").as_deref(), Some("example.org"));
        assert_eq!(
            host_of("androidapp://com.example.app").as_deref(),
            Some("com.example.app")
        );
        assert_eq!(host_of("").as_deref(), None);
    }
}
