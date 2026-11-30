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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    fn from_type(n: u64) -> Self {
        match n {
            1 => Self::Login,
            2 => Self::Note,
            3 => Self::Card,
            4 => Self::Identity,
            5 => Self::SshKey,
            _ => Self::Other,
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
    lower: String,
}

/// The unlocked vault: the encrypted items, the keys, and the list.
pub struct Vault {
    items: Vec<Value>,
    keys: Keys,
    entries: Vec<Entry>,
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
                let lower = format!(
                    "{} {} {}",
                    name.to_lowercase(),
                    username.as_deref().unwrap_or("").to_lowercase(),
                    host.as_deref().unwrap_or("")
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
                    lower,
                }
            })
            .collect();
        entries.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Self {
            items,
            keys,
            entries,
        }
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

    /// Entries whose name, username or host contain every word of `query`
    /// (case-insensitive), in display order.
    pub fn search(&self, query: &str) -> Vec<&Entry> {
        let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
        self.entries
            .iter()
            .filter(|e| words.iter().all(|w| e.lower.contains(w.as_str())))
            .collect()
    }

    fn item(&self, id: &str) -> Option<&Value> {
        self.items.iter().find(|i| str_field(i, "id") == Some(id))
    }

    /// The item's password, decrypted now.
    pub fn password(&self, id: &str) -> Result<Option<Zeroizing<String>>, Error> {
        let item = self.item(id).ok_or(Error::InvalidKey)?;
        decrypt_field(item, &self.keys, &["login", "password"])
    }

    /// The item's notes, decrypted now.
    pub fn notes(&self, id: &str) -> Result<Option<Zeroizing<String>>, Error> {
        let item = self.item(id).ok_or(Error::InvalidKey)?;
        decrypt_field(item, &self.keys, &["notes"])
    }

    /// The item's TOTP generator, decrypted now.
    pub fn totp(&self, id: &str) -> Result<Option<Totp>, Error> {
        let item = self.item(id).ok_or(Error::InvalidKey)?;
        Ok(decrypt_field(item, &self.keys, &["login", "totp"])?.and_then(|s| Totp::parse(&s)))
    }
}

#[cfg(test)]
mod tests {
    use super::host_of;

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
