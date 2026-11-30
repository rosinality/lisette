//! Changing and creating items.
//!
//! A save sends the whole item (`PUT /ciphers/{id}`), and the server
//! rebuilds its stored data from the request's fields alone: anything the
//! request leaves out is gone. So an edit starts from the item exactly as
//! synced and carries every field across, re-encrypting only what changed
//! (an unchanged field keeps its ciphertext). An item with anything lisette
//! does not know how to carry is not editable here, and says why:
//!
//! - a field name it does not know, at the top level, in `login` or in a
//!   website;
//! - `edit` or `viewPassword` false (a read-only or hidden-password share);
//! - kinds other than logins and secure notes (not yet);
//! - the newer formats: a `data` blob with a `format_version`, a partial
//!   item (`partialData`, some fields withheld) or a type-7 string.
//!
//! Never sent: `data` (the server would use it instead of the fields), the
//! legacy `login.uri` (the server would add it as one more website) and
//! `encryptedFor`.
//!
//! As the official clients do, a changed password moves the old one into
//! the password history (five kept) and stamps `passwordRevisionDate`, and
//! every new website gets its checksum.
//! The request carries `lastKnownRevisionDate` from the item the edit
//! started from: if the item changed elsewhere since, the server refuses
//! the save rather than overwrite that change.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use lisette_core::EncString;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    items::{Kind, Vault},
    json::str_field,
    vault,
};

/// Top-level fields sent back as they are (or as edited).
const CARRIED: &[&str] = &[
    "type",
    "organizationId",
    "folderId",
    "favorite",
    "reprompt",
    "key",
    "name",
    "notes",
    "fields",
    "passwordHistory",
    "login",
    "card",
    "identity",
    "secureNote",
    "sshKey",
    "bankAccount",
    "driversLicense",
    "passport",
    "archivedDate",
];

/// Top-level fields read from the item but sent another way
/// (`attachments` as `attachments2`, `revisionDate` as
/// `lastKnownRevisionDate`) or only the server sets.
const NOT_CARRIED: &[&str] = &[
    "attachments",
    "revisionDate",
    "id",
    "object",
    "data",
    "partialData",
    "organizationUseTotp",
    "creationDate",
    "deletedDate",
    "edit",
    "viewPassword",
    "permissions",
    "collectionIds",
    "sharedFolderIds",
];

/// `login` fields; `uri` is the legacy copy of the first website, dropped.
const LOGIN_FIELDS: &[&str] = &[
    "uri",
    "uris",
    "username",
    "password",
    "passwordRevisionDate",
    "totp",
    "autofillOnPageLoad",
    "httpAuthenticationEnabled",
    "fido2Credentials",
];

/// A website's fields.
const URI_FIELDS: &[&str] = &["uri", "uriChecksum", "match"];

/// How many old passwords the history keeps, as the official clients.
const HISTORY: usize = 5;

/// What the editor shows and changes, decrypted. Wiped when dropped.
#[derive(Clone, Default, PartialEq)]
pub struct Draft {
    /// A login or a secure note.
    pub kind: Option<Kind>,
    /// The name (required).
    pub name: Zeroizing<String>,
    /// Notes.
    pub notes: Zeroizing<String>,
    /// The folder, if any.
    pub folder_id: Option<String>,
    /// Favorite.
    pub favorite: bool,
    /// Login: username.
    pub username: Zeroizing<String>,
    /// Login: password.
    pub password: Zeroizing<String>,
    /// Login: TOTP secret or `otpauth://` URI.
    pub totp: Zeroizing<String>,
    /// Login: websites.
    pub uris: Vec<Zeroizing<String>>,
}

impl std::fmt::Debug for Draft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Draft(..)")
    }
}

impl Draft {
    /// An empty draft for a new item.
    pub fn new(kind: Kind) -> Self {
        Self {
            kind: Some(kind),
            ..Default::default()
        }
    }
}

/// The item as synced when the edit began; the save is built on it.
#[derive(Clone)]
pub struct Original(Value);

impl Original {
    /// The item's id.
    pub fn id(&self) -> &str {
        str_field(&self.0, "id").unwrap_or("")
    }

    /// The item as synced.
    pub fn value(&self) -> &Value {
        &self.0
    }
}

/// Why lisette will not edit an item, in words for the person.
fn refuse<T>(why: impl Into<String>) -> Result<T, String> {
    Err(why.into())
}

fn has_type7(v: &Value) -> bool {
    match v {
        Value::String(s) => s.starts_with("7."),
        Value::Array(a) => a.iter().any(has_type7),
        Value::Object(m) => m.values().any(has_type7),
        _ => false,
    }
}

fn unknown_field<'a>(v: &'a Value, known: &[&str]) -> Option<&'a str> {
    v.as_object()?
        .keys()
        .find(|k| !known.contains(&k.as_str()))
        .map(String::as_str)
}

/// Whether lisette can edit the item without losing anything.
fn check_editable(item: &Value) -> Result<Kind, String> {
    let present = |k: &str| item.get(k).is_some_and(|v| !v.is_null());
    if present("deletedDate") {
        return refuse("This item is in the trash.");
    }
    if item.get("edit").and_then(Value::as_bool) == Some(false) {
        return refuse("You can view this item but not change it.");
    }
    if item.get("viewPassword").and_then(Value::as_bool) == Some(false) {
        return refuse("This item's password is hidden from you, so lisette does not change it.");
    }
    let kind = match item.get("type").and_then(Value::as_u64) {
        Some(1) => Kind::Login,
        Some(2) => Kind::Note,
        _ => return refuse("lisette edits logins and secure notes so far."),
    };
    let blob = str_field(item, "data")
        .and_then(|d| serde_json::from_str::<Value>(d).ok())
        .is_some_and(|d| d.get("format_version").is_some());
    if present("partialData") || blob || has_type7(item) {
        return refuse("This item uses a newer format that lisette does not edit yet.");
    }
    let known: Vec<&str> = CARRIED.iter().chain(NOT_CARRIED).copied().collect();
    if let Some(k) = unknown_field(item, &known) {
        return refuse(format!(
            "This item has a field lisette does not know (\"{k}\"), so it is not edited here."
        ));
    }
    if let Some(login) = item.get("login").filter(|l| !l.is_null()) {
        if let Some(k) = unknown_field(login, LOGIN_FIELDS) {
            return refuse(format!(
                "This login has a field lisette does not know (\"{k}\"), so it is not edited here."
            ));
        }
        for u in login
            .get("uris")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(k) = unknown_field(u, URI_FIELDS) {
                return refuse(format!(
                    "A website of this login has a field lisette does not know (\"{k}\")."
                ));
            }
        }
    }
    Ok(kind)
}

/// The plaintext at `path` ("" when absent).
fn plain(key: &lisette_core::SymmetricKey, v: Option<&Value>) -> Result<Zeroizing<String>, String> {
    match v.and_then(Value::as_str) {
        None => Ok(Zeroizing::new(String::new())),
        Some(s) => s
            .parse::<EncString>()
            .and_then(|e| e.decrypt_to_string(key))
            .map_err(|_| "Part of this item does not decrypt, so it is not edited here.".into()),
    }
}

fn login_field<'a>(item: &'a Value, k: &str) -> Option<&'a Value> {
    item.get("login")?.get(k).filter(|v| !v.is_null())
}

fn uri_values(item: &Value) -> Vec<&Value> {
    login_field(item, "uris")
        .and_then(Value::as_array)
        .map(|a| a.iter().collect())
        .unwrap_or_default()
}

/// Now, as the server writes dates (`2026-11-30T12:34:56.789Z`).
pub fn now_rfc3339() -> String {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = d.as_secs() as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        d.subsec_millis()
    )
}

/// A website's checksum as the official clients make it: the Base64 of
/// its SHA-256, encrypted like the website.
fn checksum(uri: &str) -> String {
    B64.encode(Sha256::digest(uri.as_bytes()))
}

impl Vault {
    /// Starts editing an item: the item as it is now, and its fields
    /// decrypted. An error says, for the person, why it cannot be edited.
    pub fn begin_edit(&self, id: &str) -> Result<(Original, Draft), String> {
        let item = self
            .items
            .iter()
            .find(|i| str_field(i, "id") == Some(id))
            .ok_or("The item is gone.")?;
        let kind = check_editable(item)?;
        let key = vault::item_key(item, &self.keys)
            .map_err(|_| "This item's key does not open, so it is not edited here.")?;
        let key = key.as_ref();
        let mut uris = Vec::new();
        for u in uri_values(item) {
            uris.push(plain(key, u.get("uri"))?);
        }
        let draft = Draft {
            kind: Some(kind),
            name: plain(key, item.get("name"))?,
            notes: plain(key, item.get("notes"))?,
            folder_id: str_field(item, "folderId").map(str::to_owned),
            favorite: item
                .get("favorite")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            username: plain(key, login_field(item, "username"))?,
            password: plain(key, login_field(item, "password"))?,
            totp: plain(key, login_field(item, "totp"))?,
            uris,
        };
        Ok((Original(item.clone()), draft))
    }

    /// The request that saves `draft` over `original`.
    pub fn edit_request(&self, original: &Original, draft: &Draft) -> Result<Value, String> {
        let item = &original.0;
        let kind = check_editable(item)?;
        if draft.name.trim().is_empty() {
            return refuse("An item needs a name.");
        }
        let key = vault::item_key(item, &self.keys)
            .map_err(|_| "This item's key does not open, so it is not edited here.")?;
        let key = key.as_ref();
        let enc = |s: &str| -> Result<Value, String> {
            if s.is_empty() {
                return Ok(Value::Null);
            }
            EncString::encrypt(s.as_bytes(), key)
                .map(|e| Value::String(e.to_string()))
                .map_err(|e| format!("Encrypting failed: {e}"))
        };
        // An unchanged field keeps its ciphertext.
        let keep_or = |old: Option<&Value>, new: &str| -> Result<Value, String> {
            if *plain(key, old)? == new {
                Ok(old.cloned().unwrap_or(Value::Null))
            } else {
                enc(new)
            }
        };

        let mut req = Map::new();
        for k in CARRIED {
            if let Some(v) = item.get(*k) {
                req.insert((*k).to_owned(), v.clone());
            }
        }
        req.insert("name".into(), keep_or(item.get("name"), &draft.name)?);
        req.insert("notes".into(), keep_or(item.get("notes"), &draft.notes)?);
        req.insert("folderId".into(), json!(draft.folder_id));
        req.insert("favorite".into(), json!(draft.favorite));
        let attachments: Map<String, Value> = item
            .get("attachments")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|a| {
                let id = str_field(a, "id")?.to_owned();
                Some((
                    id,
                    json!({ "fileName": a.get("fileName"), "key": a.get("key") }),
                ))
            })
            .collect();
        if !attachments.is_empty() {
            req.insert("attachments2".into(), Value::Object(attachments));
        }
        req.insert(
            "lastKnownRevisionDate".into(),
            item.get("revisionDate").cloned().unwrap_or(Value::Null),
        );

        if kind == Kind::Login {
            let mut login = item
                .get("login")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            login.remove("uri");
            login.insert(
                "username".into(),
                keep_or(login_field(item, "username"), &draft.username)?,
            );
            login.insert(
                "totp".into(),
                keep_or(login_field(item, "totp"), &draft.totp)?,
            );
            let old_password = plain(key, login_field(item, "password"))?;
            if *old_password != *draft.password {
                let now = now_rfc3339();
                login.insert("password".into(), enc(&draft.password)?);
                login.insert("passwordRevisionDate".into(), json!(now));
                if !old_password.is_empty() {
                    let mut history = vec![json!({
                        "password": login_field(item, "password"),
                        "lastUsedDate": now,
                    })];
                    history.extend(
                        item.get("passwordHistory")
                            .and_then(Value::as_array)
                            .into_iter()
                            .flatten()
                            .cloned(),
                    );
                    history.truncate(HISTORY);
                    req.insert("passwordHistory".into(), Value::Array(history));
                }
            }
            // Websites: an unchanged one keeps its entry (match setting,
            // checksum); a new one gets its checksum.
            let old = uri_values(item);
            let mut old_plain = Vec::new();
            for u in &old {
                old_plain.push(plain(key, u.get("uri"))?);
            }
            let mut used = vec![false; old.len()];
            let mut uris = Vec::new();
            for new in draft.uris.iter().filter(|u| !u.trim().is_empty()) {
                let same = (0..old.len()).find(|&i| !used[i] && *old_plain[i] == **new);
                match same {
                    Some(i) => {
                        used[i] = true;
                        uris.push(old[i].clone());
                    }
                    None => uris.push(json!({
                        "uri": enc(new)?,
                        "uriChecksum": enc(&checksum(new))?,
                        "match": null,
                    })),
                }
            }
            login.insert(
                "uris".into(),
                if uris.is_empty() && login_field(item, "uris").is_none() {
                    Value::Null
                } else {
                    Value::Array(uris)
                },
            );
            req.insert("login".into(), Value::Object(login));
        }
        Ok(Value::Object(req))
    }

    /// The request that creates `draft` as a new item of the user's own
    /// (encrypted with the user key, in no organization).
    pub fn create_request(&self, draft: &Draft) -> Result<Value, String> {
        if draft.name.trim().is_empty() {
            return refuse("An item needs a name.");
        }
        let key = &self.keys.user;
        let enc = |s: &str| -> Result<Value, String> {
            if s.is_empty() {
                return Ok(Value::Null);
            }
            EncString::encrypt(s.as_bytes(), key)
                .map(|e| Value::String(e.to_string()))
                .map_err(|e| format!("Encrypting failed: {e}"))
        };
        let mut req = json!({
            "organizationId": null,
            "folderId": draft.folder_id,
            "favorite": draft.favorite,
            "reprompt": 0,
            "name": enc(&draft.name)?,
            "notes": enc(&draft.notes)?,
            "lastKnownRevisionDate": null,
        });
        match draft.kind {
            Some(Kind::Login) => {
                let mut uris = Vec::new();
                for u in draft.uris.iter().filter(|u| !u.trim().is_empty()) {
                    uris.push(json!({
                        "uri": enc(u)?,
                        "uriChecksum": enc(&checksum(u))?,
                        "match": null,
                    }));
                }
                req["type"] = json!(1);
                req["login"] = json!({
                    "username": enc(&draft.username)?,
                    "password": enc(&draft.password)?,
                    "passwordRevisionDate": null,
                    "totp": enc(&draft.totp)?,
                    "uris": if uris.is_empty() { Value::Null } else { Value::Array(uris) },
                });
            }
            Some(Kind::Note) => {
                req["type"] = json!(2);
                req["secureNote"] = json!({ "type": 0 });
            }
            _ => return refuse("lisette creates logins and secure notes so far."),
        }
        Ok(req)
    }
}

/// The item to keep after a save: the server's answer laid over the item
/// as it was, so anything the answer leaves out (such as `collectionIds`)
/// stays.
pub fn merge_saved(original: Option<&Original>, reply: &Value) -> Value {
    let mut out = original
        .and_then(|o| o.0.as_object().cloned())
        .unwrap_or_default();
    if let Some(r) = reply.as_object() {
        for (k, v) in r {
            out.insert(k.clone(), v.clone());
        }
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_shape() {
        let n = now_rfc3339();
        assert_eq!(n.len(), 24, "{n}");
        assert!(n.ends_with('Z') && n.as_bytes()[10] == b'T');
        assert!(n.as_str() > "2026-01-01T00:00:00.000Z");
    }

    #[test]
    fn checksum_matches_the_sdk_vector() {
        // sdk-internal login.rs test_valid_checksum.
        assert_eq!(
            checksum("https://example.com"),
            "EAaArVRs5qV39C9S3zO0z9ynVoWeZkuNfeMpsVDQnOk="
        );
    }
}
