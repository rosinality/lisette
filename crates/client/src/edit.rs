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
//! - kinds lisette does not know (it does logins, secure notes, cards,
//!   identities and SSH keys);
//! - the newer formats: a `data` blob with a `format_version`, a partial
//!   item (`partialData`, some fields withheld) or a type-7 string.
//!
//! Never sent: `data` (the server would use it instead of the fields), the
//! legacy `login.uri` (the server would add it as one more website) and
//! `encryptedFor`.
//!
//! As the official clients do, a changed password moves the old one into
//! the password history (five kept) and stamps `passwordRevisionDate`, a
//! hidden custom field changed or removed goes there too ("PIN: 1234",
//! matched by name: bitwarden/clients cipher.service.ts
//! `updateModelfromExistingCipher`, read in summary, not verbatim),
//! and every new website gets its checksum.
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

/// A custom field's fields.
const FIELD_FIELDS: &[&str] = &["type", "name", "value", "linkedId"];

/// A field of a kind's own object (`card`, `identity`, `sshKey`), in the
/// server's order (bitwarden/server `CipherCardModel`, ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Part {
    /// Its JSON name.
    pub key: &'static str,
    /// Its label in the editor.
    pub label: &'static str,
    /// Masked while typed.
    pub secret: bool,
}

const fn part(key: &'static str, label: &'static str, secret: bool) -> Part {
    Part { key, label, secret }
}

/// A card's fields.
pub const CARD: &[Part] = &[
    part("cardholderName", "Cardholder name", false),
    part("brand", "Brand", false),
    part("number", "Number", true),
    part("expMonth", "Expiration month", false),
    part("expYear", "Expiration year", false),
    part("code", "Security code", true),
];

/// An identity's fields.
pub const IDENTITY: &[Part] = &[
    part("title", "Title", false),
    part("firstName", "First name", false),
    part("middleName", "Middle name", false),
    part("lastName", "Last name", false),
    part("address1", "Address 1", false),
    part("address2", "Address 2", false),
    part("address3", "Address 3", false),
    part("city", "City / Town", false),
    part("state", "State / Province", false),
    part("postalCode", "Zip / Postal code", false),
    part("country", "Country", false),
    part("company", "Company", false),
    part("email", "Email", false),
    part("phone", "Phone", false),
    part("ssn", "Social Security number", true),
    part("username", "Username", false),
    part("passportNumber", "Passport number", true),
    part("licenseNumber", "License number", true),
];

/// An SSH key's fields. The editor sets all three together, from a key
/// made or imported ([`lisette_core::ssh_key`]); a save makes the public
/// key and fingerprint again from the private key.
pub const SSH_KEY: &[Part] = &[
    part("privateKey", "Private key", true),
    part("publicKey", "Public key", false),
    part("keyFingerprint", "Fingerprint", false),
];

/// A kind's own object and the fields the editor changes in it.
pub fn parts(kind: Kind) -> Option<(&'static str, &'static [Part])> {
    match kind {
        Kind::Card => Some(("card", CARD)),
        Kind::Identity => Some(("identity", IDENTITY)),
        Kind::SshKey => Some(("sshKey", SSH_KEY)),
        _ => None,
    }
}

/// An SSH key item's three fields from its private key (the key's own
/// public key and fingerprint, whatever the draft says).
fn ssh_values(private: &str) -> Result<Vec<String>, String> {
    if private.trim().is_empty() {
        return refuse("An SSH key item needs its key: make one or import one.");
    }
    let k = lisette_core::ssh_key::import(private, "").map_err(|e| e.to_string())?;
    Ok(vec![k.private_key.to_string(), k.public_key, k.fingerprint])
}

/// A custom field's kind (bitwarden/server `FieldType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FieldKind {
    #[default]
    Text,
    Hidden,
    Boolean,
    /// Stands for another field of the item (`linkedId`); carried as it is.
    Linked,
}

impl FieldKind {
    fn from_type(n: u64) -> Option<Self> {
        Some(match n {
            0 => Self::Text,
            1 => Self::Hidden,
            2 => Self::Boolean,
            3 => Self::Linked,
            _ => return None,
        })
    }

    fn number(self) -> u64 {
        match self {
            Self::Text => 0,
            Self::Hidden => 1,
            Self::Boolean => 2,
            Self::Linked => 3,
        }
    }
}

/// A custom field in the editor.
#[derive(Clone, Default, PartialEq)]
pub struct CustomField {
    pub kind: FieldKind,
    pub name: Zeroizing<String>,
    /// A yes/no field: "true" or "false".
    pub value: Zeroizing<String>,
    /// Which field of the item as synced it is (`None`: added now).
    pub from: Option<usize>,
}

impl CustomField {
    /// A new, empty field.
    pub fn new(kind: FieldKind) -> Self {
        Self {
            kind,
            value: Zeroizing::new(if kind == FieldKind::Boolean {
                "false".into()
            } else {
                String::new()
            }),
            ..Default::default()
        }
    }
}

/// A card's brand from its number, as the official clients guess it.
pub fn card_brand(number: &str) -> Option<&'static str> {
    let d: String = number.chars().filter(char::is_ascii_digit).collect();
    let starts = |p: &[&str]| p.iter().any(|p| d.starts_with(p));
    let in_range = |len: usize, lo: u32, hi: u32| {
        d.get(..len)
            .and_then(|p| p.parse::<u32>().ok())
            .is_some_and(|n| (lo..=hi).contains(&n))
    };
    if d.len() < 4 {
        return None;
    }
    Some(if starts(&["34", "37"]) {
        "Amex"
    } else if starts(&["4"]) {
        "Visa"
    } else if in_range(2, 51, 55) || in_range(4, 2221, 2720) {
        "Mastercard"
    } else if starts(&["6011", "65"]) || in_range(3, 644, 649) {
        "Discover"
    } else if starts(&["36", "38"]) || in_range(3, 300, 305) {
        "Diners Club"
    } else if in_range(4, 3528, 3589) {
        "JCB"
    } else if starts(&["62"]) {
        "UnionPay"
    } else {
        return None;
    })
}

/// A card's expiry as Bitwarden keeps it: the month "1" to "12", the year
/// in four digits; an error says what is wrong.
fn expiry(month: &str, year: &str) -> Result<(String, String), String> {
    let month = month.trim();
    let year = year.trim();
    let month = match month {
        "" => String::new(),
        m => match m.parse::<u8>() {
            Ok(n @ 1..=12) => n.to_string(),
            _ => return refuse("The expiration month is a number from 1 to 12."),
        },
    };
    let year = match year {
        "" => String::new(),
        y if y.len() == 2 && y.chars().all(|c| c.is_ascii_digit()) => format!("20{y}"),
        y if y.len() == 4 && y.chars().all(|c| c.is_ascii_digit()) => y.to_owned(),
        _ => return refuse("The expiration year has four digits (or two)."),
    };
    Ok((month, year))
}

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
    /// A card's or an identity's fields, in the order of [`parts`].
    pub parts: Vec<Zeroizing<String>>,
    /// Custom fields.
    pub fields: Vec<CustomField>,
}

impl std::fmt::Debug for Draft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Draft(..)")
    }
}

impl Draft {
    /// An empty draft for a new item.
    pub fn new(kind: Kind) -> Self {
        let mut d = Self::default();
        d.set_kind(kind);
        d
    }

    /// Makes a new item's draft another kind (its card or identity fields
    /// emptied to that kind's).
    pub fn set_kind(&mut self, kind: Kind) {
        self.kind = Some(kind);
        let n = parts(kind).map_or(0, |(_, p)| p.len());
        self.parts = vec![Zeroizing::default(); n];
    }

    /// The draft's value of a card's or identity's field.
    pub fn part(&self, key: &str) -> &str {
        self.kind
            .and_then(parts)
            .and_then(|(_, p)| p.iter().position(|p| p.key == key))
            .and_then(|i| self.parts.get(i))
            .map_or("", |v| v.as_str())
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
        return refuse("This item's password is hidden from you, so Lisette does not change it.");
    }
    let kind = match item.get("type").and_then(Value::as_u64) {
        Some(1) => Kind::Login,
        Some(2) => Kind::Note,
        Some(3) => Kind::Card,
        Some(4) => Kind::Identity,
        Some(5) => Kind::SshKey,
        _ => return refuse("Lisette does not edit this kind of item yet."),
    };
    let blob = str_field(item, "data")
        .and_then(|d| serde_json::from_str::<Value>(d).ok())
        .is_some_and(|d| d.get("format_version").is_some());
    if present("partialData") || blob || has_type7(item) {
        return refuse("This item uses a newer format that Lisette does not edit yet.");
    }
    let known: Vec<&str> = CARRIED.iter().chain(NOT_CARRIED).copied().collect();
    if let Some(k) = unknown_field(item, &known) {
        return refuse(format!(
            "This item has a field Lisette does not know (\"{k}\"), so it is not edited here."
        ));
    }
    let card: Vec<&str> = CARD.iter().map(|p| p.key).collect();
    let identity: Vec<&str> = IDENTITY.iter().map(|p| p.key).collect();
    let ssh: Vec<&str> = SSH_KEY.iter().map(|p| p.key).collect();
    for (object, known, what) in [
        ("card", card.as_slice(), "card"),
        ("identity", identity.as_slice(), "identity"),
        ("sshKey", ssh.as_slice(), "SSH key"),
    ] {
        if let Some(k) = item
            .get(object)
            .filter(|o| !o.is_null())
            .and_then(|o| unknown_field(o, known))
        {
            return refuse(format!(
                "This {what} has a field Lisette does not know (\"{k}\"), so it is not edited here."
            ));
        }
    }
    for f in item
        .get("fields")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let known_kind = f
            .get("type")
            .and_then(Value::as_u64)
            .and_then(FieldKind::from_type)
            .is_some();
        if let Some(k) = unknown_field(f, FIELD_FIELDS) {
            return refuse(format!(
                "A custom field of this item has a part Lisette does not know (\"{k}\")."
            ));
        }
        if !known_kind {
            return refuse("This item has a kind of custom field Lisette does not know.");
        }
    }
    if let Some(login) = item.get("login").filter(|l| !l.is_null()) {
        if let Some(k) = unknown_field(login, LOGIN_FIELDS) {
            return refuse(format!(
                "This login has a field Lisette does not know (\"{k}\"), so it is not edited here."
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
                    "A website of this login has a field Lisette does not know (\"{k}\")."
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
            parts: match parts(kind) {
                Some((object, specs)) => specs
                    .iter()
                    .map(|p| plain(key, item.get(object).and_then(|o| o.get(p.key))))
                    .collect::<Result<_, _>>()?,
                None => Vec::new(),
            },
            fields: item
                .get("fields")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .enumerate()
                .map(|(n, f)| {
                    Ok(CustomField {
                        kind: f
                            .get("type")
                            .and_then(Value::as_u64)
                            .and_then(FieldKind::from_type)
                            .unwrap_or_default(),
                        name: plain(key, f.get("name"))?,
                        value: plain(key, f.get("value"))?,
                        from: Some(n),
                    })
                })
                .collect::<Result<_, String>>()?,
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

        let now = now_rfc3339();
        // Old passwords and hidden fields, newest first, for the history.
        let mut replaced: Vec<Value> = Vec::new();

        if let Some((object, specs)) = parts(kind) {
            let old = item.get(object).filter(|o| !o.is_null());
            let mut obj = old.and_then(Value::as_object).cloned().unwrap_or_default();
            // Only what was changed is tidied (trimmed, the expiry put as
            // Bitwarden keeps it, the brand guessed): a value as stored,
            // however it looks, is carried as it was.
            let mut olds = Vec::with_capacity(specs.len());
            for p in specs {
                olds.push(plain(key, old.and_then(|o| o.get(p.key)))?);
            }
            let typed = |i: usize| draft.parts.get(i).map_or("", |v| v.as_str());
            let changed: Vec<bool> = (0..specs.len())
                .map(|i| typed(i) != olds[i].as_str())
                .collect();
            let mut values: Vec<String> = (0..specs.len())
                .map(|i| {
                    if changed[i] {
                        typed(i).trim().to_owned()
                    } else {
                        olds[i].to_string()
                    }
                })
                .collect();
            if kind == Kind::Card {
                let at = |k: &str| specs.iter().position(|p| p.key == k).unwrap_or(0);
                let (m, y) = (at("expMonth"), at("expYear"));
                if changed[m] {
                    values[m] = expiry(&values[m], "")?.0;
                }
                if changed[y] {
                    values[y] = expiry("", &values[y])?.1;
                }
                let b = at("brand");
                if changed[at("number")]
                    && values[b].is_empty()
                    && let Some(guess) = card_brand(&values[at("number")])
                {
                    values[b] = guess.to_owned();
                }
            }
            // A new private key: its own public key and fingerprint.
            if kind == Kind::SshKey && changed[0] {
                values = ssh_values(&values[0])?;
            }
            for (p, new) in specs.iter().zip(&values) {
                let was = old.and_then(|o| o.get(p.key));
                // Absent and still empty: left out, as it was.
                if was.is_none() && new.is_empty() {
                    continue;
                }
                obj.insert(p.key.to_owned(), keep_or(was, new)?);
            }
            req.insert(object.to_owned(), Value::Object(obj));
        }

        // Custom fields: an unchanged one is carried as it was; a linked one
        // always is.
        let old_fields: Vec<&Value> = item
            .get("fields")
            .and_then(Value::as_array)
            .map(|a| a.iter().collect())
            .unwrap_or_default();
        let mut fields = Vec::new();
        for f in &draft.fields {
            let old = f.from.and_then(|i| old_fields.get(i).copied());
            if f.from.is_none() && f.name.trim().is_empty() && f.value.is_empty() {
                continue;
            }
            // Nameless fields come from imports: only a new one needs a name.
            if f.from.is_none() && f.name.trim().is_empty() {
                return refuse("A custom field needs a name.");
            }
            match old {
                Some(o) if f.kind == FieldKind::Linked => fields.push(o.clone()),
                Some(o) => {
                    let mut e = o.as_object().cloned().unwrap_or_default();
                    e.insert("type".into(), json!(f.kind.number()));
                    e.insert("name".into(), keep_or(o.get("name"), &f.name)?);
                    e.insert("value".into(), keep_or(o.get("value"), &f.value)?);
                    fields.push(Value::Object(e));
                }
                None if f.kind == FieldKind::Linked => {}
                None => fields.push(json!({
                    "type": f.kind.number(),
                    "name": enc(&f.name)?,
                    "value": enc(&f.value)?,
                    "linkedId": null,
                })),
            }
        }
        if !(fields.is_empty() && old_fields.is_empty()) {
            req.insert(
                "fields".into(),
                if fields.is_empty() {
                    Value::Null
                } else {
                    Value::Array(fields)
                },
            );
        }
        // A hidden field changed or removed: its old value into the
        // history, as the official clients do (matched by name).
        for o in &old_fields {
            if o.get("type").and_then(Value::as_u64) != Some(1) {
                continue;
            }
            let name = plain(key, o.get("name"))?;
            let value = plain(key, o.get("value"))?;
            if name.is_empty() || value.is_empty() {
                continue;
            }
            let kept = draft
                .fields
                .iter()
                .any(|f| f.kind == FieldKind::Hidden && *f.name == *name && *f.value == *value);
            if !kept {
                replaced.push(json!({
                    "password": enc(&format!("{}: {}", *name, *value))?,
                    "lastUsedDate": now,
                }));
            }
        }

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
                login.insert("password".into(), enc(&draft.password)?);
                login.insert("passwordRevisionDate".into(), json!(now));
                if !old_password.is_empty() {
                    replaced.push(json!({
                        "password": login_field(item, "password"),
                        "lastUsedDate": now,
                    }));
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
        if !replaced.is_empty() {
            replaced.extend(
                item.get("passwordHistory")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .cloned(),
            );
            replaced.truncate(HISTORY);
            req.insert("passwordHistory".into(), Value::Array(replaced));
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
            Some(kind @ (Kind::Card | Kind::Identity | Kind::SshKey)) => {
                let (object, specs) = parts(kind).expect("a card or an identity");
                let mut values: Vec<String> = (0..specs.len())
                    .map(|i| {
                        draft
                            .parts
                            .get(i)
                            .map(|v| v.trim().to_owned())
                            .unwrap_or_default()
                    })
                    .collect();
                if kind == Kind::Card {
                    let at = |k: &str| specs.iter().position(|p| p.key == k).unwrap_or(0);
                    let (m, y) = expiry(&values[at("expMonth")], &values[at("expYear")])?;
                    values[at("expMonth")] = m;
                    values[at("expYear")] = y;
                    if values[at("brand")].is_empty()
                        && let Some(b) = card_brand(&values[at("number")])
                    {
                        values[at("brand")] = b.to_owned();
                    }
                }
                if kind == Kind::SshKey {
                    values = ssh_values(&values[0])?;
                }
                let mut obj = Map::new();
                for (p, v) in specs.iter().zip(&values) {
                    obj.insert(p.key.to_owned(), enc(v)?);
                }
                req["type"] = json!(match kind {
                    Kind::Card => 3,
                    Kind::Identity => 4,
                    _ => 5,
                });
                req[object] = Value::Object(obj);
            }
            _ => return refuse("Lisette does not make this kind of item."),
        }
        let mut fields = Vec::new();
        for f in &draft.fields {
            if f.kind == FieldKind::Linked || (f.name.trim().is_empty() && f.value.is_empty()) {
                continue;
            }
            if f.name.trim().is_empty() {
                return refuse("A custom field needs a name.");
            }
            fields.push(json!({
                "type": f.kind.number(),
                "name": enc(&f.name)?,
                "value": enc(&f.value)?,
                "linkedId": null,
            }));
        }
        if !fields.is_empty() {
            req["fields"] = Value::Array(fields);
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
