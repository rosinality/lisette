//! What the details show of an item beyond a login's fields: a card's,
//! an identity's and an SSH key's fields, and the custom fields of any
//! item, as sections of labelled rows.
//!
//! A row names its value by a [`FieldPath`]. Values that are not secret
//! come decrypted with the rows; a secret one (a card's number and code,
//! an identity's numbers, a private key, a hidden field) is decrypted only
//! when asked for by its path ([`Vault::field`]), as a password is.
//!
//! Field names are the server's (bitwarden/server `CipherCardModel`,
//! `CipherIdentityModel`, `CipherSSHKeyModel`, `CipherFieldModel`).

use lisette_core::EncString;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{
    items::{Kind, Vault},
    vault,
};

/// Where a row's value is in the item.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum FieldPath {
    /// A field of the item's `card`, `identity` or `sshKey`.
    Key(&'static str, &'static str),
    /// The identity's title and names, joined.
    FullName,
    /// The identity's address lines, joined.
    Address,
    /// The card's expiry month and year, "MM / YYYY".
    Expiry,
    /// The `n`th custom field (`fields`).
    Custom(usize),
}

impl FieldPath {
    /// A name for tests and view ids: `number`, `field-0`.
    pub fn slug(self) -> String {
        match self {
            FieldPath::Key(_, k) => k.to_owned(),
            FieldPath::FullName => "full-name".into(),
            FieldPath::Address => "address".into(),
            FieldPath::Expiry => "expiry".into(),
            FieldPath::Custom(n) => format!("field-{n}"),
        }
    }
}

/// One row of the details.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Row {
    pub label: String,
    pub path: FieldPath,
    /// Masked until revealed; read only through [`Vault::field`].
    pub secret: bool,
    /// Its value, decrypted, when it is not secret (and can be shown).
    pub value: Option<String>,
    /// Shown in a fixed-width font (numbers, keys).
    pub mono: bool,
    /// A field the person may not see (a hidden field of an item whose
    /// passwords are hidden from them): no reveal, no copy.
    pub withheld: bool,
    /// What a linked field stands for ("Linked to Username"): shown, never
    /// copied.
    pub linked: Option<&'static str>,
    /// A yes/no field.
    pub boolean: bool,
}

/// A titled group of rows.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Section {
    pub title: &'static str,
    pub rows: Vec<Row>,
}

/// A field of a kind's own object: its key, its label, whether it is
/// secret, whether it is shown in a fixed-width font.
type Spec = (&'static str, &'static str, bool, bool);

const CARD: &[Spec] = &[
    ("cardholderName", "Cardholder name", false, false),
    ("brand", "Brand", false, false),
    ("number", "Number", true, true),
    // expMonth and expYear show as one row, Expiry.
    ("code", "Security code", true, true),
];

const IDENTITY_PERSONAL: &[Spec] = &[
    // title, firstName, middleName and lastName show as one row, FullName.
    ("username", "Username", false, false),
    ("company", "Company", false, false),
];

const IDENTITY_IDS: &[Spec] = &[
    ("ssn", "Social Security number", true, true),
    ("passportNumber", "Passport number", true, true),
    ("licenseNumber", "License number", true, true),
];

const IDENTITY_CONTACT: &[Spec] = &[
    ("email", "Email", false, false),
    ("phone", "Phone", false, false),
    // address1-3, city, state, postalCode and country show as Address.
];

const SSH: &[Spec] = &[
    ("privateKey", "Private key", true, true),
    ("publicKey", "Public key", false, true),
    ("keyFingerprint", "Fingerprint", false, true),
];

/// What a linked field's `linkedId` stands for (bitwarden/clients
/// `LinkedIdType`).
fn linked_to(id: u64) -> &'static str {
    match id {
        100 => "Username",
        101 => "Password",
        300 => "Cardholder name",
        301 => "Expiration month",
        302 => "Expiration year",
        303 => "Security code",
        304 => "Brand",
        305 => "Number",
        400 => "Title",
        401 => "Middle name",
        402 => "Address 1",
        403 => "Address 2",
        404 => "Address 3",
        405 => "City / Town",
        406 => "State / Province",
        407 => "Zip / Postal code",
        408 => "Country",
        409 => "Company",
        410 => "Email",
        411 => "Phone",
        412 => "Social Security number",
        413 => "Username",
        414 => "Passport number",
        415 => "License number",
        416 => "First name",
        417 => "Last name",
        418 => "Full name",
        _ => "another field",
    }
}

/// A custom field's kind (`FieldType`).
const TEXT: u64 = 0;
const HIDDEN: u64 = 1;
const BOOLEAN: u64 = 2;
const LINKED: u64 = 3;

fn present(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str).filter(|s| !s.is_empty())
}

impl Vault {
    /// The item's sections beyond a login's own fields: its card, identity
    /// or SSH key, then its custom fields. Values that do not decrypt are
    /// left out.
    pub fn sections(&self, id: &str) -> Vec<Section> {
        let Some(item) = self.item_value(id) else {
            return Vec::new();
        };
        let Ok(key) = vault::item_key(item, &self.keys) else {
            return Vec::new();
        };
        let key = key.as_ref();
        let open = |v: Option<&Value>| -> Option<String> {
            let enc: EncString = present(v)?.parse().ok()?;
            enc.decrypt_to_string(key).ok().map(|s| s.to_string())
        };
        let kind = Kind::from_type(item.get("type").and_then(Value::as_u64).unwrap_or(0));
        let rows_of = |object: &'static str, specs: &[Spec]| -> Vec<Row> {
            let Some(obj) = item.get(object) else {
                return Vec::new();
            };
            specs
                .iter()
                .filter(|(k, ..)| present(obj.get(*k)).is_some())
                .filter_map(|&(k, label, secret, mono)| {
                    let value = if secret {
                        None
                    } else {
                        Some(open(obj.get(k))?)
                    };
                    Some(Row {
                        label: label.into(),
                        path: FieldPath::Key(object, k),
                        secret,
                        value,
                        mono,
                        withheld: false,
                        linked: None,
                        boolean: false,
                    })
                })
                .collect()
        };
        let plain_row = |label: &str, path: FieldPath, value: String| Row {
            label: label.into(),
            path,
            secret: false,
            value: Some(value),
            mono: false,
            withheld: false,
            linked: None,
            boolean: false,
        };
        let mut out = Vec::new();
        let mut push = |title: &'static str, rows: Vec<Row>| {
            if !rows.is_empty() {
                out.push(Section { title, rows });
            }
        };
        match kind {
            Kind::Card => {
                let mut rows = rows_of("card", CARD);
                if let Some(exp) = self.text(item, FieldPath::Expiry) {
                    // After the number, before the code.
                    let at = rows
                        .iter()
                        .position(|r| r.path == FieldPath::Key("card", "code"))
                        .unwrap_or(rows.len());
                    rows.insert(
                        at,
                        plain_row("Expiration", FieldPath::Expiry, exp.to_string()),
                    );
                }
                push("Card", rows);
            }
            Kind::Identity => {
                let mut personal = Vec::new();
                if let Some(name) = self.text(item, FieldPath::FullName) {
                    personal.push(plain_row("Name", FieldPath::FullName, name.to_string()));
                }
                personal.extend(rows_of("identity", IDENTITY_PERSONAL));
                push("Personal", personal);
                push("Identification", rows_of("identity", IDENTITY_IDS));
                let mut contact = rows_of("identity", IDENTITY_CONTACT);
                if let Some(address) = self.text(item, FieldPath::Address) {
                    contact.push(plain_row(
                        "Address",
                        FieldPath::Address,
                        address.to_string(),
                    ));
                }
                push("Contact", contact);
            }
            Kind::SshKey => push("SSH key", rows_of("sshKey", SSH)),
            _ => {}
        }
        let hidden_from_me = item.get("viewPassword").and_then(Value::as_bool) == Some(false);
        let custom: Vec<Row> = item
            .get("fields")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
            .map(|(n, f)| {
                let kind = f.get("type").and_then(Value::as_u64).unwrap_or(TEXT);
                let label = open(f.get("name")).unwrap_or_default();
                let mut row = Row {
                    label,
                    path: FieldPath::Custom(n),
                    secret: kind == HIDDEN,
                    value: None,
                    mono: false,
                    withheld: kind == HIDDEN && hidden_from_me,
                    linked: None,
                    boolean: kind == BOOLEAN,
                };
                match kind {
                    HIDDEN => {}
                    LINKED => {
                        row.linked = Some(linked_to(
                            f.get("linkedId").and_then(Value::as_u64).unwrap_or(0),
                        ));
                    }
                    BOOLEAN => {
                        let on = open(f.get("value")).is_some_and(|v| v.trim() == "true");
                        row.value = Some(if on { "Yes" } else { "No" }.into());
                    }
                    _ => row.value = Some(open(f.get("value")).unwrap_or_default()),
                }
                row
            })
            .collect();
        push("Custom fields", custom);
        out
    }

    /// The value at `path`, decrypted now (secret or not); `None` when it
    /// is empty, linked, or withheld from the person.
    pub fn field(&self, id: &str, path: FieldPath) -> Option<Zeroizing<String>> {
        self.text(self.item_value(id)?, path)
    }

    /// The label of the row at `path` (a custom field's name).
    pub fn field_label(&self, id: &str, path: FieldPath) -> String {
        self.sections(id)
            .into_iter()
            .flat_map(|s| s.rows)
            .find(|r| r.path == path)
            .map(|r| r.label)
            .filter(|l| !l.is_empty())
            .unwrap_or_else(|| "Field".into())
    }

    fn text(&self, item: &Value, path: FieldPath) -> Option<Zeroizing<String>> {
        let key = vault::item_key(item, &self.keys).ok()?;
        let key = key.as_ref();
        let open = |v: Option<&Value>| -> Option<Zeroizing<String>> {
            let enc: EncString = present(v)?.parse().ok()?;
            enc.decrypt_to_string(key).ok().filter(|s| !s.is_empty())
        };
        let joined = |parts: Vec<Zeroizing<String>>, sep: &str| -> Option<Zeroizing<String>> {
            let parts: Vec<&str> = parts
                .iter()
                .map(|p| p.trim())
                .filter(|p| !p.is_empty())
                .collect();
            (!parts.is_empty()).then(|| Zeroizing::new(parts.join(sep)))
        };
        match path {
            FieldPath::Key(object, k) => open(item.get(object)?.get(k)),
            FieldPath::FullName => {
                let i = item.get("identity")?;
                let parts = ["title", "firstName", "middleName", "lastName"]
                    .iter()
                    .filter_map(|k| open(i.get(*k)))
                    .collect();
                joined(parts, " ")
            }
            FieldPath::Address => {
                let i = item.get("identity")?;
                let get = |k: &str| open(i.get(k));
                let mut lines: Vec<Zeroizing<String>> = ["address1", "address2", "address3"]
                    .iter()
                    .filter_map(|k| get(k))
                    .collect();
                // "City, State Postal code"
                let place = joined(
                    [
                        get("city"),
                        joined(
                            get("state").into_iter().chain(get("postalCode")).collect(),
                            " ",
                        ),
                    ]
                    .into_iter()
                    .flatten()
                    .collect(),
                    ", ",
                );
                lines.extend(place);
                lines.extend(get("country"));
                joined(lines, "\n")
            }
            FieldPath::Expiry => {
                let c = item.get("card")?;
                let month = open(c.get("expMonth"));
                let year = open(c.get("expYear"));
                let month = month.map(|m| match m.trim().parse::<u8>() {
                    Ok(n) => Zeroizing::new(format!("{n:02}")),
                    Err(_) => m,
                });
                joined(month.into_iter().chain(year).collect(), " / ")
            }
            FieldPath::Custom(n) => {
                let f = item.get("fields")?.as_array()?.get(n)?;
                let kind = f.get("type").and_then(Value::as_u64).unwrap_or(TEXT);
                let hidden_from_me =
                    item.get("viewPassword").and_then(Value::as_bool) == Some(false);
                if kind == LINKED || (kind == HIDDEN && hidden_from_me) {
                    return None;
                }
                open(f.get("value"))
            }
        }
    }

    /// A short line for the list about a card ("Visa, *4242"), an identity
    /// (the name) or an SSH key (its fingerprint). `with_number`: a card's
    /// last four digits too (not for an item behind its re-prompt).
    pub fn subtitle(&self, id: &str, with_number: bool) -> Option<String> {
        let item = self.item_value(id)?;
        match Kind::from_type(item.get("type").and_then(Value::as_u64).unwrap_or(0)) {
            Kind::Card => {
                let brand = self.text(item, FieldPath::Key("card", "brand"));
                let last = with_number
                    .then(|| self.text(item, FieldPath::Key("card", "number")))
                    .flatten()
                    .and_then(|n| {
                        let digits: Vec<char> = n.chars().filter(char::is_ascii_digit).collect();
                        (digits.len() >= 4).then(|| {
                            format!("*{}", digits[digits.len() - 4..].iter().collect::<String>())
                        })
                    });
                let parts: Vec<String> = brand
                    .map(|b| b.to_string())
                    .into_iter()
                    .chain(last)
                    .collect();
                (!parts.is_empty()).then(|| parts.join(", "))
            }
            Kind::Identity => {
                let first = self.text(item, FieldPath::Key("identity", "firstName"));
                let last = self.text(item, FieldPath::Key("identity", "lastName"));
                let parts: Vec<String> = first
                    .into_iter()
                    .chain(last)
                    .map(|s| s.to_string())
                    .collect();
                (!parts.is_empty()).then(|| parts.join(" "))
            }
            Kind::SshKey => self
                .text(item, FieldPath::Key("sshKey", "keyFingerprint"))
                .map(|s| s.to_string()),
            _ => None,
        }
    }
}

/// What a search matches in an item beyond its name, username and website:
/// a card's cardholder and brand; an identity's names, company, email,
/// phone, username, city and country; an SSH key's fingerprint; every
/// custom field's name and a text field's value. Lower case. Nothing
/// secret (numbers, codes, keys, hidden fields) and not the notes.
pub(crate) fn search_text(item: &Value, keys: &vault::Keys) -> String {
    let Ok(key) = vault::item_key(item, keys) else {
        return String::new();
    };
    let key = key.as_ref();
    let open = |v: Option<&Value>| -> Option<String> {
        let enc: EncString = present(v)?.parse().ok()?;
        enc.decrypt_to_string(key).ok().map(|s| s.to_lowercase())
    };
    let mut words: Vec<String> = Vec::new();
    let mut take = |object: &str, ks: &[&str]| {
        if let Some(o) = item.get(object).filter(|o| !o.is_null()) {
            words.extend(ks.iter().filter_map(|k| open(o.get(*k))));
        }
    };
    take("card", &["cardholderName", "brand"]);
    take(
        "identity",
        &[
            "title",
            "firstName",
            "middleName",
            "lastName",
            "company",
            "email",
            "phone",
            "username",
            "city",
            "country",
        ],
    );
    take("sshKey", &["keyFingerprint"]);
    for f in item
        .get("fields")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        words.extend(open(f.get("name")));
        if f.get("type").and_then(Value::as_u64).unwrap_or(TEXT) == TEXT {
            words.extend(open(f.get("value")));
        }
    }
    words.join(" ")
}

/// An SSH key the agent offers: its item, name and public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentKey {
    pub id: String,
    pub name: String,
    /// `ssh-ed25519 AAAA… comment`.
    pub public_key: String,
}

impl Vault {
    /// The SSH key items the agent offers: those with a public key, not in
    /// the trash, and not asking for the master password (those stay out).
    pub fn agent_keys(&self) -> Vec<AgentKey> {
        self.entries()
            .iter()
            .filter(|e| e.kind == Kind::SshKey && !e.reprompt)
            .filter_map(|e| {
                let public_key = self.field(&e.id, FieldPath::Key("sshKey", "publicKey"))?;
                Some(AgentKey {
                    id: e.id.clone(),
                    name: e.name.clone(),
                    public_key: public_key.to_string(),
                })
            })
            .collect()
    }

    /// How many SSH key items the agent leaves out because they ask for
    /// the master password.
    pub fn agent_keys_held_back(&self) -> usize {
        self.entries()
            .iter()
            .filter(|e| e.kind == Kind::SshKey && e.reprompt)
            .count()
    }

    /// An offered key's private key, decrypted now (for one signature).
    pub fn agent_private_key(&self, id: &str) -> Option<Zeroizing<String>> {
        let offered = self
            .entries()
            .iter()
            .any(|e| e.id == id && e.kind == Kind::SshKey && !e.reprompt);
        offered
            .then(|| self.field(id, FieldPath::Key("sshKey", "privateKey")))
            .flatten()
    }
}
