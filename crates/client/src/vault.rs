//! Unlocking the synced vault and checking that every item decrypts.
//!
//! Key selection, as the official clients do it: an item in an
//! organization uses that organization's key, any other item the user key;
//! when the item has its own `key`, that is unwrapped first and used for
//! the item's fields.

use std::collections::{BTreeMap, HashMap};

use lisette_core::{
    EncString, Error, KeyFormat, MasterKey, SharedKey, SymmetricKey, rsa_key::PrivateKey,
    unlock::decrypt_user_key,
};
use serde_json::Value;

use crate::json::str_field;

/// Whether the account uses v1 or v2 encryption. The official clients treat
/// an account as v2 when `accountKeys` has a `signatureKeyPair` or a
/// `securityState` (sdk-internal `account_cryptographic_state.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountFormat {
    /// v1: no signature key pair, no security state.
    V1,
    /// v2: not supported yet.
    V2,
}

/// Reads the account format from an `accountKeys` value (from the token
/// response or the sync profile).
pub fn account_format(account_keys: Option<&Value>) -> AccountFormat {
    let present = |k: &str| {
        account_keys
            .and_then(|a| a.get(k))
            .is_some_and(|v| !v.is_null())
    };
    if present("signatureKeyPair") || present("securityState") {
        AccountFormat::V2
    } else {
        AccountFormat::V1
    }
}

/// The unlocked keys. Wiped when dropped.
pub struct Keys {
    /// The user key.
    pub user: SymmetricKey,
    /// Organization keys by organization id.
    pub orgs: HashMap<String, SymmetricKey>,
}

/// Everything about a sync that is safe to show: formats and counts, no
/// names, ids or encrypted strings.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    /// From the sync profile's `accountKeys`.
    pub account_format: Option<AccountFormat>,
    /// The user key's format.
    pub user_key_format: Option<KeyFormat>,
    /// Whether the RSA private key decrypted.
    pub private_key_ok: bool,
    /// Organizations listed in the profile.
    pub orgs_total: usize,
    /// Organization keys unwrapped.
    pub orgs_unwrapped: usize,
    /// Items by type name.
    pub items_by_type: BTreeMap<&'static str, usize>,
    /// Items in the trash.
    pub items_deleted: usize,
    /// Items with their own key.
    pub items_with_item_key: usize,
    /// Items whose name decrypted.
    pub names_ok: usize,
    /// Items whose name did not decrypt, by reason.
    pub name_failures: BTreeMap<String, usize>,
    /// Every encrypted string in the items, by type number ("2", "7", ...).
    pub enc_string_types: BTreeMap<String, usize>,
}

/// Unwraps the user key with the master key, then the private key and
/// organization keys from the sync profile, filling the key part of
/// `report`.
pub fn unlock(
    master_key: &MasterKey,
    wrapped_user_key: &str,
    profile: &Value,
    report: &mut Report,
) -> Result<Keys, Error> {
    let user = decrypt_user_key(&wrapped_user_key.parse()?, master_key)?;
    Ok(keys_from_user_key(user, profile, report))
}

/// The account's keys from an unwrapped user key: the RSA private key and
/// the organization keys from the sync profile. Keys that do not unwrap are
/// left out and counted in `report`.
pub fn keys_from_user_key(user: SymmetricKey, profile: &Value, report: &mut Report) -> Keys {
    report.account_format = Some(account_format(profile.get("accountKeys")));
    report.user_key_format = Some(user.format());

    // The private key: the newer accountKeys block first, then the plain field.
    let wrapped_private = profile
        .get("accountKeys")
        .and_then(|a| a.get("publicKeyEncryptionKeyPair"))
        .and_then(|p| str_field(p, "wrappedPrivateKey"))
        .or_else(|| str_field(profile, "privateKey"));
    let private = wrapped_private
        .map(|w| {
            w.parse::<EncString>()
                .and_then(|e| PrivateKey::decrypt(&e, &user))
        })
        .transpose()
        .ok()
        .flatten();
    report.private_key_ok = private.is_some();

    let mut orgs = HashMap::new();
    for org in profile
        .get("organizations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        report.orgs_total += 1;
        let (Some(id), Some(key), Some(private)) =
            (str_field(org, "id"), str_field(org, "key"), &private)
        else {
            continue;
        };
        if let Ok(k) = key
            .parse::<SharedKey>()
            .and_then(|s| private.unwrap_key(&s))
        {
            orgs.insert(id.to_owned(), k);
            report.orgs_unwrapped += 1;
        }
    }
    Keys { user, orgs }
}

/// Bitwarden's item type numbers.
pub fn item_type_name(n: u64) -> &'static str {
    match n {
        1 => "login",
        2 => "secure note",
        3 => "card",
        4 => "identity",
        5 => "SSH key",
        6 => "bank account",
        7 => "driver's license",
        8 => "passport",
        _ => "other",
    }
}

/// Decrypts one item's name with the right key.
pub fn decrypt_item_name(item: &Value, keys: &Keys) -> Result<String, Error> {
    let key = item_key(item, keys)?;
    let name: EncString = str_field(item, "name").ok_or(Error::Unparseable)?.parse()?;
    Ok(name.decrypt_to_string(key.as_ref())?.to_string())
}

/// The key for an item's fields: its own key, unwrapped, or the owner's.
pub fn item_key<'a>(item: &Value, keys: &'a Keys) -> Result<KeyRef<'a>, Error> {
    let owner = match str_field(item, "organizationId") {
        Some(org) => keys.orgs.get(org).ok_or(Error::InvalidKey)?,
        None => &keys.user,
    };
    match str_field(item, "key") {
        Some(k) => Ok(KeyRef::Owned(k.parse::<EncString>()?.decrypt_key(owner)?)),
        None => Ok(KeyRef::Borrowed(owner)),
    }
}

/// A key that is either one of the account keys or an unwrapped item key.
pub enum KeyRef<'a> {
    /// An account or organization key.
    Borrowed(&'a SymmetricKey),
    /// An item's own key.
    Owned(SymmetricKey),
}

impl AsRef<SymmetricKey> for KeyRef<'_> {
    fn as_ref(&self) -> &SymmetricKey {
        match self {
            Self::Borrowed(k) => k,
            Self::Owned(k) => k,
        }
    }
}

/// Fills the item part of `report` from the sync's `ciphers`.
pub fn check_items(sync: &Value, keys: &Keys, report: &mut Report) {
    for item in sync
        .get("ciphers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let ty = item.get("type").and_then(Value::as_u64).unwrap_or(0);
        *report.items_by_type.entry(item_type_name(ty)).or_default() += 1;
        if item.get("deletedDate").is_some_and(|d| !d.is_null()) {
            report.items_deleted += 1;
        }
        if item.get("key").is_some_and(|k| !k.is_null()) {
            report.items_with_item_key += 1;
        }
        match decrypt_item_name(item, keys) {
            Ok(_) => report.names_ok += 1,
            Err(e) => *report.name_failures.entry(e.to_string()).or_default() += 1,
        }
        count_enc_strings(item, &mut report.enc_string_types);
    }
}

/// Counts every string that parses as an encrypted string, by type number.
fn count_enc_strings(v: &Value, counts: &mut BTreeMap<String, usize>) {
    match v {
        Value::String(s) => {
            // Only "<one digit>." strings: dates and URLs also contain dots.
            let b = s.as_bytes();
            if b.len() > 2 && b[0].is_ascii_digit() && b[1] == b'.' {
                *counts.entry((b[0] as char).to_string()).or_default() += 1;
            }
        }
        Value::Array(a) => a.iter().for_each(|x| count_enc_strings(x, counts)),
        Value::Object(m) => m.values().for_each(|x| count_enc_strings(x, counts)),
        _ => {}
    }
}
