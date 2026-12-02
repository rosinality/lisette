//! The whole read-only flow: KDF settings, login with its challenges, sync,
//! unlock and checking the items. The CLI supplies the prompts; the tests
//! supply scripted ones.
//!
//! KDF settings come from the person when they give them, and from prelogin
//! only otherwise: bitwarden.com answers prelogin with decoy settings unless
//! the request looks like its web vault (zettels
//! findings/bitwarden-prelogin-needs-web-origin.md). Settings the person
//! gives are also safer: a hostile server cannot weaken them.

use lisette_core::{
    EncString, Error as CryptoError, Kdf, MasterKey, SymmetricKey, kdf::normalize_email,
};
use zeroize::Zeroizing;

use crate::{
    Api, ApiError, TwoFactorAnswer, TwoFactorProvider,
    items::Vault,
    vault::{self, AccountFormat, Report},
};

/// What the flow needs from the person running it.
pub trait Prompts {
    /// Pick one of the account's two-step methods. Only called with
    /// supported ones.
    fn choose_two_factor(
        &mut self,
        providers: &[TwoFactorProvider],
    ) -> Result<TwoFactorProvider, String>;
    /// Ask for a code (two-step or new-device), describing where it came from.
    fn code(&mut self, label: &str) -> Result<Zeroizing<String>, String>;
    /// Tell the person something (no secrets are ever passed).
    fn note(&mut self, message: &str);
}

/// The result of a diagnostic run: the report plus login facts, all safe
/// to share.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Diagnosis {
    /// From the login answer's `accountKeys`.
    pub login_account_format: Option<AccountFormat>,
    /// Where the wrapped user key came from.
    pub wrapped_key_source: Option<&'static str>,
    /// The wrapped user key's type digit.
    pub wrapped_key_type: Option<char>,
    /// The wrapped private key's type digit.
    pub private_key_type: Option<char>,
    /// Where the KDF settings came from: "given" or "prelogin".
    pub kdf_source: Option<&'static str>,
    /// The KDF settings the login answer names for the account, when it does.
    pub login_kdf: Option<Kdf>,
    /// Whether the login answer's KDF and salt are the ones used (`None`
    /// when the answer has no unlock block).
    pub kdf_matches_login: Option<bool>,
    /// Which branch the login took.
    pub login_path: Option<&'static str>,
    /// The vault report.
    pub report: Report,
}

fn type_digit(s: &str) -> Option<char> {
    let b = s.as_bytes();
    (b.len() > 1 && b[0].is_ascii_digit() && b[1] == b'.').then(|| b[0] as char)
}

/// Logs in once (plus at most one retry with a code the person typed),
/// syncs, and checks every item. Never retries on its own: repeated
/// failures can lock an account.
///
/// `kdf`: the account's KDF settings when the person knows them (the salt
/// is then the normalized email); `None` asks the server's prelogin.
///
/// On an error after login, the partial [`Diagnosis`] is returned with it.
pub fn diagnose(
    api: &Api,
    email: &str,
    password: &Zeroizing<String>,
    kdf: Option<Kdf>,
    prompts: &mut dyn Prompts,
) -> Result<Diagnosis, Box<(String, Diagnosis)>> {
    let (mut d, sync, keys, _, _) = login_and_sync(api, email, password, kdf, prompts)?;
    vault::check_items(&sync, &keys, &mut d.report);
    Ok(d)
}

/// What a sign-in gives the app.
pub struct Opened {
    /// The unlocked vault.
    pub vault: Vault,
    /// What it takes to unlock again without the server.
    pub offline: Offline,
    /// The facts about the login (to save confirmed KDF settings).
    pub diagnosis: Diagnosis,
    /// The refresh token, to sync later without the password. Kept out of
    /// [`Diagnosis`], which is safe to share.
    pub refresh_token: Option<Zeroizing<String>>,
}

/// Logs in and syncs like [`diagnose`], and returns what the app keeps.
pub fn open(
    api: &Api,
    email: &str,
    password: &Zeroizing<String>,
    kdf: Option<Kdf>,
    prompts: &mut dyn Prompts,
) -> Result<Opened, Box<(String, Diagnosis)>> {
    let (diagnosis, sync, keys, offline, refresh_token) =
        login_and_sync(api, email, password, kdf, prompts)?;
    Ok(Opened {
        vault: Vault::open(&sync, keys),
        offline,
        diagnosis,
        refresh_token,
    })
}

/// What sign-in says of an account in the newer format.
const V2_REFUSED: &str = "This account uses Bitwarden's newer encryption (v2), which lisette \
                          cannot open yet.";

/// Why a newer sync was not taken in place of the vault in hand.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResyncError {
    /// The account's wrapped user key changed (a new master password or KDF
    /// settings, or a key rotation): it cannot be checked without the
    /// master password, so only a new sign-in may take it.
    #[error("the account's keys changed since sign-in; sign in again")]
    KeysChanged,
    /// The account moved to the newer (v2) encryption, which lisette
    /// cannot open: the vault in hand stays as it was.
    #[error(
        "the account moved to Bitwarden's newer encryption (v2), which lisette cannot open \
         yet; this vault stays as last synced"
    )]
    NewFormat,
    /// The sync does not decrypt with the user key in hand.
    #[error("the new sync does not decrypt with this vault's key ({0})")]
    Undecryptable(&'static str),
}

/// What a locked app keeps, in memory and in the cache file, to unlock again
/// without contacting the server: the synced vault **encrypted with the
/// user key** (so even its unencrypted metadata, such as item ids, folder
/// names and organization names, is unreadable), and in the clear only what
/// unlocking needs: the wrapped user key, the KDF settings and the salt.
pub struct Offline {
    vault: EncString,
    wrapped_user_key: String,
    kdf: Kdf,
    salt: String,
    synced_at: u64,
}

/// Checks a master password locally (for an item's re-prompt): the master
/// key it derives must open the wrapped user key. Opens nothing else.
#[derive(Clone)]
pub struct PasswordCheck {
    wrapped_user_key: String,
    kdf: Kdf,
    salt: String,
}

impl PasswordCheck {
    /// `Ok` when `password` is the account's master password.
    pub fn verify(&self, password: &Zeroizing<String>) -> Result<(), UnlockError> {
        let master_key = MasterKey::derive(password.as_bytes(), &self.salt, &self.kdf)
            .map_err(|e| UnlockError::Other(e.to_string()))?;
        let wrapped: EncString = self
            .wrapped_user_key
            .parse()
            .map_err(|e: CryptoError| UnlockError::Other(e.to_string()))?;
        lisette_core::unlock::decrypt_user_key(&wrapped, &master_key)
            .map(drop)
            .map_err(|e| match e {
                CryptoError::InvalidMac => UnlockError::WrongPassword,
                e => UnlockError::Other(e.to_string()),
            })
    }
}

/// The cache file's format version.
const CACHE_FORMAT: u64 = 1;

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Why a local unlock failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnlockError {
    /// The master password is wrong (the user key's MAC did not verify).
    #[error("wrong master password")]
    WrongPassword,
    /// Anything else.
    #[error("unlock failed: {0}")]
    Other(String),
}

impl Offline {
    /// Seals a sync with the user key it was unlocked with.
    pub fn seal(
        sync: &serde_json::Value,
        user_key: &SymmetricKey,
        wrapped_user_key: String,
        kdf: Kdf,
        salt: String,
    ) -> Result<Self, CryptoError> {
        let json = Zeroizing::new(serde_json::to_vec(sync).map_err(|_| CryptoError::InvalidKey)?);
        Ok(Self {
            vault: EncString::encrypt(&json, user_key)?,
            wrapped_user_key,
            kdf,
            salt,
            synced_at: unix_now(),
        })
    }

    /// The KDF settings it unlocks with.
    pub fn kdf(&self) -> Kdf {
        self.kdf
    }

    /// When the sealed vault was synced (Unix seconds).
    pub fn synced_at(&self) -> u64 {
        self.synced_at
    }

    /// The cache file's contents, for the account `email` on `server`.
    pub fn to_cache(&self, server: &str, email: &str) -> String {
        serde_json::json!({
            "format": CACHE_FORMAT,
            "server": server,
            "email": normalize_email(email),
            "kdf": self.kdf.to_string(),
            "salt": self.salt,
            "wrappedUserKey": self.wrapped_user_key,
            "syncedAt": self.synced_at,
            "vault": self.vault.to_string(),
        })
        .to_string()
    }

    /// Reads a cache file: the sealed vault and the account it is for
    /// (server, email). Anything unexpected is an error, never a guess.
    pub fn from_cache(text: &str) -> Result<(Self, String, String), String> {
        let v: serde_json::Value =
            serde_json::from_str(text).map_err(|_| "the cache is not JSON")?;
        if v.get("format").and_then(|f| f.as_u64()) != Some(CACHE_FORMAT) {
            return Err("the cache is in an unknown format".into());
        }
        let field = |k: &str| {
            v.get(k)
                .and_then(|x| x.as_str())
                .ok_or_else(|| format!("the cache has no {k}"))
        };
        let kdf: Kdf = field("kdf")?.parse()?;
        let vault: EncString = field("vault")?
            .parse()
            .map_err(|_| "the cache's vault is unreadable")?;
        let offline = Self {
            vault,
            wrapped_user_key: field("wrappedUserKey")?.to_owned(),
            kdf,
            salt: field("salt")?.to_owned(),
            synced_at: v.get("syncedAt").and_then(|x| x.as_u64()).unwrap_or(0),
        };
        Ok((
            offline,
            field("server")?.to_owned(),
            field("email")?.to_owned(),
        ))
    }

    /// Takes a newer sync of the same account, for the vault `current` that
    /// was opened from this one. The sync must carry the same wrapped user
    /// key, and its private key and the user's own items must decrypt with
    /// the user key in hand; otherwise nothing changes. The wrapped key, KDF
    /// settings and salt are kept as they are: only a sign-in, which can
    /// check them, replaces them. Returns the new vault and the new sealed
    /// vault.
    pub fn resync(
        &self,
        current: &Vault,
        sync: &serde_json::Value,
    ) -> Result<(Vault, Offline), ResyncError> {
        let profile = sync
            .get("profile")
            .ok_or(ResyncError::Undecryptable("no profile"))?;
        if vault::account_format(profile.get("accountKeys")) == AccountFormat::V2 {
            return Err(ResyncError::NewFormat);
        }
        if profile.get("key").and_then(|k| k.as_str()) != Some(self.wrapped_user_key.as_str()) {
            return Err(ResyncError::KeysChanged);
        }
        let user = SymmetricKey::from_bytes(&current.user_key().to_bytes())
            .map_err(|_| ResyncError::Undecryptable("user key"))?;
        let mut report = Report::default();
        let keys = vault::keys_from_user_key(user, profile, &mut report);
        let has_private = profile
            .get("accountKeys")
            .and_then(|a| a.get("publicKeyEncryptionKeyPair"))
            .and_then(|p| p.get("wrappedPrivateKey"))
            .or_else(|| profile.get("privateKey"))
            .is_some_and(|v| v.is_string());
        if has_private && !report.private_key_ok {
            return Err(ResyncError::Undecryptable("private key"));
        }
        // The user's own items must all open; organization items may fail
        // as they may at sign-in (a key not yet shared, say).
        let own_items_ok = sync
            .get("ciphers")
            .and_then(|c| c.as_array())
            .into_iter()
            .flatten()
            .filter(|c| c.get("organizationId").is_none_or(|o| o.is_null()))
            .all(|c| vault::decrypt_item_name(c, &keys).is_ok());
        if !own_items_ok {
            return Err(ResyncError::Undecryptable("items"));
        }
        let offline = Offline::seal(
            sync,
            &keys.user,
            self.wrapped_user_key.clone(),
            self.kdf,
            self.salt.clone(),
        )
        .map_err(|_| ResyncError::Undecryptable("sealing"))?;
        Ok((Vault::open(sync, keys), offline))
    }

    /// Takes one saved item (the server's answer to a save, laid over the
    /// item as it was: [`crate::edit::merge_saved`]) into the vault and the
    /// sealed copy, without a full sync. The sealed vault is opened with the
    /// user key of `current`, the item put in place of the one with its id
    /// (or added), and the result checked and sealed as [`Offline::resync`]
    /// does.
    pub fn with_item(
        &self,
        current: &Vault,
        item: &serde_json::Value,
    ) -> Result<(Vault, Offline), ResyncError> {
        let id = item.get("id").and_then(|i| i.as_str()).unwrap_or("");
        if id.is_empty() {
            return Err(ResyncError::Undecryptable("saved item has no id"));
        }
        self.with_ciphers(current, |ciphers| {
            match ciphers
                .iter_mut()
                .find(|c| c.get("id").and_then(|i| i.as_str()) == Some(id))
            {
                Some(c) => *c = item.clone(),
                None => ciphers.push(item.clone()),
            }
        })
    }

    /// Marks the items with these ids as moved to the trash at `when`
    /// (RFC 3339), as the server did on a soft delete: the vault no longer
    /// lists them. Ids it does not hold are ignored.
    pub fn with_deleted(
        &self,
        current: &Vault,
        ids: &[String],
        when: &str,
    ) -> Result<(Vault, Offline), ResyncError> {
        self.with_ciphers(current, |ciphers| {
            for c in ciphers.iter_mut() {
                let hit = c
                    .get("id")
                    .and_then(|i| i.as_str())
                    .is_some_and(|i| ids.iter().any(|d| d == i));
                if let (true, Some(o)) = (hit, c.as_object_mut()) {
                    o.insert("deletedDate".into(), serde_json::Value::from(when));
                }
            }
        })
    }

    /// Sets fields of the items with these ids (`changes`: an id and its
    /// fields' new values), as the server did on a move or a favorite: the
    /// rest of each item stays as it was. Ids it does not hold are ignored.
    pub fn with_fields(
        &self,
        current: &Vault,
        changes: &[(String, Vec<(&str, serde_json::Value)>)],
    ) -> Result<(Vault, Offline), ResyncError> {
        self.with_ciphers(current, |ciphers| {
            for c in ciphers.iter_mut() {
                let Some(id) = c.get("id").and_then(|i| i.as_str()).map(str::to_owned) else {
                    continue;
                };
                let (Some((_, fields)), Some(o)) =
                    (changes.iter().find(|(i, _)| *i == id), c.as_object_mut())
                else {
                    continue;
                };
                for (name, value) in fields {
                    o.insert((*name).to_owned(), value.clone());
                }
            }
        })
    }

    /// Takes a folder the server saved (its answer to a create or rename:
    /// `id`, `name`, `revisionDate`) into the vault and the sealed copy.
    pub fn with_folder(
        &self,
        current: &Vault,
        folder: &serde_json::Value,
    ) -> Result<(Vault, Offline), ResyncError> {
        let id = folder.get("id").and_then(|i| i.as_str()).unwrap_or("");
        if id.is_empty() {
            return Err(ResyncError::Undecryptable("saved folder has no id"));
        }
        self.with_sync(current, |sync| {
            let Some(o) = sync.as_object_mut() else {
                return;
            };
            let folders = o
                .entry("folders")
                .or_insert_with(|| serde_json::Value::Array(Vec::new()));
            if !folders.is_array() {
                *folders = serde_json::Value::Array(Vec::new());
            }
            let list = folders.as_array_mut().expect("an array");
            let entry = serde_json::json!({
                "id": id,
                "name": folder.get("name").cloned().unwrap_or_default(),
                "revisionDate": folder.get("revisionDate").cloned().unwrap_or_default(),
            });
            match list
                .iter_mut()
                .find(|f| f.get("id").and_then(|i| i.as_str()) == Some(id))
            {
                Some(f) => *f = entry,
                None => list.push(entry),
            }
        })
    }

    /// Takes a deleted folder out of the vault and the sealed copy: its
    /// items stay, in no folder, as the server keeps them.
    pub fn without_folder(
        &self,
        current: &Vault,
        id: &str,
    ) -> Result<(Vault, Offline), ResyncError> {
        self.with_sync(current, |sync| {
            if let Some(list) = sync.get_mut("folders").and_then(|f| f.as_array_mut()) {
                list.retain(|f| f.get("id").and_then(|i| i.as_str()) != Some(id));
            }
            if let Some(ciphers) = sync.get_mut("ciphers").and_then(|c| c.as_array_mut()) {
                for c in ciphers {
                    if c.get("folderId").and_then(|f| f.as_str()) == Some(id) {
                        c["folderId"] = serde_json::Value::Null;
                    }
                }
            }
        })
    }

    /// Opens the sealed vault with the user key of `current`, changes its
    /// items, and checks and seals the result as [`Offline::resync`] does.
    fn with_ciphers(
        &self,
        current: &Vault,
        change: impl FnOnce(&mut Vec<serde_json::Value>),
    ) -> Result<(Vault, Offline), ResyncError> {
        let mut missing = false;
        let result = self.with_sync(current, |sync| {
            match sync.get_mut("ciphers").and_then(|c| c.as_array_mut()) {
                Some(ciphers) => change(ciphers),
                None => missing = true,
            }
        })?;
        if missing {
            return Err(ResyncError::Undecryptable("no items"));
        }
        Ok(result)
    }

    /// Opens the sealed vault with the user key of `current`, changes it
    /// (the sync's JSON), and checks and seals the result as
    /// [`Offline::resync`] does.
    fn with_sync(
        &self,
        current: &Vault,
        change: impl FnOnce(&mut serde_json::Value),
    ) -> Result<(Vault, Offline), ResyncError> {
        let json = self
            .vault
            .decrypt(current.user_key())
            .map_err(|_| ResyncError::Undecryptable("sealed vault"))?;
        let mut sync: serde_json::Value = serde_json::from_slice(&json)
            .map_err(|_| ResyncError::Undecryptable("sealed vault"))?;
        drop(json);
        change(&mut sync);
        // A save is not a sync: the vault is as old as the last sync.
        let (vault, mut offline) = self.resync(current, &sync)?;
        offline.synced_at = self.synced_at;
        Ok((vault, offline))
    }

    /// What checking the master password needs, to take off the UI thread
    /// (the KDF is slow) while this stays in place.
    pub fn password_check(&self) -> PasswordCheck {
        PasswordCheck {
            wrapped_user_key: self.wrapped_user_key.clone(),
            kdf: self.kdf,
            salt: self.salt.clone(),
        }
    }

    /// Unlocks with the master password alone: derives the master key and
    /// unwraps the keys locally. Sends nothing anywhere.
    pub fn unlock(&self, password: &Zeroizing<String>) -> Result<Vault, UnlockError> {
        let master_key = MasterKey::derive(password.as_bytes(), &self.salt, &self.kdf)
            .map_err(|e| UnlockError::Other(e.to_string()))?;
        let wrapped: EncString = self
            .wrapped_user_key
            .parse()
            .map_err(|e: CryptoError| UnlockError::Other(e.to_string()))?;
        let user =
            lisette_core::unlock::decrypt_user_key(&wrapped, &master_key).map_err(|e| match e {
                CryptoError::InvalidMac => UnlockError::WrongPassword,
                e => UnlockError::Other(e.to_string()),
            })?;
        // The user key is right, so the sealed vault must open with it.
        self.open_with(user)
    }

    /// Unlocks with the user key itself (kept behind Touch ID), without the
    /// master password. A wrong key is caught by the sealed vault's MAC.
    pub fn unlock_with_user_key(&self, user_key: &[u8]) -> Result<Vault, UnlockError> {
        let user = SymmetricKey::from_bytes(user_key)
            .map_err(|_| UnlockError::Other("the stored key is not a key".into()))?;
        self.open_with(user)
    }

    fn open_with(&self, user: SymmetricKey) -> Result<Vault, UnlockError> {
        let json = self
            .vault
            .decrypt(&user)
            .map_err(|e| UnlockError::Other(format!("the cached vault does not open: {e}")))?;
        let sync: serde_json::Value = serde_json::from_slice(&json)
            .map_err(|_| UnlockError::Other("the cached vault is damaged".into()))?;
        drop(json);
        let profile = sync
            .get("profile")
            .ok_or_else(|| UnlockError::Other("no profile".into()))?;
        let keys = vault::keys_from_user_key(user, profile, &mut Report::default());
        Ok(Vault::open(&sync, keys))
    }
}

type LoginResult = Result<
    (
        Diagnosis,
        serde_json::Value,
        vault::Keys,
        Offline,
        Option<Zeroizing<String>>,
    ),
    Box<(String, Diagnosis)>,
>;

fn login_and_sync(
    api: &Api,
    email: &str,
    password: &Zeroizing<String>,
    kdf: Option<Kdf>,
    prompts: &mut dyn Prompts,
) -> LoginResult {
    let mut d = Diagnosis::default();
    let fail = |msg: String, d: &Diagnosis| Box::new((msg, d.clone()));
    if email.trim().is_empty() || password.is_empty() {
        return Err(fail(
            "email and master password must not be empty".into(),
            &d,
        ));
    }

    let (kdf, salt) = match kdf {
        Some(k) => {
            d.kdf_source = Some("given");
            (k, normalize_email(email))
        }
        None => {
            let p = api
                .prelogin(email)
                .map_err(|e| fail(format!("prelogin: {e}"), &d))?;
            d.kdf_source = Some("prelogin");
            (p.kdf, p.salt)
        }
    };
    prompts.note("Deriving the master key...");
    let master_key = MasterKey::derive(password.as_bytes(), &salt, &kdf)
        .map_err(|e| fail(format!("deriving the master key: {e}"), &d))?;
    let hash = Zeroizing::new(master_key.server_hash(password.as_bytes()));

    let token = match api.login_password(email, &hash, None, None) {
        Ok(t) => {
            d.login_path = Some("direct");
            t
        }
        Err(ApiError::TwoFactorRequired(challenge)) => {
            let supported: Vec<_> = challenge
                .providers
                .iter()
                .copied()
                .filter(|p| !matches!(p, TwoFactorProvider::Other(_)))
                .collect();
            let listed: Vec<String> = challenge.providers.iter().map(|p| p.label()).collect();
            prompts.note(&format!(
                "Two-step login required. Enabled methods: {}",
                listed.join(", ")
            ));
            if supported.is_empty() {
                return Err(fail(
                    format!(
                        "lisette cannot do this account's two-step login yet ({}). It takes \
                         an authenticator app, email codes or a YubiKey (OTP): add one of \
                         them in the web vault to sign in here.",
                        listed.join(", ")
                    ),
                    &d,
                ));
            }
            let provider = if supported.len() == 1 {
                supported[0]
            } else {
                prompts
                    .choose_two_factor(&supported)
                    .map_err(|e| fail(e, &d))?
            };
            if provider == TwoFactorProvider::Email {
                api.send_email_code(email, &hash)
                    .map_err(|e| fail(format!("sending the email code: {e}"), &d))?;
                prompts.note("A code was sent to the account's email.");
            }
            let code = prompts
                .code(&format!("Code from {}: ", provider.label()))
                .map_err(|e| fail(e, &d))?;
            d.login_path = Some("two-step");
            api.login_password(
                email,
                &hash,
                Some(&TwoFactorAnswer { provider, code }),
                None,
            )
            .map_err(|e| fail(format!("login: {e}"), &d))?
        }
        Err(ApiError::NewDeviceVerificationRequired) => {
            prompts.note("Bitwarden emailed a code to verify this new device.");
            let code = prompts
                .code("Device verification code: ")
                .map_err(|e| fail(e, &d))?;
            d.login_path = Some("new-device");
            api.login_password(email, &hash, None, Some(&code))
                .map_err(|e| fail(format!("login: {e}"), &d))?
        }
        Err(ApiError::InvalidCredentials) if d.kdf_source == Some("prelogin") => {
            return Err(fail(
                format!(
                    "login: {}. If the password is right, the server may have sent decoy KDF \
                     settings ({kdf}): give the account's settings from the web vault's \
                     Settings > Security > Keys with --kdf",
                    ApiError::InvalidCredentials
                ),
                &d,
            ));
        }
        Err(e) => return Err(fail(format!("login: {e}"), &d)),
    };
    drop(hash);

    d.login_account_format = Some(vault::account_format(token.account_keys.as_ref()));
    if d.login_account_format == Some(AccountFormat::V2) {
        return Err(fail(V2_REFUSED.into(), &d));
    }
    d.login_kdf = token.unlock_kdf;
    d.kdf_matches_login = token.unlock_kdf.map(|login_kdf| {
        // A missing salt means the normalized email.
        let login_salt = token
            .unlock_salt
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(normalize_email)
            .unwrap_or_else(|| normalize_email(email));
        login_kdf == kdf && login_salt == normalize_email(&salt)
    });

    let sync = api
        .sync(&token.access_token)
        .map_err(|e| fail(format!("sync: {e}"), &d))?;
    let profile = sync
        .get("profile")
        .ok_or_else(|| fail("sync: no profile".into(), &d))?;
    if vault::account_format(profile.get("accountKeys")) == AccountFormat::V2 {
        return Err(fail(V2_REFUSED.into(), &d));
    }
    let (wrapped, source) = match (
        &token.master_key_wrapped_user_key,
        profile.get("key").and_then(|k| k.as_str()),
    ) {
        (Some(w), _) => (w.as_str(), token.wrapped_key_source),
        (None, Some(w)) => (w, "sync profile.key"),
        (None, None) => {
            return Err(fail(
                "no wrapped user key in the login or sync answer".into(),
                &d,
            ));
        }
    };
    d.wrapped_key_source = Some(source);
    d.wrapped_key_type = type_digit(wrapped);
    d.private_key_type = profile
        .get("accountKeys")
        .and_then(|a| a.get("publicKeyEncryptionKeyPair"))
        .and_then(|p| p.get("wrappedPrivateKey"))
        .or_else(|| profile.get("privateKey"))
        .and_then(|v| v.as_str())
        .and_then(type_digit);

    let keys = match vault::unlock(&master_key, wrapped, profile, &mut d.report) {
        Ok(k) => k,
        Err(CryptoError::InvalidMac) => {
            // The server accepted the password, so it is right: the master
            // key came out different, from a salt or KDF mismatch.
            return Err(fail(
                "the user key did not decrypt although the server accepted the password: \
                 the KDF settings or salt used do not match the ones the key was wrapped with"
                    .into(),
                &d,
            ));
        }
        Err(e) => return Err(fail(format!("unlocking the user key: {e}"), &d)),
    };
    // Keep the sync profile's copy of the wrapped key when it holds the same
    // user key: later syncs are compared with it (Offline::resync).
    let profile_key = profile.get("key").and_then(|k| k.as_str());
    let wrapped = match profile_key {
        Some(pk) if pk != wrapped => {
            let same = pk
                .parse::<EncString>()
                .and_then(|e| lisette_core::unlock::decrypt_user_key(&e, &master_key))
                .is_ok_and(|k| k.to_bytes() == keys.user.to_bytes());
            if same { pk } else { wrapped }
        }
        _ => wrapped,
    };
    let offline = Offline::seal(&sync, &keys.user, wrapped.to_owned(), kdf, salt)
        .map_err(|e| fail(format!("sealing the vault: {e}"), &d))?;
    let refresh_token = token.refresh_token;
    Ok((d, sync, keys, offline, refresh_token))
}
