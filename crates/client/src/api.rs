//! Bitwarden's HTTP API: prelogin, the password grant and its challenges,
//! the refresh grant, and sync.
//!
//! Request shapes follow bitwarden/sdk-internal `bitwarden-auth`
//! (`login_api_request.rs`, `send_login_request.rs`, `password_prelogin.rs`)
//! and govault's `internal/vaultcore/api` for the challenge responses.
//!
//! Nothing here logs or puts into an error the password hash, a token, or a
//! response body.

use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use lisette_core::{Kdf, kdf::normalize_email};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{
    ClientIdentity, Endpoints,
    json::{normalize_keys, num, str_field},
};

/// Largest response read (a sync of a big vault with many items).
const MAX_BODY: u64 = 256 * 1024 * 1024;

/// What can go wrong talking to the server. No variant holds secrets or
/// raw response bodies.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ApiError {
    /// Wrong email or password (or the account cannot use a password).
    #[error("invalid email or master password")]
    InvalidCredentials,
    /// The account needs a two-step login code. Retry with one.
    #[error("two-step login required")]
    TwoFactorRequired(TwoFactorChallenge),
    /// The two-step code was wrong or expired.
    #[error("two-step login code was not accepted")]
    InvalidTwoFactorCode,
    /// Bitwarden emailed a code to verify this new device. Retry with it.
    #[error("new device verification required (check your email)")]
    NewDeviceVerificationRequired,
    /// The new-device code was wrong or expired.
    #[error("new device verification code was not accepted")]
    InvalidNewDeviceCode,
    /// The access token expired or was revoked.
    #[error("not authorized (token expired or revoked)")]
    Unauthorized,
    /// The refresh token was refused (`invalid_grant`): it expired, was
    /// revoked, or the device was signed out. Only a new sign-in helps.
    #[error("the saved session has expired; sign in again")]
    SessionExpired,
    /// The server answered with a redirect, which is never followed: it
    /// could send credentials to another host.
    #[error("server answered with a redirect, which Lisette does not follow")]
    Redirect,
    /// Any other error status. `code` is the OAuth `error` field when there
    /// is one (such as `invalid_grant`); it is a fixed identifier, not text
    /// the server wrote about the request.
    #[error("server error: HTTP {status}{}", code.as_deref().map(|c| format!(" ({c})")).unwrap_or_default())]
    Status {
        /// HTTP status.
        status: u16,
        /// OAuth error code, when given.
        code: Option<String>,
    },
    /// The server refused a change and said why (its `message`, at most
    /// 300 characters), such as an item changed elsewhere since it was
    /// read.
    #[error("the server refused the change: {0}")]
    Refused(String),
    /// The request did not reach the server or the answer did not arrive.
    #[error("cannot reach the server ({0}); check the network connection")]
    Network(String),
    /// The answer was not in the expected shape.
    #[error("unexpected response: {0}")]
    Protocol(&'static str),
}

/// Two-step login providers, numbered as Bitwarden numbers them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TwoFactorProvider {
    /// 0: authenticator app (TOTP).
    Authenticator,
    /// 1: code sent by email.
    Email,
    /// 3: YubiKey OTP.
    YubiKey,
    /// Any other provider (Duo, WebAuthn, ...), not supported here.
    Other(u8),
}

impl TwoFactorProvider {
    /// Bitwarden's number for the provider.
    pub fn number(self) -> u8 {
        match self {
            Self::Authenticator => 0,
            Self::Email => 1,
            Self::YubiKey => 3,
            Self::Other(n) => n,
        }
    }

    fn from_number(n: u8) -> Self {
        match n {
            0 => Self::Authenticator,
            1 => Self::Email,
            3 => Self::YubiKey,
            n => Self::Other(n),
        }
    }

    /// A name for prompts.
    pub fn label(self) -> String {
        match self {
            Self::Authenticator => "authenticator app".into(),
            Self::Email => "email".into(),
            Self::YubiKey => "YubiKey".into(),
            Self::Other(2) | Self::Other(6) => "Duo (not supported)".into(),
            Self::Other(7) => "passkey / WebAuthn (not supported)".into(),
            Self::Other(n) => format!("provider {n} (not supported)"),
        }
    }
}

/// The server's two-step login challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwoFactorChallenge {
    /// The providers the account has enabled, sorted.
    pub providers: Vec<TwoFactorProvider>,
}

/// A two-step login answer.
#[derive(Debug, Clone)]
pub struct TwoFactorAnswer {
    /// Which provider the code is for.
    pub provider: TwoFactorProvider,
    /// The code, spaces removed.
    pub code: Zeroizing<String>,
}

/// The tokens and keys the server returns on login.
pub struct TokenResponse {
    /// Bearer token for the API.
    pub access_token: Zeroizing<String>,
    /// Token to get new access tokens later without the password (asked for
    /// with the `offline_access` scope).
    pub refresh_token: Option<Zeroizing<String>>,
    /// The user key wrapped with the master key (type 0 or 2 string).
    pub master_key_wrapped_user_key: Option<String>,
    /// `accountKeys` as the server sent it (key names normalized).
    pub account_keys: Option<Value>,
    /// Which field the wrapped user key came from.
    pub wrapped_key_source: &'static str,
    /// The KDF named in the login answer's master-password unlock block.
    pub unlock_kdf: Option<Kdf>,
    /// The salt named in that block.
    pub unlock_salt: Option<String>,
}

impl std::fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TokenResponse(..)")
    }
}

/// What the refresh grant returns.
pub struct Refreshed {
    /// A new bearer token for the API.
    pub access_token: Zeroizing<String>,
    /// A new refresh token when the server rotates it; keep it in place of
    /// the old one.
    pub refresh_token: Option<Zeroizing<String>>,
    /// How long the access token is good for, in seconds, when the server
    /// says.
    pub expires_in: Option<u64>,
}

impl std::fmt::Debug for Refreshed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Refreshed(..)")
    }
}

/// What prelogin returns: how to derive the master key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prelogin {
    /// The KDF and its settings.
    pub kdf: Kdf,
    /// The salt: the server's when it sends one, else the normalized email.
    pub salt: String,
}

/// One prelogin endpoint's answer: its path, and the parsed answer with
/// the shape it came in.
pub type ProbeAnswer = (&'static str, Result<(Prelogin, &'static str), ApiError>);

/// A blocking client for one server.
pub struct Api {
    endpoints: Endpoints,
    identity: ClientIdentity,
    device_id: String,
    agent: ureq::Agent,
}

impl Api {
    /// A client for `endpoints`, identifying as `identity`, with this
    /// installation's stable `device_id` (a UUID).
    pub fn new(endpoints: Endpoints, identity: ClientIdentity, device_id: String) -> Self {
        let agent = ureq::Agent::config_builder()
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(60)))
            .user_agent(identity.user_agent)
            .build()
            .into();
        Self {
            endpoints,
            identity,
            device_id,
            agent,
        }
    }

    fn with_headers<B>(&self, req: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B> {
        req.header("Accept", "application/json")
            .header("Bitwarden-Client-Name", self.identity.client_name)
            .header("Bitwarden-Client-Version", self.identity.client_version)
            .header("Device-Type", self.identity.device_type.to_string())
    }

    /// Asks how to derive this account's master key.
    pub fn prelogin(&self, email: &str) -> Result<Prelogin, ApiError> {
        let email = normalize_email(email);
        let body = serde_json::json!({ "email": email });
        // The current endpoint; older servers only have the second.
        let mut answer = None;
        for path in ["/accounts/prelogin/password", "/accounts/prelogin"] {
            let url = format!("{}{path}", self.endpoints.identity);
            let resp = self.with_headers(self.agent.post(&url)).send_json(&body);
            match read(resp)? {
                (404, _) => continue,
                (200..=299, v) => {
                    answer = Some(v);
                    break;
                }
                (status, v) => return Err(status_error(status, &v)),
            }
        }
        let v = answer.ok_or(ApiError::Status {
            status: 404,
            code: None,
        })?;
        parse_prelogin(&v, &email)
    }

    /// Asks both prelogin endpoints and returns each answer, for
    /// diagnostics. Makes no login attempt. The second element of each
    /// tuple is what the answer's shape was ("kdfSettings", "top-level").
    pub fn prelogin_probe(&self, email: &str) -> Vec<ProbeAnswer> {
        let email = normalize_email(email);
        let body = serde_json::json!({ "email": email });
        ["/accounts/prelogin/password", "/accounts/prelogin"]
            .into_iter()
            .map(|path| {
                let url = format!("{}{path}", self.endpoints.identity);
                let resp = self.with_headers(self.agent.post(&url)).send_json(&body);
                let answer = read(resp).and_then(|(status, v)| match status {
                    200..=299 => {
                        let shape = if v.get("kdfSettings").is_some_and(|s| s.is_object()) {
                            "kdfSettings"
                        } else {
                            "top-level"
                        };
                        parse_prelogin(&v, &email).map(|p| (p, shape))
                    }
                    _ => Err(status_error(status, &v)),
                });
                (path, answer)
            })
            .collect()
    }

    /// The password grant. `password_hash` is [`lisette_core::MasterKey::server_hash`].
    pub fn login_password(
        &self,
        email: &str,
        password_hash: &str,
        two_factor: Option<&TwoFactorAnswer>,
        new_device_code: Option<&str>,
    ) -> Result<TokenResponse, ApiError> {
        let email = normalize_email(email);
        let device_type = self.identity.device_type.to_string();
        let mut form: Vec<(&str, String)> = vec![
            ("grant_type", "password".into()),
            ("username", email.clone()),
            ("password", password_hash.to_owned()),
            ("scope", "api offline_access".into()),
            ("client_id", self.identity.client_id.into()),
            ("deviceType", device_type),
            ("deviceIdentifier", self.device_id.clone()),
            ("deviceName", self.identity.device_name.into()),
        ];
        if let Some(tf) = two_factor {
            form.push(("twoFactorProvider", tf.provider.number().to_string()));
            form.push(("twoFactorToken", tf.code.split_whitespace().collect()));
            form.push(("twoFactorRemember", "0".into()));
        }
        if let Some(code) = new_device_code {
            form.push(("newDeviceOtp", code.split_whitespace().collect()));
        }
        let url = format!("{}/connect/token", self.endpoints.identity);
        let resp = self
            .with_headers(self.agent.post(&url))
            .header("Cache-Control", "no-store")
            .header("Pragma", "no-cache")
            .header("Auth-Email", URL_SAFE_NO_PAD.encode(email.as_bytes()))
            .send_form(form.iter().map(|(k, v)| (*k, v.as_str())));
        // Wipe our copy of the form (it holds the password hash).
        for (_, v) in form.iter_mut() {
            zeroize::Zeroize::zeroize(v);
        }
        match read(resp)? {
            (200..=299, v) => parse_token(&v),
            (status, v) => Err(login_error(
                status,
                &v,
                two_factor.is_some(),
                new_device_code.is_some(),
            )),
        }
    }

    /// The refresh grant: a new access token from a refresh token, as the
    /// official clients ask for it (`grant_type`, `client_id`,
    /// `refresh_token`). Only a 400 `invalid_grant` is
    /// [`ApiError::SessionExpired`]; anything else leaves the refresh token
    /// worth keeping.
    pub fn refresh(&self, refresh_token: &str) -> Result<Refreshed, ApiError> {
        let url = format!("{}/connect/token", self.endpoints.identity);
        let resp = self
            .with_headers(self.agent.post(&url))
            .header("Cache-Control", "no-store")
            .header("Pragma", "no-cache")
            .send_form([
                ("grant_type", "refresh_token"),
                ("client_id", self.identity.client_id),
                ("refresh_token", refresh_token),
            ]);
        match read(resp)? {
            (200..=299, v) => {
                let access =
                    str_field(&v, "access_token").ok_or(ApiError::Protocol("no access token"))?;
                Ok(Refreshed {
                    access_token: Zeroizing::new(access.to_owned()),
                    refresh_token: str_field(&v, "refresh_token")
                        .filter(|t| !t.is_empty())
                        .map(|t| Zeroizing::new(t.to_owned())),
                    expires_in: num(&v, "expires_in"),
                })
            }
            (400, v) if oauth_code(&v).as_deref() == Some("invalid_grant") => {
                Err(ApiError::SessionExpired)
            }
            (status, v) => Err(status_error(status, &v)),
        }
    }

    /// Asks the server to email a two-step login code.
    pub fn send_email_code(&self, email: &str, password_hash: &str) -> Result<(), ApiError> {
        let body = serde_json::json!({
            "email": normalize_email(email),
            "masterPasswordHash": password_hash,
            "deviceIdentifier": self.device_id,
        });
        let url = format!("{}/two-factor/send-email-login", self.endpoints.api);
        match read(self.with_headers(self.agent.post(&url)).send_json(&body))? {
            (200..=299, _) => Ok(()),
            (status, v) => Err(status_error(status, &v)),
        }
    }

    /// When the account's vault last changed (milliseconds since the Unix
    /// epoch): a small request to tell whether a full sync is needed.
    pub fn revision_date(&self, access_token: &str) -> Result<i64, ApiError> {
        let url = format!("{}/accounts/revision-date", self.endpoints.api);
        let resp = self
            .with_headers(self.agent.get(&url))
            .header("Authorization", format!("Bearer {access_token}"))
            .call();
        match read(resp)? {
            (200..=299, v) => v
                .as_i64()
                .or_else(|| v.as_str()?.trim().parse().ok())
                .ok_or(ApiError::Protocol("revision date is not a number")),
            (status, v) => Err(status_error(status, &v)),
        }
    }

    /// The whole vault, as the server stores it (encrypted). Key names are
    /// normalized to start with a lower-case letter.
    pub fn sync(&self, access_token: &str) -> Result<Value, ApiError> {
        let url = format!("{}/sync?excludeDomains=true", self.endpoints.api);
        let resp = self
            .with_headers(self.agent.get(&url))
            .header("Authorization", format!("Bearer {access_token}"))
            .call();
        match read(resp)? {
            (200..=299, v) => Ok(v),
            (status, v) => Err(status_error(status, &v)),
        }
    }
}

impl Api {
    /// Saves a changed item (`PUT /ciphers/{id}`); the answer is the item
    /// as the server now holds it.
    pub fn put_cipher(
        &self,
        access_token: &str,
        id: &str,
        body: &Value,
    ) -> Result<Value, ApiError> {
        if !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(ApiError::Protocol("item id is not a plain id"));
        }
        let url = format!("{}/ciphers/{id}", self.endpoints.api);
        let resp = self
            .with_headers(self.agent.put(&url))
            .header("Authorization", format!("Bearer {access_token}"))
            .send_json(body);
        write_answer(read(resp)?)
    }

    /// Creates an item (`POST /ciphers`); the answer is the new item.
    pub fn post_cipher(&self, access_token: &str, body: &Value) -> Result<Value, ApiError> {
        let url = format!("{}/ciphers", self.endpoints.api);
        let resp = self
            .with_headers(self.agent.post(&url))
            .header("Authorization", format!("Bearer {access_token}"))
            .send_json(body);
        write_answer(read(resp)?)
    }
}

impl Api {
    /// Moves items to the trash (`PUT /ciphers/delete`, the soft delete),
    /// at most [`BULK_MAX`] ids per request. The server answers with no
    /// body and silently skips ids the account cannot delete: a sync
    /// afterwards tells what happened.
    pub fn trash_ciphers(&self, access_token: &str, ids: &[String]) -> Result<(), ApiError> {
        if ids
            .iter()
            .any(|id| id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        {
            return Err(ApiError::Protocol("item id is not a plain id"));
        }
        let url = format!("{}/ciphers/delete", self.endpoints.api);
        for chunk in ids.chunks(BULK_MAX) {
            let resp = self
                .with_headers(self.agent.put(&url))
                .header("Authorization", format!("Bearer {access_token}"))
                .send_json(serde_json::json!({ "ids": chunk }));
            match read(resp)? {
                (200..=299, _) => {}
                (status, v) => return Err(refusal(status, &v)),
            }
        }
        Ok(())
    }
}

impl Api {
    /// Moves items into a folder (`PUT /ciphers/move`; `None`: out of any
    /// folder), at most [`BULK_MAX`] ids per request as bitwarden.com
    /// allows. The server answers with no body.
    pub fn move_ciphers(
        &self,
        access_token: &str,
        ids: &[String],
        folder_id: Option<&str>,
    ) -> Result<(), ApiError> {
        if ids.iter().any(|id| plain_id(id).is_err()) {
            return Err(ApiError::Protocol("item id is not a plain id"));
        }
        if let Some(f) = folder_id {
            plain_id(f)?;
        }
        let url = format!("{}/ciphers/move", self.endpoints.api);
        for chunk in ids.chunks(BULK_MAX) {
            let resp = self
                .with_headers(self.agent.put(&url))
                .header("Authorization", format!("Bearer {access_token}"))
                .send_json(serde_json::json!({ "ids": chunk, "folderId": folder_id }));
            match read(resp)? {
                (200..=299, _) => {}
                (status, v) => return Err(refusal(status, &v)),
            }
        }
        Ok(())
    }

    /// Sets an item's folder and favorite (`PUT /ciphers/{id}/partial`),
    /// the two things that are the user's own even on an item they may not
    /// edit. Both are always sent: a missing folder takes the item out of
    /// its folder. The answer is the item.
    pub fn put_cipher_partial(
        &self,
        access_token: &str,
        id: &str,
        folder_id: Option<&str>,
        favorite: bool,
    ) -> Result<Value, ApiError> {
        if let Some(f) = folder_id {
            plain_id(f)?;
        }
        let url = format!("{}/ciphers/{}/partial", self.endpoints.api, plain_id(id)?);
        let resp = self
            .with_headers(self.agent.put(&url))
            .header("Authorization", format!("Bearer {access_token}"))
            .send_json(serde_json::json!({ "folderId": folder_id, "favorite": favorite }));
        write_answer(read(resp)?)
    }
}

impl Api {
    /// Creates a folder (`POST /folders`, its name encrypted with the user
    /// key); the answer is the folder (`id`, `name`, `revisionDate`).
    pub fn post_folder(&self, access_token: &str, name: &str) -> Result<Value, ApiError> {
        let url = format!("{}/folders", self.endpoints.api);
        let resp = self
            .with_headers(self.agent.post(&url))
            .header("Authorization", format!("Bearer {access_token}"))
            .send_json(serde_json::json!({ "name": name }));
        write_answer(read(resp)?)
    }

    /// Renames a folder (`PUT /folders/{id}`); the answer is the folder.
    pub fn put_folder(&self, access_token: &str, id: &str, name: &str) -> Result<Value, ApiError> {
        let url = format!("{}/folders/{}", self.endpoints.api, plain_id(id)?);
        let resp = self
            .with_headers(self.agent.put(&url))
            .header("Authorization", format!("Bearer {access_token}"))
            .send_json(serde_json::json!({ "name": name }));
        write_answer(read(resp)?)
    }

    /// Deletes a folder (`DELETE /folders/{id}`); its items stay, in no
    /// folder. The server answers with no body.
    pub fn delete_folder(&self, access_token: &str, id: &str) -> Result<(), ApiError> {
        let url = format!("{}/folders/{}", self.endpoints.api, plain_id(id)?);
        let resp = self
            .with_headers(self.agent.delete(&url))
            .header("Authorization", format!("Bearer {access_token}"))
            .call();
        match read(resp)? {
            (200..=299, _) => Ok(()),
            (status, v) => Err(refusal(status, &v)),
        }
    }
}

/// An id that is safe in a path: letters, digits and hyphens.
fn plain_id(id: &str) -> Result<&str, ApiError> {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(ApiError::Protocol("id is not a plain id"));
    }
    Ok(id)
}

/// The most ids bitwarden.com takes in one bulk request.
pub const BULK_MAX: usize = 500;

/// A write's answer: the item, or why it was refused.
fn write_answer((status, v): (u16, Value)) -> Result<Value, ApiError> {
    match status {
        200..=299 if v.is_object() => Ok(v),
        200..=299 => Err(ApiError::Protocol("the saved item did not come back")),
        status => Err(refusal(status, &v)),
    }
}

/// A write refused: the server's reason for a 400, else the status's error.
fn refusal(status: u16, v: &Value) -> ApiError {
    match status {
        400 => ApiError::Refused(
            str_field(v, "message")
                .map(|m| m.chars().take(300).collect())
                .unwrap_or_else(|| "no reason given".into()),
        ),
        status => status_error(status, v),
    }
}

/// Reads a response into (status, normalized JSON). Bodies that are not
/// JSON become `Value::Null`.
fn read(
    resp: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<(u16, Value), ApiError> {
    let mut resp = resp.map_err(|e| ApiError::Network(network_message(&e)))?;
    let status = resp.status().as_u16();
    if (300..400).contains(&status) {
        return Err(ApiError::Redirect);
    }
    let text = resp
        .body_mut()
        .with_config()
        .limit(MAX_BODY)
        .read_to_string()
        .map_err(|e| ApiError::Network(network_message(&e)))?;
    let value = serde_json::from_str(&text)
        .map(normalize_keys)
        .unwrap_or(Value::Null);
    Ok((status, value))
}

/// A short network error message. ureq's messages name the host but not
/// the request body or headers.
fn network_message(e: &ureq::Error) -> String {
    match e {
        ureq::Error::Timeout(_) => "timed out".into(),
        ureq::Error::HostNotFound => "host not found".into(),
        ureq::Error::Io(io) => format!("I/O error ({:?})", io.kind()),
        ureq::Error::BodyExceedsLimit(_) => "response too large".into(),
        other => format!("{other}"),
    }
}

fn oauth_code(v: &Value) -> Option<String> {
    str_field(v, "error")
        .filter(|c| c.len() <= 64 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        .map(str::to_owned)
}

fn status_error(status: u16, v: &Value) -> ApiError {
    if status == 401 {
        return ApiError::Unauthorized;
    }
    ApiError::Status {
        status,
        code: oauth_code(v),
    }
}

fn login_error(status: u16, v: &Value, sent_two_factor: bool, sent_device_code: bool) -> ApiError {
    // Two-step challenge: the body lists the providers.
    let providers = v
        .get("twoFactorProviders2")
        .and_then(Value::as_object)
        .map(|m| {
            m.keys()
                .filter_map(|k| k.trim().parse::<u8>().ok())
                .collect::<Vec<_>>()
        });
    let providers = providers.filter(|p| !p.is_empty()).or_else(|| {
        v.get("twoFactorProviders")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| {
                        x.as_u64()
                            .map(|n| n as u8)
                            .or_else(|| x.as_str()?.trim().parse().ok())
                    })
                    .collect()
            })
    });
    if let Some(mut p) = providers.filter(|p| !p.is_empty()) {
        p.sort_unstable();
        p.dedup();
        return ApiError::TwoFactorRequired(TwoFactorChallenge {
            providers: p.into_iter().map(TwoFactorProvider::from_number).collect(),
        });
    }

    // New-device check: errorModel.message is a fixed string.
    let model_message = v
        .get("errorModel")
        .and_then(|m| str_field(m, "message"))
        .map(|m| m.trim().to_lowercase());
    match model_message.as_deref() {
        Some("new device verification required") => return ApiError::NewDeviceVerificationRequired,
        Some("invalid new device otp") => return ApiError::InvalidNewDeviceCode,
        _ => {}
    }

    let code = oauth_code(v);
    if code.as_deref() == Some("invalid_grant") {
        if sent_two_factor {
            return ApiError::InvalidTwoFactorCode;
        }
        if sent_device_code {
            return ApiError::InvalidNewDeviceCode;
        }
        return ApiError::InvalidCredentials;
    }
    status_error(status, v)
}

fn parse_prelogin(v: &Value, normalized_email: &str) -> Result<Prelogin, ApiError> {
    // Current servers nest the settings in kdfSettings; older ones send
    // them at the top level.
    let (ty, iterations, memory, parallelism) = match v.get("kdfSettings").filter(|s| s.is_object())
    {
        Some(s) => (
            num(s, "kdfType"),
            num(s, "iterations"),
            num(s, "memory"),
            num(s, "parallelism"),
        ),
        None => (
            num(v, "kdf"),
            num(v, "kdfIterations"),
            num(v, "kdfMemory"),
            num(v, "kdfParallelism"),
        ),
    };
    let kdf = kdf_from(ty, iterations, memory, parallelism)?;
    let salt = str_field(v, "salt")
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| normalized_email.to_owned());
    Ok(Prelogin { kdf, salt })
}

fn kdf_from(
    ty: Option<u64>,
    it: Option<u64>,
    mem: Option<u64>,
    par: Option<u64>,
) -> Result<Kdf, ApiError> {
    let u = |x: Option<u64>| {
        x.and_then(|x| u32::try_from(x).ok())
            .ok_or(ApiError::Protocol("missing KDF settings"))
    };
    match ty {
        Some(0) => Ok(Kdf::Pbkdf2 { iterations: u(it)? }),
        Some(1) => Ok(Kdf::Argon2id {
            iterations: u(it)?,
            memory_mib: u(mem)?,
            parallelism: u(par)?,
        }),
        _ => Err(ApiError::Protocol("unknown KDF type")),
    }
}

fn parse_token(v: &Value) -> Result<TokenResponse, ApiError> {
    let access_token = str_field(v, "access_token").ok_or(ApiError::Protocol("no access token"))?;
    // Prefer the newer master-password unlock block, then the plain key.
    let unlock = v
        .get("userDecryptionOptions")
        .and_then(|o| o.get("masterPasswordUnlock"))
        .filter(|u| u.is_object());
    let (wrapped, source) = match (
        unlock.and_then(|u| str_field(u, "masterKeyEncryptedUserKey")),
        str_field(v, "key"),
    ) {
        (Some(w), _) => (Some(w), "login userDecryptionOptions.masterPasswordUnlock"),
        (None, Some(w)) => (Some(w), "login Key"),
        (None, None) => (None, "none"),
    };
    let unlock_kdf = unlock.and_then(|u| u.get("kdf")).and_then(|k| {
        kdf_from(
            num(k, "kdfType"),
            num(k, "iterations"),
            num(k, "memory"),
            num(k, "parallelism"),
        )
        .ok()
    });
    Ok(TokenResponse {
        access_token: Zeroizing::new(access_token.to_owned()),
        refresh_token: str_field(v, "refresh_token")
            .filter(|t| !t.is_empty())
            .map(|t| Zeroizing::new(t.to_owned())),
        master_key_wrapped_user_key: wrapped.map(str::to_owned),
        account_keys: v.get("accountKeys").filter(|k| !k.is_null()).cloned(),
        wrapped_key_source: source,
        unlock_kdf,
        unlock_salt: unlock.and_then(|u| str_field(u, "salt")).map(str::to_owned),
    })
}
