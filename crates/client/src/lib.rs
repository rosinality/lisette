//! Talking to a Bitwarden-compatible server and decrypting what it returns.
//!
//! Blocking HTTP (ureq) on purpose: the app makes a handful of requests, and
//! a runtime would only add code.

pub mod api;
pub mod config;
pub mod details;
pub mod edit;
pub mod icons;
pub mod items;
mod json;
pub mod session;
pub mod vault;

pub use api::{
    Api, ApiError, Prelogin, Refreshed, TokenResponse, TwoFactorAnswer, TwoFactorProvider,
};
pub use json::normalize_keys;

/// Where a server's identity (login) and API services live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoints {
    /// Identity service, e.g. `https://identity.bitwarden.com`.
    pub identity: String,
    /// API service, e.g. `https://api.bitwarden.com`.
    pub api: String,
    /// Website icon service, e.g. `https://icons.bitwarden.net`.
    pub icons: String,
}

impl Endpoints {
    /// Bitwarden's US cloud (bitwarden.com).
    pub fn bitwarden_us() -> Self {
        Self {
            identity: "https://identity.bitwarden.com".into(),
            api: "https://api.bitwarden.com".into(),
            icons: "https://icons.bitwarden.net".into(),
        }
    }

    /// Bitwarden's EU cloud (bitwarden.eu).
    pub fn bitwarden_eu() -> Self {
        Self {
            identity: "https://identity.bitwarden.eu".into(),
            api: "https://api.bitwarden.eu".into(),
            icons: "https://icons.bitwarden.eu".into(),
        }
    }

    /// A self-hosted server, which serves both under one base URL.
    pub fn self_hosted(base: &str) -> Self {
        let base = base.trim().trim_end_matches('/');
        Self {
            identity: format!("{base}/identity"),
            api: format!("{base}/api"),
            icons: format!("{base}/icons"),
        }
    }
}

/// What lisette tells the server it is.
///
/// Bitwarden's servers recognise a fixed set of client names and gate
/// features on the client version, so lisette presents itself as the
/// desktop client at the protocol version it follows, as govault does.
/// `device_name` is what the account's device list shows; it is never the
/// machine's host name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientIdentity {
    /// OAuth client id.
    pub client_id: &'static str,
    /// `Bitwarden-Client-Name`.
    pub client_name: &'static str,
    /// `Bitwarden-Client-Version`: the Bitwarden release whose protocol
    /// lisette follows. Raising it tells the server lisette understands
    /// everything that release does.
    pub client_version: &'static str,
    /// `Device-Type`: 7 is macOS desktop.
    pub device_type: u8,
    /// Device name shown in the account's device list.
    pub device_name: &'static str,
    /// HTTP User-Agent.
    pub user_agent: &'static str,
}

/// The identity lisette uses on macOS.
pub const LISETTE_MACOS: ClientIdentity = ClientIdentity {
    client_id: "desktop",
    client_name: "desktop",
    client_version: "2026.11.0",
    device_type: 7,
    device_name: "lisette",
    user_agent: concat!("lisette/", env!("CARGO_PKG_VERSION")),
};

/// A new random device identifier (a version-4 UUID).
pub fn new_device_id() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("system random number generator");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}
