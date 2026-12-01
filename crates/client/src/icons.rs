//! Website icons, as Bitwarden's apps show them: fetched by host from the
//! server's icon service (`https://icons.bitwarden.net/<host>/icon.png`),
//! and kept in a cache sealed with the user key, so the list of sites is
//! never on disk in the clear. Only public host names are asked for: no
//! IP addresses, no local names, never a path or a username.

use std::collections::BTreeMap;

use base64::Engine;
use lisette_core::EncString;
use serde::{Deserialize, Serialize};

use crate::items::Vault;

/// How long an icon, or the answer that a site has none, is kept before it
/// is asked for again.
pub const KEEP_SECS: u64 = 30 * 24 * 60 * 60;

/// How long a failed fetch (the service unreachable, or unable to reach
/// the site: it answers 503 after about 15 s) waits before it is tried
/// again.
pub const RETRY_SECS: u64 = 24 * 60 * 60;

/// The largest icon taken.
const MAX_BYTES: u64 = 256 * 1024;

/// One host's icon, or that it has none.
#[derive(Clone, Serialize, Deserialize)]
struct Cached {
    /// The image, base64; `None`: the service has no icon for the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    image: Option<String>,
    /// When it was fetched (Unix seconds).
    at: u64,
}

/// The icons fetched so far, by host.
#[derive(Clone, Default)]
pub struct IconCache {
    hosts: BTreeMap<String, Cached>,
}

#[derive(Serialize, Deserialize)]
struct Sealed {
    v: u32,
    data: String,
}

impl IconCache {
    /// The cache sealed by [`IconCache::seal`], opened with the vault's user
    /// key. Anything that does not open (another account's, damaged) is an
    /// empty cache.
    pub fn open(text: &str, vault: &Vault) -> Self {
        let hosts = (|| {
            let sealed: Sealed = serde_json::from_str(text).ok()?;
            if sealed.v != 1 {
                return None;
            }
            let enc: EncString = sealed.data.parse().ok()?;
            let plain = enc.decrypt(vault.user_key()).ok()?;
            serde_json::from_slice(&plain).ok()
        })();
        Self {
            hosts: hosts.unwrap_or_default(),
        }
    }

    /// The cache as text, encrypted with the vault's user key.
    pub fn seal(&self, vault: &Vault) -> Result<String, String> {
        let plain = serde_json::to_vec(&self.hosts).map_err(|e| e.to_string())?;
        let enc = EncString::encrypt(&plain, vault.user_key()).map_err(|e| e.to_string())?;
        serde_json::to_string(&Sealed {
            v: 1,
            data: enc.to_string(),
        })
        .map_err(|e| e.to_string())
    }

    /// Whether `host` should be fetched at `now`: never asked, or asked
    /// longer than [`KEEP_SECS`] ago.
    pub fn needs(&self, host: &str, now: u64) -> bool {
        self.hosts
            .get(host)
            .is_none_or(|c| now.saturating_sub(c.at) >= KEEP_SECS)
    }

    /// Keeps what fetching `host` gave.
    pub fn put(&mut self, host: &str, image: Option<&[u8]>, now: u64) {
        let image = image.map(|b| base64::engine::general_purpose::STANDARD.encode(b));
        self.hosts
            .insert(host.to_owned(), Cached { image, at: now });
    }

    /// Notes that fetching `host` failed at `now`: asked again after
    /// [`RETRY_SECS`], not at every refresh. A known icon is kept.
    pub fn put_failed(&mut self, host: &str, now: u64) {
        let at = now.saturating_sub(KEEP_SECS).saturating_add(RETRY_SECS);
        match self.hosts.get_mut(host) {
            Some(c) if c.image.is_some() => c.at = at,
            _ => {
                self.hosts
                    .insert(host.to_owned(), Cached { image: None, at });
            }
        }
    }

    /// Every host with an icon, and the icon as a `data:` URI.
    pub fn uris(&self) -> impl Iterator<Item = (&str, String)> {
        self.hosts.iter().filter_map(|(h, c)| {
            let b64 = c.image.as_deref()?;
            let bytes = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
            let mime = image_type(&bytes)?;
            Some((h.as_str(), format!("data:{mime};base64,{b64}")))
        })
    }

    /// The data URI of one host's icon.
    pub fn uri(&self, host: &str) -> Option<String> {
        let b64 = self.hosts.get(host)?.image.as_deref()?;
        let bytes = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
        Some(format!("data:{};base64,{b64}", image_type(&bytes)?))
    }

    /// How many hosts it knows about (with or without an icon).
    pub fn len(&self) -> usize {
        self.hosts.len()
    }

    /// Whether it knows no host.
    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty()
    }
}

/// Whether `host` may be sent to the icon service: a public DNS name of
/// letters, digits, dots and hyphens with at least one dot, not an IP
/// address and not a local name.
pub fn fetchable(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    if host.len() > 253
        || !host.contains('.')
        || !host
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
    {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels
        .iter()
        .any(|l| l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-'))
    {
        return false;
    }
    // An IPv4 address, or a name whose last label is all digits.
    if labels
        .last()
        .is_some_and(|l| l.chars().all(|c| c.is_ascii_digit()))
    {
        return false;
    }
    const LOCAL: [&str; 7] = [
        "localhost",
        "local",
        "lan",
        "home",
        "internal",
        "intranet",
        "corp",
    ];
    let last = labels.last().copied().unwrap_or_default();
    !(LOCAL.contains(&last) || host.ends_with(".home.arpa"))
}

/// What an image's bytes are, as a MIME type, if they are one lisette
/// shows.
pub fn image_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF8") {
        Some("image/gif")
    } else if bytes.len() > 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else if bytes.starts_with(&[0, 0, 1, 0]) {
        Some("image/x-icon")
    } else {
        None
    }
}

/// An HTTP client for the icon service: short timeouts, no cookies, no
/// account headers.
pub fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .max_redirects(3)
        .http_status_as_error(false)
        .timeout_global(Some(std::time::Duration::from_secs(15)))
        .user_agent("lisette")
        .build()
        .into()
}

/// Fetches `host`'s icon from the service at `base`: `Ok(Some)` an image,
/// `Ok(None)` the service has none (keep that answer), `Err` try again
/// later. Asks only for hosts [`fetchable`] accepts.
pub fn fetch(agent: &ureq::Agent, base: &str, host: &str) -> Result<Option<Vec<u8>>, String> {
    if !fetchable(host) {
        return Ok(None);
    }
    let url = format!("{}/{host}/icon.png", base.trim_end_matches('/'));
    let mut res = agent
        .get(&url)
        .header("Accept", "image/*")
        .call()
        .map_err(|e| e.to_string())?;
    match res.status().as_u16() {
        200 => {}
        404 | 410 => return Ok(None),
        s => return Err(format!("icon service answered {s}")),
    }
    let bytes = res
        .body_mut()
        .with_config()
        .limit(MAX_BYTES)
        .read_to_vec()
        .map_err(|e| e.to_string())?;
    Ok(image_type(&bytes).is_some().then_some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_names_are_fetchable() {
        for ok in ["github.com", "online.bank.example", "a-b.co.uk", "x1.io"] {
            assert!(fetchable(ok), "{ok}");
        }
        for no in [
            "192.168.0.1",
            "10.0.0.1",
            "localhost",
            "router",
            "nas.local",
            "printer.lan",
            "box.home.arpa",
            "intra.corp",
            "[::1]",
            "ex ample.com",
            "Github.com",
            "-bad.com",
            "a..b",
            "",
        ] {
            assert!(!fetchable(no), "{no}");
        }
    }

    #[test]
    fn images_are_recognized_by_their_bytes() {
        assert_eq!(image_type(b"\x89PNG\r\n\x1a\nrest"), Some("image/png"));
        assert_eq!(image_type(&[0, 0, 1, 0, 1]), Some("image/x-icon"));
        assert_eq!(image_type(b"<html>not found</html>"), None);
    }

    #[test]
    fn staleness() {
        let mut c = IconCache::default();
        assert!(c.needs("github.com", 1000));
        c.put("github.com", None, 1000);
        assert!(!c.needs("github.com", 1000 + KEEP_SECS - 1));
        assert!(c.needs("github.com", 1000 + KEEP_SECS));
        assert_eq!(c.uris().count(), 0);
        c.put("github.com", Some(b"\x89PNG\r\n\x1a\nxx"), 2000);
        let (h, uri) = c.uris().next().unwrap();
        assert_eq!(h, "github.com");
        assert!(uri.starts_with("data:image/png;base64,"));
        // A failure is asked again after a day, and keeps a known icon.
        let t = 2_000_000_000;
        c.put_failed("github.com", t);
        assert!(!c.needs("github.com", t + RETRY_SECS - 1));
        assert!(c.needs("github.com", t + RETRY_SECS));
        assert_eq!(c.uris().count(), 1);
        c.put_failed("down.example", t);
        assert!(!c.needs("down.example", t + 1));
    }
}
