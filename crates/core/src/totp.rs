//! TOTP codes (RFC 6238) from the forms Bitwarden stores in an item's
//! `totp` field:
//!
//! - a bare base32 secret (`JBSW Y3DP ...`, any case, padding optional),
//! - an `otpauth://totp/...?secret=...&algorithm=...&digits=...&period=...` URI,
//! - `steam://<secret>`: Steam Guard's 5-character codes.
//!
//! Parsing follows the official clients (bitwarden/sdk-internal
//! `bitwarden-vault/src/totp.rs`), including their lenient base32: characters
//! outside the alphabet are skipped and leftover bits are dropped.

use hmac::{Hmac, Mac};
use zeroize::{Zeroize, ZeroizeOnDrop};

const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const STEAM: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";

macro_rules! hmac_with {
    ($digest:ty, $key:expr, $msg:expr) => {{
        let mut mac = Hmac::<$digest>::new_from_slice($key).expect("HMAC takes any key length");
        mac.update($msg);
        mac.finalize().into_bytes().to_vec()
    }};
}

/// The hash a TOTP uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Zeroize)]
pub enum Algorithm {
    /// HMAC-SHA1, the default.
    Sha1,
    /// HMAC-SHA256.
    Sha256,
    /// HMAC-SHA512.
    Sha512,
    /// Steam Guard: HMAC-SHA1 with a 26-letter code alphabet.
    Steam,
}

/// A parsed TOTP generator. The secret is wiped when dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Totp {
    secret: Vec<u8>,
    #[zeroize(skip)]
    algorithm: Algorithm,
    #[zeroize(skip)]
    digits: u32,
    #[zeroize(skip)]
    period: u32,
}

impl std::fmt::Debug for Totp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Totp({:?}, {} digits, {} s)",
            self.algorithm, self.digits, self.period
        )
    }
}

/// A code and how long it stays valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Code {
    /// The code to type.
    pub code: String,
    /// Seconds per code.
    pub period: u32,
    /// Seconds left before the next code.
    pub remaining: u32,
}

impl Totp {
    /// Parses an item's `totp` field. `None` when it has no secret at all.
    pub fn parse(field: &str) -> Option<Self> {
        let key = field.trim().to_lowercase();
        let totp = if let Some(rest) = key.strip_prefix("otpauth://") {
            let query = rest.split_once('?').map(|(_, q)| q).unwrap_or("");
            let mut t = Totp {
                secret: Vec::new(),
                algorithm: Algorithm::Sha1,
                digits: 6,
                period: 30,
            };
            let mut have_secret = false;
            for pair in query.split('&') {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                let v = percent_decode(v);
                match percent_decode(k).as_str() {
                    "secret" => {
                        t.secret = decode_base32(&v);
                        have_secret = true;
                    }
                    "algorithm" => {
                        t.algorithm = match v.as_str() {
                            "sha256" => Algorithm::Sha256,
                            "sha512" => Algorithm::Sha512,
                            _ => Algorithm::Sha1,
                        }
                    }
                    "digits" => {
                        if let Ok(d) = v.parse::<u32>() {
                            t.digits = d.clamp(1, 10);
                        }
                    }
                    "period" => {
                        if let Ok(p) = v.parse::<u32>() {
                            t.period = p.max(1);
                        }
                    }
                    _ => {}
                }
            }
            if !have_secret {
                return None;
            }
            t
        } else if let Some(secret) = key.strip_prefix("steam://") {
            Totp {
                secret: decode_base32(secret),
                algorithm: Algorithm::Steam,
                digits: 5,
                period: 30,
            }
        } else {
            Totp {
                secret: decode_base32(&key),
                algorithm: Algorithm::Sha1,
                digits: 6,
                period: 30,
            }
        };
        Some(totp)
    }

    /// The code at `unix_time` (seconds).
    pub fn code_at(&self, unix_time: u64) -> Code {
        let counter = unix_time / u64::from(self.period);
        let msg = counter.to_be_bytes();
        let hash = match self.algorithm {
            Algorithm::Sha1 | Algorithm::Steam => hmac_with!(sha1::Sha1, &self.secret, &msg),
            Algorithm::Sha256 => hmac_with!(sha2::Sha256, &self.secret, &msg),
            Algorithm::Sha512 => hmac_with!(sha2::Sha512, &self.secret, &msg),
        };
        let offset = usize::from(hash[hash.len() - 1] & 0x0f);
        let binary = (u32::from(hash[offset] & 0x7f) << 24)
            | (u32::from(hash[offset + 1]) << 16)
            | (u32::from(hash[offset + 2]) << 8)
            | u32::from(hash[offset + 3]);
        let code = if self.algorithm == Algorithm::Steam {
            let mut n = binary;
            (0..self.digits)
                .map(|_| {
                    let c = STEAM[n as usize % STEAM.len()] as char;
                    n /= STEAM.len() as u32;
                    c
                })
                .collect()
        } else {
            let modulus = 10u64.pow(self.digits);
            format!(
                "{:0width$}",
                u64::from(binary) % modulus,
                width = self.digits as usize
            )
        };
        let remaining = self.period - (unix_time % u64::from(self.period)) as u32;
        Code {
            code,
            period: self.period,
            remaining,
        }
    }

    /// The code now.
    pub fn code_now(&self) -> Code {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.code_at(now)
    }
}

/// Base32 as the official clients decode it: upper-cased, characters
/// outside the alphabet skipped, whole bytes only.
fn decode_base32(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in s.bytes().map(|b| b.to_ascii_uppercase()) {
        let Some(v) = BASE32.iter().position(|&x| x == c) else {
            continue;
        };
        acc = (acc << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = b
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (b[i], hex) {
            (b'%', Some(v)) => {
                out.push(v);
                i += 3;
                continue;
            }
            (b'+', _) => out.push(b' '),
            (c, _) => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::decode_base32;

    // bitwarden-vault/src/totp.rs: test_decode_b32
    #[test]
    fn base32_like_the_official_clients() {
        assert_eq!(
            decode_base32("WQIQ25BRKZYCJVYP"),
            [180, 17, 13, 116, 49, 86, 112, 36, 215, 15]
        );
        assert_eq!(decode_base32("ABCD123"), [0, 68, 61]);
    }
}
