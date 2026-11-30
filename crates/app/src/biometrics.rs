//! Touch ID unlock (option B): the user key sits in the login keychain, and
//! lisette asks for Touch ID before reading it. Touch ID is lisette's own
//! check here, not the hardware's: code running as this user that the
//! Keychain lets read the item could read the key. Safeguards: it works only
//! after the master password unlocked once since launch, and a change of
//! enrolled fingerprints (the policy domain state) turns it off.
//!
//! Tests use [`Biometrics::fake`]: they never prompt or touch the Keychain.

use std::sync::{Arc, Mutex};

use base64::{Engine, engine::general_purpose::STANDARD};
use zeroize::Zeroizing;

use crate::tokens::TokenError;

/// The Keychain item's service name; the account is "<server> <email>".
const SERVICE: &str = "lisette touch id";

/// Why Touch ID did not let the person through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BioError {
    /// No Touch ID on this Mac, none enrolled, or it is locked out.
    Unavailable(String),
    /// The person cancelled, or chose the password instead.
    Cancelled,
    /// Not recognized, or any other failure.
    Failed(String),
}

/// The fake's state, for tests.
#[derive(Default)]
pub struct Fake {
    /// Whether Touch ID can be used.
    pub available: bool,
    /// Whether the next prompts succeed.
    pub approve: bool,
    /// The enrolled-fingerprints state the prompt reports.
    pub state: Vec<u8>,
    /// How many prompts were shown.
    pub prompts: usize,
    /// The stored item: account and contents.
    pub item: Option<(String, String)>,
    /// How long a prompt takes to answer (the person reaching the sensor).
    pub delay: std::time::Duration,
}

/// Touch ID and the place its key is kept.
#[derive(Clone)]
pub enum Biometrics {
    /// LocalAuthentication and the login keychain.
    Native,
    /// In memory, for tests.
    Fake(Arc<Mutex<Fake>>),
}

/// What is kept for an account: the user key, and the fingerprints state
/// when it was turned on.
pub struct Stored {
    /// The user key's bytes.
    pub key: Zeroizing<Vec<u8>>,
    /// The policy domain state at the time.
    pub state: Vec<u8>,
}

impl Biometrics {
    /// No Touch ID: the default, so tests never prompt.
    pub fn none() -> Self {
        Self::Fake(Arc::new(Mutex::new(Fake::default())))
    }

    /// A fake with Touch ID available and approving.
    pub fn fake() -> Self {
        Self::Fake(Arc::new(Mutex::new(Fake {
            available: true,
            approve: true,
            state: b"enrolled-1".to_vec(),
            ..Default::default()
        })))
    }

    /// The fake's state (tests).
    pub fn fake_state(&self) -> Option<std::sync::MutexGuard<'_, Fake>> {
        match self {
            Self::Fake(f) => Some(f.lock().unwrap()),
            Self::Native => None,
        }
    }

    /// Whether Touch ID can be used now.
    pub fn available(&self) -> bool {
        match self {
            Self::Fake(f) => f.lock().unwrap().available,
            Self::Native => native::available().is_ok(),
        }
    }

    /// Shows the Touch ID prompt and waits for it: call off the UI thread.
    /// Returns the enrolled-fingerprints state on success.
    pub fn authenticate(&self, reason: &str) -> Result<Vec<u8>, BioError> {
        match self {
            Self::Fake(f) => {
                let delay = f.lock().unwrap().delay;
                std::thread::sleep(delay);
                let mut f = f.lock().unwrap();
                if !f.available {
                    return Err(BioError::Unavailable("no Touch ID".into()));
                }
                f.prompts += 1;
                if f.approve {
                    Ok(f.state.clone())
                } else {
                    Err(BioError::Cancelled)
                }
            }
            Self::Native => native::authenticate(reason),
        }
    }

    /// Keeps the user key for `account`.
    pub fn store(&self, account: &str, stored: &Stored) -> Result<(), String> {
        let text = Zeroizing::new(
            serde_json::json!({
                "key": STANDARD.encode(&stored.key[..]),
                "state": STANDARD.encode(&stored.state),
            })
            .to_string(),
        );
        match self {
            Self::Fake(f) => {
                f.lock().unwrap().item = Some((account.to_owned(), text.to_string()));
                Ok(())
            }
            Self::Native => crate::tokens::keychain::set(SERVICE, account, &text),
        }
    }

    /// Reads what is kept for `account`. Call only after [`Self::authenticate`].
    pub fn load(&self, account: &str) -> Result<Stored, TokenError> {
        let text = match self {
            Self::Fake(f) => match &f.lock().unwrap().item {
                Some((a, t)) if a == account => Zeroizing::new(t.clone()),
                _ => return Err(TokenError::NotFound),
            },
            Self::Native => crate::tokens::keychain::get(SERVICE, account)?,
        };
        let damaged = || TokenError::Unavailable("the stored Touch ID key is damaged".into());
        let v: serde_json::Value = serde_json::from_str(&text).map_err(|_| damaged())?;
        let field = |k: &str| {
            v.get(k)
                .and_then(|x| x.as_str())
                .and_then(|x| STANDARD.decode(x).ok())
                .ok_or_else(damaged)
        };
        Ok(Stored {
            key: Zeroizing::new(field("key")?),
            state: field("state")?,
        })
    }

    /// Deletes what is kept for `account`; deleting nothing is fine.
    pub fn delete(&self, account: &str) -> Result<(), String> {
        match self {
            Self::Fake(f) => {
                let mut f = f.lock().unwrap();
                if f.item.as_ref().is_some_and(|(a, _)| a == account) {
                    f.item = None;
                }
                Ok(())
            }
            Self::Native => crate::tokens::keychain::delete(SERVICE, account),
        }
    }
}

#[cfg(target_os = "macos")]
mod native {
    use std::sync::mpsc;

    use block2::RcBlock;
    use objc2::runtime::Bool;
    use objc2_foundation::{NSError, NSString};
    use objc2_local_authentication::{LAContext, LAPolicy};

    use super::BioError;

    const POLICY: LAPolicy = LAPolicy::DeviceOwnerAuthenticationWithBiometrics;

    pub fn available() -> Result<(), BioError> {
        let ctx = unsafe { LAContext::new() };
        unsafe { ctx.canEvaluatePolicy_error(POLICY) }
            .map_err(|e| BioError::Unavailable(e.localizedDescription().to_string()))
    }

    pub fn authenticate(reason: &str) -> Result<Vec<u8>, BioError> {
        let ctx = unsafe { LAContext::new() };
        unsafe { ctx.canEvaluatePolicy_error(POLICY) }
            .map_err(|e| BioError::Unavailable(e.localizedDescription().to_string()))?;
        let (tx, rx) = mpsc::channel::<(bool, isize)>();
        let reply = RcBlock::new(move |ok: Bool, err: *mut NSError| {
            // SAFETY: the framework passes nil or a valid NSError.
            let code = unsafe { err.as_ref() }.map_or(0, |e| e.code());
            let _ = tx.send((ok.as_bool(), code));
        });
        let reason = NSString::from_str(reason);
        // SAFETY: the reply block only sends on a channel, which is Send.
        unsafe { ctx.evaluatePolicy_localizedReason_reply(POLICY, &reason, &reply) };
        let (ok, code) = rx
            .recv()
            .map_err(|_| BioError::Failed("Touch ID did not answer".into()))?;
        if !ok {
            // LAError: user cancel -2, user fallback -3, system cancel -4,
            // app cancel -9.
            return Err(match code {
                -2 | -3 | -4 | -9 => BioError::Cancelled,
                -1 => BioError::Failed("not recognized".into()),
                c => BioError::Failed(format!("Touch ID error {c}")),
            });
        }
        #[allow(deprecated)]
        let state = unsafe { ctx.evaluatedPolicyDomainState() }
            .map(|d| d.to_vec())
            .unwrap_or_default();
        Ok(state)
    }
}

#[cfg(not(target_os = "macos"))]
mod native {
    use super::BioError;

    pub fn available() -> Result<(), BioError> {
        Err(BioError::Unavailable("no Touch ID on this system".into()))
    }
    pub fn authenticate(_: &str) -> Result<Vec<u8>, BioError> {
        Err(BioError::Unavailable("no Touch ID on this system".into()))
    }
}
