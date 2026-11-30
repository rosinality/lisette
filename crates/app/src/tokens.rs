//! Where the refresh token is kept between runs: the login keychain in the
//! app, memory in tests (which must never touch the real Keychain).
//!
//! The token lets this device get new access tokens without the master
//! password, so it is read only after an unlock and deleted on sign-out.

use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

/// The Keychain item's service name; the account is "<server> <email>".
const SERVICE: &str = "lisette refresh token";

/// Why no token came back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenError {
    /// None is stored: the app has not signed in since sync came in, or
    /// signed out.
    NotFound,
    /// The store could not be read (access denied, prompt cancelled). The
    /// token, if any, is left alone.
    Unavailable(String),
}

/// A place for one refresh token per account.
#[derive(Clone)]
pub enum TokenStore {
    /// The login keychain (a generic password item).
    Keychain,
    /// In memory, for tests: account and token.
    Memory(Arc<Mutex<Option<(String, String)>>>),
}

impl TokenStore {
    /// An empty in-memory store.
    pub fn memory() -> Self {
        Self::Memory(Arc::default())
    }

    /// What an in-memory store holds (tests).
    pub fn memory_token(&self) -> Option<(String, String)> {
        match self {
            Self::Memory(m) => m.lock().unwrap().clone(),
            Self::Keychain => None,
        }
    }

    /// The account name for `server` and `email`.
    pub fn account(server: &str, email: &str) -> String {
        format!("{server} {}", lisette_core::kdf::normalize_email(email))
    }

    /// The stored token. May block on a Keychain permission prompt: call it
    /// off the UI thread.
    pub fn get(&self, account: &str) -> Result<Zeroizing<String>, TokenError> {
        match self {
            Self::Memory(m) => match &*m.lock().unwrap() {
                Some((a, t)) if a == account => Ok(Zeroizing::new(t.clone())),
                _ => Err(TokenError::NotFound),
            },
            Self::Keychain => keychain::get(SERVICE, account),
        }
    }

    /// Stores `token` for `account`, replacing any other.
    pub fn set(&self, account: &str, token: &str) -> Result<(), String> {
        match self {
            Self::Memory(m) => {
                *m.lock().unwrap() = Some((account.to_owned(), token.to_owned()));
                Ok(())
            }
            Self::Keychain => keychain::set(SERVICE, account, token),
        }
    }

    /// Deletes the token for `account`; deleting nothing is fine.
    pub fn delete(&self, account: &str) -> Result<(), String> {
        match self {
            Self::Memory(m) => {
                let mut m = m.lock().unwrap();
                if m.as_ref().is_some_and(|(a, _)| a == account) {
                    *m = None;
                }
                Ok(())
            }
            Self::Keychain => keychain::delete(SERVICE, account),
        }
    }
}

/// Generic password items in the login keychain, by service and account.
#[cfg(target_os = "macos")]
pub(crate) mod keychain {
    use security_framework::passwords::{
        delete_generic_password, get_generic_password, set_generic_password,
    };
    use zeroize::Zeroizing;

    use super::TokenError;

    /// errSecItemNotFound.
    const NOT_FOUND: i32 = -25300;

    pub fn get(service: &str, account: &str) -> Result<Zeroizing<String>, TokenError> {
        match get_generic_password(service, account) {
            Ok(bytes) => {
                let bytes = Zeroizing::new(bytes);
                std::str::from_utf8(&bytes)
                    .map(|s| Zeroizing::new(s.to_owned()))
                    .map_err(|_| TokenError::Unavailable("the stored session is damaged".into()))
            }
            Err(e) if e.code() == NOT_FOUND => Err(TokenError::NotFound),
            Err(e) => Err(TokenError::Unavailable(format!(
                "Keychain error {}",
                e.code()
            ))),
        }
    }

    pub fn set(service: &str, account: &str, token: &str) -> Result<(), String> {
        set_generic_password(service, account, token.as_bytes())
            .map_err(|e| format!("Keychain error {}", e.code()))
    }

    pub fn delete(service: &str, account: &str) -> Result<(), String> {
        match delete_generic_password(service, account) {
            Err(e) if e.code() != NOT_FOUND => Err(format!("Keychain error {}", e.code())),
            _ => Ok(()),
        }
    }
}

#[cfg(not(target_os = "macos"))]
pub(crate) mod keychain {
    use zeroize::Zeroizing;

    use super::TokenError;

    pub fn get(_: &str, _: &str) -> Result<Zeroizing<String>, TokenError> {
        Err(TokenError::Unavailable("no keychain on this system".into()))
    }
    pub fn set(_: &str, _: &str, _: &str) -> Result<(), String> {
        Err("no keychain on this system".into())
    }
    pub fn delete(_: &str, _: &str) -> Result<(), String> {
        Ok(())
    }
}
