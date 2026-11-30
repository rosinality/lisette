//! Copying secrets to the clipboard, and clearing them again.
//!
//! On macOS every value is written with the `org.nspasteboard.TransientType`
//! marker and a secret also with `ConcealedType` (nspasteboard.org), which
//! clipboard managers and Universal Clipboard honour by not keeping or
//! syncing the value. Each
//! write returns a token (the pasteboard's change count); clearing only
//! happens while the token still matches, so something the person copied
//! since is never wiped.
//!
//! Tests use [`Clipboard::Memory`], so they never touch the real pasteboard.

use std::sync::{Arc, Mutex};

use nsh_core::prelude::*;
use zeroize::Zeroizing;

/// Where copies go.
#[derive(Clone)]
pub enum Clipboard {
    /// The system pasteboard.
    Native,
    /// An in-memory clipboard for tests: the text, a change counter, and
    /// whether the text was marked concealed.
    Memory(Arc<Mutex<(Option<String>, isize, bool)>>),
}

impl Clipboard {
    /// A fresh in-memory clipboard.
    pub fn memory() -> Self {
        Self::Memory(Arc::new(Mutex::new((None, 0, false))))
    }

    /// What an in-memory clipboard holds (tests).
    pub fn memory_text(&self) -> Option<String> {
        match self {
            Self::Memory(m) => m.lock().unwrap().0.clone(),
            Self::Native => None,
        }
    }

    /// Whether an in-memory clipboard's text was marked concealed (tests).
    pub fn memory_concealed(&self) -> bool {
        match self {
            Self::Memory(m) => m.lock().unwrap().2,
            Self::Native => false,
        }
    }

    /// Something else copied text (tests): bumps the change counter.
    pub fn memory_replace(&self, text: &str) {
        if let Self::Memory(m) = self {
            let mut m = m.lock().unwrap();
            m.0 = Some(text.to_owned());
            m.1 += 1;
            m.2 = false;
        }
    }

    /// Writes `text` (marked concealed when `secret`); returns the token to
    /// clear it with.
    pub(crate) async fn write(&self, text: Zeroizing<String>, secret: bool) -> Option<isize> {
        match self {
            Self::Memory(m) => {
                let mut m = m.lock().unwrap();
                m.0 = Some(text.to_string());
                m.1 += 1;
                m.2 = secret;
                Some(m.1)
            }
            Self::Native => run_on_main_thread(move || native::write(&text, secret))
                .await
                .ok(),
        }
    }

    /// Clears the clipboard if it still holds the write `token` made.
    pub(crate) async fn clear_if(&self, token: isize) {
        match self {
            Self::Memory(m) => {
                let mut m = m.lock().unwrap();
                if m.1 == token {
                    m.0 = None;
                    m.1 += 1;
                    m.2 = false;
                }
            }
            Self::Native => {
                let _ = run_on_main_thread(move || native::clear_if(token)).await;
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod native {
    use nsh_platform_macos::{
        objc2_app_kit::{NSPasteboard, NSPasteboardTypeString},
        objc2_foundation::NSString,
    };

    pub(super) fn write(text: &str, secret: bool) -> isize {
        let pb = NSPasteboard::generalPasteboard();
        pb.clearContents();
        let value = NSString::from_str(text);
        // SAFETY: NSPasteboardTypeString is an immutable AppKit constant.
        unsafe { pb.setString_forType(&value, NSPasteboardTypeString) };
        let markers: &[&str] = if secret {
            &[
                "org.nspasteboard.ConcealedType",
                "org.nspasteboard.TransientType",
            ]
        } else {
            &["org.nspasteboard.TransientType"]
        };
        for marker in markers {
            pb.setString_forType(&NSString::from_str(""), &NSString::from_str(marker));
        }
        pb.changeCount()
    }

    pub(super) fn clear_if(token: isize) {
        let pb = NSPasteboard::generalPasteboard();
        if pb.changeCount() == token {
            pb.clearContents();
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod native {
    pub(super) fn write(_: &str, _: bool) -> isize {
        0
    }
    pub(super) fn clear_if(_: isize) {}
}
