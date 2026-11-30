//! How long the Mac has gone without keyboard, mouse or trackpad input, in
//! any app (what 1Password's "lock when idle" counts too).

use std::time::Duration;

#[cfg(target_os = "macos")]
#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGEventSourceSecondsSinceLastEventType(state: i32, event_type: u32) -> f64;
}

/// Time since the last input event anywhere in the login session, if the
/// system says.
pub(crate) fn mac_idle() -> Option<Duration> {
    #[cfg(target_os = "macos")]
    {
        // kCGEventSourceStateCombinedSessionState = 0, kCGAnyInputEventType = ~0.
        // SAFETY: a pure query with plain arguments; callable from any thread.
        let secs = unsafe { CGEventSourceSecondsSinceLastEventType(0, u32::MAX) };
        (secs.is_finite() && secs >= 0.0).then(|| Duration::from_secs_f64(secs))
    }
    #[cfg(not(target_os = "macos"))]
    None
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_something_on_macos() {
        // Only that the call links and answers; the value depends on the desk.
        if cfg!(target_os = "macos") {
            assert!(super::mac_idle().is_some());
        }
    }
}
