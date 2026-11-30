//! Giving the keyboard back to the app the person came from, after the
//! quick-access window copied something, so ⌘V pastes there and not into
//! lisette. Off in tests ([`crate::AppConfig::return_focus`]): they must not
//! move the focus of the Mac running them.

/// The frontmost app's process id, unless it is lisette itself.
pub(crate) async fn frontmost_other() -> Option<i32> {
    #[cfg(target_os = "macos")]
    {
        nsh_core::prelude::run_on_main_thread(native::frontmost_other)
            .await
            .ok()
            .flatten()
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// Brings the app with process id `pid` to the front.
pub(crate) async fn activate(pid: i32) {
    #[cfg(target_os = "macos")]
    {
        let _ = nsh_core::prelude::run_on_main_thread(move || native::activate(pid)).await;
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pid;
    }
}

/// Brings lisette itself to the front (after Charlotte asked to show it).
pub(crate) async fn activate_self() {
    #[cfg(target_os = "macos")]
    {
        let _ = nsh_core::prelude::run_on_main_thread(native::activate_self).await;
    }
}

#[cfg(target_os = "macos")]
mod native {
    use objc2_app_kit::{NSApplicationActivationOptions, NSRunningApplication, NSWorkspace};

    pub(super) fn frontmost_other() -> Option<i32> {
        let front = NSWorkspace::sharedWorkspace().frontmostApplication()?;
        let pid = front.processIdentifier();
        (pid != NSRunningApplication::currentApplication().processIdentifier()).then_some(pid)
    }

    pub(super) fn activate_self() {
        #[allow(deprecated)]
        NSRunningApplication::currentApplication()
            .activateWithOptions(NSApplicationActivationOptions::ActivateIgnoringOtherApps);
    }

    pub(super) fn activate(pid: i32) {
        if let Some(app) = NSRunningApplication::runningApplicationWithProcessIdentifier(pid) {
            #[allow(deprecated)]
            app.activateWithOptions(NSApplicationActivationOptions::ActivateIgnoringOtherApps);
        }
    }
}
