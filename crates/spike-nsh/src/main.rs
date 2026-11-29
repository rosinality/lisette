//! Runs the spike on the native macOS backend.

use nsh_platform_macos as platform;
use spike_nsh::App;

fn main() -> impl std::process::Termination {
    platform::run_app(
        if std::env::var_os("LISETTE_SPIKE_API_CHECK").is_some() {
            platform::AppSource::Rust(platform::Root::of::<spike_nsh::api_check::ApiCheck>())
        } else {
            platform::AppSource::Rust(platform::Root::of::<App>())
        },
        platform::AppOptions {
            title: "lisette spike".to_owned(),
            size: (420, 560),
            ..Default::default()
        },
    )
}
