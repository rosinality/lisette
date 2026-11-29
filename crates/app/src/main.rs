//! Runs lisette on the native macOS backend.

use lisette_app::{App, AppConfig, configure};
use lisette_client::{Endpoints, config::Config};
use nsh_platform_macos as platform;

fn main() -> impl std::process::Termination {
    let config = match Config::default_dir() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("lisette: {e}");
            std::process::exit(1);
        }
    };
    configure(AppConfig {
        endpoints: Endpoints::bitwarden_us(),
        server: "us",
        config,
    });
    platform::run_app(
        platform::AppSource::Rust(platform::Root::of::<App>()),
        platform::AppOptions {
            title: "lisette".to_owned(),
            size: (900, 600),
            ..Default::default()
        },
    )
}
