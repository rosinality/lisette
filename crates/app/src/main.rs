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
    let mut app = AppConfig::new(Endpoints::bitwarden_us(), "us", config);
    app.tokens = lisette_app::tokens::TokenStore::Keychain;
    app.biometrics = lisette_app::biometrics::Biometrics::Native;
    app.return_focus = true;
    app.mac_idle = true;
    app.charlotte = true;
    app.website_icons = true;
    app.ssh_agent = true;
    configure(app);
    platform::run_app(
        platform::AppSource::Rust(platform::Root::of::<App>()),
        platform::AppOptions {
            title: "lisette".to_owned(),
            size: (1080, 640),
            ..Default::default()
        },
    )
}
