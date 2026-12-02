//! Dev only: lisette's real window over the tests' fake server and a demo
//! vault, to take screenshots of. It signs in by itself (feature `shots`),
//! runs in the background (no Dock icon, never takes the keyboard), keeps
//! its settings in a temporary directory, and touches neither the
//! Keychain, the clipboard nor Charlotte.
//!
//! cargo run -p lisette-app --features shots --example shots -- \
//!     [vault|signin|locked|edit] [light|dark] [row] [query]
//!
//! Environment: SHOT_TOUCH_ID=1 (fake Touch ID, turned on), SHOT_OPEN=
//! settings|generator|quick, SHOT_ASK=1 (the re-prompt asks),
//! SHOT_HISTORY=1 (history shown), SHOT_SYNC_NOTE=<text>, SHOT_MARK=<n>
//! (n rows chosen from the selected one), SHOT_TRASH=1 (moving them to the
//! trash asked), SHOT_FOLDER=new|delete, SHOT_DRAG=items|folder (a drag
//! held over the sidebar).

#[path = "../tests/routed/mod.rs"]
mod routed;

use std::sync::{Arc, Mutex};

use lisette_app::{App, AppConfig, Demo, clipboard::Clipboard, configure, tokens::TokenStore};
use lisette_client::config::Config;
use lisette_core::EncString;
use nsh_platform_macos as platform;
use routed::{Server, fixtures, routed_server, user_key};
use serde_json::json;

fn main() -> impl std::process::Termination {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |n: usize, d: &str| args.get(n).cloned().unwrap_or_else(|| d.to_owned());
    let page = arg(0, "vault");
    let appearance = match arg(1, "light").as_str() {
        "dark" => platform::Appearance::Dark,
        _ => platform::Appearance::Light,
    };
    let select: usize = arg(2, "0").parse().unwrap_or(0);
    let query = arg(3, "");

    let f = fixtures();
    let key = user_key(&f);
    let enc = |s: &str| EncString::encrypt(s.as_bytes(), &key).unwrap().to_string();
    let profile = json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });
    let at = "2026-11-15T12:00:00.000Z";
    let login = |id: &str, name: &str, user: &str, uri: &str, folder: Option<&str>| {
        json!({ "id": id, "type": 1, "name": enc(name), "revisionDate": at, "folderId": folder,
                "edit": true, "viewPassword": true,
                "login": { "username": enc(user), "password": enc("correct-horse-battery"),
                           "uris": [{ "uri": enc(uri) }] } })
    };
    let mut ciphers = vec![
        json!({ "id": "github", "type": 1, "favorite": true, "name": enc("GitHub"), "revisionDate": at,
                "folderId": "work", "edit": true, "viewPassword": true,
                "notes": enc("Recovery codes are in the safe.\nSecond line of the note."),
                "login": { "username": enc("ada@example.com"), "password": enc("Tr0ub4dor&3-xkcd"),
                           "totp": enc("JBSWY3DPEHPK3PXP"),
                           "passwordRevisionDate": "2026-11-20T09:30:00.000Z",
                           "uris": [{ "uri": enc("https://github.com/login") }] },
                "passwordHistory": [
                    { "password": enc("old-github-2"), "lastUsedDate": "2026-11-20T09:30:00.000Z" },
                    { "password": enc("old-github-1"), "lastUsedDate": "2026-06-02T12:00:00.000Z" },
                ] }),
        json!({ "id": "bank", "type": 1, "reprompt": 1, "name": enc("Bank of Example"), "revisionDate": at,
                "login": { "username": enc("ada.lovelace"), "password": enc("pw"),
                           "uris": [{ "uri": enc("https://online.bank.example") }] } }),
        json!({ "id": "visa", "type": 3, "favorite": true, "name": enc("Visa card"), "revisionDate": at,
                "card": { "cardholderName": enc("Ada Lovelace"), "brand": enc("Visa"),
                          "number": enc("4111111111111111"),
                          "expMonth": enc("12"), "expYear": enc("2029"), "code": enc("123") },
                "fields": [{ "type": 0, "name": enc("Bank"), "value": enc("Bank of Example"), "linkedId": null },
                           { "type": 1, "name": enc("PIN"), "value": enc("2468"), "linkedId": null }] }),
        json!({ "id": "wifi", "type": 2, "folderId": "home", "name": enc("Home Wi-Fi"), "revisionDate": at,
                "notes": enc("Network: Example\nPassword: example-wifi"), "secureNote": { "type": 0 } }),
        json!({ "id": "me", "type": 4, "name": enc("Personal identity"), "revisionDate": at,
                "identity": { "title": enc("Dr"), "firstName": enc("Ada"), "lastName": enc("Lovelace"),
                              "email": enc("ada@example.com"), "phone": enc("+44 20 7946 0000"),
                              "address1": enc("12 Example Square"), "city": enc("London"),
                              "postalCode": enc("SW1A 1AA"), "country": enc("United Kingdom"),
                              "passportNumber": enc("X0000000") } }),
        json!({ "id": "deploy", "type": 5, "name": enc("Deploy key"), "revisionDate": at,
                "sshKey": { "privateKey": enc("-----BEGIN OPENSSH PRIVATE KEY-----\nexample\n-----END OPENSSH PRIVATE KEY-----"),
                            "publicKey": enc("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample ada@example"),
                            "keyFingerprint": enc("SHA256:Example0fingerprint") } }),
        login(
            "gitlab",
            "GitLab",
            "ada",
            "https://gitlab.com",
            Some("work"),
        ),
        login(
            "router",
            "Router admin",
            "admin",
            "http://192.168.0.1",
            Some("home"),
        ),
        login(
            "aws",
            "Amazon Web Services — production console account",
            "ada-prod",
            "https://console.aws.amazon.com",
            Some("work"),
        ),
        login(
            "mail",
            "Fastmail",
            "ada@fastmail.example",
            "https://fastmail.com",
            None,
        ),
        login(
            "google",
            "Google",
            "ada@gmail.example",
            "https://accounts.google.com/signin",
            None,
        ),
        login(
            "google2",
            "Google (plain)",
            "ada@gmail.example",
            "https://google.com",
            None,
        ),
        login(
            "figma",
            "Figma",
            "ada@example.com",
            "https://figma.com",
            Some("work"),
        ),
        login(
            "netflix",
            "Netflix",
            "ada@example.com",
            "https://netflix.com",
            Some("home"),
        ),
        login(
            "slack",
            "Slack",
            "ada@example.com",
            "https://example.slack.com",
            Some("work"),
        ),
    ];
    for (i, name) in [
        "Apple ID", "Dropbox", "Notion", "Linear", "Stripe", "Vercel",
    ]
    .iter()
    .enumerate()
    {
        let id = format!("x{i}");
        ciphers.push(login(
            &id,
            name,
            "ada@example.com",
            &format!("https://{}.com", name.to_lowercase().replace(' ', "")),
            None,
        ));
    }
    let sync = json!({
        "profile": profile,
        "folders": [{ "id": "home", "name": enc("Home") }, { "id": "work", "name": enc("Work") }],
        "ciphers": ciphers,
    })
    .to_string();
    let mut endpoints = routed_server(Arc::new(Mutex::new(Server::new(&f, sync))));
    // A local stand-in for the icon service: lisette's own icon for a few
    // sites, none for the rest. Nothing is asked of the real one.
    endpoints.icons = icon_server();
    let dir = std::env::temp_dir().join(format!("lisette-shots-{}", std::process::id()));
    let mut cfg = AppConfig::new(endpoints, "shots", Config::new(&dir));
    cfg.clipboard = Clipboard::memory();
    cfg.tokens = TokenStore::memory();
    cfg.website_icons = true;
    // The SSH agent on, on a short socket path of its own.
    if env("SHOT_AGENT").is_some() {
        cfg.ssh_agent = true;
        cfg.ssh_agent_socket =
            std::path::PathBuf::from(format!("/tmp/lz-shots-{}/agent.sock", std::process::id()));
        let _ = cfg.config.save_ssh_agent(true);
    }
    if env("SHOT_TOUCH_ID").is_some() {
        cfg.biometrics = lisette_app::biometrics::Biometrics::fake();
    }
    cfg.demo = Some(Demo {
        email: "test@bitwarden.com".into(),
        kdf: "pbkdf2:600000".into(),
        password: "asdfasdfasdf".into(),
        select,
        query,
        lock: page == "locked",
        stay_signed_out: page == "signin",
        edit: page == "edit",
        touch_id: env("SHOT_TOUCH_ID").is_some(),
        open: env("SHOT_OPEN").unwrap_or_default(),
        ask: env("SHOT_ASK").is_some(),
        show_history: env("SHOT_HISTORY").is_some(),
        sync_note: env("SHOT_SYNC_NOTE"),
        mark: env("SHOT_MARK").and_then(|n| n.parse().ok()).unwrap_or(0),
        trash: env("SHOT_TRASH").is_some(),
        folder: env("SHOT_FOLDER").unwrap_or_default(),
        drag: env("SHOT_DRAG").unwrap_or_default(),
        agent_ask: env("SHOT_AGENT").as_deref() == Some("ask"),
    });
    configure(cfg);
    if let Some(req) = std::env::var_os("LISETTE_SHOT_REQ") {
        std::thread::spawn(move || serve_shots(req.into()));
    }
    platform::run_app(
        platform::AppSource::Rust(platform::Root::of::<App>()),
        platform::AppOptions {
            title: "lisette shots".to_owned(),
            size: (1080, 640),
            background: true,
            appearance,
            ..Default::default()
        },
    )
}

fn icon_server() -> String {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", server.server_addr().to_ip().unwrap());
    std::thread::spawn(move || {
        let png: &[u8] = include_bytes!("../../../assets/icon/AppIcon_160.png");
        // SHOT_ICONS=<dir>: <dir>/<host>.bin answers for <host>.
        let dir = std::env::var("SHOT_ICONS").ok();
        for req in server.incoming_requests() {
            let host = req
                .url()
                .trim_start_matches('/')
                .split('/')
                .next()
                .unwrap_or("")
                .to_owned();
            if let Some(bytes) = dir
                .as_ref()
                .and_then(|d| std::fs::read(format!("{d}/icon-{host}.bin")).ok())
            {
                let _ = req.respond(tiny_http::Response::from_data(bytes));
                continue;
            }
            let known = ["github.com", "gitlab.com", "figma.com", "netflix.com"]
                .iter()
                .any(|h| req.url() == format!("/{h}/icon.png"));
            let _ = if known {
                req.respond(tiny_http::Response::from_data(png.to_vec()))
            } else {
                req.respond(tiny_http::Response::empty(404))
            };
        }
    });
    base
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// Takes a picture of window `id` into `out` whenever `req` holds
/// "<id> <out>", then removes `req`.
fn serve_shots(req: std::path::PathBuf) {
    loop {
        std::thread::sleep(std::time::Duration::from_millis(100));
        let Ok(text) = std::fs::read_to_string(&req) else {
            continue;
        };
        let Some((id, out)) = text.trim().split_once(' ') else {
            continue;
        };
        let result = id
            .parse::<u32>()
            .map_err(|e| e.to_string())
            .and_then(|id| shoot(id, out));
        let _ = std::fs::remove_file(&req);
        let _ = std::fs::write(format!("{out}.done"), format!("{result:?}"));
    }
}

#[allow(deprecated)]
fn shoot(id: u32, out: &str) -> Result<(), String> {
    use objc2_core_foundation::{CFString, CFURL, CFURLPathStyle, CGPoint, CGRect, CGSize};
    use objc2_core_graphics::{CGWindowImageOption, CGWindowListCreateImage, CGWindowListOption};
    use objc2_image_io::CGImageDestination;
    let null = CGRect::new(
        CGPoint::new(f64::INFINITY, f64::INFINITY),
        CGSize::new(0.0, 0.0),
    );
    let image = CGWindowListCreateImage(
        null,
        CGWindowListOption::OptionIncludingWindow,
        id,
        CGWindowImageOption::BoundsIgnoreFraming | CGWindowImageOption::BestResolution,
    )
    .ok_or("no image")?;
    let url = CFURL::with_file_system_path(
        None,
        Some(&CFString::from_str(out)),
        CFURLPathStyle::CFURLPOSIXPathStyle,
        false,
    )
    .ok_or("no url")?;
    // SAFETY: a file URL, the PNG type, one image, no options.
    let dest =
        unsafe { CGImageDestination::with_url(&url, &CFString::from_str("public.png"), 1, None) }
            .ok_or("no destination")?;
    // SAFETY: the image is a CGImage; no properties.
    unsafe {
        dest.add_image(&image, None);
        if dest.finalize() {
            Ok(())
        } else {
            Err("not written".into())
        }
    }
}
