//! `lisette diag`: logs in once, syncs, and prints a report that is safe to
//! share: formats and counts only, never names, emails, ids, encrypted
//! strings or tokens.
//!
//! The master password is read from the terminal without echo. It is never
//! taken from arguments or the environment, so it cannot end up in shell
//! history.

use std::{
    io::{self, BufRead, Write},
    path::PathBuf,
    process::ExitCode,
};

use lisette_client::{
    Api, Endpoints, LISETTE_MACOS, TwoFactorProvider,
    session::{self, Diagnosis, Prompts},
    vault::AccountFormat,
};
use zeroize::Zeroizing;

const USAGE: &str = "usage: lisette <diag|prelogin> [--server us|eu|<https://self-hosted-url>] [--email <email>] [--kdf pbkdf2:<iterations>|argon2id:<iterations>:<MiB>:<parallelism>]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().cloned().unwrap_or_default();
    if command != "diag" && command != "prelogin" {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    let mut server = "us".to_owned();
    let mut email = None;
    let mut kdf = None;
    let mut it = args[1..].iter();
    while let Some(a) = it.next() {
        match (a.as_str(), it.next()) {
            ("--server", Some(v)) => server = v.clone(),
            ("--email", Some(v)) => email = Some(v.clone()),
            ("--kdf", Some(v)) => match v.parse::<lisette_core::Kdf>() {
                Ok(k) => kdf = Some(k),
                Err(e) => {
                    eprintln!("--kdf: {e}");
                    return ExitCode::from(2);
                }
            },
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let result = if command == "prelogin" {
        prelogin(&server, email)
    } else {
        run(&server, email, kdf)
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn endpoints(server: &str) -> Result<(Endpoints, &'static str), String> {
    Ok(match server {
        "us" | "bitwarden.com" => (Endpoints::bitwarden_us(), "bitwarden.com (US)"),
        "eu" | "bitwarden.eu" => (Endpoints::bitwarden_eu(), "bitwarden.eu (EU)"),
        url if url.starts_with("https://") => (Endpoints::self_hosted(url), "self-hosted"),
        _ => return Err("--server must be us, eu, or an https:// URL".into()),
    })
}

/// lisette's own directory: `~/Library/Application Support/lisette`.
fn app_dir() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    Ok(PathBuf::from(home).join("Library/Application Support/lisette"))
}

/// Saved KDF settings, one line per account: `<server> <email> <kdf>`.
/// Not secret: they only say how the key is derived.
fn kdf_file() -> Result<PathBuf, String> {
    Ok(app_dir()?.join("kdf"))
}

fn saved_kdf(server: &str, email: &str) -> Option<lisette_core::Kdf> {
    let email = lisette_core::kdf::normalize_email(email);
    let text = std::fs::read_to_string(kdf_file().ok()?).ok()?;
    text.lines().find_map(|l| {
        let mut f = l.split_whitespace();
        (f.next()? == server && f.next()? == email).then(|| f.next()?.parse().ok())?
    })
}

fn save_kdf(server: &str, email: &str, kdf: lisette_core::Kdf) -> Result<(), String> {
    let email = lisette_core::kdf::normalize_email(email);
    let path = kdf_file()?;
    let old = std::fs::read_to_string(&path).unwrap_or_default();
    let mut lines: Vec<String> = old
        .lines()
        .filter(|l| {
            let mut f = l.split_whitespace();
            !(f.next() == Some(server) && f.next() == Some(email.as_str()))
        })
        .map(str::to_owned)
        .collect();
    lines.push(format!("{server} {email} {kdf}"));
    std::fs::create_dir_all(app_dir()?).map_err(|e| e.to_string())?;
    std::fs::write(&path, lines.join("\n") + "\n")
        .map_err(|e| format!("writing {}: {e}", path.display()))
}

/// A stable identifier for this installation, so the server recognises the
/// device on the next run and does not ask for verification again. It is
/// random and not secret.
fn device_id() -> Result<String, String> {
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    let dir = PathBuf::from(home).join("Library/Application Support/lisette");
    let path = dir.join("device-id");
    if let Ok(id) = std::fs::read_to_string(&path) {
        let id = id.trim().to_owned();
        if id.len() == 36 {
            return Ok(id);
        }
    }
    let id = lisette_client::new_device_id();
    std::fs::create_dir_all(&dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    std::fs::write(&path, &id).map_err(|e| format!("writing {}: {e}", path.display()))?;
    Ok(id)
}

fn prompt_line(label: &str) -> Result<String, String> {
    eprint!("{label}");
    io::stderr().flush().ok();
    let mut s = String::new();
    io::stdin()
        .lock()
        .read_line(&mut s)
        .map_err(|e| e.to_string())?;
    Ok(s.trim().to_owned())
}

/// Prompts on the terminal (stderr), so stdout carries only the report.
struct Terminal;

impl Prompts for Terminal {
    fn choose_two_factor(
        &mut self,
        providers: &[TwoFactorProvider],
    ) -> Result<TwoFactorProvider, String> {
        for (i, p) in providers.iter().enumerate() {
            eprintln!("  {}) {}", i + 1, p.label());
        }
        let pick = prompt_line("Use which method? ")?;
        pick.parse::<usize>()
            .ok()
            .and_then(|i| providers.get(i.wrapping_sub(1)).copied())
            .ok_or_else(|| "no such choice".into())
    }

    fn code(&mut self, label: &str) -> Result<Zeroizing<String>, String> {
        prompt_line(label).map(Zeroizing::new)
    }

    fn note(&mut self, message: &str) {
        eprintln!("{message}");
    }
}

fn run(server: &str, email: Option<String>, kdf: Option<lisette_core::Kdf>) -> Result<(), String> {
    let (endpoints, server_label) = endpoints(server)?;
    let api = Api::new(endpoints, LISETTE_MACOS, device_id()?);
    let email = match email {
        Some(e) => e,
        None => prompt_line("Email: ")?,
    };
    let password =
        Zeroizing::new(rpassword::prompt_password("Master password: ").map_err(|e| e.to_string())?);
    warn_about_password(&password);

    // KDF settings: the option, then the ones saved after an earlier
    // login, then the server's prelogin.
    let saved = saved_kdf(server, &email);
    let (kdf, origin) = match (kdf, saved) {
        (Some(k), _) => (Some(k), "--kdf"),
        (None, Some(k)) => (Some(k), "saved"),
        (None, None) => (None, "prelogin"),
    };
    println!("server: {server_label}");
    match kdf {
        Some(k) => println!("KDF: {k} (from {origin})"),
        None => println!(
            "KDF: asking the server (prelogin); bitwarden.com may answer with decoy settings"
        ),
    }
    let result = session::diagnose(&api, &email, &password, kdf, &mut Terminal);
    drop(password);
    match result {
        Ok(d) => {
            print_diagnosis(&d);
            match (d.kdf_matches_login, d.login_kdf) {
                (Some(true), Some(k)) => match save_kdf(server, &email, k) {
                    Ok(()) => println!("KDF settings saved for next time"),
                    Err(e) => eprintln!("warning: could not save the KDF settings: {e}"),
                },
                (Some(false), Some(k)) => println!(
                    "warning: the login answer names different KDF settings ({k}); not saving them"
                ),
                _ => {}
            }
            Ok(())
        }
        Err(e) => {
            let (msg, d) = *e;
            print_diagnosis(&d);
            Err(msg)
        }
    }
}

fn format_name(f: AccountFormat) -> &'static str {
    match f {
        AccountFormat::V1 => "v1",
        AccountFormat::V2 => "v2 (not supported yet)",
    }
}

fn print_diagnosis(d: &Diagnosis) {
    let Some(path) = d.login_path else {
        return;
    };
    println!("login: ok ({path})");
    if let Some(f) = d.login_account_format {
        println!("account format (from login): {}", format_name(f));
    }
    if let Some(src) = d.wrapped_key_source {
        println!(
            "wrapped user key: type {} from {src}",
            d.wrapped_key_type.unwrap_or('?')
        );
    }
    println!("private key: type {}", d.private_key_type.unwrap_or('?'));
    match (d.kdf_matches_login, d.login_kdf) {
        (Some(true), _) => {
            println!("KDF check: the login answer names the same KDF settings and salt")
        }
        (Some(false), Some(k)) => {
            println!("KDF check: the login answer names DIFFERENT settings ({k}) or salt")
        }
        _ => println!("KDF check: the login answer names no KDF settings"),
    }
    let r = &d.report;
    if let Some(f) = r.account_format {
        println!("account format (from sync): {}", format_name(f));
    }
    let Some(k) = r.user_key_format else {
        return;
    };
    println!("user key: {k:?}");
    println!(
        "private key decrypted: {}",
        if r.private_key_ok { "yes" } else { "no" }
    );
    println!(
        "organizations: {} listed, {} keys unwrapped",
        r.orgs_total, r.orgs_unwrapped
    );
    let total: usize = r.items_by_type.values().sum();
    let by_type: Vec<String> = r
        .items_by_type
        .iter()
        .map(|(t, n)| format!("{t} {n}"))
        .collect();
    println!(
        "items: {total} ({}), {} in trash, {} with their own key",
        by_type.join(", "),
        r.items_deleted,
        r.items_with_item_key
    );
    println!("item names decrypted: {}/{total}", r.names_ok);
    for (reason, n) in &r.name_failures {
        println!("  failed: {n} x {reason}");
    }
    let types: Vec<String> = r
        .enc_string_types
        .iter()
        .map(|(t, n)| format!("type {t}: {n}"))
        .collect();
    println!("encrypted strings: {}", types.join(", "));
}

/// Warns, without showing the password, about characters that are almost
/// never meant: control characters (a paste can add terminal escape codes)
/// and spaces at either end.
fn warn_about_password(password: &str) {
    if password.chars().any(char::is_control) {
        eprintln!(
            "warning: the password contains control characters (a paste may have added escape codes); type it instead"
        );
    }
    if password.starts_with(char::is_whitespace) || password.ends_with(char::is_whitespace) {
        eprintln!("warning: the password starts or ends with a space");
    }
    if !password.is_ascii() {
        eprintln!(
            "note: the password has non-ASCII characters; they are sent as typed (UTF-8, not normalized)"
        );
    }
}

/// `lisette prelogin`: asks both prelogin endpoints how the master key is
/// derived. Makes no login attempt, so it cannot lock the account.
fn prelogin(server: &str, email: Option<String>) -> Result<(), String> {
    let (endpoints, server_label) = endpoints(server)?;
    let api = Api::new(endpoints, LISETTE_MACOS, device_id()?);
    let email = match email {
        Some(e) => e,
        None => prompt_line("Email: ")?,
    };
    println!("server: {server_label}");
    let normalized = lisette_core::kdf::normalize_email(&email);
    for (path, answer) in api.prelogin_probe(&email) {
        match answer {
            Ok((p, shape)) => {
                let kdf = match p.kdf {
                    lisette_core::Kdf::Pbkdf2 { iterations } => {
                        format!("PBKDF2-SHA256, {iterations} iterations")
                    }
                    lisette_core::Kdf::Argon2id {
                        iterations,
                        memory_mib,
                        parallelism,
                    } => {
                        format!(
                            "Argon2id, {iterations} iterations, {memory_mib} MiB, parallelism {parallelism}"
                        )
                    }
                };
                let salt = if p.salt == normalized {
                    "the normalized email"
                } else {
                    "NOT the normalized email"
                };
                println!("{path}: ok ({shape}); {kdf}; salt is {salt}");
            }
            Err(e) => println!("{path}: {e}"),
        }
    }
    Ok(())
}
