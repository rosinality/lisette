//! lisette's small settings files, in one directory
//! (`~/Library/Application Support/lisette` for the app and CLI). None of
//! them is secret:
//!
//! - `device-id`: a random id, so the server recognises this installation
//!   and does not ask to verify it again.
//! - `kdf`: confirmed KDF settings per account, one line
//!   `<server> <email> <kdf>`, because bitwarden.com's prelogin answers
//!   non-web clients with decoy settings.
//! - `email`: the last account signed in with, to fill the sign-in form.
//! - `vault.json`: the synced vault sealed with the user key
//!   ([`crate::session::Offline`]); created with mode 0600.
//! - `auto-lock`: minutes of idle time before the vault locks, or `never`.

use std::path::{Path, PathBuf};

use lisette_core::{Kdf, kdf::normalize_email};

/// When the vault locks by itself (it always locks when the Mac sleeps).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoLock {
    /// After this many minutes without keyboard or mouse use.
    Minutes(u32),
    /// Only when the Mac sleeps, on Lock, or on quit.
    Never,
}

impl AutoLock {
    /// The choices offered.
    pub const CHOICES: [AutoLock; 6] = [
        AutoLock::Minutes(5),
        AutoLock::Minutes(15),
        AutoLock::Minutes(30),
        AutoLock::Minutes(60),
        AutoLock::Minutes(240),
        AutoLock::Never,
    ];

    /// A short label: "15 minutes", "1 hour", "Never".
    pub fn label(self) -> String {
        match self {
            AutoLock::Never => "Never".into(),
            AutoLock::Minutes(m) if m % 60 == 0 && m >= 60 => {
                let h = m / 60;
                format!("{h} hour{}", if h == 1 { "" } else { "s" })
            }
            AutoLock::Minutes(m) => format!("{m} minute{}", if m == 1 { "" } else { "s" }),
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text.trim() {
            "never" => Some(AutoLock::Never),
            t => t
                .parse::<u32>()
                .ok()
                .filter(|m| (1..=24 * 60).contains(m))
                .map(AutoLock::Minutes),
        }
    }
}

/// The settings directory.
#[derive(Debug, Clone)]
pub struct Config {
    dir: PathBuf,
}

impl Config {
    /// Settings in `dir`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// `~/Library/Application Support/lisette`.
    pub fn default_dir() -> Result<Self, String> {
        let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
        Ok(Self::new(
            PathBuf::from(home).join("Library/Application Support/lisette"),
        ))
    }

    /// The directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn write(&self, name: &str, text: &str) -> Result<(), String> {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        std::fs::create_dir_all(&self.dir)
            .map_err(|e| format!("creating {}: {e}", self.dir.display()))?;
        let path = self.dir.join(name);
        // Write to a temporary file first so a crash never leaves half a file.
        // Created readable by this user only (0600), not chmod-ed afterwards.
        let tmp = self.dir.join(format!(".{name}.tmp"));
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("writing {}: {e}", tmp.display()))?;
        f.write_all(text.as_bytes())
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("writing {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &path).map_err(|e| format!("writing {}: {e}", path.display()))
    }

    /// The sealed vault cache, if there is one.
    pub fn cache(&self) -> Option<String> {
        std::fs::read_to_string(self.dir.join("vault.json")).ok()
    }

    /// Saves the sealed vault cache.
    pub fn save_cache(&self, text: &str) -> Result<(), String> {
        self.write("vault.json", text)
    }

    /// Deletes the sealed vault cache.
    pub fn remove_cache(&self) -> Result<(), String> {
        match std::fs::remove_file(self.dir.join("vault.json")) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    /// The sealed website icon cache, if there is one.
    pub fn icon_cache(&self) -> Option<String> {
        std::fs::read_to_string(self.dir.join("icons.json")).ok()
    }

    /// Saves the sealed website icon cache.
    pub fn save_icon_cache(&self, text: &str) -> Result<(), String> {
        self.write("icons.json", text)
    }

    /// Deletes the website icon cache.
    pub fn remove_icon_cache(&self) -> Result<(), String> {
        match std::fs::remove_file(self.dir.join("icons.json")) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    /// The order the folders are shown in, by id (lisette's own: Bitwarden
    /// keeps none, its apps sort folders by name). Empty: by name.
    pub fn folder_order(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("folder-order"))
            .map(|t| {
                t.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Saves the order the folders are shown in.
    pub fn save_folder_order(&self, ids: &[String]) -> Result<(), String> {
        let mut text = ids.join("\n");
        text.push('\n');
        self.write("folder-order", &text)
    }

    /// Forgets the folders' order (sign-out).
    pub fn remove_folder_order(&self) -> Result<(), String> {
        match std::fs::remove_file(self.dir.join("folder-order")) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Whether website icons show (on unless turned off).
    pub fn website_icons(&self) -> bool {
        std::fs::read_to_string(self.dir.join("website-icons")).map_or(true, |t| t.trim() != "off")
    }

    /// Turns website icons on or off.
    pub fn save_website_icons(&self, on: bool) -> Result<(), String> {
        if !on {
            return self.write("website-icons", "off\n");
        }
        match std::fs::remove_file(self.dir.join("website-icons")) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        }
    }

    /// This installation's device id, created on first use.
    pub fn device_id(&self) -> Result<String, String> {
        if let Ok(id) = std::fs::read_to_string(self.dir.join("device-id")) {
            let id = id.trim();
            if id.len() == 36 {
                return Ok(id.to_owned());
            }
        }
        let id = crate::new_device_id();
        self.write("device-id", &id)?;
        Ok(id)
    }

    /// Saved KDF settings for an account on a server.
    pub fn kdf(&self, server: &str, email: &str) -> Option<Kdf> {
        let email = normalize_email(email);
        let text = std::fs::read_to_string(self.dir.join("kdf")).ok()?;
        text.lines().find_map(|l| {
            let mut f = l.split_whitespace();
            if f.next()? == server && f.next()? == email {
                f.next()?.parse().ok()
            } else {
                None
            }
        })
    }

    /// Saves confirmed KDF settings, replacing earlier ones for the account.
    pub fn save_kdf(&self, server: &str, email: &str, kdf: Kdf) -> Result<(), String> {
        let email = normalize_email(email);
        let old = std::fs::read_to_string(self.dir.join("kdf")).unwrap_or_default();
        let mut lines: Vec<String> = old
            .lines()
            .filter(|l| {
                let mut f = l.split_whitespace();
                !(f.next() == Some(server) && f.next() == Some(email.as_str()))
            })
            .map(str::to_owned)
            .collect();
        lines.push(format!("{server} {email} {kdf}"));
        self.write("kdf", &(lines.join("\n") + "\n"))
    }

    /// The last email signed in with.
    pub fn email(&self) -> Option<String> {
        let e = std::fs::read_to_string(self.dir.join("email")).ok()?;
        let e = e.trim();
        (!e.is_empty()).then(|| e.to_owned())
    }

    /// Remembers the email signed in with.
    pub fn save_email(&self, email: &str) -> Result<(), String> {
        self.write("email", &normalize_email(email))
    }

    /// The quick-access shortcut, as a keystroke (`"alt+shift+space"`), if
    /// one is set. None by default.
    pub fn shortcut(&self) -> Option<String> {
        std::fs::read_to_string(self.dir.join("shortcut"))
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }

    /// Sets or clears the quick-access shortcut.
    pub fn save_shortcut(&self, keystroke: Option<&str>) -> Result<(), String> {
        match keystroke {
            Some(k) => self.write("shortcut", k),
            None => match std::fs::remove_file(self.dir.join("shortcut")) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
                _ => Ok(()),
            },
        }
    }

    /// The chosen auto-lock, if one was chosen and the file reads as one
    /// (anything else means the default, never "never").
    pub fn auto_lock(&self) -> Option<AutoLock> {
        std::fs::read_to_string(self.dir.join("auto-lock"))
            .ok()
            .and_then(|t| AutoLock::parse(&t))
    }

    /// Saves the auto-lock choice.
    pub fn save_auto_lock(&self, choice: AutoLock) -> Result<(), String> {
        match choice {
            AutoLock::Never => self.write("auto-lock", "never\n"),
            AutoLock::Minutes(m) => self.write("auto-lock", &format!("{m}\n")),
        }
    }

    /// Whether Touch ID unlock is on for the account. Only a marker: the key
    /// itself is in the Keychain, read only after Touch ID.
    pub fn touch_id(&self, server: &str, email: &str) -> bool {
        let want = format!("{server} {}", normalize_email(email));
        std::fs::read_to_string(self.dir.join("touch-id"))
            .is_ok_and(|t| t.lines().any(|l| l.trim() == want))
    }

    /// Turns the Touch ID marker on or off for the account.
    pub fn set_touch_id(&self, server: &str, email: &str, on: bool) -> Result<(), String> {
        let want = format!("{server} {}", normalize_email(email));
        let old = std::fs::read_to_string(self.dir.join("touch-id")).unwrap_or_default();
        let mut lines: Vec<&str> = old.lines().filter(|l| l.trim() != want).collect();
        if on {
            lines.push(&want);
        }
        let mut text = lines.join("\n");
        if !text.is_empty() {
            text.push('\n');
        }
        self.write("touch-id", &text)
    }

    /// Whether lisette's SSH agent listens (off unless turned on).
    pub fn ssh_agent(&self) -> bool {
        std::fs::read_to_string(self.dir.join("ssh-agent")).is_ok_and(|t| t.trim() == "on")
    }

    /// Turns the SSH agent on or off.
    pub fn save_ssh_agent(&self, on: bool) -> Result<(), String> {
        self.flag("ssh-agent", on)
    }

    /// Whether an SSH key's use, once allowed for an app, is not asked
    /// again until lisette locks (off: asked every time).
    pub fn ssh_agent_remember(&self) -> bool {
        std::fs::read_to_string(self.dir.join("ssh-agent-remember")).is_ok_and(|t| t.trim() == "on")
    }

    /// Chooses whether an allowed use is remembered until lisette locks.
    pub fn save_ssh_agent_remember(&self, on: bool) -> Result<(), String> {
        self.flag("ssh-agent-remember", on)
    }

    /// Writes "on" to `name`, or removes it.
    fn flag(&self, name: &str, on: bool) -> Result<(), String> {
        if on {
            return self.write(name, "on\n");
        }
        match std::fs::remove_file(self.dir.join(name)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        }
    }

    /// Whether lisette's rows are offered to Charlotte (off unless turned on).
    pub fn charlotte(&self) -> bool {
        std::fs::read_to_string(self.dir.join("charlotte")).is_ok_and(|t| t.trim() == "on")
    }

    /// Turns the Charlotte integration on or off.
    pub fn save_charlotte(&self, on: bool) -> Result<(), String> {
        if on {
            return self.write("charlotte", "on\n");
        }
        match std::fs::remove_file(self.dir.join("charlotte")) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> Config {
        let dir =
            std::env::temp_dir().join(format!("lisette-config-test-{}", crate::new_device_id()));
        Config::new(dir)
    }

    #[test]
    fn device_id_is_stable() {
        let c = temp();
        let a = c.device_id().unwrap();
        assert_eq!(a.len(), 36);
        assert_eq!(c.device_id().unwrap(), a);
        std::fs::remove_dir_all(c.dir()).unwrap();
    }

    #[test]
    fn kdf_per_account_and_server() {
        let c = temp();
        assert_eq!(c.kdf("us", "a@example.com"), None);
        let argon = Kdf::Argon2id {
            iterations: 3,
            memory_mib: 64,
            parallelism: 4,
        };
        c.save_kdf("us", "A@Example.com", argon).unwrap();
        c.save_kdf(
            "eu",
            "a@example.com",
            Kdf::Pbkdf2 {
                iterations: 600_000,
            },
        )
        .unwrap();
        assert_eq!(c.kdf("us", " a@example.com"), Some(argon));
        assert_eq!(
            c.kdf("eu", "a@example.com"),
            Some(Kdf::Pbkdf2 {
                iterations: 600_000
            })
        );
        // Saving again replaces, not duplicates.
        c.save_kdf(
            "us",
            "a@example.com",
            Kdf::Pbkdf2 {
                iterations: 700_000,
            },
        )
        .unwrap();
        assert_eq!(
            c.kdf("us", "a@example.com"),
            Some(Kdf::Pbkdf2 {
                iterations: 700_000
            })
        );
        assert_eq!(
            std::fs::read_to_string(c.dir().join("kdf"))
                .unwrap()
                .lines()
                .count(),
            2
        );
        std::fs::remove_dir_all(c.dir()).unwrap();
    }

    #[test]
    fn charlotte_is_off_unless_turned_on() {
        let c = temp();
        assert!(!c.charlotte());
        c.save_charlotte(true).unwrap();
        assert!(c.charlotte());
        c.save_charlotte(false).unwrap();
        assert!(!c.charlotte());
        c.save_charlotte(false).unwrap();
        std::fs::write(c.dir().join("charlotte"), "yes").unwrap();
        assert!(!c.charlotte());
    }

    #[test]
    fn auto_lock_round_trip_and_bad_files() {
        let c = temp();
        assert_eq!(c.auto_lock(), None);
        for choice in AutoLock::CHOICES {
            c.save_auto_lock(choice).unwrap();
            assert_eq!(c.auto_lock(), Some(choice));
        }
        // Anything unreadable falls back to the default, never to "never".
        for bad in ["", "0", "abc", "nevermore", "-5", "100000"] {
            std::fs::write(c.dir().join("auto-lock"), bad).unwrap();
            assert_eq!(c.auto_lock(), None, "{bad:?}");
        }
        assert_eq!(AutoLock::Minutes(60).label(), "1 hour");
        assert_eq!(AutoLock::Minutes(240).label(), "4 hours");
        assert_eq!(AutoLock::Minutes(15).label(), "15 minutes");
        std::fs::remove_dir_all(c.dir()).unwrap();
    }

    #[test]
    fn shortcut_round_trip() {
        let c = temp();
        assert_eq!(c.shortcut(), None);
        c.save_shortcut(Some("alt+shift+space")).unwrap();
        assert_eq!(c.shortcut().as_deref(), Some("alt+shift+space"));
        c.save_shortcut(None).unwrap();
        c.save_shortcut(None).unwrap();
        assert_eq!(c.shortcut(), None);
        std::fs::remove_dir_all(c.dir()).unwrap();
    }

    #[test]
    fn touch_id_marker_per_account() {
        let c = temp();
        assert!(!c.touch_id("us", "a@b.c"));
        c.set_touch_id("us", "A@b.c ", true).unwrap();
        c.set_touch_id("eu", "x@y.z", true).unwrap();
        assert!(c.touch_id("us", "a@b.c") && c.touch_id("eu", "x@y.z"));
        assert!(!c.touch_id("eu", "a@b.c"));
        c.set_touch_id("us", "a@b.c", false).unwrap();
        assert!(!c.touch_id("us", "a@b.c") && c.touch_id("eu", "x@y.z"));
        std::fs::remove_dir_all(c.dir()).unwrap();
    }

    #[test]
    fn cache_is_private_and_removable() {
        use std::os::unix::fs::PermissionsExt;
        let c = temp();
        assert_eq!(c.cache(), None);
        c.save_cache("{}").unwrap();
        assert_eq!(c.cache().as_deref(), Some("{}"));
        let mode = std::fs::metadata(c.dir().join("vault.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        c.remove_cache().unwrap();
        c.remove_cache().unwrap();
        assert_eq!(c.cache(), None);
        std::fs::remove_dir_all(c.dir()).unwrap();
    }

    #[test]
    fn email_round_trip() {
        let c = temp();
        assert_eq!(c.email(), None);
        c.save_email(" Ada@Example.com ").unwrap();
        assert_eq!(c.email().as_deref(), Some("ada@example.com"));
        std::fs::remove_dir_all(c.dir()).unwrap();
    }
}
