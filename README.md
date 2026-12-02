<p align="center">
  <img src="docs/images/icon.png" width="128" height="128" alt="Lisette's icon: a key whose bow is a plum blossom, in ink">
</p>

<h1 align="center">Lisette</h1>

<p align="center">A native macOS client for <a href="https://bitwarden.com">Bitwarden</a>, written in Rust.</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/main-dark.png">
    <img src="docs/images/main-light.png" width="800" alt="Lisette's main window: the sidebar of kinds and folders, the item list, and a login's details with its username, hidden password and verification code">
  </picture>
</p>

Lisette signs in to bitwarden.com (the US cloud for now), keeps
an encrypted copy of your vault for offline use, and gives you a fast,
keyboard-friendly window, a quick-access popup and an SSH agent. Its
cryptography is its own: a small core (`crates/core`) checked against the
test vectors of Bitwarden's SDK, with no Bitwarden code in it.

> **Unofficial.** Lisette is a personal project, not made or endorsed by
> Bitwarden, Inc., and it has not been audited. "Bitwarden" is a trademark
> of Bitwarden, Inc. Keep the official apps at hand, and make your first
> edits on throwaway items.

## What it does

- **Vault**
  - Sign in with your master password. Two-step login works with an
    authenticator app, email codes or a YubiKey (OTP), and so does
    new-device verification.
  - Open the encrypted copy offline. Unlock with Touch ID once the master
    password has been used since launch.
  - Lock automatically after the Mac is idle, when it sleeps, and on ⌘L.
  - Sync in the background. Changes made elsewhere are picked up every 15
    minutes, or now with ⌘R.
- **Items**
  - Shows and edits logins, secure notes, cards and identities, and their
    custom fields. Shows and edits SSH keys too.
  - Shows passwords, codes, numbers and keys only when you ask. Copies them
    to the clipboard and clears it after 30 s.
  - Shows verification codes (TOTP) and the password history.
  - Supports Bitwarden's master password re-prompt.
- **Organising**
  - Search across names, usernames, websites and the other fields that are
    not secret.
  - Favorites and folders. Folders can be added, renamed and deleted from
    the sidebar, and put in your own order.
  - Drag items into folders, or select several to move or delete together.
  - Deleted items go to the Trash.
- **SSH keys**
  - Make Ed25519 or RSA keys, or import OpenSSH, PKCS#8 and PKCS#1 keys.
  - An SSH agent, off by default, for `ssh` and `git`. The private keys are
    never written to disk, and every signature is approved with Touch ID
    or in the window.
- **Elsewhere on the Mac**
  - Quick access from the menu bar or a global shortcut.
  - Website icons from Bitwarden's icon service, cached encrypted. They can
    be turned off.

<p align="center">
  <img src="docs/images/quick-access.png" width="420" alt="Quick access: a search field over the best-matching items, with Return to copy the password">
  <br>
  <em>Quick access, from the menu bar or a shortcut of your own</em>
</p>

## Building

Lisette targets macOS 11 and later. The Rust toolchain is pinned in
`rust-toolchain.toml`, and rustup installs it on first use.

```sh
cargo build --release -p lisette-app
cargo test --workspace
```

To make an app bundle:

```sh
scripts/make-bundle.sh            # target/Lisette.app
scripts/make-bundle.sh --install  # /Applications/Lisette.app
```

The bundle is signed with the first "Apple Development" identity in your
keychain. Set `LISETTE_SIGN_IDENTITY` to choose another one, or
`LISETTE_SIGN_IDENTITY=-` to sign ad hoc.

## The SSH agent

Turn it on in Settings. Then point OpenSSH at it, either in
`~/.ssh/config`:

```
Host *
  IdentityAgent "~/Library/Application Support/lisette/ssh-agent.sock"
```

or with `export SSH_AUTH_SOCK="$HOME/Library/Application Support/lisette/ssh-agent.sock"`.
Settings shows both lines, ready to copy.

<p align="center">
  <img src="docs/images/ssh-agent.png" width="700" alt="The SSH agent asking whether git may use the SSH key Deploy key, with Deny and Allow">
</p>

How it behaves:

- **Who may connect:** only processes of your own user.
- **Listing keys** never asks you anything.
- **Each signature asks first:** with Touch ID, or in Lisette's window
  without it.
- **Optional:** an approval can be remembered per key and app until Lisette
  locks.
- **Locked:** nothing is listed and nothing is signed.
- **Left out:** items that ask for the master password are not offered.
- **Refused:** RSA signatures with SHA-1.

## Where things are kept

- **Vault copy:** `~/Library/Application Support/lisette/vault.json`, sealed
  with your user key. Website icons are cached beside it, sealed the same
  way.
- **Keychain:** the refresh token. With Touch ID unlock on, the user key too,
  read only after Touch ID. This is Lisette's own check, not a hardware
  binding, and it turns itself off when the enrolled fingerprints change.
- **Signing out** deletes the vault copy, the icon cache and the session.

## Layout

| Crate | What it is |
| --- | --- |
| `crates/core` | Crypto and formats: KDFs, encrypted strings, keys, TOTP, the password generator, SSH keys and the agent protocol. No network, files or UI. |
| `crates/client` | The Bitwarden API, sync, the vault model, editing, settings files. |
| `crates/app` | The macOS app, on [nsh](https://github.com/longbridge/nsh). |
| `crates/cli` | `lisette diag`: a sign-in and sync diagnostic (US, EU or self-hosted). |
| `crates/spike-nsh` | The first nsh experiment, kept as a small example. |

Lisette can also list its items in Charlotte's launcher panel (off unless
turned on in Settings), through
[charlotte-provider](https://github.com/rosinality/charlotte-provider).

## Credits

- Test vectors in `crates/core/tests/fixtures/sdk_accounts.txt` and
  `crates/client/tests/fixtures/sdk_items.txt` are encrypted test values
  from [bitwarden/sdk-internal](https://github.com/bitwarden/sdk-internal).
- The passphrase word list is the
  [EFF Large Wordlist](https://www.eff.org/dice) (CC BY 3.0 US).
- SSH key formats and the agent's signatures use the RustCrypto crates
  `ssh-key`, `rsa` and `ed25519-dalek`.
- The test SSH keys under `crates/core/tests/fixtures/ssh` were made for the
  tests with `ssh-keygen`. They protect nothing.
- The screenshots show a made-up demo vault (`crates/app/examples/shots.rs`).

## License

Lisette is licensed under either of the
[Apache License, Version 2.0](LICENSE-APACHE) or the [MIT license](LICENSE-MIT),
at your option.
