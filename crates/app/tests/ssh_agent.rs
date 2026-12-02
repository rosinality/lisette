//! lisette's SSH agent over its real socket, approved in the window (no
//! Touch ID here): off, nothing listens; on, the socket is 0600 and lists
//! the SSH key items except one behind the master password re-prompt,
//! asking nothing; a signature is asked first, and denied, timed out,
//! cancelled by a lock or allowed (and then verifies); another client is
//! answered while a question is open; an unknown key fails without asking;
//! "until lock" remembers an allowed key for the app until lisette locks;
//! OpenSSH's own `ssh-add -L` and `ssh-keygen -Y sign` work through it.
//! (Its own test binary: the app's configuration is process-wide.)

mod routed;

use std::{
    io::Write,
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use lisette_app::{
    App, AppConfig, biometrics::Biometrics, clipboard::Clipboard, configure, tokens::TokenStore,
};
use lisette_client::config::Config;
use lisette_core::{
    EncString,
    ssh_agent::{self as protocol, IDENTITIES_ANSWER, SIGN_RESPONSE},
};
use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;
use routed::{Server, desktop, fixtures, routed_server, sign_in, user_key, wait};
use serde_json::json;
use signature::Verifier;
use ssh_encoding::Decode;

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/../core/tests/fixtures/ssh/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn request(sock: &Path, body: &[u8]) -> Vec<u8> {
    let mut c = UnixStream::connect(sock).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(body);
    c.write_all(&frame).unwrap();
    protocol::read_frame(&mut c).unwrap().unwrap()
}

/// The comments of the keys the agent lists.
fn list(sock: &Path) -> Vec<String> {
    let r = request(sock, &[protocol::REQUEST_IDENTITIES]);
    assert_eq!(r[0], IDENTITIES_ANSWER);
    let mut b = &r[1..];
    let n = u32::from_be_bytes(b[..4].try_into().unwrap());
    b = &b[4..];
    let mut out = Vec::new();
    let string = |b: &mut &[u8]| {
        let len = u32::from_be_bytes(b[..4].try_into().unwrap()) as usize;
        let s = b[4..4 + len].to_vec();
        *b = &b[4 + len..];
        s
    };
    for _ in 0..n {
        let _blob = string(&mut b);
        out.push(String::from_utf8(string(&mut b)).unwrap());
    }
    out
}

fn sign_body(blob: &[u8], data: &[u8]) -> Vec<u8> {
    sign_flags(blob, data, 0)
}

fn sign_flags(blob: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
    let mut body = vec![protocol::SIGN_REQUEST];
    for s in [blob, data] {
        body.extend_from_slice(&(s.len() as u32).to_be_bytes());
        body.extend_from_slice(s);
    }
    body.extend_from_slice(&flags.to_be_bytes());
    body
}

/// A signature asked for on its own thread (the test drives the app).
fn sign_later(sock: &Path, blob: &[u8], data: &[u8]) -> thread::JoinHandle<Vec<u8>> {
    let (sock, body) = (sock.to_owned(), sign_body(blob, data));
    thread::spawn(move || request(&sock, &body))
}

fn pump(app: &mut Headless, what: &str, ok: impl Fn(&mut Headless) -> bool) {
    let until = Instant::now() + Duration::from_secs(15);
    while !ok(app) {
        assert!(Instant::now() < until, "{what}");
        app.first_render().unwrap();
        thread::sleep(Duration::from_millis(10));
    }
}

/// An answer right after a question shows is not taken (a double click
/// meant for the one before): wait that long first.
fn settle(app: &mut Headless) {
    routed::idle(app, Duration::from_millis(450));
}

fn finished(app: &mut Headless, h: thread::JoinHandle<Vec<u8>>) -> Vec<u8> {
    pump(app, "the client's answer", |_| h.is_finished());
    h.join().unwrap()
}

#[test]
fn the_agent_lists_asks_signs_and_forgets() {
    let f = fixtures();
    let key = user_key(&f);
    let enc = |s: &str| EncString::encrypt(s.as_bytes(), &key).unwrap().to_string();
    let profile = json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });
    let at = "2026-11-30T10:00:00.000Z";
    let ssh = |id: &str, name: &str, k: &str, reprompt: u64| {
        json!({ "id": id, "type": 5, "name": enc(name), "revisionDate": at, "reprompt": reprompt,
                "sshKey": { "privateKey": enc(&fixture(k)), "publicKey": enc(fixture(&format!("{k}.pub")).trim()),
                            "keyFingerprint": enc(fixture(&format!("{k}.fp")).trim()) } })
    };
    let ciphers = json!([
        ssh("deploy", "Deploy key", "ed25519", 0),
        ssh("rsa", "Old server", "rsa_openssh", 0),
        ssh("guarded", "Guarded key", "rsa_pkcs8", 1),
    ]);
    let sync = json!({ "profile": profile, "ciphers": ciphers }).to_string();
    let server = Arc::new(Mutex::new(Server::new(&f, sync)));
    let endpoints = routed_server(server);
    let dir = std::env::temp_dir().join(format!(
        "lisette-app-test-{}",
        lisette_client::new_device_id()
    ));
    // A short path of its own (socket paths hold about 104 bytes).
    let sock_dir = PathBuf::from(format!("/tmp/lz-agent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sock_dir);
    let sock = sock_dir.join("agent.sock");
    let mut cfg = AppConfig::new(endpoints, "test", Config::new(&dir));
    cfg.clipboard = Clipboard::memory();
    cfg.tokens = TokenStore::memory();
    cfg.biometrics = Biometrics::none();
    cfg.ssh_agent = true;
    cfg.ssh_agent_socket = sock.clone();
    cfg.agent_ask_timeout = Duration::from_secs(2);
    let config = cfg.config.clone();
    configure(cfg);
    let mut engine = EngineConfig::new(Root::of::<App>());
    desktop(&mut engine);
    engine.environment.os = nsh_core::platform::Os::MacOs;
    let mut app = Headless::start(engine).unwrap();
    let blob = |k: &str| protocol::public_blob(&fixture(&format!("{k}.pub"))).unwrap();
    let asked = |app: &mut Headless| app.screen().count("id:agent-ask") == Ok(1);

    // Off: nothing listens.
    sign_in(&mut app);
    wait(&mut app, "text:3 of 3 items · synced just now");
    assert!(!sock.exists());

    // On, from Settings: the socket, 0600.
    app.press_key("mod+,").unwrap();
    wait(&mut app, "id:agent-toggle");
    app.press("id:agent-toggle").unwrap();
    wait(&mut app, "id:agent-config-line");
    assert!(config.ssh_agent());
    let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // Listing asks nothing; the key behind the re-prompt is left out.
    assert_eq!(list(&sock), ["Deploy key", "Old server"]);
    assert!(!asked(&mut app));

    // OpenSSH's ssh-add sees the same keys.
    if let Ok(out) = Command::new("ssh-add")
        .arg("-L")
        .env("SSH_AUTH_SOCK", &sock)
        .output()
    {
        let out = String::from_utf8(out.stdout).unwrap();
        assert_eq!(out.lines().count(), 2, "{out}");
        assert!(out.contains(fixture("ed25519.pub").split_whitespace().nth(1).unwrap()));
    }

    // An unknown key (the guarded one, not offered) fails, asking nothing.
    let r = finished(&mut app, sign_later(&sock, &blob("rsa_pkcs8"), b"x"));
    assert_eq!(r, [protocol::FAILURE]);
    assert!(!asked(&mut app));

    // Asked, and denied. Another client is answered meanwhile.
    let h = sign_later(&sock, &blob("ed25519"), b"data");
    pump(&mut app, "asked", asked);
    wait(&mut app, "text:Deploy key");
    let s2 = sock.clone();
    let other = thread::spawn(move || list(&s2));
    pump(&mut app, "listed meanwhile", |_| other.is_finished());
    assert_eq!(other.join().unwrap().len(), 2);
    settle(&mut app);
    app.press("id:agent-deny").unwrap();
    assert_eq!(finished(&mut app, h), [protocol::FAILURE]);
    assert!(!asked(&mut app));

    // Two at once: one question at a time. A second click right after
    // the first Allow is not taken for the next question; Escape denies
    // it, and Return copies nothing meanwhile.
    let first = sign_later(&sock, &blob("ed25519"), b"one");
    pump(&mut app, "asked", asked);
    let second = sign_later(&sock, &blob("ed25519"), b"two");
    assert_eq!(app.screen().count("id:agent-ask-path"), Ok(1));
    settle(&mut app);
    app.press("id:agent-allow").unwrap();
    assert_eq!(finished(&mut app, first)[0], SIGN_RESPONSE);
    pump(&mut app, "asked again", asked);
    app.press("id:agent-allow").unwrap();
    routed::idle(&mut app, Duration::from_millis(100));
    assert!(asked(&mut app), "a double click allowed the next request");
    app.press_key("enter").unwrap();
    routed::idle(&mut app, Duration::from_millis(100));
    assert!(!app.screen().shows("Password is empty."));
    settle(&mut app);
    app.press_key("escape").unwrap();
    assert_eq!(finished(&mut app, second), [protocol::FAILURE]);
    assert!(!asked(&mut app));

    // Allowed: the signature verifies with the public key.
    let h = sign_later(&sock, &blob("ed25519"), b"data");
    pump(&mut app, "asked", asked);
    settle(&mut app);
    app.press("id:agent-allow").unwrap();
    let r = finished(&mut app, h);
    assert_eq!(r[0], SIGN_RESPONSE);
    let sig_blob = &r[5..];
    let sig = ssh_key::Signature::decode(&mut &sig_blob[..]).unwrap();
    let public = ssh_key::PublicKey::from_openssh(fixture("ed25519.pub").trim()).unwrap();
    public.key_data().verify(b"data", &sig).unwrap();

    // Not answered: it times out (2 s here), and the question goes.
    let h = sign_later(&sock, &blob("ed25519"), b"data");
    pump(&mut app, "asked", asked);
    assert_eq!(finished(&mut app, h), [protocol::FAILURE]);
    pump(&mut app, "question gone", |a| !asked(a));

    // Locked while asked: refused, the question goes; locked, nothing is
    // listed.
    let h = sign_later(&sock, &blob("ed25519"), b"data");
    pump(&mut app, "asked", asked);
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:Lisette is locked");
    assert_eq!(finished(&mut app, h), [protocol::FAILURE]);
    assert!(!asked(&mut app));
    assert!(list(&sock).is_empty());
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    wait(&mut app, "text:3 of 3 items · synced just now");

    // "Until lock": allowed once, then not asked for that app again.
    app.press_key("mod+,").unwrap();
    wait(&mut app, "id:agent-remember");
    app.press("id:agent-remember").unwrap();
    assert!(config.ssh_agent_remember());
    let rsa_sign = |sock: &Path, data: &'static [u8], flags: u32| {
        let (sock, body) = (
            sock.to_owned(),
            sign_flags(&blob("rsa_openssh"), data, flags),
        );
        thread::spawn(move || request(&sock, &body))
    };
    let h = rsa_sign(&sock, b"data", protocol::RSA_SHA2_512);
    pump(&mut app, "asked", asked);
    settle(&mut app);
    app.press("id:agent-allow").unwrap();
    assert_eq!(finished(&mut app, h)[0], SIGN_RESPONSE);
    // Again: not asked (remembered). RSA asked with no SHA-2 flag (SHA-1)
    // is refused; SHA-256 signs.
    assert_eq!(
        finished(&mut app, rsa_sign(&sock, b"again", 0)),
        [protocol::FAILURE]
    );
    assert_eq!(
        finished(&mut app, rsa_sign(&sock, b"again", protocol::RSA_SHA2_256))[0],
        SIGN_RESPONSE
    );
    assert!(!asked(&mut app), "remembered");
    // Forgotten at the lock.
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:Lisette is locked");
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    wait(&mut app, "text:3 of 3 items · synced just now");
    let h = rsa_sign(&sock, b"third", protocol::RSA_SHA2_256);
    pump(&mut app, "asked again after the lock", asked);
    settle(&mut app);
    app.press("id:agent-deny").unwrap();
    assert_eq!(finished(&mut app, h), [protocol::FAILURE]);

    // OpenSSH's ssh-keygen signs through it, once allowed.
    let work = sock_dir.join("work");
    std::fs::create_dir_all(&work).unwrap();
    let public = work.join("ed25519.pub");
    std::fs::write(&public, fixture("ed25519.pub")).unwrap();
    let message = work.join("message");
    std::fs::write(&message, b"a commit\n").unwrap();
    if Command::new("ssh-keygen").arg("-?").output().is_ok() {
        let (s2, p2, m2) = (sock.clone(), public.clone(), message.clone());
        let h = thread::spawn(move || {
            Command::new("ssh-keygen")
                .args(["-Y", "sign", "-n", "git", "-f"])
                .arg(&p2)
                .arg(&m2)
                .env("SSH_AUTH_SOCK", &s2)
                .output()
                .unwrap()
        });
        pump(&mut app, "ssh-keygen asked", asked);
        wait(
            &mut app,
            "text:\u{201c}ssh-keygen\u{201d} wants to use the SSH key \u{201c}Deploy key\u{201d}.",
        );
        settle(&mut app);
        app.press("id:agent-allow").unwrap();
        pump(&mut app, "ssh-keygen done", |_| h.is_finished());
        let out = h.join().unwrap();
        assert!(out.status.success(), "{out:?}");
        let allowed = work.join("allowed");
        std::fs::write(&allowed, format!("ada {}", fixture("ed25519.pub"))).unwrap();
        let verified = Command::new("ssh-keygen")
            .args(["-Y", "verify", "-n", "git", "-I", "ada", "-f"])
            .arg(&allowed)
            .arg("-s")
            .arg(work.join("message.sig"))
            .stdin(std::fs::File::open(&message).unwrap())
            .output()
            .unwrap();
        assert!(verified.status.success(), "{verified:?}");
    }

    // Off: the socket goes.
    app.press_key("mod+,").unwrap();
    wait(&mut app, "id:agent-toggle");
    app.press("id:agent-toggle").unwrap();
    wait(&mut app, "text:Off: nothing listens.");
    assert!(!sock.exists());
    assert!(UnixStream::connect(&sock).is_err());

    let _ = std::fs::remove_dir_all(&sock_dir);
    let _ = std::fs::remove_dir_all(dir);
}
