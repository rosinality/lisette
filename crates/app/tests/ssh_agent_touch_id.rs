//! lisette's SSH agent approved with Touch ID (the fake): a signature
//! approved there needs no question in the window; cancelled, it is
//! refused; listing never prompts.
//! (Its own test binary: the app's configuration is process-wide.)

mod routed;

use std::{
    io::Write,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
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

fn finished(app: &mut Headless, h: thread::JoinHandle<Vec<u8>>) -> Vec<u8> {
    pump(app, "the client's answer", |_| h.is_finished());
    h.join().unwrap()
}

#[test]
fn touch_id_approves_signatures() {
    let f = fixtures();
    let key = user_key(&f);
    let enc = |s: &str| EncString::encrypt(s.as_bytes(), &key).unwrap().to_string();
    let profile = json!({ "key": f["v1.protected_user_key"], "privateKey": f["v1.private_key"] });
    let ciphers = json!([
        { "id": "deploy", "type": 5, "name": enc("Deploy key"), "revisionDate": "2026-11-30T10:00:00.000Z",
          "sshKey": { "privateKey": enc(&fixture("ed25519")), "publicKey": enc(fixture("ed25519.pub").trim()),
                      "keyFingerprint": enc(fixture("ed25519.fp").trim()) } }
    ]);
    let sync = json!({ "profile": profile, "ciphers": ciphers }).to_string();
    let server = Arc::new(Mutex::new(Server::new(&f, sync)));
    let endpoints = routed_server(server);
    let dir = std::env::temp_dir().join(format!(
        "lisette-app-test-{}",
        lisette_client::new_device_id()
    ));
    let sock_dir = PathBuf::from(format!("/tmp/lz-agent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sock_dir);
    let sock = sock_dir.join("agent.sock");
    let mut cfg = AppConfig::new(endpoints, "test", Config::new(&dir));
    cfg.clipboard = Clipboard::memory();
    cfg.tokens = TokenStore::memory();
    let bio = Biometrics::fake();
    cfg.biometrics = bio.clone();
    cfg.ssh_agent = true;
    cfg.ssh_agent_socket = sock.clone();
    cfg.agent_ask_timeout = Duration::from_secs(5);
    // On before the app starts: it listens at launch.
    cfg.config.save_ssh_agent(true).unwrap();
    configure(cfg);
    let mut engine = EngineConfig::new(Root::of::<App>());
    desktop(&mut engine);
    engine.environment.os = nsh_core::platform::Os::MacOs;
    let mut app = Headless::start(engine).unwrap();
    sign_in(&mut app);
    wait(&mut app, "text:1 of 1 items · synced just now");
    pump(&mut app, "listening", |_| sock.exists());
    let blob = protocol::public_blob(&fixture("ed25519.pub")).unwrap();
    let prompts = || bio.fake_state().unwrap().prompts;

    assert_eq!(list(&sock), ["Deploy key"]);
    assert_eq!(prompts(), 0, "listing never prompts");

    // Approved with Touch ID: signed, nothing asked in the window.
    let r = finished(&mut app, sign_later(&sock, &blob, b"data"));
    assert_eq!(r[0], SIGN_RESPONSE);
    assert_eq!(prompts(), 1);
    assert_eq!(app.screen().count("id:agent-ask"), Ok(0));
    let sig = ssh_key::Signature::decode(&mut &r[5..]).unwrap();
    let public = ssh_key::PublicKey::from_openssh(fixture("ed25519.pub").trim()).unwrap();
    public.key_data().verify(b"data", &sig).unwrap();

    // Cancelled: refused.
    bio.fake_state().unwrap().approve = false;
    let r = finished(&mut app, sign_later(&sock, &blob, b"data"));
    assert_eq!(r, [protocol::FAILURE]);
    assert_eq!(prompts(), 2);
    assert_eq!(app.screen().count("id:agent-ask"), Ok(0));

    // Locked and unlocked while Touch ID was being answered: the
    // approval was for the session before, and signs nothing.
    {
        let mut b = bio.fake_state().unwrap();
        b.approve = true;
        b.delay = Duration::from_secs(4);
    }
    let h = sign_later(&sock, &blob, b"data");
    // Touch ID is up (the fake counts the prompt after its delay).
    routed::idle(&mut app, Duration::from_millis(300));
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:Lisette is locked");
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    wait(&mut app, "text:1 of 1 items · synced just now");
    assert_eq!(finished(&mut app, h), [protocol::FAILURE]);

    // Locked and unlocked while Touch ID was being answered: the
    // approval was for the session before, and signs nothing.
    {
        let mut b = bio.fake_state().unwrap();
        b.approve = true;
        b.delay = Duration::from_secs(4);
    }
    let h = sign_later(&sock, &blob, b"data");
    // Touch ID is up (the fake counts the prompt after its delay).
    routed::idle(&mut app, Duration::from_millis(300));
    app.press_key("mod+l").unwrap();
    wait(&mut app, "text:Lisette is locked");
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
    wait(&mut app, "text:1 of 1 items · synced just now");
    assert_eq!(finished(&mut app, h), [protocol::FAILURE]);

    let _ = std::fs::remove_dir_all(&sock_dir);
    let _ = std::fs::remove_dir_all(dir);
}
