//! The agent protocol against OpenSSH itself: a bare listener serving the
//! ssh-keygen fixture keys (fixtures/ssh) answers `ssh-add -L`, and
//! `ssh-keygen -Y sign` signs through it with each kind of key, which
//! `ssh-keygen -Y verify` accepts. `SSH_AUTH_SOCK` is set for those child
//! processes only. Skipped where OpenSSH's tools are missing.

use std::{
    io::Write,
    os::unix::net::UnixListener,
    path::{Path, PathBuf},
    process::Command,
};

use lisette_core::ssh_agent::{
    RSA_SHA2_256, RSA_SHA2_512, Request, SignError, failure, identities_answer, parse, public_blob,
    read_frame, sign, sign_response,
};
use signature::Verifier;
use ssh_encoding::Decode;

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/ssh/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

const KEYS: [&str; 3] = ["ed25519", "rsa_openssh", "ecdsa"];

/// Serves the fixture keys on `path` until the test ends.
fn serve(path: &Path) {
    let listener = UnixListener::bind(path).unwrap();
    let keys: Vec<(Vec<u8>, String, String)> = KEYS
        .iter()
        .map(|k| {
            (
                public_blob(&fixture(&format!("{k}.pub"))).unwrap(),
                format!("Lisette {k}"),
                fixture(k),
            )
        })
        .collect();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { return };
            let keys = keys.clone();
            std::thread::spawn(move || {
                while let Ok(Some(body)) = read_frame(&mut conn) {
                    let answer = match parse(&body) {
                        Some(Request::Identities) => identities_answer(
                            &keys
                                .iter()
                                .map(|(b, c, _)| (b.clone(), c.clone()))
                                .collect::<Vec<_>>(),
                        ),
                        Some(Request::Sign { key, data, flags }) => keys
                            .iter()
                            .find(|(b, ..)| *b == key)
                            .and_then(|(_, _, private)| sign(private, &key, &data, flags).ok())
                            .map_or_else(failure, |s| sign_response(&s)),
                        _ => failure(),
                    };
                    if conn.write_all(&answer).is_err() {
                        return;
                    }
                }
            });
        }
    });
}

fn has(tool: &str) -> bool {
    Command::new("which")
        .arg(tool)
        .output()
        .is_ok_and(|o| o.status.success())
}

#[test]
fn openssh_lists_and_signs_through_the_agent() {
    if !has("ssh-add") || !has("ssh-keygen") {
        eprintln!("OpenSSH tools missing: skipped");
        return;
    }
    // A short path: socket paths hold about 104 bytes on macOS.
    let sock = PathBuf::from(format!("/tmp/lz-agent-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock);
    serve(&sock);
    let dir = std::env::temp_dir().join(format!("lisette-agent-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let listed = Command::new("ssh-add")
        .arg("-L")
        .env("SSH_AUTH_SOCK", &sock)
        .output()
        .unwrap();
    assert!(listed.status.success(), "{listed:?}");
    let listed = String::from_utf8(listed.stdout).unwrap();
    for k in KEYS {
        let public = fixture(&format!("{k}.pub"));
        let mut parts = public.split_whitespace();
        let want = format!(
            "{} {} Lisette {k}",
            parts.next().unwrap(),
            parts.next().unwrap()
        );
        assert!(listed.lines().any(|l| l == want), "{k}: {listed}");
    }

    let message = dir.join("message");
    std::fs::write(&message, b"signed through Lisette's agent\n").unwrap();
    for k in KEYS {
        let public = dir.join(format!("{k}.pub"));
        std::fs::write(&public, fixture(&format!("{k}.pub"))).unwrap();
        let sig = dir.join("message.sig");
        let _ = std::fs::remove_file(&sig);
        let signed = Command::new("ssh-keygen")
            .args(["-Y", "sign", "-n", "test", "-f"])
            .arg(&public)
            .arg(&message)
            .env("SSH_AUTH_SOCK", &sock)
            .output()
            .unwrap();
        assert!(signed.status.success(), "{k}: {signed:?}");
        let allowed = dir.join("allowed");
        std::fs::write(&allowed, format!("ada {}", fixture(&format!("{k}.pub")))).unwrap();
        let verified = Command::new("ssh-keygen")
            .args(["-Y", "verify", "-n", "test", "-I", "ada", "-f"])
            .arg(&allowed)
            .arg("-s")
            .arg(&sig)
            .stdin(std::fs::File::open(&message).unwrap())
            .output()
            .unwrap();
        assert!(verified.status.success(), "{k}: {verified:?}");
    }
    let _ = std::fs::remove_file(&sock);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rsa_signs_with_either_sha2_and_never_sha1() {
    let private = fixture("rsa_openssh");
    let public = ssh_key::PublicKey::from_openssh(fixture("rsa_openssh.pub").trim()).unwrap();
    let blob = public.to_bytes().unwrap();
    for (flags, name) in [
        (RSA_SHA2_256, "rsa-sha2-256"),
        (RSA_SHA2_512, "rsa-sha2-512"),
    ] {
        let sig = sign(&private, &blob, b"data", flags).unwrap();
        let sig = ssh_key::Signature::decode(&mut &sig[..]).unwrap();
        assert_eq!(sig.algorithm().as_str(), name);
        public.key_data().verify(b"data", &sig).unwrap();
    }
    assert_eq!(
        sign(&private, &blob, b"data", 0).err(),
        Some(SignError::NeedsSha2)
    );
}
