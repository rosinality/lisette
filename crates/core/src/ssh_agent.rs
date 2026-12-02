//! The SSH agent protocol (OpenSSH `PROTOCOL.agent`,
//! draft-miller-ssh-agent), the part a read-only agent answers: listing
//! its keys and signing with one. Adding, removing and locking keys are
//! answered with a failure, as is anything else. No sockets here: frames
//! in, frames out.
//!
//! A frame is a big-endian u32 length and that many bytes, the first the
//! message number.

use std::io::{self, Read};

use signature::Signer;
use ssh_encoding::Encode;
use ssh_key::{Algorithm, HashAlg, PrivateKey, PublicKey, Signature, private::KeypairData};
use thiserror::Error;

pub const FAILURE: u8 = 5;
pub const REQUEST_IDENTITIES: u8 = 11;
pub const IDENTITIES_ANSWER: u8 = 12;
pub const SIGN_REQUEST: u8 = 13;
pub const SIGN_RESPONSE: u8 = 14;
pub const EXTENSION: u8 = 27;

/// Sign flags: an RSA key signs with SHA-256 or SHA-512.
pub const RSA_SHA2_256: u32 = 2;
pub const RSA_SHA2_512: u32 = 4;

/// The largest frame taken (OpenSSH's agent takes 256 KiB).
pub const MAX_FRAME: usize = 256 * 1024;

/// What a client asks.
#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    /// The keys and their comments.
    Identities,
    /// A signature over `data` with the key whose public blob is `key`.
    Sign {
        key: Vec<u8>,
        data: Vec<u8>,
        flags: u32,
    },
    /// Anything else (add, remove, lock, extensions): a failure.
    Other(u8),
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SignError {
    #[error("the key does not match")]
    KeyMismatch,
    #[error("an RSA signature with SHA-1 was asked for")]
    NeedsSha2,
    #[error("the key does not read: {0}")]
    BadKey(String),
    #[error("signing failed")]
    Failed,
}

/// Reads one frame's body (without its length): `None` at the end of the
/// stream. A frame longer than [`MAX_FRAME`] is an error.
pub fn read_frame(r: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad frame length",
        ));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    Ok(Some(body))
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if b.len() < n {
        return None;
    }
    let (head, rest) = b.split_at(n);
    *b = rest;
    Some(head)
}

fn take_u32(b: &mut &[u8]) -> Option<u32> {
    take(b, 4).map(|x| u32::from_be_bytes([x[0], x[1], x[2], x[3]]))
}

fn take_string(b: &mut &[u8]) -> Option<Vec<u8>> {
    let n = take_u32(b)? as usize;
    take(b, n).map(<[u8]>::to_vec)
}

/// A frame's body as a request; `None` when it is malformed.
pub fn parse(body: &[u8]) -> Option<Request> {
    let (&kind, mut rest) = body.split_first()?;
    match kind {
        REQUEST_IDENTITIES => Some(Request::Identities),
        SIGN_REQUEST => {
            let key = take_string(&mut rest)?;
            let data = take_string(&mut rest)?;
            let flags = take_u32(&mut rest)?;
            rest.is_empty()
                .then_some(Request::Sign { key, data, flags })
        }
        other => Some(Request::Other(other)),
    }
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

fn frame(body: Vec<u8>) -> Vec<u8> {
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend(body);
    out
}

/// The answer to a list: each key's public blob and its comment.
pub fn identities_answer(keys: &[(Vec<u8>, String)]) -> Vec<u8> {
    let mut body = vec![IDENTITIES_ANSWER];
    body.extend_from_slice(&(keys.len() as u32).to_be_bytes());
    for (blob, comment) in keys {
        put_string(&mut body, blob);
        put_string(&mut body, comment.as_bytes());
    }
    frame(body)
}

/// The answer to a sign request: the signature blob.
pub fn sign_response(signature: &[u8]) -> Vec<u8> {
    let mut body = vec![SIGN_RESPONSE];
    put_string(&mut body, signature);
    frame(body)
}

/// A failure.
pub fn failure() -> Vec<u8> {
    frame(vec![FAILURE])
}

/// A public key (`ssh-ed25519 AAAA… comment`) as the blob clients name it
/// by.
pub fn public_blob(public_openssh: &str) -> Option<Vec<u8>> {
    PublicKey::from_openssh(public_openssh.trim())
        .ok()?
        .to_bytes()
        .ok()
}

/// Signs `data` with the private key (OpenSSH format), which must be the
/// key `key` names. RSA signs with SHA-512 or SHA-256 as `flags` ask;
/// SHA-1 is refused.
pub fn sign(
    private_openssh: &str,
    key: &[u8],
    data: &[u8],
    flags: u32,
) -> Result<Vec<u8>, SignError> {
    let private = PrivateKey::from_openssh(private_openssh.trim())
        .map_err(|e| SignError::BadKey(e.to_string()))?;
    let own = private
        .public_key()
        .to_bytes()
        .map_err(|e| SignError::BadKey(e.to_string()))?;
    if own != key {
        return Err(SignError::KeyMismatch);
    }
    let signature = match private.key_data() {
        KeypairData::Rsa(pair) => {
            let hash = if flags & RSA_SHA2_512 != 0 {
                HashAlg::Sha512
            } else if flags & RSA_SHA2_256 != 0 {
                HashAlg::Sha256
            } else {
                return Err(SignError::NeedsSha2);
            };
            let key = rsa_key(pair)?;
            let bytes: Box<[u8]> = match hash {
                HashAlg::Sha512 => rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new(key)
                    .try_sign(data)
                    .map_err(|_| SignError::Failed)?
                    .into(),
                _ => rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(key)
                    .try_sign(data)
                    .map_err(|_| SignError::Failed)?
                    .into(),
            };
            Signature::new(Algorithm::Rsa { hash: Some(hash) }, bytes.into_vec())
                .map_err(|_| SignError::Failed)?
        }
        _ => private.try_sign(data).map_err(|_| SignError::Failed)?,
    };
    let mut out = Vec::new();
    signature.encode(&mut out).map_err(|_| SignError::Failed)?;
    Ok(out)
}

/// The `rsa` crate's key from an SSH RSA key. (ssh-key 0.6.7's own
/// conversion passes the first prime twice, so its RSA signatures fail.)
fn rsa_key(pair: &ssh_key::private::RsaKeypair) -> Result<rsa::RsaPrivateKey, SignError> {
    let int = |m: &ssh_key::Mpint| {
        m.as_positive_bytes()
            .map(rsa::BigUint::from_bytes_be)
            .ok_or(SignError::BadKey("an RSA number is not positive".into()))
    };
    let key = rsa::RsaPrivateKey::from_components(
        int(&pair.public.n)?,
        int(&pair.public.e)?,
        int(&pair.private.d)?,
        vec![int(&pair.private.p)?, int(&pair.private.q)?],
    )
    .map_err(|e| SignError::BadKey(e.to_string()))?;
    key.validate()
        .map_err(|e| SignError::BadKey(e.to_string()))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh_key::{NewKey, generate};
    use signature::Verifier;
    use ssh_encoding::Decode;

    #[test]
    fn frames_parse_and_malformed_ones_do_not() {
        assert_eq!(parse(&[REQUEST_IDENTITIES]), Some(Request::Identities));
        assert_eq!(parse(&[17, 1, 2]), Some(Request::Other(17)));
        assert_eq!(parse(&[]), None);
        // A sign request cut short, or with bytes after it.
        let mut body = vec![SIGN_REQUEST];
        put_string(&mut body, b"key");
        put_string(&mut body, b"data");
        assert_eq!(parse(&body), None);
        body.extend_from_slice(&2u32.to_be_bytes());
        assert_eq!(
            parse(&body),
            Some(Request::Sign {
                key: b"key".to_vec(),
                data: b"data".to_vec(),
                flags: 2
            })
        );
        body.push(0);
        assert_eq!(parse(&body), None);
        // A length past the limit.
        let big = ((MAX_FRAME + 1) as u32).to_be_bytes();
        assert!(read_frame(&mut &big[..]).is_err());
        assert_eq!(read_frame(&mut &b""[..]).unwrap(), None);
    }

    #[test]
    fn signatures_verify_and_a_wrong_key_signs_nothing() {
        let ed = generate(NewKey::Ed25519).unwrap();
        let blob = public_blob(&ed.public_key).unwrap();
        let public = PublicKey::from_openssh(&ed.public_key).unwrap();
        let sig = sign(&ed.private_key, &blob, b"hello", 0).unwrap();
        let sig = Signature::decode(&mut &sig[..]).unwrap();
        public.key_data().verify(b"hello", &sig).unwrap();

        let other = generate(NewKey::Ed25519).unwrap();
        assert_eq!(
            sign(&other.private_key, &blob, b"hello", 0).err(),
            Some(SignError::KeyMismatch)
        );
    }
}
