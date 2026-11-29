//! Known-answer tests. Every expected value is copied from a test in
//! bitwarden/sdk-internal (checked at commit 3dd0ef5c866c); the file is named
//! on each test. Only values are copied, no code.

use std::collections::HashMap;

use lisette_core::{
    EncString, Error, Kdf, KeyFormat, MasterKey, SharedKey, SymmetricKey, rsa_key::PrivateKey,
    unlock::decrypt_user_key,
};

const PBKDF2_10K: Kdf = Kdf::Pbkdf2 { iterations: 10_000 };
const PBKDF2_600K: Kdf = Kdf::Pbkdf2 {
    iterations: 600_000,
};
const ARGON2_4_32_2: Kdf = Kdf::Argon2id {
    iterations: 4,
    memory_mib: 32,
    parallelism: 2,
};

fn fixtures() -> HashMap<String, String> {
    include_str!("fixtures/sdk_accounts.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let (k, v) = l.split_once('=').unwrap();
            (k.to_owned(), v.to_owned())
        })
        .collect()
}

fn master_key_bytes(key: &MasterKey) -> Vec<u8> {
    // The master key's bytes are not exposed. Two master keys with equal
    // stretched keys are equal (HKDF is deterministic and collisions are
    // infeasible), so compare those instead.
    key.stretch().to_bytes().to_vec()
}

// keys/kdf.rs: test_master_key_derive_pbkdf2, and keys/utils.rs:
// test_stretch_kdf_key (which stretches that same master key).
#[test]
fn pbkdf2_master_key_and_stretch() {
    let derived =
        MasterKey::derive_with_salt(b"67t9b5g67$%Dh89n", b"test_key", &PBKDF2_10K).unwrap();
    let expected = MasterKey::from_bytes([
        31, 79, 104, 226, 150, 71, 177, 90, 194, 80, 172, 209, 17, 129, 132, 81, 138, 167, 69, 167,
        254, 149, 2, 27, 39, 197, 64, 42, 22, 195, 86, 75,
    ]);
    assert_eq!(master_key_bytes(&derived), master_key_bytes(&expected));

    let stretched = expected.stretch().to_bytes();
    assert_eq!(
        &stretched[..32],
        &[
            111, 31, 178, 45, 238, 152, 37, 114, 143, 215, 124, 83, 135, 173, 195, 23, 142, 134,
            120, 249, 61, 132, 163, 182, 113, 197, 189, 204, 188, 21, 237, 96
        ]
    );
    assert_eq!(
        &stretched[32..],
        &[
            221, 127, 206, 234, 101, 27, 202, 38, 86, 52, 34, 28, 78, 28, 185, 16, 48, 61, 127,
            166, 209, 247, 194, 87, 232, 26, 48, 85, 193, 249, 179, 155
        ]
    );
}

// keys/kdf.rs: test_master_key_derive_argon2
#[test]
fn argon2id_master_key() {
    let derived =
        MasterKey::derive_with_salt(b"67t9b5g67$%Dh89n", b"test_key", &ARGON2_4_32_2).unwrap();
    let expected = MasterKey::from_bytes([
        207, 240, 225, 177, 162, 19, 163, 76, 98, 106, 179, 175, 224, 9, 17, 240, 20, 147, 237, 47,
        246, 150, 141, 184, 62, 225, 131, 242, 51, 53, 225, 242,
    ]);
    assert_eq!(master_key_bytes(&derived), master_key_bytes(&expected));
}

// keys/master_key.rs: test_password_hash_pbkdf2 (also checks email normalization)
#[test]
fn server_hash_pbkdf2_normalizes_email() {
    let kdf = Kdf::Pbkdf2 {
        iterations: 100_000,
    };
    for email in [
        "test@bitwarden.com",
        "TEST@bitwarden.com",
        " test@bitwarden.com",
    ] {
        let key = MasterKey::derive(b"asdfasdf", email, &kdf).unwrap();
        assert_eq!(
            key.server_hash(b"asdfasdf"),
            "wmyadRMyBZOH7P/a/ucTCbSghKgdzDpPqUnu/DAVtSw="
        );
    }
}

// keys/master_key.rs: test_password_hash_argon2id
#[test]
fn server_hash_argon2id() {
    let key = MasterKey::derive(b"asdfasdf", "test_salt", &ARGON2_4_32_2).unwrap();
    assert_eq!(
        key.server_hash(b"asdfasdf"),
        "PR6UjYmjmppTYcdyTiNbAhPJuQQOmynKbdEl1oyi/iQ="
    );
}

// keys/kdf.rs: the minimum-parameter checks
#[test]
fn weak_kdf_rejected() {
    for kdf in [
        Kdf::Pbkdf2 { iterations: 4_999 },
        Kdf::Argon2id {
            iterations: 1,
            memory_mib: 16,
            parallelism: 1,
        },
        Kdf::Argon2id {
            iterations: 2,
            memory_mib: 15,
            parallelism: 1,
        },
        Kdf::Argon2id {
            iterations: 2,
            memory_mib: 16,
            parallelism: 0,
        },
    ] {
        assert_eq!(
            MasterKey::derive(b"pw", "a@b.c", &kdf).unwrap_err(),
            Error::WeakKdf,
            "{kdf:?}"
        );
    }
    Kdf::Pbkdf2 { iterations: 5_000 }.validate().unwrap();
    Kdf::Argon2id {
        iterations: 2,
        memory_mib: 16,
        parallelism: 1,
    }
    .validate()
    .unwrap();
}

fn test_vector_key() -> SymmetricKey {
    let bytes: Vec<u8> = (0..64).collect();
    SymmetricKey::from_bytes(&bytes).unwrap()
}

const TV_IV: [u8; 16] = [
    216, 218, 36, 0, 196, 186, 150, 85, 49, 147, 110, 168, 185, 227, 42, 172,
];
const TV_DATA: [u8; 32] = [
    234, 77, 16, 15, 189, 82, 36, 188, 182, 88, 64, 67, 145, 94, 30, 178, 36, 235, 130, 67, 255,
    207, 183, 168, 73, 231, 82, 122, 193, 139, 25, 129,
];
const TV_MAC: [u8; 32] = [
    60, 78, 44, 111, 72, 233, 3, 6, 86, 250, 217, 242, 62, 229, 184, 221, 231, 150, 189, 44, 99,
    189, 220, 55, 196, 194, 101, 60, 102, 195, 149, 130,
];

// hazmat/symmetric_encryption/aes256_cbc_hmac_sha256_ae.rs: test_decrypt_testvector
#[test]
fn type2_test_vector_encrypt_and_decrypt() {
    let key = test_vector_key();
    let expected = EncString::AesCbcHmac {
        iv: TV_IV,
        data: TV_DATA.to_vec(),
        mac: TV_MAC,
    };
    let enc = EncString::encrypt_with_iv(b"Bitwarden SDK test vector", &TV_IV, &key).unwrap();
    assert_eq!(enc, expected);
    assert_eq!(
        &*expected.decrypt(&key).unwrap(),
        b"Bitwarden SDK test vector"
    );

    // The same value as a string survives a parse/print round trip.
    let s = expected.to_string();
    assert_eq!(s.parse::<EncString>().unwrap(), expected);
}

// hazmat/symmetric_encryption/aes256_cbc_hmac_sha256_ae.rs: test_encrypt_is_deterministic
#[test]
fn type2_deterministic_ciphertext() {
    let iv = [
        62, 0, 239, 47, 137, 95, 64, 214, 127, 91, 184, 232, 31, 9, 165, 161,
    ];
    let EncString::AesCbcHmac { data, .. } =
        EncString::encrypt_with_iv(b"EncryptMe!", &iv, &test_vector_key()).unwrap()
    else {
        unreachable!()
    };
    assert_eq!(
        data,
        [
            214, 76, 187, 97, 58, 146, 212, 140, 95, 164, 177, 204, 179, 133, 172, 148
        ]
    );
}

#[test]
fn type2_tampering_is_caught_before_decryption() {
    let key = test_vector_key();
    let good = EncString::AesCbcHmac {
        iv: TV_IV,
        data: TV_DATA.to_vec(),
        mac: TV_MAC,
    };
    for field in 0..3 {
        let mut bad = good.clone();
        let EncString::AesCbcHmac { iv, data, mac } = &mut bad else {
            unreachable!()
        };
        match field {
            0 => iv[0] ^= 1,
            1 => data[5] ^= 1,
            _ => mac[31] ^= 1,
        }
        assert_eq!(bad.decrypt(&key).unwrap_err(), Error::InvalidMac);
    }
    // A wrong key fails the MAC too.
    assert_eq!(
        good.decrypt(&SymmetricKey::generate().unwrap())
            .unwrap_err(),
        Error::InvalidMac
    );
}

#[test]
fn random_iv_round_trip() {
    let key = SymmetricKey::generate().unwrap();
    let a = EncString::encrypt(b"hello", &key).unwrap();
    let b = EncString::encrypt(b"hello", &key).unwrap();
    assert_ne!(a, b, "a fresh IV each time");
    assert_eq!(&*a.decrypt_to_string(&key).unwrap(), "hello");
}

#[test]
fn type0_refused_for_ordinary_fields() {
    let s: EncString = "0.8UClLa8IPE1iZT7chy5wzQ==|6PVfHnVk5S3XqEtQemnM5w=="
        .parse()
        .unwrap();
    assert!(matches!(
        s.decrypt(&test_vector_key()),
        Err(Error::NotAllowed(_))
    ));
}

#[test]
fn parsing() {
    // No header: two parts is type 0, three is the removed type 1.
    assert_eq!(
        "AAAAAAAAAAAAAAAAAAAAAA==|AAAA"
            .parse::<EncString>()
            .unwrap()
            .type_number(),
        0
    );
    assert!(matches!(
        "a|b|c".parse::<EncString>(),
        Err(Error::Unsupported(_))
    ));
    for bad in [
        "",
        "2.",
        "2.AAAA|AAAA",
        "9.AAAA",
        "2.!!|AAAA|AAAA",
        "2.AAAA|AAAA|AAAA",
    ] {
        assert!(bad.parse::<EncString>().is_err(), "{bad:?}");
    }
    assert_eq!("4.AAAA".parse::<SharedKey>().unwrap().type_number(), 4);
    assert_eq!("6.AAAA|AAAA".parse::<SharedKey>().unwrap().type_number(), 6);
}

// client/test_accounts.rs: test_bitwarden_com_account. The full chain:
// password -> user key -> RSA private key -> organization key. Every step
// is authenticated (MAC, PKCS#8 structure, OAEP), so success means each key
// is right.
#[test]
fn sdk_v1_account_full_key_chain() {
    let f = fixtures();
    let master = MasterKey::derive(b"asdfasdfasdf", "test@bitwarden.com", &PBKDF2_600K).unwrap();
    let user_key = decrypt_user_key(&f["v1.protected_user_key"].parse().unwrap(), &master).unwrap();
    assert_eq!(user_key.format(), KeyFormat::AesCbcHmac);

    let private = PrivateKey::decrypt(&f["v1.private_key"].parse().unwrap(), &user_key).unwrap();
    let org_key = private
        .unwrap_key(&f["v1.org_key"].parse().unwrap())
        .unwrap();
    assert_eq!(org_key.format(), KeyFormat::AesCbcHmac);

    // The wrong password fails at the MAC, not later.
    let wrong = MasterKey::derive(b"asdfasdfasdg", "test@bitwarden.com", &PBKDF2_600K).unwrap();
    assert_eq!(
        decrypt_user_key(&f["v1.protected_user_key"].parse().unwrap(), &wrong).unwrap_err(),
        Error::InvalidMac
    );
}

// client/test_accounts.rs: test_legacy_user_key_account. A type-0 user key,
// unwrapped with the raw master key. Type 0 has no MAC, so the check is that
// the private key (type 2, authenticated) then decrypts with it.
#[test]
fn sdk_legacy_account_type0_user_key() {
    let f = fixtures();
    let master = MasterKey::derive(b"asdfasdfasdf", "legacy@bitwarden.com", &PBKDF2_600K).unwrap();
    let user_key =
        decrypt_user_key(&f["legacy.protected_user_key"].parse().unwrap(), &master).unwrap();
    assert_eq!(user_key.format(), KeyFormat::AesCbcHmac);
    PrivateKey::decrypt(&f["legacy.private_key"].parse().unwrap(), &user_key).unwrap();
}

// client/test_accounts.rs: test_bitwarden_com_account_v2. A v2 account's
// strings parse as type 7 and are reported as unsupported, not misread.
#[test]
fn sdk_v2_account_is_detected() {
    let f = fixtures();
    let s: EncString = f["v2.private_key"].parse().unwrap();
    assert_eq!(s.type_number(), 7);
    assert!(matches!(
        s.decrypt(&test_vector_key()),
        Err(Error::Unsupported(_))
    ));

    let cose_key = SymmetricKey::from_bytes(&[7u8; 80]).unwrap();
    assert_eq!(cose_key.format(), KeyFormat::Cose);
    assert!(matches!(
        EncString::encrypt(b"x", &cose_key),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn debug_output_hides_secrets() {
    let key = test_vector_key();
    let shown = format!("{key:?}");
    assert_eq!(shown, "SymmetricKey::AesCbcHmac(..)");
    assert_eq!(
        format!("{:?}", MasterKey::from_bytes([9; 32])),
        "MasterKey(..)"
    );
}

#[test]
fn kdf_text_form() {
    let a: Kdf = "argon2id:3:64:4".parse().unwrap();
    assert_eq!(
        a,
        Kdf::Argon2id {
            iterations: 3,
            memory_mib: 64,
            parallelism: 4
        }
    );
    assert_eq!(a.to_string(), "argon2id:3:64:4");
    assert_eq!(
        "PBKDF2:600000".parse::<Kdf>().unwrap(),
        Kdf::Pbkdf2 {
            iterations: 600_000
        }
    );
    for bad in [
        "argon2id:3:64",
        "pbkdf2:abc",
        "scrypt:1",
        "pbkdf2:100",
        "argon2id:1:64:4",
        "",
    ] {
        assert!(bad.parse::<Kdf>().is_err(), "{bad:?}");
    }
}
