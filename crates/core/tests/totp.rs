//! TOTP known answers: RFC 6238 appendix B (SHA-1, 8 digits) and the
//! official clients' tests (bitwarden-vault/src/totp.rs, at
//! 2023-01-01T00:00:00Z).

use lisette_core::totp::Totp;

const T_2023: u64 = 1_672_531_200;

#[test]
fn rfc6238_sha1() {
    // ASCII "12345678901234567890" in base32, 8 digits.
    let t =
        Totp::parse("otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8").unwrap();
    for (time, code) in [
        (59, "94287082"),
        (1_111_111_109, "07081804"),
        (1_234_567_890, "89005924"),
        (2_000_000_000, "69279037"),
    ] {
        assert_eq!(t.code_at(time).code, code, "t={time}");
    }
}

#[test]
fn official_client_cases() {
    for (key, code) in [
        ("WQIQ25BRKZYCJVYP", "194506"),
        ("wqiq25brkzycjvyp", "194506"),
        ("PIUDISEQYA", "829846"),
        ("PIUDISEQYA======", "829846"),
        ("PIUD1IS!EQYA=", "829846"),
        ("steam://HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ", "7W6CJ"),
        ("StEam://HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ", "7W6CJ"),
        ("steam://ABCD123", "N26DF"),
        ("ddfdf", "932653"),
        ("HJSGFJHDFDJDJKSDFD", "000034"),
        ("xvdsfasdfasdasdghsgsdfg", "403786"),
        ("KAKFJWOSFJ12NWL", "093430"),
        (
            "otpauth://totp/test-account?secret=WQIQ25BRKZYCJVYP",
            "194506",
        ),
        (
            "OTPauth://totp/test-account?secret=WQIQ25BRKZYCJVYP",
            "194506",
        ),
        (
            "otpauth://totp/test-account?secret=WQIQ25BRKZYCJVYP&algorithm=SHA256",
            "842615",
        ),
    ] {
        let c = Totp::parse(key).unwrap().code_at(T_2023);
        assert_eq!(c.code, code, "{key}");
        assert_eq!(c.period, 30);
    }
    let c = Totp::parse("otpauth://totp/test-account?secret=WQIQ25BRKZYCJVYP&period=60")
        .unwrap()
        .code_at(T_2023);
    assert_eq!((c.code.as_str(), c.period), ("730364", 60));
}

#[test]
fn remaining_seconds_and_missing_secret() {
    let t = Totp::parse("WQIQ25BRKZYCJVYP").unwrap();
    assert_eq!(t.code_at(T_2023).remaining, 30);
    assert_eq!(t.code_at(T_2023 + 29).remaining, 1);
    assert!(Totp::parse("otpauth://totp/x?issuer=Example").is_none());
    assert!(
        format!("{t:?}").starts_with("Totp(Sha1"),
        "debug shows no secret"
    );
}
