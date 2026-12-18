#![cfg(feature = "plugin-fido2")]

use base64ct::{Base64, Encoding};
use ciborium::Value;
use siros_wscd_manager::preview_sign_protocol::attestation_object_certification_level;
use siros_wscd_manager::types::CertificationLevel;

// A real DER X.509 certificate whose KeyDescription extension is:
// SEQUENCE { INTEGER 300, ENUMERATED StrongBox(2), INTEGER 1,
//            ENUMERATED StrongBox(2), OCTET STRING "", OCTET STRING "",
//            SEQUENCE {}, SEQUENCE {}, SEQUENCE {} }
// Its signature is irrelevant: this parser classifies structural evidence;
// relying parties still validate the certificate chain.
const STRONGBOX_CERT_DER_B64: &str = "MIIDJjCCAg6gAwIBAgIUOiOzu663iir0oMD0X8hTyFjJDlIwDQYJKoZIhvcNAQELBQAwJzElMCMGA1UEAwwcQW5kcm9pZCBLZXkgQXR0ZXN0YXRpb24gVGVzdDAeFw0yNjEyMTgxMDIwMzBaFw0yNjEyMTkxMDIwMzBaMCcxJTAjBgNVBAMMHEFuZHJvaWQgS2V5IEF0dGVzdGF0aW9uIFRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC/2XFjgakR2u+40tlas2t6YYzm69DbuyOhyHNR4R8m31rORZLyHXK0R/jttbB61AaQjGKRlrUQQkjIf09AcMNzUsgR+PDt+Bo6cV+FfY+spMVtiDjiQh9ZfxdnDzuLPMghSleHlI/1YTP5q9uje6GykRB/TiCYz2pXVbAagxJTGIOg6lxdkfzKcERiZq92nKJN2HSh5AYvdyEECF/aCAgCV51ODJTZekuOfhhP4JiWzB3N03JR+n1oPdpWyihMVjAAGkoEIDec6cifXKatCJnBufNe2ve/DZsj1tncj6pdEYLb9FjXTX4C+wBuO2yhayZJRurEVBM+0c0sEygq5QNJAgMBAAGjSjBIMCcGCisGAQQB1nkCAREEGTAXAgIBLAoBAgIBAQoBAgQABAAwADAAMAAwHQYDVR0OBBYEFEOwA4vurU4boiejA28ufHJ/dzklMA0GCSqGSIb3DQEBCwUAA4IBAQA1gJgS5qzg4MjQKJiCBzNEzJudyvdcL0HjJ4/0QUfbvuPsQK9xfBp3zw/0Xx7WRgRLU9K12h1p+M5ceMKPUsmBKJu+nLMK4KhNmMZPYrt6HwQHytB+BzjR594IdVlxMSYuTsMgUQeSxa3DO/gE2qQ5oN3d/vF1TIeciA9hpddF6ZqIAgTgbmlcfZOFWwSqE08iMIxNG2zQS4MvWn8uzHb+KMInKZhdNMzEnLH4CsZCZqDW1nPX+AdtKak7h0RX+KXWFOYF0KsUAdtRsOQFmYREauI0kuC9LhXxooLoVe7Nn2P+cy8KuuTk/h6Ok7IMTjAH3rBHg8Kryt807p9NeGqb";

fn android_attestation_with_level(level: u8) -> Vec<u8> {
    let mut cert = Base64::decode_vec(STRONGBOX_CERT_DER_B64).expect("fixture is base64");
    let key_description = [
        0x30, 0x17, 0x02, 0x02, 0x01, 0x2c, 0x0a, 0x01, 0x02, 0x02, 0x01, 0x01, 0x0a, 0x01, 0x02,
        0x04, 0x00, 0x04, 0x00, 0x30, 0x00, 0x30, 0x00, 0x30, 0x00,
    ];
    let offset = cert
        .windows(key_description.len())
        .position(|window| window == key_description)
        .expect("fixture contains its KeyDescription");
    cert[offset + 8] = level;

    let attestation = Value::Map(vec![
        (Value::Integer(1.into()), Value::Text("android-key".into())),
        (Value::Integer(2.into()), Value::Bytes(vec![0; 37])),
        (
            Value::Integer(3.into()),
            Value::Map(vec![(
                Value::Text("x5c".into()),
                Value::Array(vec![Value::Bytes(cert)]),
            )]),
        ),
    ]);
    let mut encoded = Vec::new();
    ciborium::ser::into_writer(&attestation, &mut encoded).expect("encode attestation");
    encoded
}

#[test]
fn android_keymint_security_level_drives_certification() {
    for (level, expected) in [
        (2, CertificationLevel::AttestedDedicatedHardware),
        (1, CertificationLevel::AttestedSharedEnvironment),
        (0, CertificationLevel::Unattested),
        (3, CertificationLevel::Unattested),
    ] {
        assert_eq!(
            attestation_object_certification_level(&android_attestation_with_level(level)),
            expected,
            "KeyMint attestationSecurityLevel={level}"
        );
    }
}

#[test]
fn android_key_without_a_parseable_keydescription_fails_closed() {
    let attestation = Value::Map(vec![
        (Value::Integer(1.into()), Value::Text("android-key".into())),
        (Value::Integer(2.into()), Value::Bytes(vec![0; 37])),
        (
            Value::Integer(3.into()),
            Value::Map(vec![(
                Value::Text("x5c".into()),
                Value::Array(vec![Value::Bytes(b"not DER".to_vec())]),
            )]),
        ),
    ]);
    let mut encoded = Vec::new();
    ciborium::ser::into_writer(&attestation, &mut encoded).expect("encode attestation");
    assert_eq!(
        attestation_object_certification_level(&encoded),
        CertificationLevel::Unattested
    );
}
