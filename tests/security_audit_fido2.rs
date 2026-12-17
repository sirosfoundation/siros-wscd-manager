#![cfg(feature = "plugin-fido2")]

use base64ct::{Base64UrlUnpadded, Encoding as _};
use ciborium::Value;
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use sha2::Digest as _;
use siros_wscd_manager::plugins::fido2_sign::Fido2SignPlugin;
use siros_wscd_manager::preview_sign_protocol::{self, SignResult, AUTH_DATA_FLAG_UV};
use siros_wscd_manager::{Ctap2Transport, Result, WscdError};

const RP_ID: &str = "siros.wscd.preview-sign";
const STATE_KEY: &[u8; 32] = &[7u8; 32];

fn cose_key(key: &p256::ecdsa::SigningKey) -> Vec<u8> {
    use p256::elliptic_curve::sec1::ToSec1Point as _;
    let point = p256::PublicKey::from(key.verifying_key()).to_sec1_point(false);
    let value = Value::Map(vec![
        (Value::Integer(1.into()), Value::Integer(2.into())),
        (Value::Integer(3.into()), Value::Integer((-7).into())),
        (Value::Integer((-1).into()), Value::Integer(1.into())),
        (
            Value::Integer((-2).into()),
            Value::Bytes(point.x().unwrap().to_vec()),
        ),
        (
            Value::Integer((-3).into()),
            Value::Bytes(point.y().unwrap().to_vec()),
        ),
    ]);
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&value, &mut bytes).unwrap();
    bytes
}

fn signed_assertion(uv: bool, client_data_json: Option<Vec<u8>>) -> (SignResult, Vec<u8>) {
    use p256::elliptic_curve::Generate as _;

    let key = p256::ecdsa::SigningKey::generate();
    let challenge = [9u8; 32];
    let mut authenticator_data = sha2::Sha256::digest(RP_ID).to_vec();
    authenticator_data.push(0x01 | if uv { AUTH_DATA_FLAG_UV } else { 0 });
    authenticator_data.extend_from_slice(&[0, 0, 0, 1]);
    let client_data_hash = client_data_json
        .as_ref()
        .map(|json| sha2::Sha256::digest(json).to_vec())
        .unwrap_or_else(|| challenge.to_vec());
    let mut signed = authenticator_data.clone();
    signed.extend_from_slice(&client_data_hash);
    let signature: p256::ecdsa::Signature = key.sign(&signed);
    (
        SignResult {
            signature: vec![],
            user_verified: uv,
            verified_factor: None,
            authenticator_data,
            assertion_signature: signature.to_der().as_bytes().to_vec(),
            client_data_json,
            rp_id: None,
        },
        cose_key(&key),
    )
}

/// H2: RP hash, challenge, UP/UV and the outer assertion signature are all
/// authenticated. A cryptographically valid signature with UV clear is still
/// refused (H4), rather than returned as a successful signing operation.
#[test]
fn assertion_verification_accepts_valid_uv_and_rejects_uv_zero() {
    let (valid, cose) = signed_assertion(true, None);
    preview_sign_protocol::verify_assertion(&valid, &cose, -7, RP_ID, &[9u8; 32]).unwrap();

    let (presence_only, presence_cose) = signed_assertion(false, None);
    // The exact UV=0 evidence has a valid outer signature; rejection is due
    // to policy, not a conveniently broken test signature.
    let verifying_key = {
        let parsed = preview_sign_protocol::decode_cose_public_key(&presence_cose).unwrap();
        match parsed {
            preview_sign_protocol::CosePublicKey::Ec2 { x, y, .. } => {
                let mut sec1 = vec![4];
                sec1.extend_from_slice(&x);
                sec1.extend_from_slice(&y);
                p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).unwrap()
            }
            _ => panic!("wrong test key form"),
        }
    };
    let mut signed = presence_only.authenticator_data.clone();
    signed.extend_from_slice(&[9u8; 32]);
    verifying_key
        .verify(
            &signed,
            &p256::ecdsa::Signature::from_der(&presence_only.assertion_signature).unwrap(),
        )
        .unwrap();
    assert!(matches!(
        preview_sign_protocol::verify_assertion(
            &presence_only,
            &presence_cose,
            -7,
            RP_ID,
            &[9u8; 32]
        ),
        Err(WscdError::AuthRequired)
    ));
}

#[test]
fn assertion_verification_rejects_tampering_and_browser_challenge_mismatch() {
    let (mut result, cose) = signed_assertion(true, None);
    result.assertion_signature[0] ^= 1;
    assert!(
        preview_sign_protocol::verify_assertion(&result, &cose, -7, RP_ID, &[9u8; 32]).is_err()
    );

    let (mut wrong_rp, cose) = signed_assertion(true, None);
    wrong_rp.authenticator_data[0] ^= 1;
    assert!(
        preview_sign_protocol::verify_assertion(&wrong_rp, &cose, -7, RP_ID, &[9u8; 32]).is_err()
    );

    let json = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.get",
        "challenge": Base64UrlUnpadded::encode_string(&[8u8; 32]),
        "origin": "https://wallet.example"
    }))
    .unwrap();
    let (wrong_challenge, cose) = signed_assertion(true, Some(json));
    assert!(preview_sign_protocol::verify_assertion(
        &wrong_challenge,
        &cose,
        -7,
        RP_ID,
        &[9u8; 32]
    )
    .is_err());
}

/// H1: arbitrary x5c bytes never become dedicated-hardware assurance.
#[test]
fn fake_leaf_certificate_bytes_do_not_yield_attestation() {
    let object = Value::Map(vec![
        (Value::Integer(1.into()), Value::Text("packed".into())),
        (Value::Integer(2.into()), Value::Bytes(vec![0u8; 37])),
        (
            Value::Integer(3.into()),
            Value::Map(vec![(
                Value::Text("x5c".into()),
                Value::Array(vec![Value::Bytes(b"fake-leaf-der-cert".to_vec())]),
            )]),
        ),
    ]);
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&object, &mut bytes).unwrap();
    assert!(!preview_sign_protocol::attestation_object_has_dedicated_hardware_chain(&bytes));
}

struct UnusedTransport;

#[async_trait::async_trait]
impl Ctap2Transport for UnusedTransport {
    async fn ctap2_send_command(&self, _command: &[u8]) -> Result<Vec<u8>> {
        unreachable!("state authentication fails before transport I/O")
    }
}

/// H3: exported state is a versioned AEAD envelope; modified ciphertext,
/// unauthenticated JSON and the wrong key cannot resurrect a plugin.
#[test]
fn imported_fido2_state_is_authenticated() {
    let plugin = Fido2SignPlugin::new(Box::new(UnusedTransport));
    let sealed = plugin.export_state(STATE_KEY).unwrap();
    Fido2SignPlugin::from_state(Box::new(UnusedTransport), &sealed, STATE_KEY).unwrap();
    assert!(Fido2SignPlugin::from_state(Box::new(UnusedTransport), &sealed, &[8u8; 32]).is_err());
    assert!(
        Fido2SignPlugin::from_state(Box::new(UnusedTransport), b"{\"keys\":[]}", STATE_KEY)
            .is_err()
    );

    let mut envelope: serde_json::Value = serde_json::from_slice(&sealed).unwrap();
    envelope["ciphertext"][0] = serde_json::json!(0);
    let tampered = serde_json::to_vec(&envelope).unwrap();
    assert!(Fido2SignPlugin::from_state(Box::new(UnusedTransport), &tampered, STATE_KEY).is_err());
}
