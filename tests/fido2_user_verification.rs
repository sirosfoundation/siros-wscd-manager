#![cfg(feature = "plugin-fido2")]

use std::sync::{Arc, Mutex};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use async_trait::async_trait;
use base64ct::{Base64UrlUnpadded, Encoding};
use sha2::Digest as _;
use siros_wscd_manager::callbacks::{AuthCallback, Ctap2Transport, NoopProgress};
use siros_wscd_manager::plugins::fido2_sign::Fido2SignPlugin;
use siros_wscd_manager::preview_sign_protocol::{encode_get_assertion_response, SignResult};
use siros_wscd_manager::traits::WscdPlugin;
use siros_wscd_manager::types::{Algorithm, Secret};
use siros_wscd_manager::{Result, SignOptions, WscdError};

struct StubAuth;

#[async_trait]
impl AuthCallback for StubAuth {
    async fn request_pin(&self, _plugin_id: &str) -> Result<Secret> {
        Ok(Secret(b"123456".to_vec()))
    }

    async fn request_webauthn_assertion(
        &self,
        _plugin_id: &str,
        _challenge: &[u8],
        _rp_id: &str,
        _allowed_credentials: &[Vec<u8>],
    ) -> Result<Vec<u8>> {
        Err(WscdError::AuthCancelled)
    }
}

struct BrowserLikeTransport {
    user_verified: bool,
    calls: Arc<Mutex<usize>>,
}

#[async_trait]
impl Ctap2Transport for BrowserLikeTransport {
    async fn ctap2_send_command(&self, command: &[u8]) -> Result<Vec<u8>> {
        *self.calls.lock().expect("call count lock") += 1;
        assert_eq!(command.first(), Some(&0x02));
        let der = p256::ecdsa::Signature::from_scalars([1u8; 32], [1u8; 32])
            .expect("test scalar")
            .to_der()
            .as_bytes()
            .to_vec();
        Ok(encode_get_assertion_response(&SignResult {
            signature: der,
            user_verified: self.user_verified,
            verified_factor: None,
            authenticator_data: Vec::new(),
            assertion_signature: Vec::new(),
            client_data_json: None,
            rp_id: None,
        }))
    }

    fn performs_user_verification(&self) -> bool {
        true
    }
}

fn sealed_state(plaintext: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    rand::fill(&mut key);
    rand::fill(&mut nonce);
    let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
    let nonce_ref: &Nonce<aes_gcm::aead::consts::U12> = (&nonce).into();
    let ciphertext = cipher
        .encrypt(
            nonce_ref,
            Payload {
                msg: plaintext,
                aad: b"siros-wscd-manager/fido2/state/v1",
            },
        )
        .unwrap();
    let encoded = serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "nonce": nonce,
        "ciphertext": ciphertext,
    }))
    .unwrap();
    (encoded, key)
}

fn key_material() -> (String, Vec<u8>, Vec<u8>) {
    use p256::elliptic_curve::sec1::ToSec1Point as _;
    let signing = p256::ecdsa::SigningKey::from_slice(&[1u8; 32]).unwrap();
    let point = p256::PublicKey::from(signing.verifying_key()).to_sec1_point(false);
    let x = point.x().unwrap().to_vec();
    let y = point.y().unwrap().to_vec();
    let jwk = serde_json::json!({
        "crv": "P-256",
        "kty": "EC",
        "x": Base64UrlUnpadded::encode_string(&x),
        "y": Base64UrlUnpadded::encode_string(&y),
    });
    let kid = Base64UrlUnpadded::encode_string(&sha2::Sha256::digest(jwk.to_string()));
    (kid, x, y)
}

fn plugin(user_verified: bool, calls: Arc<Mutex<usize>>) -> Fido2SignPlugin {
    let (kid, pub_x, pub_y) = key_material();
    let state = serde_json::json!({
        "keys": [{
            "kid": kid,
            "credential_id": [1],
            "key_handle": [2],
            "key_algorithm": "ES256",
            "pub_x": pub_x,
            "pub_y": pub_y,
            "algorithm": -65539,
            "attestation_object": [],
            "has_dedicated_hardware_chain": false,
            "client_data_hash": [],
            "arkg_kh_and_ctx": null,
            "created_at": 0
        }],
        "lifecycle": {}
    });
    let (state, key) = sealed_state(&serde_json::to_vec(&state).expect("state JSON"));
    Fido2SignPlugin::from_state(
        Box::new(BrowserLikeTransport {
            user_verified,
            calls,
        }),
        &state,
        &key,
    )
    .expect("valid stored key")
}

#[tokio::test]
async fn browser_uv_zero_is_refused_instead_of_returning_a_signature() {
    let calls = Arc::new(Mutex::new(0));
    let plugin = plugin(false, calls.clone());
    let kid = plugin.key_ids()[0].clone();
    let error = plugin
        .sign(&kid, b"payment", Algorithm::ES256, &StubAuth, &NoopProgress)
        .await
        .expect_err("UV=0 must not produce a signature");
    assert!(matches!(error, WscdError::AuthRequired), "{error:?}");
    assert_eq!(*calls.lock().unwrap(), 1, "one assertion was attempted");
}

#[tokio::test]
async fn unguaranteed_fresh_uv_is_refused_before_the_assertion() {
    let calls = Arc::new(Mutex::new(0));
    let plugin = plugin(true, calls.clone());
    let kid = plugin.key_ids()[0].clone();
    let error = plugin
        .sign_with_factors(
            &kid,
            b"payment",
            Algorithm::ES256,
            &SignOptions {
                require_fresh_user_authentication: true,
                host_verified_factor: None,
            },
            &StubAuth,
            &NoopProgress,
        )
        .await
        .expect_err("the browser cannot guarantee fresh UV");
    assert!(matches!(error, WscdError::Unsupported { .. }), "{error:?}");
    assert_eq!(
        *calls.lock().unwrap(),
        0,
        "fresh-auth refusal must happen before signing"
    );
}
