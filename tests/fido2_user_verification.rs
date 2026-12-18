#![cfg(feature = "plugin-fido2")]

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use siros_wscd_manager::callbacks::{AuthCallback, Ctap2Transport, NoopProgress};
use siros_wscd_manager::plugins::fido2_sign::Fido2SignPlugin;
use siros_wscd_manager::preview_sign_protocol::{encode_get_assertion_response, SignResult};
use siros_wscd_manager::traits::WscdPlugin;
use siros_wscd_manager::types::{Algorithm, KeyId, Secret};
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
        }))
    }

    fn performs_user_verification(&self) -> bool {
        true
    }
}

fn plugin(user_verified: bool, calls: Arc<Mutex<usize>>) -> Fido2SignPlugin {
    let state = serde_json::json!({
        "keys": [{
            "kid": "browser-key",
            "credential_id": [1],
            "key_handle": [2],
            "key_algorithm": "ES256",
            "pub_x": vec![1; 32],
            "pub_y": vec![2; 32],
            "algorithm": -65539,
            "attestation_object": [],
            "has_dedicated_hardware_chain": false,
            "client_data_hash": [],
            "arkg_kh_and_ctx": null,
            "created_at": 0
        }],
        "lifecycle": {}
    });
    Fido2SignPlugin::from_state(
        Box::new(BrowserLikeTransport {
            user_verified,
            calls,
        }),
        &serde_json::to_vec(&state).expect("state JSON"),
    )
    .expect("valid stored key")
}

#[tokio::test]
async fn browser_uv_zero_is_refused_instead_of_returning_a_signature() {
    let calls = Arc::new(Mutex::new(0));
    let plugin = plugin(false, calls.clone());
    let error = plugin
        .sign(
            &KeyId("browser-key".into()),
            b"payment",
            Algorithm::ES256,
            &StubAuth,
            &NoopProgress,
        )
        .await
        .expect_err("UV=0 must not produce a signature");
    assert!(matches!(error, WscdError::AuthRequired), "{error:?}");
    assert_eq!(*calls.lock().unwrap(), 1, "one assertion was attempted");
}

#[tokio::test]
async fn browser_uv_one_can_return_a_signature() {
    let calls = Arc::new(Mutex::new(0));
    let plugin = plugin(true, calls);
    let signature = plugin
        .sign(
            &KeyId("browser-key".into()),
            b"payment",
            Algorithm::ES256,
            &StubAuth,
            &NoopProgress,
        )
        .await
        .expect("UV=1 assertion");
    assert_eq!(signature.0.len(), 64);
}

#[tokio::test]
async fn unguaranteed_fresh_uv_is_refused_before_the_assertion() {
    let calls = Arc::new(Mutex::new(0));
    let plugin = plugin(true, calls.clone());
    let error = plugin
        .sign_with_factors(
            &KeyId("browser-key".into()),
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
