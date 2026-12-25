#![cfg(feature = "plugin-apple-se")]

use async_trait::async_trait;
use base64ct::{Base64UrlUnpadded, Encoding};
use sha2::Digest as _;
use siros_wscd_manager::callbacks::{AppAttestAssertion, SecureEnclavePublicKey};
use siros_wscd_manager::plugins::apple_secure_enclave::AppleSecureEnclavePlugin;
use siros_wscd_manager::types::{AttestationFormat, CertificationLevel, KeyStorageType};
use siros_wscd_manager::{NoopProgress, Result, SecureEnclaveCallback, WscdError, WscdPlugin};

struct FakeEnclave {
    assertion: Option<AppAttestAssertion>,
}

fn public_key() -> SecureEnclavePublicKey {
    use p256::elliptic_curve::sec1::ToSec1Point as _;
    let signing = p256::ecdsa::SigningKey::from_slice(&[1u8; 32]).unwrap();
    let point = p256::PublicKey::from(signing.verifying_key()).to_sec1_point(false);
    SecureEnclavePublicKey {
        x: point.x().unwrap().to_vec(),
        y: point.y().unwrap().to_vec(),
    }
}

#[async_trait]
impl SecureEnclaveCallback for FakeEnclave {
    async fn generate_key(
        &self,
        _key_tag: &str,
        _require_user_presence: bool,
    ) -> Result<SecureEnclavePublicKey> {
        Ok(public_key())
    }
    async fn public_key(&self, _key_tag: &str) -> Result<SecureEnclavePublicKey> {
        Ok(public_key())
    }
    async fn sign(&self, _key_tag: &str, _data: &[u8]) -> Result<Vec<u8>> {
        Ok(vec![0; 64])
    }
    async fn delete_key(&self, _key_tag: &str) -> Result<()> {
        Ok(())
    }
    async fn assert_key(
        &self,
        _key_tag: &str,
        client_data_hash: &[u8],
    ) -> Result<AppAttestAssertion> {
        match &self.assertion {
            Some(assertion) => Ok(AppAttestAssertion {
                key_id: assertion.key_id.clone(),
                assertion: assertion.assertion.clone(),
            }),
            None => Err(WscdError::Unsupported {
                plugin: "apple-se".into(),
                op: format!("no App Attest key for {} bytes", client_data_hash.len()),
            }),
        }
    }
}

fn plugin(assertion: Option<AppAttestAssertion>) -> AppleSecureEnclavePlugin {
    AppleSecureEnclavePlugin::new(Box::new(FakeEnclave { assertion }))
}

#[tokio::test]
async fn app_attest_assertion_binds_the_secure_enclave_key_thumbprint() {
    let plugin = plugin(Some(AppAttestAssertion {
        key_id: b"app-attest-key-id".to_vec(),
        assertion: b"DCAppAttestService assertion".to_vec(),
    }));
    let key = plugin
        .generate_key_with_policy(
            siros_wscd_manager::KeyPolicy {
                user_authentication_methods: vec![
                    siros_wscd_manager::KeyPolicy::USER_PRESENCE.to_string()
                ],
                authentication_validity_seconds: 0,
                unlocked_device_required: false,
            },
            &NoopProgress,
        )
        .await
        .expect("Secure Enclave key");
    let chain = plugin
        .attestation_chain(&key.kid)
        .await
        .expect("assertion path")
        .expect("provisioned App Attest key produces evidence");
    assert_eq!(chain.format, AttestationFormat::Opaque);
    assert!(chain.certificates.is_empty());

    let evidence: serde_json::Value =
        serde_json::from_slice(&chain.opaque_attestation).expect("assertion envelope");
    assert_eq!(evidence["type"], "apple_app_attest_assertion");
    assert_eq!(evidence["version"], 1);
    assert_eq!(evidence["key_jwk_thumbprint"], key.kid.as_str());
    let domain = Base64UrlUnpadded::decode_vec(evidence["domain"].as_str().unwrap()).unwrap();
    let challenge = Base64UrlUnpadded::decode_vec(evidence["challenge"].as_str().unwrap()).unwrap();
    assert_eq!(domain, b"siros-wscd-apple-se-v1");
    assert_eq!(challenge.len(), 32);
    assert_eq!(
        Base64UrlUnpadded::decode_vec(evidence["app_attest_key_id"].as_str().unwrap()).unwrap(),
        b"app-attest-key-id"
    );
    assert_eq!(
        Base64UrlUnpadded::decode_vec(evidence["assertion"].as_str().unwrap()).unwrap(),
        b"DCAppAttestService assertion"
    );
    let mut hash = sha2::Sha256::new();
    hash.update(&domain);
    hash.update(&challenge);
    hash.update(key.kid.as_str().as_bytes());
    assert_eq!(chain.client_data_hash, hash.finalize().to_vec());

    // Assertion evidence is useful to a verifier but is not proof of the
    // key's hardware residence, so it must not inflate certification.
    let properties = plugin.security_properties(&key.kid).unwrap();
    assert_eq!(properties.key_storage, KeyStorageType::Hardware);
    assert_eq!(properties.certification, CertificationLevel::Unattested);
}

#[tokio::test]
async fn unavailable_app_attest_degrades_to_no_evidence() {
    let plugin = plugin(None);
    let key = plugin
        .generate_key_with_policy(
            siros_wscd_manager::KeyPolicy {
                user_authentication_methods: Vec::new(),
                authentication_validity_seconds: 0,
                unlocked_device_required: false,
            },
            &NoopProgress,
        )
        .await
        .unwrap();
    assert!(plugin.attestation_chain(&key.kid).await.unwrap().is_none());
    assert_eq!(
        plugin.security_properties(&key.kid).unwrap().certification,
        CertificationLevel::Unattested
    );
}
