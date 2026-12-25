//! Two things the individual plugin test suites cannot check on their own:
//! how [`WscdManager`] decides *which* plugin serves an operation, and
//! whether the plugins agree with each other about the [`WscdPlugin`]
//! contract.
//!
//! Both matter because the manager is the only thing standing between a
//! caller's `kid` and the backend that holds the corresponding private key.
//! A resolution bug does not fail loudly — it signs with a real key that is
//! simply the wrong one, and the caller learns about it when a verifier
//! rejects the credential.

use async_trait::async_trait;
use std::sync::{Arc, Mutex};

use siros_wscd_manager::callbacks::{AuthCallback, NoopProgress, ProgressCallback};
use siros_wscd_manager::config::WscdConfig;
use siros_wscd_manager::error::{Result, WscdError};
use siros_wscd_manager::manager::WscdManager;
use siros_wscd_manager::plugins::softkey::SoftkeyPlugin;
use siros_wscd_manager::traits::WscdPlugin;
use siros_wscd_manager::types::{
    Algorithm, AttestationChain, AuthMethod, CertificationLevel, GeneratedKey, KeyForm, KeyId,
    KeyInfo, KeyStorageType, Secret, SecurityProperties, Signature,
};

struct StubAuth;

#[async_trait]
impl AuthCallback for StubAuth {
    async fn request_pin(&self, _plugin_id: &str) -> Result<Secret> {
        Ok(Secret(b"1234".to_vec()))
    }
    async fn request_webauthn_assertion(
        &self,
        _plugin_id: &str,
        _challenge: &[u8],
        _rp_id: &str,
        _allowed_credentials: &[Vec<u8>],
    ) -> Result<Vec<u8>> {
        Err(WscdError::Unsupported {
            plugin: "stub".into(),
            op: "webauthn".into(),
        })
    }
}

/// A plugin that does nothing but record which of its methods the manager
/// called. Every operation succeeds, so a routing test fails on the *wrong
/// plugin having been asked*, not on an error — which is the shape the real
/// bug takes.
struct RecordingPlugin {
    id: String,
    calls: Mutex<Vec<String>>,
}

impl RecordingPlugin {
    fn new(id: &str) -> Arc<Self> {
        Arc::new(Self {
            id: id.to_string(),
            calls: Mutex::new(Vec::new()),
        })
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    fn record(&self, op: &str) {
        self.calls.lock().unwrap().push(op.to_string());
    }
}

#[async_trait]
impl WscdPlugin for RecordingPlugin {
    fn id(&self) -> &str {
        &self.id
    }
    fn display_name(&self) -> &str {
        &self.id
    }
    fn auth_method(&self) -> AuthMethod {
        AuthMethod::None
    }

    fn supported_key_forms(&self) -> Vec<KeyForm> {
        // What its fabricated ES256-shaped `public_key_jwk` claims to be.
        vec![KeyForm::Ec2]
    }

    async fn generate_key(
        &self,
        _algorithm: Algorithm,
        _auth: &dyn AuthCallback,
        _progress: &dyn ProgressCallback,
    ) -> Result<GeneratedKey> {
        self.record("generate_key");
        Ok(GeneratedKey {
            kid: KeyId(format!("{}-key", self.id)),
            public_key_jwk: serde_json::json!({ "kty": "EC", "plugin": self.id }),
        })
    }

    async fn sign(
        &self,
        _kid: &KeyId,
        _data: &[u8],
        _algorithm: Algorithm,
        _auth: &dyn AuthCallback,
        _progress: &dyn ProgressCallback,
    ) -> Result<Signature> {
        self.record("sign");
        Ok(Signature(self.id.as_bytes().to_vec()))
    }

    async fn list_keys(&self) -> Result<Vec<KeyInfo>> {
        self.record("list_keys");
        Ok(vec![])
    }

    async fn attestation_chain(&self, _kid: &KeyId) -> Result<Option<AttestationChain>> {
        self.record("attestation_chain");
        Ok(None)
    }

    async fn delete_key(&self, _kid: &KeyId) -> Result<()> {
        self.record("delete_key");
        Ok(())
    }

    async fn export_public_key(&self, _kid: &KeyId) -> Result<serde_json::Value> {
        self.record("export_public_key");
        Ok(serde_json::json!({ "plugin": self.id }))
    }

    fn security_properties(&self, _kid: &KeyId) -> Result<SecurityProperties> {
        self.record("security_properties");
        Ok(SecurityProperties {
            key_storage: KeyStorageType::Software,
            user_authentication: vec![],
            certification: CertificationLevel::Unattested,
            amr: vec![self.id.clone()],
        })
    }
}

/// The documented resolution chain (see [`WscdManager`]'s doc comment):
/// per-key binding, then per-operation default, then the global default.
///
/// Untested until now, and the failure mode is the worst one this crate has:
/// a signature produced with a real key that is not the key the caller named.
/// Nothing errors, nothing logs; the credential simply fails verification
/// wherever it is eventually presented. Each of the three levels is asserted
/// with the other two pointing somewhere else, so an inverted precedence
/// cannot pass by coincidence.
#[tokio::test]
async fn resolution_prefers_key_binding_then_operation_default_then_global() {
    let bound = RecordingPlugin::new("bound");
    let per_op = RecordingPlugin::new("per-op");
    let global = RecordingPlugin::new("global");

    let mut config = WscdConfig {
        default_plugin: "global".into(),
        ..Default::default()
    };
    config
        .operation_defaults
        .insert("sign".into(), "per-op".into());
    config
        .key_bindings
        .insert(KeyId("bound-key".into()), "bound".into());

    let mut manager = WscdManager::new(config);
    manager.register_plugin(bound.clone());
    manager.register_plugin(per_op.clone());
    manager.register_plugin(global.clone());

    // 1. A key with an explicit binding goes there, even though "sign" has
    //    its own default.
    let sig = manager
        .sign(
            &KeyId("bound-key".into()),
            b"x",
            Algorithm::ES256,
            &StubAuth,
            &NoopProgress,
        )
        .await
        .unwrap();
    assert_eq!(
        sig.0, b"bound",
        "a per-key binding must win over everything"
    );

    // 2. An unbound key falls to the per-operation default, not the global.
    let sig = manager
        .sign(
            &KeyId("unbound-key".into()),
            b"x",
            Algorithm::ES256,
            &StubAuth,
            &NoopProgress,
        )
        .await
        .unwrap();
    assert_eq!(sig.0, b"per-op");

    // 3. An operation with no per-operation default falls to the global one.
    let jwk = manager
        .export_public_key(&KeyId("unbound-key".into()))
        .await
        .unwrap();
    assert_eq!(jwk["plugin"], "global");

    assert_eq!(bound.calls(), vec!["sign"]);
    assert_eq!(per_op.calls(), vec!["sign"]);
    assert_eq!(global.calls(), vec!["export_public_key"]);
}

/// Generating a key must bind it to the plugin that produced it, and
/// deleting it must release that binding.
///
/// The binding is what makes `sign(kid)` reach the right backend when more
/// than one plugin is registered — the WASM manager runs softkey and FIDO2
/// side by side and relies on exactly this. A stale binding left behind
/// after a delete is worse than useless: the kid can be reissued by another
/// plugin later and would then be routed to the plugin that no longer has it.
#[tokio::test]
async fn generate_binds_the_key_to_its_plugin_and_delete_releases_it() {
    let a = RecordingPlugin::new("a");
    let b = RecordingPlugin::new("b");
    let mut manager = WscdManager::new(WscdConfig {
        default_plugin: "a".into(),
        ..Default::default()
    });
    manager.register_plugin(a.clone());
    manager.register_plugin(b.clone());

    // Explicitly generate on the non-default plugin.
    let gen = manager
        .generate_key_with_plugin("b", Algorithm::ES256, &StubAuth, &NoopProgress)
        .await
        .unwrap();
    assert_eq!(
        manager
            .config()
            .key_bindings
            .get(&gen.kid)
            .map(String::as_str),
        Some("b"),
    );

    // Signing that key reaches "b", not the default "a".
    let sig = manager
        .sign(&gen.kid, b"x", Algorithm::ES256, &StubAuth, &NoopProgress)
        .await
        .unwrap();
    assert_eq!(
        sig.0, b"b",
        "the binding recorded at generation must be used"
    );

    manager.delete_key(&gen.kid).await.unwrap();
    assert!(
        !manager.config().key_bindings.contains_key(&gen.kid),
        "a deleted key must not leave its plugin binding behind"
    );

    // Naming a plugin that was never registered is an error rather than a
    // fallback to whatever happens to be the default.
    assert!(manager
        .generate_key_with_plugin("nope", Algorithm::ES256, &StubAuth, &NoopProgress)
        .await
        .is_err());
}

/// A misconfigured `default_plugin` must fail, not quietly pick the only
/// plugin that happens to be registered.
///
/// Silently substituting would mean a config typo routes every key to a
/// backend the operator did not choose — plausibly a software key store
/// where a hardware one was intended, with no error anywhere to say so.
#[tokio::test]
async fn an_unregistered_default_plugin_is_an_error_not_a_fallback() {
    let mut manager = WscdManager::new(WscdConfig {
        default_plugin: "hardware".into(),
        ..Default::default()
    });
    manager.register_plugin(Arc::new(SoftkeyPlugin::new()));

    let err = manager
        .generate_key(Algorithm::ES256, &StubAuth, &NoopProgress)
        .await
        .expect_err("an unknown default plugin must not silently resolve");
    assert!(matches!(err, WscdError::NoPlugin { .. }), "got {err:?}");

    assert!(manager
        .sign(
            &KeyId("k".into()),
            b"x",
            Algorithm::ES256,
            &StubAuth,
            &NoopProgress
        )
        .await
        .is_err());
    assert!(manager.security_properties(&KeyId("k".into())).is_err());
}

/// Every plugin must report an unknown key the same way.
///
/// `WscdManager` and the FFI layer above it map `KeyNotFound` to a distinct
/// host-visible error; a plugin that instead answered `Unsupported`, or
/// worse `Ok`, would make "this key was never enrolled here" indistinguishable
/// from "this backend cannot do that at all" — the two call for opposite
/// recovery (re-enroll vs. pick another plugin). Run as a sweep so a plugin
/// added later has to join the same contract.
#[tokio::test]
async fn unknown_keys_are_reported_uniformly_across_plugins() {
    let unknown = KeyId("no-such-key".into());

    // The FIDO2 transport is deliberately one that panics: none of these
    // calls may reach the authenticator at all. Asking hardware to look for a
    // key the plugin already knows nothing about is a user-visible tap
    // prompt for an operation that cannot succeed.
    struct UnreachableTransport;

    #[async_trait]
    impl siros_wscd_manager::callbacks::Ctap2Transport for UnreachableTransport {
        async fn ctap2_send_command(&self, _command: &[u8]) -> Result<Vec<u8>> {
            panic!("an unknown key must be rejected without touching the authenticator");
        }
    }

    let plugins: Vec<Arc<dyn WscdPlugin>> = vec![
        Arc::new(SoftkeyPlugin::new()),
        Arc::new(
            siros_wscd_manager::plugins::fido2_sign::Fido2SignPlugin::new(Box::new(
                UnreachableTransport,
            )),
        ),
    ];

    for plugin in plugins {
        let id = plugin.id().to_string();

        let err = plugin
            .sign(&unknown, b"x", Algorithm::ES256, &StubAuth, &NoopProgress)
            .await
            .expect_err(&format!("{id}: sign on an unknown key must fail"));
        assert!(
            matches!(err, WscdError::KeyNotFound { .. }),
            "{id}: sign gave {err:?}"
        );

        let err = plugin
            .export_public_key(&unknown)
            .await
            .expect_err(&format!(
                "{id}: export_public_key on an unknown key must fail"
            ));
        assert!(
            matches!(err, WscdError::KeyNotFound { .. }),
            "{id}: export_public_key gave {err:?}"
        );

        let err = plugin.security_properties(&unknown).expect_err(&format!(
            "{id}: security_properties on an unknown key must fail"
        ));
        assert!(
            matches!(err, WscdError::KeyNotFound { .. }),
            "{id}: security_properties gave {err:?}"
        );

        let err = plugin
            .delete_key(&unknown)
            .await
            .expect_err(&format!("{id}: delete_key on an unknown key must fail"));
        assert!(
            matches!(err, WscdError::KeyNotFound { .. }),
            "{id}: delete_key gave {err:?}"
        );

        // Lifecycle contexts follow the same rule: an unknown context is
        // KeyNotFound, not a default-constructed status.
        if plugin.supports_lifecycle() {
            let err = plugin
                .lifecycle_status("no-such-context")
                .await
                .expect_err(&format!(
                    "{id}: lifecycle_status on an unknown context must fail"
                ));
            assert!(
                matches!(err, WscdError::KeyNotFound { .. }),
                "{id}: lifecycle_status gave {err:?}"
            );
        }
    }
}

/// The default `WscdPlugin` methods must refuse rather than pretend.
///
/// `import_key` and the four lifecycle operations have trait-level defaults
/// that return `Unsupported`. A plugin that does not override them must
/// surface that, because the manager's `migrate_key` decides between
/// "migrated" and "re-enrollment required" on `supports_import()` alone — if
/// the default ever returned `Ok`, a migration would report success while no
/// key had been created anywhere.
#[tokio::test]
async fn trait_defaults_refuse_unimplemented_operations() {
    let plugin = RecordingPlugin::new("minimal");
    assert!(!plugin.supports_import());
    assert!(!plugin.supports_lifecycle());

    let err = plugin
        .import_key(Algorithm::ES256, &StubAuth, &NoopProgress)
        .await
        .expect_err("the default import_key must refuse");
    assert!(matches!(err, WscdError::Unsupported { .. }), "got {err:?}");

    assert!(plugin.lifecycle_status("ctx").await.is_err());
    assert!(
        plugin.calls().is_empty(),
        "no backend call should have happened"
    );
}

/// Proves `apple-se` coexists on one manager with a second, independently
/// registered plugin - leifj wants it proven that a device's own native
/// Secure Enclave plugin can coexist with key-attestation-style key
/// generation on a pluggable backend simultaneously, rather than assuming
/// it is the only plugin registered. `softkey` stands in for "a second
/// pluggable backend" here (e.g. `fido2`/a YubiKey would make the same
/// point, but reproducing the real previewSign CTAP2 protocol in a fake
/// transport is a much larger undertaking than this coexistence check
/// warrants - nothing about what this test proves is specific to softkey
/// vs. fido2: both are ordinary `WscdPlugin` registrations with their own
/// independent key registry, which is exactly the property under test).
///
/// Note: WIA's own native attestation (`AppAttestProvider`/
/// `NativeAttestationProvider` on the Swift side, backed by
/// `DCAppAttestService`) has no Rust/`WscdManager` component at all - it is
/// a separate code path by design (see `apple_secure_enclave.rs`'s module
/// doc comment) - so there is no literal "WIA plugin" to register
/// alongside `apple-se` here. What IS directly testable, and what this
/// proves, is that `AppleSecureEnclavePlugin` makes no exclusivity
/// assumption anywhere in its registration or operation paths: it never
/// touches global/shared state outside its own `Mutex<PluginState>`, and
/// `register_apple_secure_enclave_plugin` (`src/ffi.rs`) registers it via
/// the exact same `WscdManager::register_plugin` every other plugin uses.
#[cfg(feature = "plugin-apple-se")]
#[tokio::test]
async fn apple_se_coexists_with_a_second_independently_registered_plugin() {
    use siros_wscd_manager::plugins::apple_secure_enclave::AppleSecureEnclavePlugin;
    use siros_wscd_manager::SecureEnclaveCallback;

    struct FakeSecureEnclave;

    #[async_trait]
    impl SecureEnclaveCallback for FakeSecureEnclave {
        async fn generate_key(
            &self,
            _key_tag: &str,
            _require_user_presence: bool,
        ) -> Result<siros_wscd_manager::SecureEnclavePublicKey> {
            self.public_key(_key_tag).await
        }
        async fn public_key(
            &self,
            _key_tag: &str,
        ) -> Result<siros_wscd_manager::SecureEnclavePublicKey> {
            use p256::elliptic_curve::sec1::ToSec1Point;
            let key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
            let point = p256::PublicKey::from(key.verifying_key()).to_sec1_point(false);
            Ok(siros_wscd_manager::SecureEnclavePublicKey {
                x: point.x().unwrap().to_vec(),
                y: point.y().unwrap().to_vec(),
            })
        }
        async fn sign(&self, _key_tag: &str, data: &[u8]) -> Result<Vec<u8>> {
            use p256::ecdsa::signature::Signer as _;
            let key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
            let signature: p256::ecdsa::Signature = key.sign(data);
            Ok(signature.to_bytes().to_vec())
        }
        async fn delete_key(&self, _key_tag: &str) -> Result<()> {
            Ok(())
        }
    }

    let mut manager = WscdManager::new(WscdConfig {
        default_plugin: "softkey".into(),
        ..Default::default()
    });
    manager.register_plugin(Arc::new(SoftkeyPlugin::new()));
    let se_plugin = Arc::new(AppleSecureEnclavePlugin::new(Box::new(FakeSecureEnclave)));
    manager.register_plugin(se_plugin.clone());

    // Generate on each plugin explicitly - both coexist on the one manager
    // instance without either registration disturbing the other. apple-se
    // generates through its POLICY-carrying entry (issue #185: the generic
    // policy-less path refuses) and binds - the FFI entry
    // `generate_secure_enclave_key`'s own pattern.
    let soft_key = manager
        .generate_key_with_plugin("softkey", Algorithm::ES256, &StubAuth, &NoopProgress)
        .await
        .expect("softkey generation must still work with apple-se also registered");
    let se_key = se_plugin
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
        .expect("apple-se generation must still work with softkey also registered");
    manager
        .bind_keys("apple-se", [se_key.kid.clone()])
        .expect("the policy-carrying generation's key must bind to its plugin");

    // Each key routes to its OWN plugin, not the other's.
    let soft_sig = manager
        .sign(
            &soft_key.kid,
            b"x",
            Algorithm::ES256,
            &StubAuth,
            &NoopProgress,
        )
        .await
        .unwrap();
    assert_ne!(
        soft_sig.0,
        b"apple-se-signed".to_vec(),
        "a softkey-generated key must not be routed to the apple-se plugin"
    );
    let se_sig = manager
        .sign(
            &se_key.kid,
            b"x",
            Algorithm::ES256,
            &StubAuth,
            &NoopProgress,
        )
        .await
        .unwrap();
    assert_eq!(se_sig.0.len(), 64);
    assert_ne!(se_sig.0, soft_sig.0);

    // `list_keys` aggregates across both, proving neither plugin's registry
    // silently swallowed the other's keys.
    let all_keys = manager.list_keys().await.unwrap();
    assert!(all_keys
        .iter()
        .any(|k| k.kid == soft_key.kid && k.plugin_id == "softkey"));
    assert!(all_keys
        .iter()
        .any(|k| k.kid == se_key.kid && k.plugin_id == "apple-se"));

    // Deleting one must not disturb the other.
    manager.delete_key(&soft_key.kid).await.unwrap();
    assert!(manager.export_public_key(&se_key.kid).await.is_ok());
}

/// A plugin asked for an algorithm it cannot make refuses with
/// `Unsupported`, before touching hardware, and never makes a key for a
/// different algorithm instead. Before this was checked, previewSign
/// answered an ES384 request with an ARKG-P256 key.
#[tokio::test]
async fn plugins_refuse_algorithms_they_cannot_make() {
    struct UnreachableTransport;

    #[async_trait]
    impl siros_wscd_manager::callbacks::Ctap2Transport for UnreachableTransport {
        async fn ctap2_send_command(&self, _command: &[u8]) -> Result<Vec<u8>> {
            panic!("an unsupported algorithm must be refused without touching the authenticator");
        }
    }

    let cases: Vec<(Arc<dyn WscdPlugin>, Vec<Algorithm>)> = vec![
        (
            Arc::new(SoftkeyPlugin::new()),
            // Ed448 is an OKP-form algorithm but has no implementation:
            // refused, never made as the Ed25519 key its form-mates use.
            vec![Algorithm::Ed448, Algorithm::Bls12381G1Schnorr],
        ),
        (
            Arc::new(
                siros_wscd_manager::plugins::fido2_sign::Fido2SignPlugin::new(Box::new(
                    UnreachableTransport,
                )),
            ),
            vec![
                Algorithm::ES384,
                Algorithm::EdDSA,
                Algorithm::Ed25519,
                Algorithm::Ed448,
            ],
        ),
    ];

    for (plugin, refused) in cases {
        for algorithm in refused {
            let err = plugin
                .generate_key(algorithm, &StubAuth, &NoopProgress)
                .await
                .expect_err(&format!("{}: {algorithm} must be refused", plugin.id()));
            assert!(
                matches!(err, WscdError::Unsupported { .. }),
                "{}: {algorithm} gave {err:?}",
                plugin.id()
            );
        }
        assert!(plugin.list_keys().await.unwrap().is_empty());
    }
}

/// ES256 hardware keys and ES384 software keys on one manager. The
/// Secure Enclave refuses ES384, so a level-driven generation that lists
/// it first moves on to softkey; each key keeps its own algorithm.
#[cfg(feature = "plugin-apple-se")]
#[tokio::test]
async fn es384_requests_pass_over_the_secure_enclave_to_a_plugin_that_can_serve_them() {
    use siros_wscd_manager::plugins::apple_secure_enclave::AppleSecureEnclavePlugin;
    use siros_wscd_manager::SecureEnclaveCallback;

    struct FakeSecureEnclave;

    #[async_trait]
    impl SecureEnclaveCallback for FakeSecureEnclave {
        async fn generate_key(
            &self,
            key_tag: &str,
            _require_user_presence: bool,
        ) -> Result<siros_wscd_manager::SecureEnclavePublicKey> {
            self.public_key(key_tag).await
        }
        async fn public_key(
            &self,
            _key_tag: &str,
        ) -> Result<siros_wscd_manager::SecureEnclavePublicKey> {
            use p256::elliptic_curve::sec1::ToSec1Point;
            let key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
            let point = p256::PublicKey::from(key.verifying_key()).to_sec1_point(false);
            Ok(siros_wscd_manager::SecureEnclavePublicKey {
                x: point.x().unwrap().to_vec(),
                y: point.y().unwrap().to_vec(),
            })
        }
        async fn sign(&self, _key_tag: &str, data: &[u8]) -> Result<Vec<u8>> {
            use p256::ecdsa::signature::Signer as _;
            let key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
            let signature: p256::ecdsa::Signature = key.sign(data);
            Ok(signature.to_bytes().to_vec())
        }
        async fn delete_key(&self, _key_tag: &str) -> Result<()> {
            Ok(())
        }
    }

    let mut manager = WscdManager::new(WscdConfig {
        default_plugin: "softkey".into(),
        ..Default::default()
    });
    manager.register_plugin(Arc::new(SoftkeyPlugin::new()));
    manager.register_plugin(Arc::new(AppleSecureEnclavePlugin::new(Box::new(
        FakeSecureEnclave,
    ))));

    let err = manager
        .generate_key_with_plugin("apple-se", Algorithm::ES384, &StubAuth, &NoopProgress)
        .await
        .expect_err("the Secure Enclave is P-256 only");
    assert!(matches!(err, WscdError::Unsupported { .. }), "got {err:?}");

    let candidates = vec!["apple-se".to_string(), "softkey".to_string()];
    let es384 = manager
        .generate_key_for_level(
            CertificationLevel::Unattested,
            &candidates,
            Algorithm::ES384,
            &StubAuth,
            &NoopProgress,
        )
        .await
        .expect("softkey serves ES384");
    assert_eq!(es384.public_key_jwk["crv"], "P-384");
    // Issue #185: the Secure Enclave refuses the POLICY-LESS generic path
    // outright (its key shape bakes the host's user-presence choice, which
    // `generate_key_for_level` cannot carry), so ES256 passes over it
    // exactly like ES384 always did — a KA candidate that wants an
    // apple-se key goes through a policy-carrying entry of its own.
    let es256 = manager
        .generate_key_for_level(
            CertificationLevel::Unattested,
            &candidates,
            Algorithm::ES256,
            &StubAuth,
            &NoopProgress,
        )
        .await
        .expect("the candidate list still serves ES256");

    let keys = manager.list_keys().await.unwrap();
    let find = |kid: &KeyId| keys.iter().find(|k| &k.kid == kid).unwrap();
    assert_eq!(find(&es384.kid).plugin_id, "softkey");
    assert_eq!(find(&es256.kid).plugin_id, "softkey");
    assert_eq!(find(&es384.kid).algorithm, Algorithm::ES384);
    assert_eq!(find(&es256.kid).algorithm, Algorithm::ES256);

    let sig = manager
        .sign(&es384.kid, b"x", Algorithm::ES384, &StubAuth, &NoopProgress)
        .await
        .unwrap();
    assert_eq!(sig.0.len(), 96);
}

/// `supported_key_forms` must agree with what each plugin actually makes:
/// a plugin that generates a key of an algorithm lists that algorithm's
/// form, and a plugin that refuses EVERY algorithm of a form does not
/// list it. A wrong report is not a cosmetic bug — a host SDK orders
/// candidates (hardware first, software fallback) by this report before
/// generating, so a plugin listing a form it cannot serve is tried (and
/// its hardware refusal reaches the user), while a plugin omitting a
/// form it does serve is never tried at all.
#[tokio::test]
async fn supported_key_forms_agree_with_what_each_plugin_actually_makes() {
    struct UnreachableTransport;

    #[async_trait]
    impl siros_wscd_manager::callbacks::Ctap2Transport for UnreachableTransport {
        async fn ctap2_send_command(&self, _command: &[u8]) -> Result<Vec<u8>> {
            panic!("a form this plugin does not list must be refused without a ceremony");
        }
    }

    let softkey: Arc<dyn WscdPlugin> = Arc::new(SoftkeyPlugin::new());
    let fido2: Arc<dyn WscdPlugin> = Arc::new(
        siros_wscd_manager::plugins::fido2_sign::Fido2SignPlugin::new(Box::new(
            UnreachableTransport,
        )),
    );

    // softkey SERVES an algorithm of every form it lists, so prove it by
    // really generating one of each (Ed25519, not the legacy EdDSA, so
    // this doubles as the distinct-algorithm check).
    let softkey_forms = softkey.supported_key_forms();
    for algorithm in [Algorithm::ES256, Algorithm::Ed25519] {
        let generated = softkey
            .generate_key(algorithm, &StubAuth, &NoopProgress)
            .await
            .unwrap_or_else(|e| panic!("softkey must serve {algorithm}: {e}"));
        assert!(
            softkey_forms.contains(&algorithm.key_form()),
            "softkey lists {softkey_forms:?} but generated a {:?} key ({algorithm})",
            algorithm.key_form()
        );
        assert_eq!(
            generated.public_key_jwk["kty"],
            match algorithm.key_form() {
                KeyForm::Ec2 => "EC",
                KeyForm::Okp => "OKP",
                KeyForm::Akp => "AKP",
            },
            "the generated key's JWK kty must match the reported form"
        );
    }

    // fido2 REFUSES every algorithm of the forms it does not list: all
    // three OKP algorithms must be refused without touching the
    // authenticator, and OKP must not be in its report.
    let fido2_forms = fido2.supported_key_forms();
    assert!(
        !fido2_forms.contains(&KeyForm::Okp),
        "fido2 refuses every OKP algorithm, so it must not list the OKP form ({fido2_forms:?})"
    );
    for algorithm in [Algorithm::EdDSA, Algorithm::Ed25519, Algorithm::Ed448] {
        let err = fido2
            .generate_key(algorithm, &StubAuth, &NoopProgress)
            .await
            .expect_err(&format!("fido2 must refuse {algorithm}"));
        assert!(matches!(err, WscdError::Unsupported { .. }), "got {err:?}");
    }

    // And the forms it does list cover the algorithms it serves
    // (ES256 and the BLS key binding key, both EC2-form — asserted via
    // the algorithm table, since generating a BLS key needs 5.8-alpha
    // hardware).
    for algorithm in [Algorithm::ES256, Algorithm::Bls12381G1Schnorr] {
        assert!(
            fido2_forms.contains(&algorithm.key_form()),
            "fido2 lists {fido2_forms:?} but serves {algorithm} ({:?})",
            algorithm.key_form()
        );
    }
}

/// The manager surfaces each plugin's own form report by id, and refuses
/// an id nothing registered under — same fail-closed shape as every
/// other plugin-addressed operation.
#[tokio::test]
async fn manager_reports_each_plugins_forms_by_id() {
    let mut manager = WscdManager::new(WscdConfig {
        default_plugin: "softkey".into(),
        ..Default::default()
    });
    manager.register_plugin(Arc::new(SoftkeyPlugin::new()));

    let forms = manager
        .supported_key_forms("softkey")
        .expect("the registered plugin's report");
    assert_eq!(forms, vec![KeyForm::Ec2, KeyForm::Okp]);

    let err = manager
        .supported_key_forms("no-such-plugin")
        .expect_err("an unregistered id must not resolve");
    assert!(matches!(err, WscdError::NoPlugin { .. }), "got {err:?}");
}
