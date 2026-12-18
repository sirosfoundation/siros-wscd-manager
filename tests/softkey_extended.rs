/// Softkey plugin extended integration tests
///
/// Covers gaps not addressed in tests/integration.rs:
///   - EdDSA (Ed25519) key generation and signing
///   - the fully-specified Ed25519 name, generate/sign/verify + the
///     Ed448 refusal on both generation and container load
///   - export_public_key JWK fields (EC and OKP)
///   - container-based import roundtrip
///   - attestation_chain returns None for software keys
///   - multi-key: ES256 and EdDSA coexist and sign independently
///   - rotate_lifecycle via WscdManager produces new key context
///   - container with multiple algorithms survives full roundtrip
///   - ES384 keys: generation, verifiable signatures, JWK, lifecycle, and
///     coexistence with ES256 keys
#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use siros_wscd_manager::callbacks::{AuthCallback, NoopProgress};
    use siros_wscd_manager::config::WscdConfig;
    use siros_wscd_manager::error::{Result, WscdError};
    use siros_wscd_manager::manager::WscdManager;
    use siros_wscd_manager::plugins::softkey::SoftkeyPlugin;
    use siros_wscd_manager::traits::WscdPlugin;
    use siros_wscd_manager::types::{
        ActivateLifecycleRequest, Algorithm, DestroyLifecycleRequest, DestroyMode, FactorKind,
        KeyInfo, LifecycleState, RegisterLifecycleRequest, RotateLifecycleRequest, Secret,
    };
    use std::sync::Arc;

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

    // ─── EdDSA generate and sign ─────────────────────────────────────────────

    #[tokio::test]
    async fn softkey_eddsa_generate_and_sign() {
        let plugin = SoftkeyPlugin::new();
        let auth = StubAuth;
        let progress = NoopProgress;

        let key = plugin
            .generate_key(Algorithm::EdDSA, &auth, &progress)
            .await
            .expect("EdDSA key generation");

        assert!(!key.kid.0.is_empty());

        let sig = plugin
            .sign(
                &key.kid,
                b"hello ed25519",
                Algorithm::EdDSA,
                &auth,
                &progress,
            )
            .await
            .expect("EdDSA sign");

        // Ed25519 produces a fixed-size 64-byte signature
        assert_eq!(
            sig.0.len(),
            64,
            "Ed25519 signature must be exactly 64 bytes"
        );
    }

    /// `Ed25519` — the fully-specified name (RFC 8037 §3.1, wmp-core
    /// §5.4a) for what the legacy `EdDSA` has always meant here — must
    /// behave identically: generate, produce a JWK with `kty` `OKP` /
    /// `crv` `Ed25519`, sign, and verify under the exported public key.
    /// Distinct from `Ed448`, which softkey refuses (no implementation).
    #[tokio::test]
    async fn softkey_ed25519_generate_sign_and_verify() {
        use base64ct::{Base64UrlUnpadded, Encoding};

        let plugin = SoftkeyPlugin::new();
        let auth = StubAuth;
        let progress = NoopProgress;

        let key = plugin
            .generate_key(Algorithm::Ed25519, &auth, &progress)
            .await
            .expect("Ed25519 key generation");
        assert_eq!(key.public_key_jwk["kty"], "OKP");
        assert_eq!(key.public_key_jwk["crv"], "Ed25519");

        let sig = plugin
            .sign(
                &key.kid,
                b"hello ed25519",
                Algorithm::Ed25519,
                &auth,
                &progress,
            )
            .await
            .expect("Ed25519 sign");
        assert_eq!(
            sig.0.len(),
            64,
            "Ed25519 signature must be exactly 64 bytes"
        );

        // Verify under the exported public key: the kid is the RFC 7638
        // thumbprint of that JWK, so this also proves the recorded key
        // and the signing key are the same key.
        let jwk = plugin
            .export_public_key(&key.kid)
            .await
            .expect("export_public_key");
        let x = Base64UrlUnpadded::decode_vec(jwk["x"].as_str().expect("x is a string"))
            .expect("x decodes");
        let verifying = ed25519_dalek::VerifyingKey::from_bytes(
            &x.try_into().expect("an Ed25519 public key is 32 bytes"),
        )
        .expect("a valid Ed25519 public key");
        use ed25519_dalek::Verifier;
        let signature =
            ed25519_dalek::Signature::from_slice(&sig.0).expect("a 64-byte Ed25519 signature");
        verifying
            .verify(b"hello ed25519", &signature)
            .expect("the signature must verify under the exported key");

        // The same key must be recorded under the name it was asked for.
        let keys = plugin.list_keys().await.expect("list_keys");
        assert_eq!(
            keys.iter()
                .find(|k| k.kid == key.kid)
                .expect("the generated key is listed")
                .algorithm,
            Algorithm::Ed25519
        );

        // And Ed448 — the OTHER fully-specified Edwards name — is
        // refused, never silently made as this Ed25519 key: on generation
        // AND on load, so a container naming it fails rather than loading
        // its `d` bytes as an Ed25519 key.
        let err = plugin
            .generate_key(Algorithm::Ed448, &auth, &progress)
            .await
            .expect_err("softkey has no Ed448 implementation");
        assert!(matches!(err, WscdError::Unsupported { .. }), "got {err:?}");

        let container: serde_json::Value =
            serde_json::from_slice(&plugin.export_container().unwrap()).unwrap();
        let mut ed448_named = container["keys"][0].clone();
        ed448_named["algorithm"] = "Ed448".into();
        let ed448_named =
            serde_json::to_vec(&serde_json::json!({ "keys": [ed448_named] })).unwrap();
        // A container naming Ed448 imports (record loading is lazy) but
        // the key must be UNUSABLE: loading it for a sign dispatches on
        // the record's own algorithm name and refuses with Unsupported,
        // never reading the `d` bytes as an Ed25519 key.
        let restored = SoftkeyPlugin::from_container(&ed448_named).unwrap();
        let kid = restored.key_ids()[0].clone();
        let err = restored
            .sign(&kid, b"x", Algorithm::Ed448, &auth, &progress)
            .await
            .expect_err("an Ed448-named record must be unusable");
        assert!(matches!(err, WscdError::Unsupported { .. }), "got {err:?}");
    }

    // ─── export_public_key — P-256 ───────────────────────────────────────────

    #[tokio::test]
    async fn softkey_export_public_key_ec() {
        let plugin = SoftkeyPlugin::new();
        let auth = StubAuth;
        let progress = NoopProgress;

        let key = plugin
            .generate_key(Algorithm::ES256, &auth, &progress)
            .await
            .expect("ES256 key gen");

        let jwk: serde_json::Value = plugin
            .export_public_key(&key.kid)
            .await
            .expect("export_public_key");

        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], "P-256");
        assert!(jwk["x"].is_string(), "x coordinate required");
        assert!(jwk["y"].is_string(), "y coordinate required");
        assert!(
            jwk.get("d").is_none(),
            "private scalar must not be exported"
        );
    }

    // ─── export_public_key — Ed25519 (OKP) ───────────────────────────────────

    #[tokio::test]
    async fn softkey_export_public_key_eddsa() {
        let plugin = SoftkeyPlugin::new();
        let auth = StubAuth;
        let progress = NoopProgress;

        let key = plugin
            .generate_key(Algorithm::EdDSA, &auth, &progress)
            .await
            .expect("EdDSA key gen");

        let jwk: serde_json::Value = plugin
            .export_public_key(&key.kid)
            .await
            .expect("export_public_key");

        assert_eq!(jwk["kty"], "OKP");
        assert_eq!(jwk["crv"], "Ed25519");
        assert!(jwk["x"].is_string(), "public key bytes required");
        assert!(jwk.get("d").is_none(), "private key must not be exported");
    }

    // ─── container import: key generated in one instance, signed in another ──

    #[tokio::test]
    async fn softkey_import_via_container() {
        let auth = StubAuth;
        let progress = NoopProgress;
        let src = SoftkeyPlugin::new();

        let key = src
            .generate_key(Algorithm::ES256, &auth, &progress)
            .await
            .expect("generate");

        let container = src.export_container().expect("export");
        let dst = SoftkeyPlugin::from_container(&container).expect("from_container");

        let sig = dst
            .sign(&key.kid, b"roundtrip", Algorithm::ES256, &auth, &progress)
            .await
            .expect("sign after import");

        assert!(!sig.0.is_empty());
    }

    // ─── attestation_chain returns None for software keys ────────────────────

    #[tokio::test]
    async fn softkey_attestation_chain_is_none() {
        let plugin = SoftkeyPlugin::new();
        let auth = StubAuth;
        let progress = NoopProgress;

        let key = plugin
            .generate_key(Algorithm::ES256, &auth, &progress)
            .await
            .expect("generate");

        let chain = plugin
            .attestation_chain(&key.kid)
            .await
            .expect("attestation_chain should not error");

        assert!(chain.is_none(), "softkey has no hardware attestation");
    }

    // ─── multi-key: ES256 and EdDSA coexist and sign independently ───────────

    #[tokio::test]
    async fn softkey_multi_key_sign_independently() {
        let plugin = SoftkeyPlugin::new();
        let auth = StubAuth;
        let progress = NoopProgress;

        let k1 = plugin
            .generate_key(Algorithm::ES256, &auth, &progress)
            .await
            .expect("k1 ES256");
        let k2 = plugin
            .generate_key(Algorithm::EdDSA, &auth, &progress)
            .await
            .expect("k2 EdDSA");

        assert_ne!(k1.kid.0, k2.kid.0, "kid collision");

        let s1 = plugin
            .sign(&k1.kid, b"msg-for-k1", Algorithm::ES256, &auth, &progress)
            .await
            .expect("sign k1");
        let s2 = plugin
            .sign(&k2.kid, b"msg-for-k2", Algorithm::EdDSA, &auth, &progress)
            .await
            .expect("sign k2");

        assert!(!s1.0.is_empty());
        assert!(!s2.0.is_empty());
        assert_ne!(s1.0, s2.0);

        let keys: Vec<KeyInfo> = plugin.list_keys().await.expect("list");
        assert_eq!(keys.len(), 2);
        assert!(keys.iter().any(|k| k.kid == k1.kid));
        assert!(keys.iter().any(|k| k.kid == k2.kid));
    }

    // ─── rotate_lifecycle via WscdManager ────────────────────────────────────

    #[tokio::test]
    async fn softkey_rotate_lifecycle_via_manager() {
        let mut manager = WscdManager::new(WscdConfig::default());
        manager.register_plugin(Arc::new(SoftkeyPlugin::new()));

        let auth = StubAuth;
        let progress = NoopProgress;
        let ctx = "ctx-rotate-extended";

        let reg = manager
            .register_lifecycle(
                &RegisterLifecycleRequest {
                    plugin_id: "softkey".into(),
                    context_id: ctx.into(),
                    factor_kind: FactorKind::Opaque,
                    algorithm: Algorithm::ES256,
                },
                &auth,
                &progress,
            )
            .await
            .expect("register");

        assert_eq!(reg.state, LifecycleState::Registered);

        manager
            .activate_lifecycle(
                &ActivateLifecycleRequest {
                    plugin_id: "softkey".into(),
                    context_id: ctx.into(),
                },
                &auth,
                &progress,
            )
            .await
            .expect("activate");

        let rotated = manager
            .rotate_lifecycle(
                &RotateLifecycleRequest {
                    plugin_id: "softkey".into(),
                    context_id: ctx.into(),
                    algorithm: Algorithm::ES256,
                },
                &auth,
                &progress,
            )
            .await
            .expect("rotate");

        // Rotation replaces the key and therefore returns every lifecycle
        // plugin to Registered; softkey must not bypass re-activation by
        // keeping an Active context alive (#143).
        assert_eq!(rotated.state, LifecycleState::Registered);

        let status = manager
            .lifecycle_status("softkey", ctx)
            .await
            .expect("status after rotate");
        assert_eq!(status.state, LifecycleState::Registered);

        manager
            .activate_lifecycle(
                &ActivateLifecycleRequest {
                    plugin_id: "softkey".into(),
                    context_id: ctx.into(),
                },
                &auth,
                &progress,
            )
            .await
            .expect("the rotated context can be explicitly reactivated");
        assert_eq!(
            manager
                .lifecycle_status("softkey", ctx)
                .await
                .expect("status after reactivation")
                .state,
            LifecycleState::Active
        );

        // Tear down
        manager
            .destroy_lifecycle(
                &DestroyLifecycleRequest {
                    plugin_id: "softkey".into(),
                    context_id: ctx.into(),
                    mode: DestroyMode::LocalOnly,
                    reason: None,
                },
                &auth,
                &progress,
            )
            .await
            .expect("destroy");
    }

    // ─── re-registering an already-registered context purges the stale key ───
    // (mirrors the same fix in preview_sign.rs's register_lifecycle: Enroll
    // tapped twice without an intervening Destroy used to just overwrite
    // key_ids, silently orphaning the old key in state.keys forever.)

    #[tokio::test]
    async fn softkey_double_register_purges_stale_key() {
        let mut manager = WscdManager::new(WscdConfig::default());
        manager.register_plugin(Arc::new(SoftkeyPlugin::new()));

        let auth = StubAuth;
        let progress = NoopProgress;
        let ctx = "ctx-double-register";

        manager
            .register_lifecycle(
                &RegisterLifecycleRequest {
                    plugin_id: "softkey".into(),
                    context_id: ctx.into(),
                    factor_kind: FactorKind::Opaque,
                    algorithm: Algorithm::ES256,
                },
                &auth,
                &progress,
            )
            .await
            .expect("first register");

        assert_eq!(
            manager.list_keys().await.expect("list after first").len(),
            1
        );

        manager
            .register_lifecycle(
                &RegisterLifecycleRequest {
                    plugin_id: "softkey".into(),
                    context_id: ctx.into(),
                    factor_kind: FactorKind::Opaque,
                    algorithm: Algorithm::ES256,
                },
                &auth,
                &progress,
            )
            .await
            .expect("second register");

        // The first key must be gone, not just superseded in lifecycle
        // tracking - only the newest key should be enumerable.
        assert_eq!(
            manager.list_keys().await.expect("list after second").len(),
            1
        );
    }

    // ─── container with multiple algorithms survives roundtrip ───────────────

    #[tokio::test]
    async fn softkey_container_multi_alg_roundtrip() {
        let plugin = SoftkeyPlugin::new();
        let auth = StubAuth;
        let progress = NoopProgress;

        let k1 = plugin
            .generate_key(Algorithm::ES256, &auth, &progress)
            .await
            .expect("k1");
        let k2 = plugin
            .generate_key(Algorithm::ES256, &auth, &progress)
            .await
            .expect("k2");
        let k3 = plugin
            .generate_key(Algorithm::EdDSA, &auth, &progress)
            .await
            .expect("k3");
        let k4 = plugin
            .generate_key(Algorithm::ES384, &auth, &progress)
            .await
            .expect("k4");

        let container = plugin.export_container().expect("export");
        let restored = SoftkeyPlugin::from_container(&container).expect("restore");

        let restored_keys: Vec<KeyInfo> = restored.list_keys().await.expect("list");
        assert_eq!(
            restored_keys.len(),
            4,
            "all 4 keys survive container roundtrip"
        );

        for (kid, alg) in [
            (&k1.kid, Algorithm::ES256),
            (&k2.kid, Algorithm::ES256),
            (&k3.kid, Algorithm::EdDSA),
            (&k4.kid, Algorithm::ES384),
        ] {
            assert!(
                restored_keys
                    .iter()
                    .any(|k| &k.kid == kid && k.algorithm == alg),
                "kid {} missing after restore",
                kid.0
            );
            restored
                .sign(kid, b"restore-check", alg, &auth, &progress)
                .await
                .unwrap_or_else(|e| panic!("sign after restore for {}: {}", kid.0, e));
        }
    }

    // ─── ES384 ───────────────────────────────────────────────────────────────

    fn p384_verifying_key(jwk: &serde_json::Value) -> p384::ecdsa::VerifyingKey {
        use base64ct::{Base64UrlUnpadded, Encoding};
        let coord = |name: &str| {
            let bytes = Base64UrlUnpadded::decode_vec(jwk[name].as_str().unwrap()).unwrap();
            assert_eq!(bytes.len(), 48, "P-384 {name} coordinate is 48 octets");
            bytes
        };
        let mut sec1 = vec![0x04];
        sec1.extend(coord("x"));
        sec1.extend(coord("y"));
        p384::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).unwrap()
    }

    /// An ES384 key signs with P-384 / SHA-384: a 96-octet `r || s` that
    /// verifies against the exported P-384 JWK, and a listing that says
    /// ES384.
    #[tokio::test]
    async fn softkey_es384_generate_sign_verify() {
        use p384::ecdsa::signature::Verifier;

        let plugin = SoftkeyPlugin::new();
        let key = plugin
            .generate_key(Algorithm::ES384, &StubAuth, &NoopProgress)
            .await
            .expect("ES384 key gen");
        assert_eq!(key.public_key_jwk["kty"], "EC");
        assert_eq!(key.public_key_jwk["crv"], "P-384");

        let exported = plugin.export_public_key(&key.kid).await.unwrap();
        assert_eq!(exported, key.public_key_jwk);
        assert!(exported.get("d").is_none());

        let data = b"header.payload";
        let sig = plugin
            .sign(&key.kid, data, Algorithm::ES384, &StubAuth, &NoopProgress)
            .await
            .unwrap();
        assert_eq!(sig.0.len(), 96, "ES384 raw signature is 96 octets");
        let sig = p384::ecdsa::Signature::from_slice(&sig.0).unwrap();
        p384_verifying_key(&exported)
            .verify(data, &sig)
            .expect("an ES384 signature verifies with SHA-384 over the input");

        let listed = plugin.list_keys().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].algorithm, Algorithm::ES384);
    }

    /// M2: ES256 and ES384 keys coexist, but a mismatched request is
    /// rejected instead of being mislabeled as the caller's algorithm.
    #[tokio::test]
    async fn softkey_es256_and_es384_keys_coexist_and_reject_mismatches() {
        let plugin = SoftkeyPlugin::new();
        let p256 = plugin
            .generate_key(Algorithm::ES256, &StubAuth, &NoopProgress)
            .await
            .unwrap();
        let p384 = plugin
            .generate_key(Algorithm::ES384, &StubAuth, &NoopProgress)
            .await
            .unwrap();
        for (kid, stored, wrong, len) in [
            (&p256.kid, Algorithm::ES256, Algorithm::ES384, 64),
            (&p384.kid, Algorithm::ES384, Algorithm::ES256, 96),
        ] {
            let sig = plugin
                .sign(kid, b"x", stored, &StubAuth, &NoopProgress)
                .await
                .unwrap();
            assert_eq!(sig.0.len(), len);
            assert!(
                plugin
                    .sign(kid, b"x", wrong, &StubAuth, &NoopProgress)
                    .await
                    .is_err(),
                "{kid} accepted mismatched {wrong}"
            );
        }
    }

    /// Lifecycle register and rotate make keys of the requested algorithm.
    #[tokio::test]
    async fn softkey_lifecycle_uses_the_requested_algorithm() {
        let plugin = SoftkeyPlugin::new();
        plugin
            .register_lifecycle(
                &RegisterLifecycleRequest {
                    plugin_id: "softkey".into(),
                    context_id: "ctx".into(),
                    factor_kind: FactorKind::RawSign,
                    algorithm: Algorithm::ES384,
                },
                &StubAuth,
                &NoopProgress,
            )
            .await
            .unwrap();
        plugin
            .rotate_lifecycle(
                &RotateLifecycleRequest {
                    plugin_id: "softkey".into(),
                    context_id: "ctx".into(),
                    algorithm: Algorithm::ES384,
                },
                &StubAuth,
                &NoopProgress,
            )
            .await
            .unwrap();
        let keys = plugin.list_keys().await.unwrap();
        assert_eq!(keys.len(), 2);
        assert!(keys.iter().all(|k| k.algorithm == Algorithm::ES384));
    }

    /// A container naming an algorithm this build does not know fails to
    /// load; it is never read as ES256. Containers written before ES384
    /// existed still load.
    #[tokio::test]
    async fn softkey_container_algorithm_names_are_checked() {
        let plugin = SoftkeyPlugin::new();
        let key = plugin
            .generate_key(Algorithm::ES256, &StubAuth, &NoopProgress)
            .await
            .unwrap();
        let container: serde_json::Value =
            serde_json::from_slice(&plugin.export_container().unwrap()).unwrap();
        let stored = container["keys"][0].clone();
        assert_eq!(
            stored["algorithm"], "ES256",
            "the name on the wire is unchanged"
        );

        // The pre-lifecycle bare-array shape, as an older build wrote it.
        let legacy = serde_json::to_vec(&serde_json::json!([stored.clone()])).unwrap();
        let restored = SoftkeyPlugin::from_container(&legacy).unwrap();
        assert_eq!(
            restored.list_keys().await.unwrap()[0].algorithm,
            Algorithm::ES256
        );
        restored
            .sign(&key.kid, b"x", Algorithm::ES256, &StubAuth, &NoopProgress)
            .await
            .unwrap();

        let mut unknown = stored;
        unknown["algorithm"] = "ES999".into();
        let unknown = serde_json::to_vec(&serde_json::json!({ "keys": [unknown] })).unwrap();
        assert!(SoftkeyPlugin::from_container(&unknown).is_err());
    }
}
