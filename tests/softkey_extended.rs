/// Softkey plugin extended integration tests
///
/// Covers gaps not addressed in tests/integration.rs:
///   - EdDSA (Ed25519) key generation and signing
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

        // After rotation the context should still be active
        assert_eq!(rotated.state, LifecycleState::Active);

        let status = manager
            .lifecycle_status("softkey", ctx)
            .await
            .expect("status after rotate");
        assert_eq!(status.state, LifecycleState::Active);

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

    /// ES256 and ES384 keys in one store each sign with their own curve,
    /// whatever algorithm the caller passes.
    #[tokio::test]
    async fn softkey_es256_and_es384_keys_coexist() {
        let plugin = SoftkeyPlugin::new();
        let p256 = plugin
            .generate_key(Algorithm::ES256, &StubAuth, &NoopProgress)
            .await
            .unwrap();
        let p384 = plugin
            .generate_key(Algorithm::ES384, &StubAuth, &NoopProgress)
            .await
            .unwrap();
        for (kid, len) in [(&p256.kid, 64), (&p384.kid, 96)] {
            for passed in [Algorithm::ES256, Algorithm::ES384] {
                let sig = plugin
                    .sign(kid, b"x", passed, &StubAuth, &NoopProgress)
                    .await
                    .unwrap();
                assert_eq!(sig.0.len(), len, "{kid} signed with {passed}");
            }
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
