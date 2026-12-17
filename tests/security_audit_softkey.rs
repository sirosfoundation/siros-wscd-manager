#![cfg(any(feature = "plugin-softkey", feature = "plugin-softkey-pure"))]

use std::sync::{Arc, Mutex};

use siros_wscd_manager::plugins::softkey::{KeyBackingStore, SoftkeyPlugin};
use siros_wscd_manager::{
    Algorithm, AuthCallback, DestroyLifecycleRequest, FactorKind, NoopProgress,
    RegisterLifecycleRequest, Result, Secret, WscdError, WscdPlugin,
};

struct UnusedAuth;

#[async_trait::async_trait]
impl AuthCallback for UnusedAuth {
    async fn request_pin(&self, _plugin_id: &str) -> Result<Secret> {
        unreachable!("softkey does not request a PIN")
    }

    async fn request_webauthn_assertion(
        &self,
        _plugin_id: &str,
        _challenge: &[u8],
        _rp_id: &str,
        _allowed_credentials: &[Vec<u8>],
    ) -> Result<Vec<u8>> {
        unreachable!("softkey does not request WebAuthn")
    }
}

#[derive(Clone, Default)]
struct SharedBacking {
    bytes: Arc<Mutex<Option<Vec<u8>>>>,
    fail_writes: Arc<Mutex<bool>>,
}

impl KeyBackingStore for SharedBacking {
    fn write_container(&self, container: &[u8]) -> std::io::Result<()> {
        if *self.fail_writes.lock().unwrap() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Other,
                "injected durable write failure",
            ));
        }
        *self.bytes.lock().unwrap() = Some(container.to_vec());
        Ok(())
    }

    fn read_container(&self) -> std::io::Result<Option<Vec<u8>>> {
        Ok(self.bytes.lock().unwrap().clone())
    }
}

/// M5: a failed durable delete is an error and the key remains usable for a
/// later retry; it is never reported as an unqualified successful cleanup.
#[tokio::test]
async fn injected_delete_write_failure_fails_closed_and_rolls_back() {
    let backing = SharedBacking::default();
    let plugin = SoftkeyPlugin::with_backing_store(Arc::new(backing.clone())).unwrap();
    let key = plugin
        .generate_key(Algorithm::ES256, &UnusedAuth, &NoopProgress)
        .await
        .unwrap();

    *backing.fail_writes.lock().unwrap() = true;
    let error = plugin.delete_key(&key.kid).await.unwrap_err();
    assert!(matches!(error, WscdError::UnconfirmedCleanup { .. }));
    assert_eq!(plugin.list_keys().await.unwrap().len(), 1);

    *backing.fail_writes.lock().unwrap() = false;
    plugin.delete_key(&key.kid).await.unwrap();
    let restarted = SoftkeyPlugin::with_backing_store(Arc::new(backing)).unwrap();
    assert!(restarted.list_keys().await.unwrap().is_empty());
}

/// M5: lifecycle destruction writes the final key-free snapshot, so a restart
/// cannot resurrect the destroyed private key.
#[tokio::test]
async fn lifecycle_destroy_survives_restart_without_resurrecting_keys() {
    let backing = SharedBacking::default();
    let plugin = SoftkeyPlugin::with_backing_store(Arc::new(backing.clone())).unwrap();
    plugin
        .register_lifecycle(
            &RegisterLifecycleRequest {
                plugin_id: "softkey".into(),
                context_id: "ctx".into(),
                factor_kind: FactorKind::RawSign,
                algorithm: Algorithm::ES256,
            },
            &UnusedAuth,
            &NoopProgress,
        )
        .await
        .unwrap();
    assert_eq!(plugin.list_keys().await.unwrap().len(), 1);

    plugin
        .destroy_lifecycle(
            &DestroyLifecycleRequest {
                plugin_id: "softkey".into(),
                context_id: "ctx".into(),
                mode: siros_wscd_manager::DestroyMode::LocalOnly,
                reason: None,
            },
            &UnusedAuth,
            &NoopProgress,
        )
        .await
        .unwrap();

    let restarted = SoftkeyPlugin::with_backing_store(Arc::new(backing)).unwrap();
    assert!(restarted.list_keys().await.unwrap().is_empty());
}

/// C1: configuring the legacy plaintext file path without BOTH explicit
/// opt-ins refuses registration. The export+caller-wrap path is unaffected.
#[cfg(all(feature = "native", not(feature = "wasm")))]
#[test]
fn plaintext_file_backing_refuses_without_development_opt_in() {
    let manager =
        siros_wscd_manager::ffi::FfiWscdManager::new(siros_wscd_manager::ffi::FfiWscdConfig {
            default_plugin: "softkey".into(),
            softkey_keys_file: "/tmp/opencode/should-not-be-created-softkey-keys.json".into(),
            allow_plaintext_softkey_file: false,
        });
    let error = manager.register_softkey_plugin().unwrap_err();
    assert!(error.to_string().contains("plaintext softkey file backing"));
}

/// M5/C1 defense in depth: when the development file backing is explicitly
/// enabled, its atomic output is owner-only rather than umask-dependent.
#[cfg(unix)]
#[test]
fn development_file_backing_uses_owner_only_permissions() {
    use siros_wscd_manager::plugins::softkey::FileKeyBackingStore;
    use std::os::unix::fs::PermissionsExt as _;

    let path = std::env::temp_dir().join(format!(
        "wscd-security-audit-mode-{}-{}.json",
        std::process::id(),
        std::thread::current().name().unwrap_or("test")
    ));
    let _ = std::fs::remove_file(&path);
    FileKeyBackingStore::new(path.clone())
        .write_container(b"development-only")
        .unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    std::fs::remove_file(path).unwrap();
}
