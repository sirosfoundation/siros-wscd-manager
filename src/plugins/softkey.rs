use async_trait::async_trait;
use base64ct::{Base64UrlUnpadded, Encoding};
use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::elliptic_curve::Generate;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::callbacks::{AuthCallback, ProgressCallback};
use crate::error::{Result, WscdError};
use crate::factors::FactorCapability;
use crate::plugins::LifecycleContext;
use crate::traits::WscdPlugin;
use crate::types::{
    ActivateLifecycleRequest, ActivationOutcome, DestroyLifecycleRequest, DestructionOutcome,
    RegisterLifecycleRequest, RegistrationOutcome, RotateLifecycleRequest, RotationOutcome,
};
use crate::types::{
    Algorithm, AttestationChain, AuthMethod, CertificationLevel, FactorKind, GeneratedKey, KeyForm,
    KeyId, KeyInfo, KeyStorageType, LifecycleState, MigrationResult, OperationProgress,
    SecurityProperties, Signature,
};

/// Software-based WSCD plugin with an export+wrap persistence contract.
///
/// Keys (ES256, ES384 or Ed25519, recorded per key) are serialized as
/// plaintext ONLY for the caller's privatedata-spec/JWE wrapping layer, which
/// seals them with passkey-PRF-derived keys. wscd-manager deliberately does
/// not duplicate that sealing layer. The legacy plaintext file backing is
/// compiled only for development/tests.
/// The WSCD's own durable backing for the softkey plugin's key
/// container. The plugin's process memory is a CACHE of this, never the
/// source of truth: every mutation ([`WscdPlugin::generate_key`],
/// `delete_key`) writes the full container through BEFORE the mutating
/// call returns - a generated key is durable the moment it exists,
/// whatever later happens to the flow that requested it (the 2026-11-14
/// on-device loss: the fold into the host's container waited for a
/// flow-completion export, an app restart fell in the window, and the
/// stored credential outlived its own bound key - unrecoverable, every
/// later presentation failed "key not resolvable" forever).
///
/// The container bytes are exactly [`SoftkeyPlugin::export_container`]'s
/// output (the `ExportedContainer` shape, backwards-compatible to the
/// bare array) - one blob, written whole, atomically from the
/// implementation's own perspective. Non-file backings (a database row,
/// an OS keystore, a remote store) implement the same two operations.
///
/// Write failures fail the mutation. Deletion and lifecycle cleanup never
/// report unqualified success until the durable snapshot excludes the key.
pub trait KeyBackingStore: Send + Sync {
    /// The full container as [`SoftkeyPlugin::export_container`] produces
    /// it. Write it durably - atomically, from an observer's
    /// perspective - or report the failure.
    fn write_container(&self, container: &[u8]) -> std::io::Result<()>;

    /// The container as last written, or None when the backing has never
    /// seen one (a first boot). Read exactly what a prior write stored.
    fn read_container(&self) -> std::io::Result<Option<Vec<u8>>>;
}

/// Development/test-only plaintext file backing (`plugins.softkey.keys_file`),
/// written 0600 with file+parent fsync and atomic rename. Never a production
/// persistence path: use export followed by caller-side privatedata/JWE wrap.
#[cfg(any(test, feature = "dev-plaintext-softkey-file"))]
pub struct FileKeyBackingStore {
    path: std::path::PathBuf,
}

#[cfg(any(test, feature = "dev-plaintext-softkey-file"))]
impl FileKeyBackingStore {
    pub fn new(path: std::path::PathBuf) -> Self {
        Self { path }
    }
}

#[cfg(any(test, feature = "dev-plaintext-softkey-file"))]
impl KeyBackingStore for FileKeyBackingStore {
    fn write_container(&self, container: &[u8]) -> std::io::Result<()> {
        use std::io::Write as _;

        let parent = self
            .path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."));
        std::fs::create_dir_all(parent)?;
        let tmp = self.path.with_extension("tmp");
        let mut options = std::fs::OpenOptions::new();
        options.create(true).truncate(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(container)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, &self.path)?;
        #[cfg(unix)]
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    }

    fn read_container(&self) -> std::io::Result<Option<Vec<u8>>> {
        match std::fs::read(&self.path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
}

pub struct SoftkeyPlugin {
    inner: Mutex<SoftkeyState>,
    lifecycle: Mutex<HashMap<String, LifecycleContext>>,
    /// The WSCD's own durable backing (config: `plugins.softkey.keys_file`).
    /// When set, every mutation writes the full container through INSIDE
    /// the mutating critical section - see [`KeyBackingStore`]'s doc
    /// comment for the invariant. None: the historic volatile behaviour
    /// (tests, and hosts that own durability themselves through
    /// export/import).
    backing: Option<std::sync::Arc<dyn KeyBackingStore>>,
}

#[derive(Default)]
struct SoftkeyState {
    keys: HashMap<String, StoredKey>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredKey {
    #[zeroize(skip)]
    kid: String,
    /// Serialized by name (`"ES256"`, `"ES384"`, `"EdDSA"`, `"Ed25519"`,
    /// `"Ed448"`), the same strings containers have always held, so older
    /// containers load unchanged. A name this build does not know fails
    /// the load rather than being read as some other algorithm.
    #[zeroize(skip)]
    algorithm: Algorithm,
    /// Private key, base64url-encoded, in the algorithm's own encoding
    /// (see [`SoftSigningKey`]).
    d: String,
    #[zeroize(skip)]
    created_at: i64,
}

/// A software private key, of whichever algorithm its record names.
///
/// The one place in this plugin that knows which curve or scheme an
/// algorithm uses: generating, loading, signing and exporting a key all go
/// through it, so adding an algorithm means adding a variant here.
enum SoftSigningKey {
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    Ed25519(Ed25519SigningKey),
}

impl SoftSigningKey {
    /// A fresh key for `algorithm`, or `None` for one this plugin cannot
    /// make.
    fn generate(algorithm: Algorithm) -> Option<Self> {
        match algorithm {
            Algorithm::ES256 => Some(Self::P256(p256::ecdsa::SigningKey::generate())),
            Algorithm::ES384 => Some(Self::P384(p384::ecdsa::SigningKey::generate())),
            // `Ed25519` is the fully-specified name (RFC 8037 §3.1) for
            // what the legacy `EdDSA` has always meant here; both make
            // the same key. Ed448 is a DIFFERENT curve (RFC 8032) with no
            // implementation in this crate: refused (`None`), never made
            // as an Ed25519 key.
            Algorithm::EdDSA | Algorithm::Ed25519 => Some(Self::Ed25519(
                Ed25519SigningKey::generate(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng)),
            )),
            // A BBS key binding key must live on BLS12-381 G1; there is no
            // software implementation here, and a key on another curve
            // would produce a credential that cannot be presented.
            Algorithm::Bls12381G1Schnorr | Algorithm::Ed448 => None,
        }
    }

    fn load(stored: &StoredKey) -> Result<Self> {
        let d = Zeroizing::new(
            Base64UrlUnpadded::decode_vec(&stored.d)
                .map_err(|e| WscdError::Crypto(e.to_string()))?,
        );
        let invalid = |e: &dyn std::fmt::Display| {
            WscdError::Crypto(format!("invalid {} private key: {e}", stored.algorithm))
        };
        match stored.algorithm {
            Algorithm::ES256 => p256::SecretKey::from_slice(&d)
                .map(|k| Self::P256(k.into()))
                .map_err(|e| invalid(&e)),
            Algorithm::ES384 => p384::SecretKey::from_slice(&d)
                .map(|k| Self::P384(k.into()))
                .map_err(|e| invalid(&e)),
            Algorithm::EdDSA | Algorithm::Ed25519 => {
                if d.len() != 32 {
                    return Err(invalid(&"expected 32 octets"));
                }
                let mut bytes = Zeroizing::new([0u8; 32]);
                bytes.copy_from_slice(&d);
                Ok(Self::Ed25519(Ed25519SigningKey::from_bytes(&bytes)))
            }
            Algorithm::Bls12381G1Schnorr | Algorithm::Ed448 => Err(WscdError::Unsupported {
                plugin: "softkey".to_string(),
                op: format!("load a {} key", stored.algorithm),
            }),
        }
    }

    /// The private key in the encoding [`Self::load`] reads.
    fn secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(match self {
            Self::P256(k) => k.to_bytes().to_vec(),
            Self::P384(k) => k.to_bytes().to_vec(),
            Self::Ed25519(k) => k.as_bytes().to_vec(),
        })
    }

    /// Signs `data` (hashed by the algorithm's own digest for ECDSA).
    /// ECDSA signatures are raw `r || s`, as JWS (RFC 7518 §3.4) uses.
    fn sign(&self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::P256(k) => {
                let sig: p256::ecdsa::Signature = k.sign(data);
                sig.to_bytes().to_vec()
            }
            Self::P384(k) => {
                let sig: p384::ecdsa::Signature = k.sign(data);
                sig.to_bytes().to_vec()
            }
            Self::Ed25519(k) => k.sign(data).to_bytes().to_vec(),
        }
    }

    fn public_jwk(&self) -> Result<serde_json::Value> {
        match self {
            Self::P256(k) => {
                let point = p256::PublicKey::from(k.verifying_key()).to_sec1_point(false);
                ec_public_jwk("P-256", point.x(), point.y())
            }
            Self::P384(k) => {
                let point = p384::PublicKey::from(k.verifying_key()).to_sec1_point(false);
                ec_public_jwk("P-384", point.x(), point.y())
            }
            Self::Ed25519(k) => Ok(serde_json::json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "x": Base64UrlUnpadded::encode_string(&k.verifying_key().to_bytes()),
            })),
        }
    }
}

/// An EC public key JWK from its affine coordinates, whatever the curve.
fn ec_public_jwk(
    crv: &str,
    x: Option<impl AsRef<[u8]>>,
    y: Option<impl AsRef<[u8]>>,
) -> Result<serde_json::Value> {
    let x = x.ok_or_else(|| WscdError::Crypto("missing x coordinate".into()))?;
    let y = y.ok_or_else(|| WscdError::Crypto("missing y coordinate".into()))?;
    Ok(serde_json::json!({
        "kty": "EC",
        "crv": crv,
        "x": Base64UrlUnpadded::encode_string(x.as_ref()),
        "y": Base64UrlUnpadded::encode_string(y.as_ref()),
    }))
}

/// Wire shape for [`SoftkeyPlugin::export_container`]/[`SoftkeyPlugin::from_container`] -
/// snapshots the stored keys and the plugin's separate `lifecycle` map
/// (context ID -> which keys it owns) in one blob, mirroring
/// `Fido2SignPlugin`'s `ExportedPluginState`, so `destroyLifecycle`/
/// `rotateLifecycle` still work against a restored plugin after a process
/// restart, not just `listKeys`. `lifecycle` defaults to empty on
/// deserialize so a blob exported before this field existed still loads
/// (with no lifecycle contexts, matching the old behavior exactly).
#[derive(Serialize, Deserialize)]
struct ExportedContainer {
    keys: Vec<StoredKey>,
    #[serde(default)]
    lifecycle: HashMap<String, LifecycleContext>,
}

#[derive(Serialize)]
struct ExportedContainerRef<'a> {
    keys: Vec<&'a StoredKey>,
    lifecycle: &'a HashMap<String, LifecycleContext>,
}

impl SoftkeyPlugin {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(SoftkeyState::default()),
            lifecycle: Mutex::new(HashMap::new()),
            backing: None,
        }
    }

    /// The WSCD-owned durable form: the plugin over a backing store,
    /// seeded from it when it has ever been written (a None read is a
    /// first boot - an empty plugin). See [`KeyBackingStore`]'s doc
    /// comment for the invariant.
    pub fn with_backing_store(backing: std::sync::Arc<dyn KeyBackingStore>) -> Result<Self> {
        let mut plugin = Self::new();
        if let Some(bytes) = backing
            .read_container()
            .map_err(|e| WscdError::Serialization(format!("backing unreadable: {e}")))?
        {
            plugin = Self::from_container(&bytes)?;
        }
        plugin.backing = Some(backing);
        Ok(plugin)
    }

    /// The file-backed form (`plugins.softkey.keys_file`).
    #[cfg(any(test, feature = "dev-plaintext-softkey-file"))]
    pub fn with_keys_file(keys_file: std::path::PathBuf) -> Result<Self> {
        eprintln!(
            "SECURITY WARNING: plaintext softkey file backing is for development/tests only; production persistence MUST use export_container followed by caller-side privatedata/JWE wrapping"
        );
        Self::with_backing_store(std::sync::Arc::new(FileKeyBackingStore::new(keys_file)))
    }

    /// Write the complete prospective state durably, or return an error.
    /// Mutating callers roll back their in-memory change when this fails, so
    /// no API reports a deletion or lifecycle cleanup that a restart undoes.
    fn write_through(&self) -> Result<()> {
        let Some(backing) = &self.backing else {
            return Ok(());
        };
        let bytes = self.export_container()?;
        backing
            .write_container(&bytes)
            .map_err(|e| WscdError::UnconfirmedCleanup {
                plugin: "softkey".to_string(),
                reason: format!("durable container write failed: {e}"),
            })
    }

    /// Lock `inner`, recovering from poison instead of propagating it - see
    /// `FfiWscdManager::lock_inner`'s doc comment (src/ffi.rs) for why: a
    /// panic elsewhere while this lock is held must not permanently brick
    /// every subsequent call to this plugin for the life of the process.
    fn lock_inner(&self) -> std::sync::MutexGuard<'_, SoftkeyState> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Lock `lifecycle`, recovering from poison - see [`Self::lock_inner`].
    fn lock_lifecycle(&self) -> std::sync::MutexGuard<'_, HashMap<String, LifecycleContext>> {
        self.lifecycle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Import from a serialized container (for restoring state).
    pub fn from_container(container: &[u8]) -> Result<Self> {
        // Older containers are a bare `[StoredKey, ...]` array with no
        // lifecycle bookkeeping; newer ones are an `ExportedContainer`
        // object. Try the new shape first, falling back to the old one so
        // a container exported before this field existed still loads
        // (with no lifecycle contexts, matching the old behavior exactly).
        let (keys, lifecycle) = match serde_json::from_slice::<ExportedContainer>(container) {
            Ok(exported) => (exported.keys, exported.lifecycle),
            Err(_) => {
                let keys: Vec<StoredKey> = serde_json::from_slice(container)
                    .map_err(|e| WscdError::Serialization(e.to_string()))?;
                (keys, HashMap::new())
            }
        };
        let mut state = SoftkeyState::default();
        for key in keys {
            // The counter this used to repair on import is gone; identifiers
            // no longer come from an allocator, so there is nothing to
            // advance past. Keys keep whatever identifier they were given,
            // including `sw-N` from a build that did allocate sequentially.
            state.keys.insert(key.kid.clone(), key);
        }
        Ok(Self {
            inner: Mutex::new(state),
            lifecycle: Mutex::new(lifecycle),
            backing: None,
        })
    }

    /// Export the key container (plus lifecycle bookkeeping) as JSON bytes.
    /// The caller is responsible for encrypting this (JWE) before persisting.
    ///
    /// Locks `lifecycle` before `inner` - the same order `register_lifecycle`
    /// uses when it holds both at once, so the two can never deadlock against
    /// each other regardless of call interleaving.
    /// Ids of the keys this plugin holds, for `WscdManager::bind_keys`
    /// after a restore. Synchronous, unlike `WscdPlugin::list_keys`.
    pub fn key_ids(&self) -> Vec<KeyId> {
        let state = self.lock_inner();
        state.keys.keys().map(|k| KeyId(k.clone())).collect()
    }

    pub fn export_container(&self) -> Result<Zeroizing<Vec<u8>>> {
        let lifecycle = self.lock_lifecycle();
        let state = self.lock_inner();
        let exported = ExportedContainerRef {
            keys: state.keys.values().collect(),
            lifecycle: &lifecycle,
        };
        serde_json::to_vec(&exported)
            .map(Zeroizing::new)
            .map_err(|e| WscdError::Serialization(e.to_string()))
    }

    fn now_unix() -> i64 {
        crate::timeutil::now_unix()
    }
}

impl Default for SoftkeyPlugin {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl WscdPlugin for SoftkeyPlugin {
    fn id(&self) -> &str {
        "softkey"
    }

    fn display_name(&self) -> &str {
        "Software Key Store"
    }

    fn auth_method(&self) -> AuthMethod {
        AuthMethod::None
    }

    fn supported_key_forms(&self) -> Vec<KeyForm> {
        // ES256/ES384 (and a future software BLS key, if ever) are EC2;
        // EdDSA/Ed25519 is OKP. No AKP: no ML-DSA implementation here.
        vec![KeyForm::Ec2, KeyForm::Okp]
    }

    async fn generate_key(
        &self,
        algorithm: Algorithm,
        _auth: &dyn AuthCallback,
        progress: &dyn ProgressCallback,
    ) -> Result<GeneratedKey> {
        progress
            .on_progress(OperationProgress::Started {
                operation: "generate_key".to_string(),
            })
            .await;

        let key = SoftSigningKey::generate(algorithm).ok_or_else(|| WscdError::Unsupported {
            plugin: self.id().to_string(),
            op: format!("generate_key({algorithm})"),
        })?;
        let d_encoded = Base64UrlUnpadded::encode_string(&key.secret_bytes());
        let jwk_value = key.public_jwk()?;

        let kid = crate::plugins::jwk_thumbprint(&jwk_value)?;
        {
            let mut state = self.lock_inner();

            let now = Self::now_unix();

            let stored = StoredKey {
                kid: kid.clone(),
                algorithm,
                d: d_encoded,
                created_at: now,
            };
            if state.keys.contains_key(&kid) {
                return Err(WscdError::Plugin(format!(
                    "softkey already contains key {kid}"
                )));
            }
            state.keys.insert(kid.clone(), stored);
        }
        if let Err(error) = self.write_through() {
            self.lock_inner().keys.remove(&kid);
            return Err(error);
        }

        progress.on_progress(OperationProgress::Complete).await;

        Ok(GeneratedKey {
            kid: KeyId(kid),
            public_key_jwk: jwk_value,
        })
    }

    async fn sign(
        &self,
        kid: &KeyId,
        data: &[u8],
        algorithm: Algorithm,
        _auth: &dyn AuthCallback,
        progress: &dyn ProgressCallback,
    ) -> Result<Signature> {
        let sig_bytes = {
            let state = self.lock_inner();
            let stored = state
                .keys
                .get(kid.as_str())
                .ok_or_else(|| WscdError::KeyNotFound {
                    kid: kid.to_string(),
                })?;
            crate::security::require_algorithm(stored.algorithm, algorithm)?;
            SoftSigningKey::load(stored)?.sign(data)
        };
        progress
            .on_progress(OperationProgress::Started {
                operation: "sign".to_string(),
            })
            .await;

        progress.on_progress(OperationProgress::Complete).await;

        Ok(Signature(sig_bytes))
    }

    async fn list_keys(&self) -> Result<Vec<KeyInfo>> {
        let state = self.lock_inner();
        Ok(state
            .keys
            .values()
            .map(|k| KeyInfo {
                kid: KeyId(k.kid.clone()),
                algorithm: k.algorithm,
                plugin_id: "softkey".to_string(),
                created_at: k.created_at,
            })
            .collect())
    }

    async fn attestation_chain(&self, _kid: &KeyId) -> Result<Option<AttestationChain>> {
        // Software keys have no hardware attestation
        Ok(None)
    }

    async fn delete_key(&self, kid: &KeyId) -> Result<()> {
        let mut state = self.lock_inner();
        let removed = state
            .keys
            .remove(kid.as_str())
            .ok_or_else(|| WscdError::KeyNotFound {
                kid: kid.to_string(),
            })?;
        drop(state);
        if let Err(error) = self.write_through() {
            self.lock_inner()
                .keys
                .insert(kid.as_str().to_string(), removed);
            return Err(error);
        }
        Ok(())
    }

    async fn export_public_key(&self, kid: &KeyId) -> Result<serde_json::Value> {
        let state = self.lock_inner();
        let stored = state
            .keys
            .get(kid.as_str())
            .ok_or_else(|| WscdError::KeyNotFound {
                kid: kid.to_string(),
            })?;

        SoftSigningKey::load(stored)?.public_jwk()
    }

    fn supports_import(&self) -> bool {
        true
    }

    async fn import_key(
        &self,
        algorithm: Algorithm,
        _auth: &dyn AuthCallback,
        progress: &dyn ProgressCallback,
    ) -> Result<MigrationResult> {
        // For import into softkey, we generate a fresh key (the old key's
        // credential binding is broken, so re-enrollment may be needed).
        // The caller (WscdManager) decides whether re-enrollment is required
        // based on the credential type.
        let generated = self.generate_key(algorithm, _auth, progress).await?;
        Ok(MigrationResult::Migrated {
            new_kid: generated.kid,
        })
    }

    /// A software key applies no user verification (SCAL1): it can never
    /// reach two TS12 categories, and says so rather than guessing.
    fn authentication_capability(&self, kid: &KeyId) -> Result<FactorCapability> {
        let state = self.lock_inner();
        if !state.keys.contains_key(kid.as_str()) {
            return Err(WscdError::KeyNotFound {
                kid: kid.to_string(),
            });
        }
        Ok(FactorCapability::cannot(
            "a software key applies no user verification and has no TS12 possession method",
        ))
    }

    fn security_properties(&self, kid: &KeyId) -> Result<SecurityProperties> {
        // Poison-recovering like every other method here; see
        // [`Self::lock_inner`]. This used to propagate the poison instead,
        // which made it the one call that stayed permanently broken after an
        // unrelated panic while the rest of the plugin recovered.
        let state = self.lock_inner();
        if !state.keys.contains_key(kid.as_str()) {
            return Err(WscdError::KeyNotFound {
                kid: kid.to_string(),
            });
        }
        Ok(SecurityProperties {
            key_storage: KeyStorageType::Software,
            user_authentication: vec![],
            certification: CertificationLevel::Unattested,
            amr: vec!["swk".to_string()],
        })
    }

    fn supports_lifecycle(&self) -> bool {
        true
    }

    fn lifecycle_entry(&self, context_id: &str) -> Option<(FactorKind, LifecycleState, i64)> {
        let lifecycle = self.lock_lifecycle();
        lifecycle
            .get(context_id)
            .map(|ctx| (ctx.factor_kind, ctx.state, ctx.updated_at))
    }

    async fn register_lifecycle(
        &self,
        request: &RegisterLifecycleRequest,
        auth: &dyn AuthCallback,
        progress: &dyn ProgressCallback,
    ) -> Result<RegistrationOutcome> {
        let generated = self.generate_key(request.algorithm, auth, progress).await?;
        let now = Self::now_unix();
        let outcome = {
            let mut lifecycle = self.lock_lifecycle();
            crate::plugins::register_lifecycle_context(
                &mut lifecycle,
                &request.context_id,
                request.factor_kind,
                generated.kid,
                now,
                |stale_ids| {
                    let mut state = self.lock_inner();
                    for stale_kid in stale_ids {
                        state.keys.remove(stale_kid.as_str());
                    }
                },
            )
        };
        self.write_through()?;
        Ok(outcome)
    }

    async fn activate_lifecycle(
        &self,
        request: &ActivateLifecycleRequest,
        _auth: &dyn AuthCallback,
        _progress: &dyn ProgressCallback,
    ) -> Result<ActivationOutcome> {
        let now = Self::now_unix();
        {
            let mut lifecycle = self.lock_lifecycle();
            crate::plugins::activate_lifecycle_context(&mut lifecycle, &request.context_id, now)?;
        }
        self.write_through()?;
        Ok(ActivationOutcome {
            context_id: request.context_id.clone(),
            state: LifecycleState::Active,
        })
    }

    async fn rotate_lifecycle(
        &self,
        request: &RotateLifecycleRequest,
        auth: &dyn AuthCallback,
        progress: &dyn ProgressCallback,
    ) -> Result<RotationOutcome> {
        let generated = self.generate_key(request.algorithm, auth, progress).await?;
        let now = Self::now_unix();
        let state = {
            let mut lifecycle = self.lock_lifecycle();
            crate::plugins::rotate_lifecycle_push_key(
                &mut lifecycle,
                &request.context_id,
                generated.kid,
                now,
            )?
            .state
        };
        // Unlike r2ps/fido2_sign, rotation here does not reset `state`: a
        // context that was Active stays Active straight through a key
        // rotation - see `rotate_lifecycle_push_key`'s doc comment.
        self.write_through()?;
        Ok(RotationOutcome {
            context_id: request.context_id.clone(),
            state,
        })
    }

    async fn destroy_lifecycle(
        &self,
        request: &DestroyLifecycleRequest,
        _auth: &dyn AuthCallback,
        _progress: &dyn ProgressCallback,
    ) -> Result<DestructionOutcome> {
        let key_ids = {
            let lifecycle = self.lock_lifecycle();
            lifecycle
                .get(&request.context_id)
                .map(|ctx| ctx.key_ids.clone())
                .ok_or_else(|| WscdError::KeyNotFound {
                    kid: request.context_id.clone(),
                })?
        };
        {
            let mut state = self.lock_inner();
            for kid in &key_ids {
                state.keys.remove(kid.as_str());
            }
        }
        let now = Self::now_unix();
        {
            let mut lifecycle = self.lock_lifecycle();
            if let Some(ctx) = lifecycle.get_mut(&request.context_id) {
                ctx.state = LifecycleState::Destroyed;
                ctx.updated_at = now;
                ctx.key_ids.clear();
            }
        }
        self.write_through()?;
        Ok(DestructionOutcome {
            context_id: request.context_id.clone(),
            state: LifecycleState::Destroyed,
            remote_performed: false,
        })
    }
}

#[cfg(test)]
mod container_persistence_tests {
    use super::*;
    use crate::callbacks::NoopProgress;

    struct UnusedAuth;

    #[async_trait]
    impl AuthCallback for UnusedAuth {
        async fn request_pin(&self, _plugin_id: &str) -> Result<crate::types::Secret> {
            panic!("auth should not be used by destroy_lifecycle/rotate_lifecycle");
        }
        async fn request_webauthn_assertion(
            &self,
            _plugin_id: &str,
            _challenge: &[u8],
            _rp_id: &str,
            _allowed_credentials: &[Vec<u8>],
        ) -> Result<Vec<u8>> {
            panic!("auth should not be used by destroy_lifecycle/rotate_lifecycle");
        }
    }

    /// A temp-dir backing-file helper for the invariance tests.
    fn temp_keys_file(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("softkey-invariant-{}-{}", name, std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir.join("keys.json")
    }

    /// THE INVARIANT: a generated key is durable BEFORE generate_key
    /// returns. The 2026-11-14 on-device loss (the Spherity PID
    /// credential): the fold into the host's container waited for a
    /// flow-completion export, an app restart fell in the window, and
    /// the stored credential outlived its own bound key - every later
    /// presentation failed "key not resolvable" forever.
    #[tokio::test]
    async fn a_generated_key_is_durable_before_generate_key_returns() {
        let keys_file = temp_keys_file("gen-durable");
        let _ = std::fs::remove_file(&keys_file);
        let plugin = SoftkeyPlugin::with_keys_file(keys_file.clone()).expect("plugin");

        let kid = plugin
            .generate_key(Algorithm::ES256, &UnusedAuth, &NoopProgress)
            .await
            .expect("generate")
            .kid;

        // A FRESH plugin instance over the same file (a process restart)
        // must see the key: the file was written BEFORE generate returned.
        let restarted = SoftkeyPlugin::with_keys_file(keys_file).expect("reload");
        let listed = restarted.list_keys().await.expect("list");
        assert!(
            listed.iter().any(|k| k.kid.as_str() == kid.as_str()),
            "the generated key did not survive the process: the write-through invariant is broken"
        );
    }

    /// The deletion's twin: a deleted key is GONE from the backing before
    /// delete_key returns - or a restart resurrects a key its own plugin
    /// reported deleted.
    #[tokio::test]
    async fn a_deleted_key_is_gone_before_delete_key_returns() {
        let keys_file = temp_keys_file("delete-durable");
        let _ = std::fs::remove_file(&keys_file);
        let plugin = SoftkeyPlugin::with_keys_file(keys_file.clone()).expect("plugin");
        let kid = plugin
            .generate_key(Algorithm::ES256, &UnusedAuth, &NoopProgress)
            .await
            .expect("generate")
            .kid;

        plugin.delete_key(&kid).await.expect("delete");

        let restarted = SoftkeyPlugin::with_keys_file(keys_file).expect("reload");
        let listed = restarted.list_keys().await.expect("list");
        assert!(
            !listed.iter().any(|k| k.kid.as_str() == kid.as_str()),
            "the deleted key survived the process: the deletion write-through is broken"
        );
    }

    /// The custom backing: a non-file store (the trait's reason for
    /// existing - a DB row, an OS keystore) sees the same invariant
    /// through the same two operations. A Mutex (not thread_local!)
    /// store: tokio's multi-thread runtime may run the plugin call on
    /// any worker, and a thread_local read would land on the wrong one.
    #[tokio::test]
    async fn a_custom_backing_store_sees_every_write_through() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static WRITES: AtomicUsize = AtomicUsize::new(0);
        static LAST: std::sync::Mutex<Option<Vec<u8>>> = std::sync::Mutex::new(None);
        struct CountingBacking;
        impl KeyBackingStore for CountingBacking {
            fn write_container(&self, container: &[u8]) -> std::io::Result<()> {
                WRITES.fetch_add(1, Ordering::SeqCst);
                *LAST.lock().unwrap() = Some(container.to_vec());
                Ok(())
            }
            fn read_container(&self) -> std::io::Result<Option<Vec<u8>>> {
                Ok(LAST.lock().unwrap().clone())
            }
        }

        let plugin = SoftkeyPlugin::with_backing_store(std::sync::Arc::new(CountingBacking))
            .expect("plugin");
        let before = WRITES.load(Ordering::SeqCst);
        plugin
            .generate_key(Algorithm::ES256, &UnusedAuth, &NoopProgress)
            .await
            .expect("generate");
        assert!(
            WRITES.load(Ordering::SeqCst) > before,
            "the custom backing saw no write-through"
        );
    }

    fn sample_exported_container() -> ExportedContainer {
        let mut lifecycle = HashMap::new();
        lifecycle.insert(
            "ctx-1".to_string(),
            LifecycleContext {
                factor_kind: FactorKind::Opaque,
                state: LifecycleState::Registered,
                updated_at: 1_700_000_000,
                key_ids: vec![KeyId("sw-0".to_string())],
            },
        );
        ExportedContainer {
            keys: vec![StoredKey {
                kid: "sw-0".to_string(),
                algorithm: Algorithm::ES256,
                d: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                created_at: 1_700_000_000,
            }],
            lifecycle,
        }
    }

    /// The kid is the RFC 7638 thumbprint of the key's own JWK, so it can be
    /// recomputed from `export_public_key` and checked, not just trusted.
    #[tokio::test]
    async fn kid_is_the_thumbprint_of_the_public_jwk() {
        let plugin = SoftkeyPlugin::new();
        for alg in [Algorithm::ES256, Algorithm::EdDSA, Algorithm::Ed25519] {
            let generated = plugin
                .generate_key(alg, &UnusedAuth, &NoopProgress)
                .await
                .unwrap();
            let exported = plugin.export_public_key(&generated.kid).await.unwrap();
            assert_eq!(
                generated.kid.as_str(),
                crate::plugins::jwk_thumbprint(&exported).unwrap(),
                "{alg:?}: kid must equal the thumbprint of the exported JWK"
            );
            assert_eq!(generated.kid.as_str().len(), 43);
        }
    }

    /// Containers written before thumbprint kids hold counter- or
    /// random-style identifiers (`sw-0`, `sw-<hex>`). They must keep
    /// working under their stored kid: credential key bindings reference it.
    #[tokio::test]
    async fn legacy_kids_in_an_imported_container_still_sign() {
        let plugin = SoftkeyPlugin::new();
        let generated = plugin
            .generate_key(Algorithm::ES256, &UnusedAuth, &NoopProgress)
            .await
            .unwrap();
        let container = plugin.export_container().unwrap();
        // Rewrite the stored kid to what an older build would have minted.
        let rewritten = String::from_utf8(container.to_vec()).unwrap().replace(
            generated.kid.as_str(),
            "sw-0123456789abcdef0123456789abcdef",
        );
        assert!(rewritten.contains("sw-0123456789abcdef0123456789abcdef"));

        let restored = SoftkeyPlugin::from_container(rewritten.as_bytes()).unwrap();
        let legacy = KeyId("sw-0123456789abcdef0123456789abcdef".to_string());
        let sig = restored
            .sign(
                &legacy,
                b"payload",
                Algorithm::ES256,
                &UnusedAuth,
                &NoopProgress,
            )
            .await
            .expect("a legacy kid resolves to its stored key");
        assert!(!sig.0.is_empty());
        let listed = restored.list_keys().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].kid, legacy);
    }

    #[test]
    fn export_container_round_trips_keys_and_lifecycle() {
        let exported = sample_exported_container();
        let bytes = serde_json::to_vec(&exported).unwrap();
        let plugin = SoftkeyPlugin::from_container(&bytes).unwrap();

        let state = plugin.lock_inner();
        assert_eq!(state.keys.len(), 1);
        assert!(state.keys.contains_key("sw-0"));
        drop(state);

        let lifecycle = plugin.lock_lifecycle();
        assert_eq!(lifecycle.len(), 1);
        assert_eq!(lifecycle["ctx-1"].key_ids, vec![KeyId("sw-0".to_string())]);
        drop(lifecycle);

        let re_exported_bytes = plugin.export_container().unwrap();
        let re_exported: ExportedContainer = serde_json::from_slice(&re_exported_bytes).unwrap();
        assert_eq!(re_exported.keys.len(), 1);
        assert_eq!(re_exported.lifecycle.len(), 1);
    }

    #[test]
    fn old_container_without_lifecycle_field_still_loads() {
        // Simulates a container exported before `lifecycle` existed on the
        // wire - a bare `[StoredKey, ...]` array.
        let legacy_json =
            r#"[{"kid":"sw-0","algorithm":"ES256","d":"AAAA","created_at":1700000000}]"#;
        let plugin = SoftkeyPlugin::from_container(legacy_json.as_bytes()).unwrap();
        assert!(plugin.lock_lifecycle().is_empty());
        assert_eq!(plugin.lock_inner().keys.len(), 1);
    }

    /// After a panic poisons `inner`, *every* entry point must still work.
    ///
    /// The plugin already recovers from poison in `lock_inner`, on the
    /// reasoning (see its doc comment) that a panic elsewhere must not brick
    /// the plugin for the process lifetime. `security_properties` was the one
    /// method that did not go through that helper: it propagated the poison
    /// as `WscdError::Plugin`. So a single transient panic anywhere left a
    /// wallet that could still sign but could no longer report the key's
    /// storage type or `amr` — meaning key attestation claims silently
    /// stopped being issuable while signing looked fine.
    ///
    /// Written as a sweep over the whole surface rather than one call, so a
    /// method added later that locks `inner` directly is caught too.
    #[tokio::test]
    async fn every_method_recovers_after_the_state_mutex_is_poisoned() {
        let plugin = SoftkeyPlugin::new();
        let gen = plugin
            .generate_key(Algorithm::ES256, &UnusedAuth, &NoopProgress)
            .await
            .unwrap();

        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = plugin.inner.lock().unwrap();
            panic!("simulated panic while the state lock is held");
        }));
        assert!(poisoned.is_err());
        assert!(plugin.inner.is_poisoned());

        plugin
            .security_properties(&gen.kid)
            .expect("security_properties must recover from a poisoned lock");
        plugin
            .list_keys()
            .await
            .expect("list_keys must recover from a poisoned lock");
        plugin
            .export_public_key(&gen.kid)
            .await
            .expect("export_public_key must recover from a poisoned lock");
        plugin
            .sign(
                &gen.kid,
                b"data",
                Algorithm::ES256,
                &UnusedAuth,
                &NoopProgress,
            )
            .await
            .expect("sign must recover from a poisoned lock");
        plugin
            .export_container()
            .expect("export_container must recover from a poisoned lock");
        plugin
            .delete_key(&gen.kid)
            .await
            .expect("delete_key must recover from a poisoned lock");
    }

    /// A restored container must not let a freshly generated key overwrite an
    /// existing one.
    ///
    /// `next_id` is rebuilt from the stored kids on import; if that scan were
    /// wrong (taking the first key rather than the max, or mishandling a kid
    /// that does not parse) the next `generate_key` would reuse a live kid and
    /// `HashMap::insert` would silently replace the key it names. The
    /// credential bound to it keeps working right up until the first
    /// signature, which then verifies against nothing.
    #[tokio::test]
    async fn generating_after_import_never_reuses_a_stored_key_id() {
        let stored = |kid: &str| StoredKey {
            kid: kid.to_string(),
            algorithm: Algorithm::ES256,
            d: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
            created_at: 1_700_000_000,
        };
        // Deliberately not in ascending order, and with one kid that does not
        // follow the "sw-N" convention at all.
        let container = ExportedContainer {
            keys: vec![
                stored("sw-7"),
                stored("sw-2"),
                stored("imported-key"),
                stored("sw-0"),
            ],
            lifecycle: HashMap::new(),
        };
        let plugin =
            SoftkeyPlugin::from_container(&serde_json::to_vec(&container).unwrap()).unwrap();

        let before: Vec<String> = plugin
            .list_keys()
            .await
            .unwrap()
            .into_iter()
            .map(|k| k.kid.0)
            .collect();
        assert_eq!(before.len(), 4);

        for _ in 0..3 {
            let gen = plugin
                .generate_key(Algorithm::ES256, &UnusedAuth, &NoopProgress)
                .await
                .unwrap();
            assert!(
                !before.contains(&gen.kid.0),
                "{} collides with a key already in the container",
                gen.kid
            );
        }
        assert_eq!(
            plugin.list_keys().await.unwrap().len(),
            7,
            "three new keys must be added, not written over existing ones"
        );
    }

    #[tokio::test]
    async fn destroy_lifecycle_works_against_a_restored_plugin() {
        let exported = sample_exported_container();
        let bytes = serde_json::to_vec(&exported).unwrap();
        let plugin = SoftkeyPlugin::from_container(&bytes).unwrap();

        let request = DestroyLifecycleRequest {
            plugin_id: "softkey".to_string(),
            context_id: "ctx-1".to_string(),
            mode: crate::types::DestroyMode::LocalOnly,
            reason: None,
        };
        let outcome = plugin
            .destroy_lifecycle(&request, &UnusedAuth, &NoopProgress)
            .await
            .expect("destroy_lifecycle should find the restored context");
        assert_eq!(outcome.state, LifecycleState::Destroyed);

        // The key that context owned should now be gone.
        assert!(plugin.lock_inner().keys.is_empty());
    }
}
