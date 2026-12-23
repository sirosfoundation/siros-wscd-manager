use async_trait::async_trait;
use base64ct::{Base64UrlUnpadded, Encoding};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;

use crate::callbacks::{AndroidKeystoreCallback, AuthCallback, ProgressCallback};
use crate::error::{Result, WscdError};
use crate::traits::WscdPlugin;
use crate::types::{
    Algorithm, AndroidKeystoreSecurityLevel, AttestationChain, AttestationFormat, AuthMethod,
    CertificationLevel, GeneratedKey, KeyForm, KeyId, KeyInfo, OperationProgress,
    SecurityProperties, Signature,
};

/// This plugin's fixed id — the one WIA's instance-key provisioning must
/// name directly via `WscdManager::get_plugin_by_id`/[`AndroidKeystorePlugin::generate_key_with_challenge`]
/// (surfaced over FFI as `generate_android_keystore_key_with_challenge`),
/// per this crate's existing "forced plugin" convention (see
/// `generate_key_with_plugin`'s doc comment in `manager.rs`/`ffi.rs` for
/// the convention in general - NOT what WIA on Android actually calls, see
/// [`Self::generate_key_with_challenge`]'s doc comment for why). Never
/// routed through `resolve_for_generate`/`WscdSelectionPolicy` for WIA.
pub const PLUGIN_ID: &str = "android-keystore";

/// Android Keystore WSCD plugin: EC keys (ES256 or ES384, recorded per
/// key) that never leave the device's TEE or StrongBox. StrongBox is P-256
/// only, so an ES384 key always goes to the TEE.
///
/// **One plugin instance, two callers** (mirrors how [`crate::plugins::fido2_sign::Fido2SignPlugin`]
/// already serves both roles — see that type's doc comment):
/// - WIA's instance-key provisioning calls [`Self::generate_key_with_challenge`]
///   directly (never through `resolve_for_generate`/a selection policy —
///   WIA's hardware root is fixed, not chosen), with the caller-computed
///   challenge its own contract requires - see that method's doc comment.
/// - KA/credential-issuance key generation reaches the SAME instance
///   through `WscdManager::generate_key_for_level` (which calls the
///   `WscdPlugin::generate_key` trait method, a random-challenge wrapper
///   around `generate_key_with_challenge` - see that trait method's own
///   doc comment), which tries it (and any other registered candidate
///   plugin) and keeps the result only if `security_properties()`
///   afterward actually meets the credential type's required tier — see
///   that method's doc comment for the generate → confirm →
///   delete-and-retry-next-candidate pattern.
///
/// Key generation is **always best-effort** (StrongBox first, the TEE if
/// this device has none, never refused on the hardware level alone) —
/// this is what both callers above need: WIA's instance key must be
/// provisionable on every Android device, and KA's required-tier
/// enforcement lives one layer up, in `generate_key_for_level`'s
/// confirm-or-retry-the-next-candidate-plugin loop, not inside this
/// plugin. A future phase that wants an explicit "StrongBox or refuse"
/// policy *within* this one plugin (mirroring `AndroidKeystoreSigner.createKey`'s
/// own hardware-requirement refusal) is a deliberate non-goal of this PR —
/// see this crate's PR description for why duplicating that decision tree
/// in Rust was deferred rather than silently chosen.
///
/// Every key is generated with Android Key Attestation - always attested,
/// no "unattested" path, since both WIA and KA always want the attestation
/// chain - and ALWAYS with an explicit host-supplied [`KeyPolicy`]:
/// siros-wscd-manager never invents one (issue #183; the historical
/// hard-coded per-use policy cost eight biometric ceremonies per diploma
/// issuance). The policy is REQUIRED on every generation entry of this
/// plugin; the generic [`WscdPlugin::generate_key`] path has no policy
/// source and this plugin refuses it. WIA's path
/// ([`Self::generate_key_with_challenge`]) additionally binds the
/// SPECIFIC server-issued challenge - see that method's doc comment.
pub struct AndroidKeystorePlugin {
    callback: Box<dyn AndroidKeystoreCallback>,
    state: Mutex<PluginState>,
}

#[derive(Default)]
struct PluginState {
    keys: HashMap<String, StoredAndroidKey>,
}

/// Wire shape for [`AndroidKeystorePlugin::export_state`]/[`AndroidKeystorePlugin::from_state`] —
/// same "persist what generate_key already learned, never re-query the
/// device to restore" shape as previewSign's `ExportedPluginState`: this
/// plugin's `security_properties()` is synchronous (the `WscdPlugin` trait
/// requires it), so it can only ever report what was captured at
/// generation time, not a live Keystore query.
#[derive(Serialize, Deserialize)]
struct ExportedPluginState {
    keys: Vec<StoredAndroidKey>,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredAndroidKey {
    /// RFC 7638 JWK thumbprint — see `crate::plugins::jwk_thumbprint`'s doc
    /// comment for why every plugin in this crate keys its store this way.
    kid: String,
    /// The real Android Keystore alias this key is held under — an
    /// internal identifier never exposed outside this plugin (the `kid`
    /// above is what the rest of the stack, and the host app, sees).
    alias: String,
    /// The algorithm the key was generated for. Records written before
    /// this field existed are ES256: this plugin made no other keys then,
    /// and `from_state` checks the stored JWK agrees.
    #[serde(default = "legacy_algorithm")]
    algorithm: Algorithm,
    public_key_jwk: serde_json::Value,
    /// DER chain, leaf first, from `AndroidKeystoreCallback::certificate_chain`
    /// at generation time.
    certificates: Vec<Vec<u8>>,
    /// The random attestation challenge this key was generated with — see
    /// `AttestationChain::client_data_hash`'s doc comment for why it must
    /// travel with the chain.
    client_data_hash: Vec<u8>,
    /// Where `AndroidKeystoreCallback::generate` confirmed this key landed.
    security_level: AndroidKeystoreSecurityLevel,
    /// The per-use authentication methods the HOST's policy asked for at
    /// generation ([`KeyPolicy::user_authentication_methods`]). The serde
    /// default is a HISTORICAL FACT, not an invented policy: records written
    /// before policy was externalized (issue #183) were generated with this
    /// exact hard-coded pair, and a missing field means one of those.
    #[serde(default = "legacy_user_authentication_methods")]
    user_authentication_methods: Vec<String>,
    /// Seconds one device-credential authentication unlocked the key
    /// ([`KeyPolicy::authentication_validity_seconds`]). Default 0 is the
    /// historical fact: pre-#183 keys were per-use.
    #[serde(default)]
    authentication_validity_seconds: u32,
    /// Whether the key demands an unlocked device at signing time
    /// ([`KeyPolicy::unlocked_device_required`]). Default true is the
    /// historical fact: pre-#183 keys always did.
    #[serde(default = "legacy_unlocked_device_required")]
    unlocked_device_required: bool,
    created_at: i64,
}

/// The user-authentication methods of a pre-#183 record: the policy this
/// plugin hard-coded before policy belonged to the host. A recorded FACT
/// about keys that exist, never a policy for new ones.
fn legacy_user_authentication_methods() -> Vec<String> {
    vec![
        crate::types::KeyPolicy::BIOMETRIC.to_string(),
        crate::types::KeyPolicy::DEVICE_CREDENTIAL.to_string(),
    ]
}

/// [`legacy_user_authentication_methods`]'s companion: pre-#183 keys always
/// demanded an unlocked device.
fn legacy_unlocked_device_required() -> bool {
    true
}

/// Whether [`AndroidKeystorePlugin::from_state`]'s live reconciliation
/// accepts a stored key's recorded authentication methods. `KeyProperties`
/// has no `AUTH_BIOMETRIC_WEAK` bit (STRONG and DEVICE_CREDENTIAL only), so a
/// key sealed with the biometric-window policy (`biometric_weak` +
/// `device_credential`, #186) reports its biometric as the STRONG class live.
/// The biometric CLASSES reconcile modulo the weak/strong naming; everything
/// else must match exactly. Never lenient about a method the record does not
/// name — that would let a keyless-policy state pass as an
/// authentication-required one.
fn methods_reconcile(live: &[String], stored: &[String]) -> bool {
    fn classes(methods: &[String]) -> (bool, bool) {
        // (a biometric class is present, the device credential is required)
        (
            methods.iter().any(|m| {
                m == crate::types::KeyPolicy::BIOMETRIC
                    || m == crate::types::KeyPolicy::BIOMETRIC_WEAK
            }),
            methods
                .iter()
                .any(|m| m == crate::types::KeyPolicy::DEVICE_CREDENTIAL),
        )
    }
    classes(live) == classes(stored)
}

/// The algorithm of a record written before `StoredAndroidKey::algorithm`
/// existed, when this plugin only made ES256 keys.
fn legacy_algorithm() -> Algorithm {
    Algorithm::ES256
}

/// Whether this plugin makes keys for `algorithm` at all.
fn supported(algorithm: Algorithm) -> bool {
    matches!(algorithm, Algorithm::ES256 | Algorithm::ES384)
}

/// Whether StrongBox can hold a key for `algorithm`. StrongBox
/// implementations are only required to support P-256.
fn strongbox_supports(algorithm: Algorithm) -> bool {
    matches!(algorithm, Algorithm::ES256)
}

impl AndroidKeystorePlugin {
    pub fn new(callback: Box<dyn AndroidKeystoreCallback>) -> Self {
        Self {
            callback,
            state: Mutex::new(PluginState::default()),
        }
    }

    /// Restore from a previously [`Self::export_state`]-exported blob — the
    /// kid→alias mapping, attestation chains and confirmed security levels
    /// this plugin learned at generation time. No private key material
    /// (that never leaves the Keystore); like previewSign's restore, the
    /// host app must still protect this blob (the aliases are meaningful
    /// identifiers, and the attestation chains are PII-adjacent device
    /// identity evidence).
    pub async fn from_state(
        callback: Box<dyn AndroidKeystoreCallback>,
        state_bytes: &[u8],
        state_key: &[u8],
    ) -> Result<Self> {
        let plaintext = crate::state::open(PLUGIN_ID, state_key, state_bytes)?;
        let exported: ExportedPluginState = serde_json::from_slice(&plaintext)
            .map_err(|e| WscdError::Serialization(e.to_string()))?;
        let mut keys = HashMap::with_capacity(exported.keys.len());
        for k in exported.keys {
            if !k.alias.starts_with("org.siros.wscd.android-keystore.") {
                return Err(WscdError::Serialization(format!(
                    "stored key '{}' has an alias outside this plugin's namespace",
                    k.kid
                )));
            }
            if !supported(k.algorithm) {
                return Err(WscdError::Serialization(format!(
                    "stored key '{}' records algorithm {}, which this plugin does not make",
                    k.kid, k.algorithm
                )));
            }
            k.algorithm
                .check_public_jwk(&k.public_key_jwk)
                .map_err(|e| WscdError::Serialization(format!("stored key '{}': {e}", k.kid)))?;
            crate::security::validate_ec_public_jwk(&k.public_key_jwk, k.algorithm)
                .map_err(|e| WscdError::Serialization(format!("stored key '{}': {e}", k.kid)))?;
            let thumbprint = crate::plugins::jwk_thumbprint(&k.public_key_jwk)?;
            if k.kid != thumbprint {
                return Err(WscdError::Serialization(format!(
                    "stored key '{}' does not match its public-key thumbprint",
                    k.kid
                )));
            }
            // Reconcile every security-relevant field with the live backend
            // before enabling sign/delete. Imported aliases, keys, chains and
            // assurance metadata are never trusted on their own.
            let live_jwk = callback.public_key_jwk(&k.alias).await?;
            let live_level = callback.security_level(&k.alias).await?;
            let live_methods = callback.user_authentication_methods(&k.alias).await?;
            let live_certificates = callback.certificate_chain(&k.alias).await?;
            if live_jwk != k.public_key_jwk
                || live_level != k.security_level
                || !methods_reconcile(&live_methods, &k.user_authentication_methods)
                || live_certificates != k.certificates
            {
                return Err(WscdError::Serialization(format!(
                    "stored key '{}' does not match the live Android Keystore key and security properties",
                    k.kid
                )));
            }
            keys.entry(k.kid.clone()).or_insert(k);
        }
        Ok(Self {
            callback,
            state: Mutex::new(PluginState { keys }),
        })
    }

    /// Export this plugin's key state for the host app to persist and
    /// later restore via [`Self::from_state`]. Without this, every key
    /// becomes unreachable after a process restart — see
    /// `WscdManager::bind_keys`'s doc comment.
    pub fn export_state(&self, state_key: &[u8]) -> Result<Vec<u8>> {
        let state = self.lock_state();
        let mut keys: Vec<StoredAndroidKey> = state.keys.values().cloned().collect();
        // Deterministic wire order, like previewSign's export_state.
        keys.sort_by(|a, b| (a.created_at, &a.kid).cmp(&(b.created_at, &b.kid)));
        let plaintext = serde_json::to_vec(&ExportedPluginState { keys })
            .map_err(|e| WscdError::Serialization(e.to_string()))?;
        crate::state::seal(PLUGIN_ID, state_key, &plaintext)
    }

    /// Ids of the keys this plugin holds, for `WscdManager::bind_keys` after
    /// a restore — synchronous, unlike `WscdPlugin::list_keys`.
    pub fn key_ids(&self) -> Vec<KeyId> {
        let state = self.lock_state();
        state.keys.keys().map(|k| KeyId(k.clone())).collect()
    }

    /// Lock `state`, recovering from poison instead of propagating it —
    /// same rationale as `Fido2SignPlugin::lock_state`: a panic elsewhere
    /// while this lock is held must not permanently brick every later call.
    fn lock_state(&self) -> std::sync::MutexGuard<'_, PluginState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn find_key<'a>(state: &'a PluginState, kid: &KeyId) -> Result<&'a StoredAndroidKey> {
        state
            .keys
            .get(kid.as_str())
            .ok_or_else(|| WscdError::KeyNotFound {
                kid: kid.to_string(),
            })
    }

    fn now_unix() -> i64 {
        crate::timeutil::now_unix()
    }

    /// A fresh, unpredictable Android Keystore alias — never the `kid` a
    /// caller sees (that is the key's own JWK thumbprint, computed only
    /// once the public key is known back from `generate`). 16 random
    /// bytes, base64url-encoded, under a fixed prefix so a human scanning
    /// `keytool -list`-style Keystore output can tell these apart from
    /// aliases some other code on the device minted.
    fn new_alias() -> String {
        let mut buf = [0u8; 16];
        rand::fill(&mut buf);
        format!(
            "org.siros.wscd.android-keystore.{}",
            Base64UrlUnpadded::encode_string(&buf)
        )
    }

    /// StrongBox first, the TEE if this device has none — never refused on
    /// the hardware level alone. Mirrors `AndroidKeystoreSigner.bestEffort()`
    /// (siros-sdk-kotlin) exactly, including `unlocked_device_required:
    /// false` (this plugin's keys are never gated on the phone being
    /// unlocked) and no per-use user-authentication methods.
    ///
    /// An algorithm StrongBox cannot hold (ES384) goes straight to the TEE.
    async fn best_effort_generate(
        &self,
        algorithm: Algorithm,
        attestation_challenge: &[u8],
        policy: &crate::types::KeyPolicy,
    ) -> Result<(String, AndroidKeystoreSecurityLevel)> {
        if !strongbox_supports(algorithm) {
            return self
                .generate_in_tee(algorithm, attestation_challenge, policy)
                .await;
        }
        let alias = Self::new_alias();
        match self
            .callback
            .generate(
                &alias,
                algorithm,
                Some(attestation_challenge),
                true,
                &policy.user_authentication_methods,
                policy.authentication_validity_seconds,
                policy.unlocked_device_required,
            )
            .await
        {
            Ok(level) => Ok((alias, level)),
            Err(WscdError::StrongBoxUnavailable) => {
                // A half-made StrongBox key must not be reused - a fresh
                // alias, like the Kotlin original. The real
                // AndroidKeyStoreBackend.generate does not guarantee it
                // persists nothing before throwing this specific error, so
                // the cleanup attempt below is unconditional, not optional -
                // and if IT fails too, that must stop everything (see
                // `delete_after_failed_generate`'s doc comment), not be
                // swallowed in favor of trying the TEE anyway.
                if let Err(delete_err) = self.callback.delete(&alias).await {
                    return Err(WscdError::UnconfirmedCleanup {
                        plugin: PLUGIN_ID.to_string(),
                        reason: format!(
                            "StrongBox unavailable, and cleanup of the attempted alias also failed ({delete_err})"
                        ),
                    });
                }
                self.generate_in_tee(algorithm, attestation_challenge, policy)
                    .await
            }
            Err(e) => {
                Err(Self::delete_after_failed_generate(self.callback.as_ref(), &alias, e).await)
            }
        }
    }

    /// Generates in the TEE (`strong_box: false`) under a fresh alias,
    /// cleaning up that alias if generation fails.
    async fn generate_in_tee(
        &self,
        algorithm: Algorithm,
        attestation_challenge: &[u8],
        policy: &crate::types::KeyPolicy,
    ) -> Result<(String, AndroidKeystoreSecurityLevel)> {
        let alias = Self::new_alias();
        match self
            .callback
            .generate(
                &alias,
                algorithm,
                Some(attestation_challenge),
                false,
                &policy.user_authentication_methods,
                policy.authentication_validity_seconds,
                policy.unlocked_device_required,
            )
            .await
        {
            Ok(level) => Ok((alias, level)),
            Err(e) => {
                Err(Self::delete_after_failed_generate(self.callback.as_ref(), &alias, e).await)
            }
        }
    }

    /// On any failure after calling `generate` for `alias` - whether
    /// `generate` itself failed, or it succeeded and a LATER step (fetching
    /// the certificate chain/public key, deriving the kid) failed -
    /// best-effort delete whatever might have been left behind under
    /// `alias`. `AndroidKeystoreCallback::delete` is documented as a no-op
    /// for an alias that was never created, so this is always safe to
    /// attempt, even when `original_err` gives no reason to suspect
    /// anything was actually persisted (the real `AndroidKeyStoreBackend`
    /// does not guarantee atomicity between "key persisted" and "generate
    /// returned success"). Returns `original_err` unchanged if the cleanup
    /// succeeded (or had nothing to clean up), or
    /// [`WscdError::UnconfirmedCleanup`] (combining both messages) if the
    /// cleanup attempt itself also failed - see that variant's doc comment
    /// for why callers must treat it as a stop signal, not a reason to
    /// retry.
    async fn delete_after_failed_generate(
        callback: &dyn AndroidKeystoreCallback,
        alias: &str,
        original_err: WscdError,
    ) -> WscdError {
        match callback.delete(alias).await {
            Ok(()) => original_err,
            Err(delete_err) => WscdError::UnconfirmedCleanup {
                plugin: PLUGIN_ID.to_string(),
                reason: format!("{original_err}, and cleanup also failed ({delete_err})"),
            },
        }
    }

    /// Like the `WscdPlugin::generate_key` trait method, but with a
    /// caller-supplied attestation challenge instead of a random one.
    ///
    /// Wallet Instance Attestation's instance-key provisioning needs this:
    /// per siros-sdk-kotlin #312's `InstanceKeyEvidence`, the Android Key
    /// Attestation challenge for a WIA instance key MUST be
    /// `SHA-256("siros-instance-key-v1" || C)`, where `C` is the
    /// server-issued challenge exactly as issued (base64url, not decoded).
    /// A random challenge this plugin invents itself cannot satisfy that
    /// contract - the backend verifies the attestation against the exact
    /// formula, so a key attested under any other challenge is simply
    /// unverifiable. `generate_key` (the trait method, which the `KA`
    /// pluggable path uses via `generate_key_for_level` and which cannot
    /// take extra parameters - the trait is shared across every plugin)
    /// keeps generating a random challenge, since KA has no such external
    /// contract to satisfy; it now delegates here.
    ///
    /// **Calling this directly bypasses `WscdManager`'s own kid→plugin
    /// binding** (the one `generate_key_on` normally records for every
    /// other generate path): a direct Rust caller must bind the returned
    /// kid to [`PLUGIN_ID`] itself (`WscdManager::bind_keys`), or that
    /// key's later `sign`/`security_properties`/`delete_key` calls - which
    /// all resolve their plugin from that binding - will fall through to
    /// the manager's default plugin instead. The FFI entry point
    /// (`generate_android_keystore_key_with_challenge` in `ffi.rs`) already
    /// does this for you; it is the path every host SDK should use.
    pub async fn generate_key_with_challenge(
        &self,
        algorithm: Algorithm,
        attestation_challenge: &[u8],
        policy: crate::types::KeyPolicy,
        progress: &dyn ProgressCallback,
    ) -> Result<GeneratedKey> {
        // Policy is host-supplied and REQUIRED (issue #183): refuse the
        // shapes the platform cannot enforce HERE, at the boundary, with a
        // clear error - never a silent downgrade, never an invented default.
        policy.validate(PLUGIN_ID)?;
        if !supported(algorithm) {
            return Err(WscdError::Unsupported {
                plugin: PLUGIN_ID.to_string(),
                op: format!("generate_key({algorithm})"),
            });
        }
        if attestation_challenge.is_empty() {
            return Err(WscdError::Plugin(
                "attestation challenge must not be empty".to_string(),
            ));
        }
        progress
            .on_progress(OperationProgress::Started {
                operation: "generate_key".to_string(),
            })
            .await;

        let (alias, security_level) = self
            .best_effort_generate(algorithm, attestation_challenge, &policy)
            .await?;

        // From here on a real hardware key exists under `alias`. Any
        // failure below must delete it before returning - this plugin only
        // records a key in `state.keys` once every step below succeeds, so
        // an undeleted key here would be invisible to `list_keys`/exported
        // state and unreachable by any later `delete_key` call, accumulating
        // silently on every retry.
        match self
            .finish_generate_key(
                &alias,
                algorithm,
                security_level,
                attestation_challenge,
                &policy,
            )
            .await
        {
            Ok(result) => {
                progress.on_progress(OperationProgress::Complete).await;
                Ok(result)
            }
            Err(e) => {
                Err(Self::delete_after_failed_generate(self.callback.as_ref(), &alias, e).await)
            }
        }
    }

    /// The part of key generation after a real hardware key exists under
    /// `alias`: fetch its attestation chain and public key, derive the
    /// `kid`, and record it. Split out of [`Self::generate_key_with_challenge`]
    /// so that caller can delete `alias` on any error this returns, without
    /// duplicating that cleanup at each of the three fallible steps here.
    async fn finish_generate_key(
        &self,
        alias: &str,
        algorithm: Algorithm,
        security_level: AndroidKeystoreSecurityLevel,
        attestation_challenge: &[u8],
        policy: &crate::types::KeyPolicy,
    ) -> Result<GeneratedKey> {
        let certificates = self.callback.certificate_chain(alias).await?;
        let public_key_jwk = self.callback.public_key_jwk(alias).await?;
        // The host made the key; a key on another curve than the one asked
        // for must not be recorded as this algorithm.
        algorithm.check_public_jwk(&public_key_jwk)?;
        crate::security::validate_ec_public_jwk(&public_key_jwk, algorithm)?;
        let kid = crate::plugins::jwk_thumbprint(&public_key_jwk)?;

        let stored = StoredAndroidKey {
            kid: kid.clone(),
            alias: alias.to_string(),
            algorithm,
            public_key_jwk: public_key_jwk.clone(),
            certificates,
            client_data_hash: attestation_challenge.to_vec(),
            security_level,
            // The policy the HOST supplied, recorded verbatim - it is what
            // the Keystore baked into the key and its attestation chain.
            user_authentication_methods: policy.user_authentication_methods.clone(),
            authentication_validity_seconds: policy.authentication_validity_seconds,
            unlocked_device_required: policy.unlocked_device_required,
            created_at: Self::now_unix(),
        };
        {
            let mut state = self.lock_state();
            state.keys.insert(kid.clone(), stored);
        }

        Ok(GeneratedKey {
            kid: KeyId(kid),
            public_key_jwk,
        })
    }

    /// The TS12 `amr` entries for a key at `level` — `hwk`+`pop` for a real
    /// hardware-backed key (StrongBox/TEE), `swk` for a software one,
    /// matching this crate's existing convention (`Fido2SignPlugin`,
    /// `SoftkeyPlugin`). Never claims a hardware factor for a level this
    /// plugin couldn't actually confirm.
    fn amr_for(level: AndroidKeystoreSecurityLevel) -> Vec<String> {
        match level {
            AndroidKeystoreSecurityLevel::StrongBox
            | AndroidKeystoreSecurityLevel::TrustedExecution => {
                vec!["hwk".to_string(), "pop".to_string()]
            }
            AndroidKeystoreSecurityLevel::Software | AndroidKeystoreSecurityLevel::Unknown => {
                vec!["swk".to_string()]
            }
        }
    }
}

#[async_trait]
impl WscdPlugin for AndroidKeystorePlugin {
    fn id(&self) -> &str {
        PLUGIN_ID
    }

    fn display_name(&self) -> &str {
        "Android Keystore"
    }

    fn auth_method(&self) -> AuthMethod {
        // Per-use biometric/device-credential authentication, when a key
        // needs it, is handled entirely inside the host's `sign` callback
        // implementation (see `AndroidKeystoreCallback`'s doc comment) -
        // this plugin never itself drives a PIN or WebAuthn ceremony.
        AuthMethod::None
    }

    fn supported_key_forms(&self) -> Vec<KeyForm> {
        // ES256/ES384 today (`supported`): the Keystore's own EC key
        // generation, StrongBox and TEE alike, is two-coordinate EC.
        vec![KeyForm::Ec2]
    }

    async fn generate_key(
        &self,
        algorithm: Algorithm,
        _auth: &dyn AuthCallback,
        _progress: &dyn ProgressCallback,
    ) -> Result<GeneratedKey> {
        // Policy is NEVER invented here (issue #183): the generic trait
        // path has no policy source, so this plugin refuses rather than
        // silently generating a key with one. Every android-keystore
        // generation goes through a host-policy-carrying entry
        // (`generate_key_with_challenge` - WIA's fixed hardware root; the
        // host SDK's KA path supplies the same explicit policy).
        Err(WscdError::Unsupported {
            plugin: PLUGIN_ID.to_string(),
            op: format!(
                "generate_key({algorithm}): this plugin generates only with an explicit \
                 host-supplied KeyPolicy (issue #183), which the generic path cannot carry"
            ),
        })
    }

    async fn sign(
        &self,
        kid: &KeyId,
        data: &[u8],
        requested_algorithm: Algorithm,
        _auth: &dyn AuthCallback,
        progress: &dyn ProgressCallback,
    ) -> Result<Signature> {
        // The key's own algorithm decides the digest, not the caller's
        // argument (same rule as the other plugins).
        let (alias, algorithm) = {
            let state = self.lock_state();
            let key = Self::find_key(&state, kid)?;
            crate::security::require_algorithm(key.algorithm, requested_algorithm)?;
            (key.alias.clone(), key.algorithm)
        };
        progress
            .on_progress(OperationProgress::Started {
                operation: "sign".to_string(),
            })
            .await;
        let sig = self.callback.sign(&alias, algorithm, data).await?;
        let sig = crate::security::canonicalize_ecdsa_raw(&sig, algorithm)?;
        progress.on_progress(OperationProgress::Complete).await;
        Ok(Signature(sig))
    }

    async fn list_keys(&self) -> Result<Vec<KeyInfo>> {
        let state = self.lock_state();
        Ok(state
            .keys
            .values()
            .map(|k| KeyInfo {
                kid: KeyId(k.kid.clone()),
                algorithm: k.algorithm,
                plugin_id: PLUGIN_ID.to_string(),
                created_at: k.created_at,
            })
            .collect())
    }

    async fn attestation_chain(&self, kid: &KeyId) -> Result<Option<AttestationChain>> {
        let state = self.lock_state();
        let key = Self::find_key(&state, kid)?;
        // Mirrors `AndroidKeystoreSigner.attestationChain`: fewer than two
        // certificates means Android Key Attestation was not actually
        // available when the key was made (a bare self-signed leaf, no real
        // chain to a root) - report "no attestation" rather than a
        // one-element chain nothing can verify.
        if key.certificates.len() < 2 {
            return Ok(None);
        }
        Ok(Some(AttestationChain {
            format: AttestationFormat::X509Chain,
            certificates: key.certificates.clone(),
            client_data_hash: key.client_data_hash.clone(),
            opaque_attestation: Vec::new(),
        }))
    }

    async fn delete_key(&self, kid: &KeyId) -> Result<()> {
        // Look up without removing, delete via the callback FIRST, and only
        // then remove the record. The reverse order - removing the record
        // before the fallible callback delete - would, on a callback
        // failure, leave the real hardware key alive but its kid→alias
        // mapping gone: a retry would see `KeyNotFound` (nothing left to
        // retry), and exported state would permanently lose the alias
        // needed to ever clean it up.
        let alias = {
            let state = self.lock_state();
            Self::find_key(&state, kid)?.alias.clone()
        };
        self.callback.delete(&alias).await?;
        let mut state = self.lock_state();
        state.keys.remove(kid.as_str());
        Ok(())
    }

    async fn export_public_key(&self, kid: &KeyId) -> Result<serde_json::Value> {
        let state = self.lock_state();
        Ok(Self::find_key(&state, kid)?.public_key_jwk.clone())
    }

    fn security_properties(&self, kid: &KeyId) -> Result<SecurityProperties> {
        let state = self.lock_state();
        let key = Self::find_key(&state, kid)?;
        // Same fail-closed structural check as `attestation_chain`: fewer
        // than two certificates means Android Key Attestation was not
        // actually available (a bare self-signed leaf, no real chain to a
        // root) - `certification` must report `Unattested` in that case
        // regardless of what `security_level` otherwise claims, exactly as
        // `attestation_chain` already reports "no attestation" for the same
        // key. Without this, `generate_key_for_level` could accept a key
        // this plugin itself cannot actually back with a real chain for an
        // `AttestedDedicatedHardware`/`AttestedSharedEnvironment` requirement.
        let certification = if key.certificates.len() < 2 {
            CertificationLevel::Unattested
        } else {
            key.security_level.as_certification_level()
        };
        Ok(SecurityProperties {
            key_storage: key.security_level.as_key_storage_type(),
            user_authentication: key.user_authentication_methods.clone(),
            certification,
            amr: Self::amr_for(key.security_level),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::callbacks::NoopProgress;
    use crate::types::Secret;
    use p256::elliptic_curve::sec1::ToSec1Point;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex as StdMutex;

    async fn restore(
        callback: Box<dyn AndroidKeystoreCallback>,
        plaintext: &[u8],
        state_key: &[u8],
    ) -> Result<AndroidKeystorePlugin> {
        let sealed = if plaintext.starts_with(b"{\"keys\"") {
            crate::state::seal(PLUGIN_ID, state_key, plaintext)?
        } else {
            plaintext.to_vec()
        };
        AndroidKeystorePlugin::from_state(callback, &sealed, state_key).await
    }

    struct NoAuth;

    /// The STRICT policy the pre-#183 hard-coding described — per-use
    /// biometric+device-credential, unlocked device — for tests that just
    /// need a key made. Tests asserting on the policy round-trip supply
    /// their own.
    fn strict_policy() -> crate::types::KeyPolicy {
        crate::types::KeyPolicy {
            user_authentication_methods: vec![
                crate::types::KeyPolicy::BIOMETRIC.to_string(),
                crate::types::KeyPolicy::DEVICE_CREDENTIAL.to_string(),
            ],
            authentication_validity_seconds: 0,
            unlocked_device_required: true,
        }
    }

    #[async_trait]
    impl AuthCallback for NoAuth {
        async fn request_pin(&self, _: &str) -> Result<Secret> {
            unreachable!()
        }
        async fn request_webauthn_assertion(
            &self,
            _: &str,
            _: &[u8],
            _: &str,
            _: &[Vec<u8>],
        ) -> Result<Vec<u8>> {
            unreachable!()
        }
    }

    /// An in-memory fake of [`AndroidKeystoreCallback`], parameterized by
    /// whether StrongBox is "available" on this fake device - lets the
    /// best-effort StrongBox→TEE fallback be exercised without any real
    /// Android Keystore.
    struct FakeCallback {
        strongbox_available: bool,
        strongbox_attempts: AtomicUsize,
        keys: StdMutex<HashMap<String, FakeKey>>,
        /// When true, `delete` always fails - for proving a cleanup-failure
        /// path actually surfaces rather than being swallowed.
        delete_fails: std::sync::atomic::AtomicBool,
        /// Succeed the first N `delete` calls, then fail every one after -
        /// for a test that needs the FIRST cleanup (StrongBox-unavailable)
        /// to succeed but a LATER one (the TEE retry's own failure) to fail.
        delete_fails_after_call: AtomicUsize,
        delete_calls: AtomicUsize,
        /// When true, `public_key_jwk` always fails - stands in for ANY
        /// post-generation metadata failure (certificate_chain,
        /// public_key_jwk, or jwk_thumbprint all get the same treatment in
        /// `finish_generate_key`).
        public_key_jwk_fails: std::sync::atomic::AtomicBool,
        /// When true, a non-StrongBox (TEE) `generate` call always fails -
        /// for proving the best-effort TEE retry's own cleanup path.
        tee_generate_fails: std::sync::atomic::AtomicBool,
        /// When set, `generate` makes a key on this curve whatever it was
        /// asked for - a host that silently substitutes a curve.
        substitute_curve: StdMutex<Option<&'static str>>,
        /// The algorithm each `sign` call was given, in order.
        sign_algorithms: StdMutex<Vec<Algorithm>>,
    }

    struct FakeKey {
        level: AndroidKeystoreSecurityLevel,
        jwk: serde_json::Value,
        secret: Vec<u8>,
        user_authentication_methods: Vec<String>,
        authentication_validity_seconds: u32,
        unlocked_device_required: bool,
        /// The EXACT bytes `generate` was called with for this alias - lets
        /// a test assert on what actually reached the (fake) Keystore, not
        /// just on this plugin's own internal record of what it THINKS it
        /// sent (which would stay green even if the real argument plumbing
        /// silently dropped or mangled the challenge).
        attestation_challenge: Option<Vec<u8>>,
    }

    impl FakeCallback {
        fn new(strongbox_available: bool) -> Self {
            Self {
                strongbox_available,
                strongbox_attempts: AtomicUsize::new(0),
                keys: StdMutex::new(HashMap::new()),
                delete_fails: std::sync::atomic::AtomicBool::new(false),
                delete_fails_after_call: AtomicUsize::new(usize::MAX),
                delete_calls: AtomicUsize::new(0),
                public_key_jwk_fails: std::sync::atomic::AtomicBool::new(false),
                tee_generate_fails: std::sync::atomic::AtomicBool::new(false),
                substitute_curve: StdMutex::new(None),
                sign_algorithms: StdMutex::new(Vec::new()),
            }
        }

        /// The EXACT attestation-challenge bytes `generate` actually
        /// received for `alias`, or `None` if `alias` was never generated
        /// (not "was generated with no challenge" - this plugin always
        /// passes one, but a test asserting on this distinguishes "the real
        /// argument reached here" from "this plugin's own stored
        /// client_data_hash record says so", which could both agree while
        /// the actual plumbing to the callback silently dropped or mangled
        /// the bytes.
        fn received_challenge(&self, alias: &str) -> Option<Vec<u8>> {
            self.keys
                .lock()
                .unwrap()
                .get(alias)?
                .attestation_challenge
                .clone()
        }
    }

    #[async_trait]
    impl AndroidKeystoreCallback for FakeCallback {
        async fn generate(
            &self,
            alias: &str,
            algorithm: Algorithm,
            attestation_challenge: Option<&[u8]>,
            strong_box: bool,
            user_authentication_methods: &[String],
            authentication_validity_seconds: u32,
            unlocked_device_required: bool,
        ) -> Result<AndroidKeystoreSecurityLevel> {
            // Real StrongBox is P-256 only; the plugin must never ask.
            assert!(
                !strong_box || algorithm == Algorithm::ES256,
                "StrongBox requested for {algorithm}"
            );
            let requested_crv = match algorithm {
                Algorithm::ES256 => "P-256",
                Algorithm::ES384 => "P-384",
                other => panic!("the plugin asked the host for {other}"),
            };
            let crv = self
                .substitute_curve
                .lock()
                .unwrap()
                .unwrap_or(requested_crv);
            if strong_box {
                self.strongbox_attempts.fetch_add(1, Ordering::SeqCst);
                if !self.strongbox_available {
                    return Err(WscdError::StrongBoxUnavailable);
                }
            } else if self.tee_generate_fails.load(Ordering::SeqCst) {
                return Err(WscdError::Plugin("TEE generate failed (fake)".to_string()));
            }
            let level = if strong_box {
                AndroidKeystoreSecurityLevel::StrongBox
            } else {
                AndroidKeystoreSecurityLevel::TrustedExecution
            };
            use sha2::Digest as _;
            let (secret, jwk) = if crv == "P-384" {
                let secret = sha2::Sha384::digest(alias.as_bytes()).to_vec();
                let key = p384::ecdsa::SigningKey::from_slice(&secret).unwrap();
                let point = p384::PublicKey::from(key.verifying_key()).to_sec1_point(false);
                let jwk = serde_json::json!({
                    "kty": "EC", "crv": crv,
                    "x": Base64UrlUnpadded::encode_string(point.x().unwrap()),
                    "y": Base64UrlUnpadded::encode_string(point.y().unwrap()),
                });
                (secret, jwk)
            } else {
                let secret = sha2::Sha256::digest(alias.as_bytes()).to_vec();
                let key = p256::ecdsa::SigningKey::from_slice(&secret).unwrap();
                let point = p256::PublicKey::from(key.verifying_key()).to_sec1_point(false);
                let jwk = serde_json::json!({
                    "kty": "EC", "crv": crv,
                    "x": Base64UrlUnpadded::encode_string(point.x().unwrap()),
                    "y": Base64UrlUnpadded::encode_string(point.y().unwrap()),
                });
                (secret, jwk)
            };
            self.keys.lock().unwrap().insert(
                alias.to_string(),
                FakeKey {
                    level,
                    jwk,
                    secret,
                    user_authentication_methods: user_authentication_methods.to_vec(),
                    authentication_validity_seconds,
                    unlocked_device_required,
                    attestation_challenge: attestation_challenge.map(|c| c.to_vec()),
                },
            );
            Ok(level)
        }

        async fn certificate_chain(&self, _alias: &str) -> Result<Vec<Vec<u8>>> {
            Ok(vec![vec![1, 2, 3], vec![4, 5, 6]])
        }

        async fn public_key_jwk(&self, alias: &str) -> Result<serde_json::Value> {
            if self.public_key_jwk_fails.load(Ordering::SeqCst) {
                return Err(WscdError::Plugin(
                    "public_key_jwk failed (fake)".to_string(),
                ));
            }
            Ok(self.keys.lock().unwrap().get(alias).unwrap().jwk.clone())
        }

        async fn security_level(&self, alias: &str) -> Result<AndroidKeystoreSecurityLevel> {
            Ok(self.keys.lock().unwrap().get(alias).unwrap().level)
        }

        async fn user_authentication_methods(&self, alias: &str) -> Result<Vec<String>> {
            Ok(self
                .keys
                .lock()
                .unwrap()
                .get(alias)
                .unwrap()
                .user_authentication_methods
                .clone())
        }

        async fn sign(&self, alias: &str, algorithm: Algorithm, data: &[u8]) -> Result<Vec<u8>> {
            use p256::ecdsa::signature::Signer as _;
            self.sign_algorithms.lock().unwrap().push(algorithm);
            let keys = self.keys.lock().unwrap();
            let key = keys.get(alias).unwrap();
            assert!(key.unlocked_device_required);
            match algorithm {
                Algorithm::ES256 => {
                    let key = p256::ecdsa::SigningKey::from_slice(&key.secret).unwrap();
                    let signature: p256::ecdsa::Signature = key.sign(data);
                    Ok(signature.to_bytes().to_vec())
                }
                Algorithm::ES384 => {
                    let key = p384::ecdsa::SigningKey::from_slice(&key.secret).unwrap();
                    let signature: p384::ecdsa::Signature = key.sign(data);
                    Ok(signature.to_bytes().to_vec())
                }
                other => panic!("unexpected algorithm {other}"),
            }
        }

        async fn aliases(&self) -> Result<Vec<String>> {
            Ok(self.keys.lock().unwrap().keys().cloned().collect())
        }

        async fn delete(&self, alias: &str) -> Result<()> {
            let call_index = self.delete_calls.fetch_add(1, Ordering::SeqCst);
            if self.delete_fails.load(Ordering::SeqCst)
                || call_index >= self.delete_fails_after_call.load(Ordering::SeqCst)
            {
                return Err(WscdError::Plugin("delete failed (fake)".to_string()));
            }
            self.keys.lock().unwrap().remove(alias);
            Ok(())
        }
    }

    /// With StrongBox available, generate_key lands the key there on the
    /// first attempt - no fallback, and `security_properties` reports it.
    #[tokio::test]
    async fn generate_key_uses_strongbox_when_available() {
        let plugin = AndroidKeystorePlugin::new(Box::new(FakeCallback::new(true)));
        let key = plugin
            .generate_key_with_challenge(
                Algorithm::ES256,
                &[0x42; 32],
                strict_policy(),
                &NoopProgress,
            )
            .await
            .unwrap();
        let props = plugin.security_properties(&key.kid).unwrap();
        assert_eq!(props.key_storage, crate::types::KeyStorageType::Hardware);
    }

    /// With no StrongBox, generate_key still succeeds (best-effort - WIA's
    /// instance-key provisioning must never fail here) by falling back to
    /// the TEE on a fresh alias, and reports that honestly rather than
    /// claiming StrongBox.
    ///
    /// Confirmed non-vacuous: without the `Err(WscdError::StrongBoxUnavailable)`
    /// fallback arm in `best_effort_generate` (reverted to `Err(e) => Err(e)`
    /// unconditionally), this test fails with `StrongBoxUnavailable`
    /// propagated instead of a generated key - checked, then restored.
    #[tokio::test]
    async fn generate_key_falls_back_to_tee_when_strongbox_unavailable() {
        let callback = FakeCallback::new(false);
        let plugin = AndroidKeystorePlugin::new(Box::new(callback));
        let key = plugin
            .generate_key_with_challenge(
                Algorithm::ES256,
                &[0x42; 32],
                strict_policy(),
                &NoopProgress,
            )
            .await
            .expect("best-effort generation must never refuse");
        let props = plugin.security_properties(&key.kid).unwrap();
        assert_eq!(
            props.key_storage,
            crate::types::KeyStorageType::TrustedExecution
        );
    }

    /// `attestation_chain` round-trips the certificate chain and the exact
    /// challenge bytes `generate_key` used - required to verify the chain's
    /// attestation signature later.
    #[tokio::test]
    async fn attestation_chain_carries_the_generation_challenge() {
        let plugin = AndroidKeystorePlugin::new(Box::new(FakeCallback::new(true)));
        let key = plugin
            .generate_key_with_challenge(
                Algorithm::ES256,
                &[0x42; 32],
                strict_policy(),
                &NoopProgress,
            )
            .await
            .unwrap();
        let chain = plugin
            .attestation_chain(&key.kid)
            .await
            .unwrap()
            .expect("two fake certificates were returned");
        assert_eq!(chain.format, AttestationFormat::X509Chain);
        assert_eq!(chain.certificates.len(), 2);
        assert_eq!(chain.client_data_hash.len(), 32);
    }

    /// `security_properties().certification` must apply the SAME
    /// fewer-than-two-certificates fail-closed guard `attestation_chain`
    /// already does - a key whose stored `security_level` says `StrongBox`
    /// but whose stored chain is a bare, unverifiable single self-signed
    /// leaf must report `Unattested`, not `AttestedDedicatedHardware`, or
    /// `generate_key_for_level` could accept it for a dedicated-hardware
    /// requirement this plugin cannot actually back with a real chain.
    ///
    /// Confirmed non-vacuous: with the guard removed from
    /// `security_properties` (reverting to `key.security_level.as_certification_level()`
    /// unconditionally, this method's old behavior), the final assertion
    /// fails because the single-certificate key is wrongly reported as
    /// `AttestedDedicatedHardware` - checked, then restored.
    #[tokio::test]
    async fn security_properties_applies_the_same_chain_length_guard_as_attestation_chain() {
        let client_data_hash = vec![0u8; 32];
        let plugin = AndroidKeystorePlugin::new(Box::new(FakeCallback::new(true)));
        plugin.lock_state().keys.insert(
            "android-0".to_string(),
            StoredAndroidKey {
                kid: "android-0".to_string(),
                alias: "alias-0".to_string(),
                algorithm: Algorithm::ES256,
                public_key_jwk: serde_json::json!({"kty": "EC", "crv": "P-256", "x": "", "y": ""}),
                certificates: vec![vec![1, 2, 3]],
                client_data_hash,
                security_level: AndroidKeystoreSecurityLevel::StrongBox,
                user_authentication_methods: vec![],
                authentication_validity_seconds: 0,
                unlocked_device_required: true,
                created_at: 1_700_000_000,
            },
        );

        let chain = plugin
            .attestation_chain(&KeyId("android-0".to_string()))
            .await
            .unwrap();
        assert!(
            chain.is_none(),
            "attestation_chain already reports 'no attestation' for a single certificate"
        );

        let props = plugin
            .security_properties(&KeyId("android-0".to_string()))
            .unwrap();
        assert_eq!(
            props.certification,
            crate::types::CertificationLevel::Unattested,
            "security_properties must agree with attestation_chain about the same key"
        );
    }

    /// Exported/restored state keeps `security_properties`/`sign` working
    /// without any further callback I/O beyond what `sign` itself needs -
    /// a restored plugin instance must not need to re-query the device for
    /// facts `generate_key` already learned.
    #[tokio::test]
    async fn export_and_restore_round_trips_security_properties() {
        let fake = std::sync::Arc::new(FakeCallback::new(true));
        let plugin = AndroidKeystorePlugin::new(Box::new(ArcCallback(fake.clone())));
        let key = plugin
            .generate_key_with_challenge(
                Algorithm::ES256,
                &[0x42; 32],
                strict_policy(),
                &NoopProgress,
            )
            .await
            .unwrap();
        let exported = plugin.export_state(&[7u8; 32]).unwrap();

        let restored = restore(Box::new(ArcCallback(fake)), &exported, &[7u8; 32])
            .await
            .unwrap();
        let props = restored.security_properties(&key.kid).unwrap();
        assert_eq!(props.key_storage, crate::types::KeyStorageType::Hardware);
        assert_eq!(restored.key_ids(), vec![key.kid]);
    }

    /// H3: changing a restored alias cannot turn one kid into a signing or
    /// deletion capability for a different live Keystore key.
    #[tokio::test]
    async fn restore_rejects_an_alias_substitution() {
        let fake = std::sync::Arc::new(FakeCallback::new(true));
        let plugin = AndroidKeystorePlugin::new(Box::new(ArcCallback(fake.clone())));
        plugin
            .generate_key_with_challenge(
                Algorithm::ES256,
                &[0x42; 32],
                strict_policy(),
                &NoopProgress,
            )
            .await
            .unwrap();
        plugin
            .generate_key_with_challenge(
                Algorithm::ES256,
                &[0x42; 32],
                strict_policy(),
                &NoopProgress,
            )
            .await
            .unwrap();
        let exported = plugin.export_state(&[7u8; 32]).unwrap();
        let plaintext = crate::state::open(PLUGIN_ID, &[7u8; 32], &exported).unwrap();
        let mut json: serde_json::Value = serde_json::from_slice(&plaintext).unwrap();
        let other_alias = json["keys"][1]["alias"].as_str().unwrap().to_string();
        json["keys"][0]["alias"] = other_alias.into();
        let modified =
            crate::state::seal(PLUGIN_ID, &[7u8; 32], &serde_json::to_vec(&json).unwrap()).unwrap();
        let error =
            AndroidKeystorePlugin::from_state(Box::new(ArcCallback(fake)), &modified, &[7u8; 32])
                .await
                .err()
                .unwrap();
        assert!(error.to_string().contains("live Android Keystore"));
    }

    /// M1: credential-signing keys require per-use biometric or device
    /// The host's policy round-trips VERBATIM — methods, validity window,
    /// unlocked-device — on BOTH the StrongBox and the TEE path: what the
    /// Keystore bakes in is exactly what the host said, never a manager
    /// invention or downgrade (issue #183). Checked against the fake's own
    /// record of what `generate` RECEIVED, not the plugin's stored state.
    #[tokio::test]
    async fn the_host_policy_round_trips_verbatim_on_both_hardware_paths() {
        for strongbox_available in [true, false] {
            let fake = std::sync::Arc::new(FakeCallback::new(strongbox_available));
            let plugin = AndroidKeystorePlugin::new(Box::new(ArcCallback(fake.clone())));
            let windowed = crate::types::KeyPolicy {
                user_authentication_methods: vec![
                    crate::types::KeyPolicy::DEVICE_CREDENTIAL.to_string()
                ],
                authentication_validity_seconds: 30,
                unlocked_device_required: true,
            };
            plugin
                .generate_key_with_challenge(
                    Algorithm::ES256,
                    &[0x42; 32],
                    windowed.clone(),
                    &NoopProgress,
                )
                .await
                .unwrap();
            let keys = fake.keys.lock().unwrap();
            let key = keys.values().next().unwrap();
            assert_eq!(
                key.user_authentication_methods,
                windowed.user_authentication_methods
            );
            assert_eq!(key.authentication_validity_seconds, 30);
            assert!(key.unlocked_device_required);
        }
    }

    /// A window with `biometric` (STRONG) methods is refused at the
    /// boundary — the platform has no validity window for strong-biometric
    /// keys, and a silent downgrade to per-use would report a policy the
    /// host never chose (issue #183).
    #[tokio::test]
    async fn a_validity_window_with_biometric_methods_is_refused() {
        let fake = std::sync::Arc::new(FakeCallback::new(true));
        let plugin = AndroidKeystorePlugin::new(Box::new(ArcCallback(fake.clone())));
        let err = plugin
            .generate_key_with_challenge(
                Algorithm::ES256,
                &[0x42; 32],
                crate::types::KeyPolicy {
                    user_authentication_methods: vec![
                        crate::types::KeyPolicy::BIOMETRIC.to_string(),
                        crate::types::KeyPolicy::DEVICE_CREDENTIAL.to_string(),
                    ],
                    authentication_validity_seconds: 30,
                    unlocked_device_required: true,
                },
                &NoopProgress,
            )
            .await
            .expect_err("STRONG biometric has no validity window");
        assert!(matches!(err, WscdError::Unsupported { .. }), "got {err:?}");
        assert!(
            fake.keys.lock().unwrap().is_empty(),
            "nothing was generated"
        );
    }

    /// A window with `biometric_weak` (Class 2) and `device_credential`
    /// methods is the platform's documented window-compatible set: the
    /// weak-biometric class CAN open a validity window, which is what makes
    /// the one-biometric-prompt-per-flow policy possible without the
    /// lockscreen credential UI (#183's PIN-pad design error, 2026-12-23).
    #[tokio::test]
    async fn a_validity_window_with_weak_biometric_methods_is_the_documented_shape() {
        let fake = std::sync::Arc::new(FakeCallback::new(true));
        let plugin = AndroidKeystorePlugin::new(Box::new(ArcCallback(fake.clone())));
        let policy = crate::types::KeyPolicy {
            user_authentication_methods: vec![
                crate::types::KeyPolicy::BIOMETRIC_WEAK.to_string(),
                crate::types::KeyPolicy::DEVICE_CREDENTIAL.to_string(),
            ],
            authentication_validity_seconds: 30,
            unlocked_device_required: true,
        };
        plugin
            .generate_key_with_challenge(
                Algorithm::ES256,
                &[0x42; 32],
                policy.clone(),
                &NoopProgress,
            )
            .await
            .unwrap();
        let keys = fake.keys.lock().unwrap();
        let key = keys.values().next().unwrap();
        assert_eq!(
            key.user_authentication_methods,
            policy.user_authentication_methods
        );
        assert_eq!(key.authentication_validity_seconds, 30);
    }

    /// A method this crate does not know is refused as the plugin's own
    /// `Unsupported` (issue #183: SDK callers distinguish it from a generic
    /// plugin failure) — an unenforceable policy must never silently
    /// succeed as something else.
    #[tokio::test]
    async fn an_unknown_user_authentication_method_is_refused() {
        let fake = std::sync::Arc::new(FakeCallback::new(true));
        let plugin = AndroidKeystorePlugin::new(Box::new(ArcCallback(fake.clone())));
        let err = plugin
            .generate_key_with_challenge(
                Algorithm::ES256,
                &[0x42; 32],
                crate::types::KeyPolicy {
                    user_authentication_methods: vec!["retina_scan".to_string()],
                    authentication_validity_seconds: 0,
                    unlocked_device_required: false,
                },
                &NoopProgress,
            )
            .await
            .expect_err("an unknown method must be refused");
        assert!(matches!(err, WscdError::Unsupported { .. }), "got {err:?}");
        assert!(fake.keys.lock().unwrap().is_empty());
    }

    /// The generic `WscdPlugin::generate_key` path has no policy source,
    /// so this plugin refuses it — policy is host-supplied or nothing
    /// (issue #183); it is never invented to keep a path working.
    #[tokio::test]
    async fn the_generic_generate_path_refuses_without_a_policy() {
        let fake = std::sync::Arc::new(FakeCallback::new(true));
        let plugin = AndroidKeystorePlugin::new(Box::new(ArcCallback(fake.clone())));
        for algorithm in [Algorithm::ES256, Algorithm::ES384] {
            let err = plugin
                .generate_key(algorithm, &NoAuth, &NoopProgress)
                .await
                .expect_err("the generic path must not invent a policy");
            assert!(matches!(err, WscdError::Unsupported { .. }), "got {err:?}");
        }
        assert!(fake.keys.lock().unwrap().is_empty());
    }

    /// A window with NO authentication method is a contradiction the
    /// platform cannot give meaning to: the window says "one
    /// authentication unlocks for N seconds", an empty methods list says
    /// "no authentication is ever asked". Refused, nothing generated —
    /// never a key baked with something undefined (issue #183).
    #[tokio::test]
    async fn a_validity_window_without_authentication_methods_is_refused() {
        let fake = std::sync::Arc::new(FakeCallback::new(true));
        let plugin = AndroidKeystorePlugin::new(Box::new(ArcCallback(fake.clone())));
        let err = plugin
            .generate_key_with_challenge(
                Algorithm::ES256,
                &[0x42; 32],
                crate::types::KeyPolicy {
                    user_authentication_methods: vec![],
                    authentication_validity_seconds: 30,
                    unlocked_device_required: true,
                },
                &NoopProgress,
            )
            .await
            .expect_err("a window with no methods is not a policy");
        assert!(matches!(err, WscdError::Unsupported { .. }), "got {err:?}");
        assert!(fake.keys.lock().unwrap().is_empty());
    }

    /// `delete_key` removes the plugin's own record AND asks the callback
    /// to delete the underlying alias - deleting only one side would either
    /// leak the Keystore entry (if only the record is dropped) or make a
    /// later `sign` on a still-tracked kid fail confusingly (if only the
    /// alias is dropped).
    #[tokio::test]
    async fn delete_key_removes_both_the_record_and_the_alias() {
        let callback = std::sync::Arc::new(FakeCallback::new(true));
        let plugin = AndroidKeystorePlugin::new(Box::new(ArcCallback(callback.clone())));
        let key = plugin
            .generate_key_with_challenge(
                Algorithm::ES256,
                &[0x42; 32],
                strict_policy(),
                &NoopProgress,
            )
            .await
            .unwrap();
        assert_eq!(callback.aliases().await.unwrap().len(), 1);

        plugin.delete_key(&key.kid).await.unwrap();

        assert!(callback.aliases().await.unwrap().is_empty());
        assert!(plugin.security_properties(&key.kid).is_err());
    }

    /// `delete_key` must call the callback's `delete` BEFORE removing its
    /// own record: if the callback fails, the record must survive (so a
    /// retry - or a later `delete_key` call - can still find the alias and
    /// try again), not be dropped first and leave the real key orphaned.
    ///
    /// Confirmed non-vacuous: with the order reversed (record removed
    /// before the callback call, this plugin's original shape), this test
    /// fails because `security_properties` can no longer find the key after
    /// the failed delete - checked, then restored.
    #[tokio::test]
    async fn delete_key_keeps_its_record_when_the_callback_delete_fails() {
        let callback = std::sync::Arc::new(FakeCallback::new(true));
        let plugin = AndroidKeystorePlugin::new(Box::new(ArcCallback(callback.clone())));
        let key = plugin
            .generate_key_with_challenge(
                Algorithm::ES256,
                &[0x42; 32],
                strict_policy(),
                &NoopProgress,
            )
            .await
            .unwrap();

        callback.delete_fails.store(true, Ordering::SeqCst);
        let err = plugin
            .delete_key(&key.kid)
            .await
            .expect_err("the callback's delete failure must propagate");
        assert!(err.to_string().contains("delete failed"), "{err}");

        assert!(
            plugin.security_properties(&key.kid).is_ok(),
            "the record must survive a failed callback delete, not be removed anyway"
        );
    }

    /// A StrongBox-unavailable fallback that also fails to delete the
    /// half-made StrongBox alias must propagate that failure, not silently
    /// retry in the TEE anyway - a stale StrongBox alias this plugin never
    /// recorded would otherwise leak forever (unreachable by `delete_key`,
    /// invisible to `list_keys`/exported state).
    ///
    /// Confirmed non-vacuous: with the delete error swallowed
    /// (`let _ = self.callback.delete(&alias).await;`, this plugin's
    /// original shape), this test fails because generation succeeds in the
    /// TEE instead of surfacing the cleanup failure - checked, then
    /// restored.
    #[tokio::test]
    async fn strongbox_cleanup_failure_is_surfaced_not_swallowed() {
        let callback = FakeCallback::new(false); // no StrongBox on this fake device
        callback.delete_fails.store(true, Ordering::SeqCst);
        let plugin = AndroidKeystorePlugin::new(Box::new(callback));

        let err = plugin
            .generate_key_with_challenge(
                Algorithm::ES256,
                &[0x42; 32],
                strict_policy(),
                &NoopProgress,
            )
            .await
            .expect_err("a failed cleanup of the half-made StrongBox key must propagate");
        assert!(err.to_string().contains("delete"), "{err}");
    }

    /// A post-generation metadata failure (certificate_chain,
    /// public_key_jwk, or - as here - the jwk_thumbprint derived from it)
    /// must delete the already-created hardware key before returning,
    /// rather than leaking it: this plugin only records a key once every
    /// step succeeds, so an undeleted key here would be invisible to
    /// `list_keys`/exported state and unreachable by any later
    /// `delete_key` call, accumulating silently on every retry.
    ///
    /// Confirmed non-vacuous: without the cleanup call in
    /// `generate_key_with_challenge`'s error path (returning the metadata
    /// error directly via `?`), this test fails because the orphaned alias
    /// is still present in the fake Keystore afterward - checked, then
    /// restored.
    #[tokio::test]
    async fn post_generation_metadata_failure_deletes_the_orphaned_key() {
        let callback = std::sync::Arc::new(FakeCallback::new(true));
        callback.public_key_jwk_fails.store(true, Ordering::SeqCst);
        let plugin = AndroidKeystorePlugin::new(Box::new(ArcCallback(callback.clone())));

        let err = plugin
            .generate_key_with_challenge(
                Algorithm::ES256,
                &[0x42; 32],
                strict_policy(),
                &NoopProgress,
            )
            .await
            .expect_err("a metadata failure after generation must propagate");
        assert!(err.to_string().contains("public_key_jwk"), "{err}");

        assert!(
            callback.aliases().await.unwrap().is_empty(),
            "the orphaned alias must be deleted, not left behind in the Keystore"
        );
    }

    /// If the TEE retry (after a StrongBox-unavailable fallback) itself
    /// fails, and cleaning up ITS attempted alias also fails, the result
    /// must be the typed `UnconfirmedCleanup` error - not the TEE's bare
    /// generation error, and not a success. This is a path that previously
    /// did zero cleanup at all (a bare `?` on the TEE attempt).
    ///
    /// Confirmed non-vacuous: with `delete_after_failed_generate`'s call on
    /// the TEE-retry branch replaced by a bare `?` (this plugin's original
    /// shape), this test fails because the returned error is the plain TEE
    /// generation error, not `UnconfirmedCleanup` - checked, then restored.
    #[tokio::test]
    async fn tee_retry_failure_with_failed_cleanup_is_unconfirmed_cleanup() {
        let callback = FakeCallback::new(false); // no StrongBox
        callback.tee_generate_fails.store(true, Ordering::SeqCst);
        // The FIRST delete (StrongBox-unavailable cleanup) must succeed, or
        // this test would never even reach the TEE retry; only the SECOND
        // (the TEE retry's own cleanup) fails.
        callback.delete_fails_after_call.store(1, Ordering::SeqCst);
        let plugin = AndroidKeystorePlugin::new(Box::new(callback));

        let err = plugin
            .generate_key_with_challenge(
                Algorithm::ES256,
                &[0x42; 32],
                strict_policy(),
                &NoopProgress,
            )
            .await
            .expect_err("a failed TEE retry with failed cleanup must propagate");
        assert!(
            matches!(err, WscdError::UnconfirmedCleanup { .. }),
            "expected UnconfirmedCleanup, got {err}"
        );
    }

    /// WIA's forced path needs a caller-supplied attestation challenge
    /// (per siros-sdk-kotlin #312's fixed SHA-256("siros-instance-key-v1" ||
    /// C) formula) - `generate_key_with_challenge` must use EXACTLY the
    /// bytes it is given, never substitute a random one.
    #[tokio::test]
    async fn generate_key_with_challenge_uses_the_exact_caller_supplied_bytes() {
        // Asserting only on `chain.client_data_hash` (this plugin's OWN
        // stored record of what it meant to send) would stay green even if
        // the real argument plumbing to `AndroidKeystoreCallback::generate`
        // silently dropped or mangled the challenge - `FakeCallback` must
        // capture what it actually RECEIVED, and the test must check that
        // independently, for the result to mean anything. Checked against
        // BOTH the StrongBox-available success path and the
        // StrongBox-unavailable TEE fallback path - two different call
        // sites in `best_effort_generate` that both must forward the exact
        // same bytes.
        let challenge = vec![0xAAu8; 32];

        let strongbox_callback = std::sync::Arc::new(FakeCallback::new(true));
        let strongbox_plugin =
            AndroidKeystorePlugin::new(Box::new(ArcCallback(strongbox_callback.clone())));
        strongbox_plugin
            .generate_key_with_challenge(
                Algorithm::ES256,
                &challenge,
                strict_policy(),
                &NoopProgress,
            )
            .await
            .unwrap();
        let strongbox_alias = strongbox_callback
            .aliases()
            .await
            .unwrap()
            .into_iter()
            .next()
            .expect("one key was generated");
        assert_eq!(
            strongbox_callback.received_challenge(&strongbox_alias),
            Some(challenge.clone()),
            "the StrongBox path must forward the exact caller-supplied challenge"
        );

        let tee_callback = std::sync::Arc::new(FakeCallback::new(false)); // no StrongBox -> TEE fallback
        let tee_plugin = AndroidKeystorePlugin::new(Box::new(ArcCallback(tee_callback.clone())));
        tee_plugin
            .generate_key_with_challenge(
                Algorithm::ES256,
                &challenge,
                strict_policy(),
                &NoopProgress,
            )
            .await
            .unwrap();
        let tee_alias = tee_callback
            .aliases()
            .await
            .unwrap()
            .into_iter()
            .next()
            .expect("the TEE fallback still generated one key");
        assert_eq!(
            tee_callback.received_challenge(&tee_alias),
            Some(challenge),
            "the TEE fallback path must forward the exact same challenge, not drop or replace it"
        );
    }

    /// An empty attestation challenge is refused up front, never silently
    /// sent to the Keystore as a zero-length (effectively unattested)
    /// request.
    #[tokio::test]
    async fn generate_key_with_challenge_refuses_an_empty_challenge() {
        let plugin = AndroidKeystorePlugin::new(Box::new(FakeCallback::new(true)));
        let err = plugin
            .generate_key_with_challenge(Algorithm::ES256, &[], strict_policy(), &NoopProgress)
            .await
            .expect_err("an empty challenge must be refused");
        assert!(err.to_string().contains("empty"), "{err}");
    }

    /// ES384 and ES256 keys side by side on one plugin: the ES384 key goes
    /// straight to the TEE (StrongBox is P-256 only), and each key keeps
    /// its own algorithm for listing, export and signing.
    #[tokio::test]
    async fn es384_keys_go_to_the_tee_and_keep_their_algorithm() {
        let fake = std::sync::Arc::new(FakeCallback::new(true));
        let plugin = AndroidKeystorePlugin::new(Box::new(ArcCallback(fake.clone())));

        let p384 = plugin
            .generate_key_with_challenge(
                Algorithm::ES384,
                &[0x42; 32],
                strict_policy(),
                &NoopProgress,
            )
            .await
            .unwrap();
        assert_eq!(
            fake.strongbox_attempts.load(Ordering::SeqCst),
            0,
            "StrongBox must not be tried for P-384"
        );
        assert_eq!(p384.public_key_jwk["crv"], "P-384");
        let p256 = plugin
            .generate_key_with_challenge(
                Algorithm::ES256,
                &[0x42; 32],
                strict_policy(),
                &NoopProgress,
            )
            .await
            .unwrap();
        assert_eq!(fake.strongbox_attempts.load(Ordering::SeqCst), 1);

        {
            let state = plugin.lock_state();
            assert_eq!(
                state.keys[p384.kid.as_str()].security_level,
                AndroidKeystoreSecurityLevel::TrustedExecution
            );
            assert_eq!(
                state.keys[p256.kid.as_str()].security_level,
                AndroidKeystoreSecurityLevel::StrongBox
            );
        }

        let listed: HashMap<_, _> = plugin
            .list_keys()
            .await
            .unwrap()
            .into_iter()
            .map(|k| (k.kid, k.algorithm))
            .collect();
        assert_eq!(listed[&p384.kid], Algorithm::ES384);
        assert_eq!(listed[&p256.kid], Algorithm::ES256);

        // M2: the stored algorithm reaches the host; a mismatch is refused
        // before any host signing operation.
        for (kid, algorithm) in [(&p384.kid, Algorithm::ES384), (&p256.kid, Algorithm::ES256)] {
            plugin
                .sign(kid, b"tbs", algorithm, &NoAuth, &NoopProgress)
                .await
                .unwrap();
            let wrong = if algorithm == Algorithm::ES256 {
                Algorithm::ES384
            } else {
                Algorithm::ES256
            };
            assert!(plugin
                .sign(kid, b"tbs", wrong, &NoAuth, &NoopProgress)
                .await
                .is_err());
        }
        assert_eq!(
            *fake.sign_algorithms.lock().unwrap(),
            vec![Algorithm::ES384, Algorithm::ES256]
        );

        // Both survive an export/restore with their algorithms.
        let restored = AndroidKeystorePlugin::from_state(
            Box::new(ArcCallback(fake.clone())),
            &plugin.export_state(&[7u8; 32]).unwrap(),
            &[7u8; 32],
        )
        .await
        .unwrap();
        let restored: HashMap<_, _> = restored
            .list_keys()
            .await
            .unwrap()
            .into_iter()
            .map(|k| (k.kid, k.algorithm))
            .collect();
        assert_eq!(restored, listed);
    }

    /// A biometric-window key (#186: `biometric_weak` + `device_credential`)
    /// reconciles on restore even though the live Keystore cannot express the
    /// weak class — `KeyProperties` has no `AUTH_BIOMETRIC_WEAK` bit, so the
    /// real backend reports the same key's biometric as the STRONG class. The
    /// 2026-12-23 on-device restore failed on exactly this and the wallet fell
    /// back to a fresh registration, churning the instance key again.
    #[tokio::test]
    async fn a_biometric_window_keys_state_restores_when_the_live_backend_reports_strong() {
        let fake = std::sync::Arc::new(FakeCallback::new(true));
        let plugin = AndroidKeystorePlugin::new(Box::new(ArcCallback(fake.clone())));
        let policy = crate::types::KeyPolicy {
            user_authentication_methods: vec![
                crate::types::KeyPolicy::BIOMETRIC_WEAK.to_string(),
                crate::types::KeyPolicy::DEVICE_CREDENTIAL.to_string(),
            ],
            authentication_validity_seconds: 30,
            unlocked_device_required: true,
        };
        let key = plugin
            .generate_key_with_challenge(Algorithm::ES256, &[0x42; 32], policy, &NoopProgress)
            .await
            .unwrap();
        let sealed = plugin.export_state(&[7u8; 32]).unwrap();

        // The real Keystore's report of the SAME key: the biometric as the
        // STRONG class (no weak bit exists), the credential as itself.
        {
            let mut keys = fake.keys.lock().unwrap();
            let entry = keys.values_mut().next().unwrap();
            entry.user_authentication_methods = vec![
                crate::types::KeyPolicy::BIOMETRIC.to_string(),
                crate::types::KeyPolicy::DEVICE_CREDENTIAL.to_string(),
            ];
        }

        let restored = AndroidKeystorePlugin::from_state(
            Box::new(ArcCallback(fake.clone())),
            &sealed,
            &[7u8; 32],
        )
        .await
        .expect("the weak-class naming must reconcile with the live STRONG report");
        assert_eq!(restored.list_keys().await.unwrap()[0].kid.0, key.kid.0);
    }

    /// The reconciliation's leniency ends at the biometric-class naming: a
    /// stored key that names authentication must not restore against a live
    /// backend reporting none (that would let a keyless policy pass as an
    /// authentication-required one).
    #[tokio::test]
    async fn a_stored_authentication_requirement_never_restores_as_keyless() {
        let fake = std::sync::Arc::new(FakeCallback::new(true));
        let plugin = AndroidKeystorePlugin::new(Box::new(ArcCallback(fake.clone())));
        plugin
            .generate_key_with_challenge(
                Algorithm::ES256,
                &[0x42; 32],
                strict_policy(),
                &NoopProgress,
            )
            .await
            .unwrap();
        let sealed = plugin.export_state(&[7u8; 32]).unwrap();

        {
            let mut keys = fake.keys.lock().unwrap();
            keys.values_mut()
                .next()
                .unwrap()
                .user_authentication_methods = vec![];
        }

        let err = match AndroidKeystorePlugin::from_state(
            Box::new(ArcCallback(fake.clone())),
            &sealed,
            &[7u8; 32],
        )
        .await
        {
            Ok(_) => panic!("a live keyless report must not reconcile with a stored requirement"),
            Err(e) => e,
        };
        assert!(matches!(err, WscdError::Serialization(_)), "got {err:?}");
    }

    /// A host that makes a key on another curve than the one asked for is
    /// refused, and the key it made is deleted.
    #[tokio::test]
    async fn a_host_key_on_the_wrong_curve_is_refused_and_deleted() {
        let fake = std::sync::Arc::new(FakeCallback::new(true));
        *fake.substitute_curve.lock().unwrap() = Some("P-256");
        let plugin = AndroidKeystorePlugin::new(Box::new(ArcCallback(fake.clone())));

        let err = plugin
            .generate_key_with_challenge(
                Algorithm::ES384,
                &[0x42; 32],
                strict_policy(),
                &NoopProgress,
            )
            .await
            .expect_err("a P-256 key must not be recorded as ES384");
        assert!(matches!(err, WscdError::Crypto(_)), "got {err:?}");
        assert!(fake.keys.lock().unwrap().is_empty(), "the key was deleted");
        assert!(plugin.list_keys().await.unwrap().is_empty());
    }

    /// Algorithms the Android Keystore plugin does not make are refused
    /// before the host is called.
    #[tokio::test]
    async fn algorithms_other_than_es256_and_es384_are_refused() {
        let fake = std::sync::Arc::new(FakeCallback::new(true));
        let plugin = AndroidKeystorePlugin::new(Box::new(ArcCallback(fake.clone())));
        for algorithm in [
            Algorithm::EdDSA,
            Algorithm::Ed25519,
            Algorithm::Ed448,
            Algorithm::Bls12381G1Schnorr,
        ] {
            let err = plugin
                .generate_key_with_challenge(algorithm, &[0x42; 32], strict_policy(), &NoopProgress)
                .await
                .expect_err("must be refused");
            assert!(matches!(err, WscdError::Unsupported { .. }), "got {err:?}");
        }
        assert!(fake.keys.lock().unwrap().is_empty());
    }

    /// A record from before `algorithm` was stored loads as ES256; a record
    /// whose JWK does not match its algorithm is refused.
    #[tokio::test]
    async fn restored_records_are_checked_against_their_algorithm() {
        let record = |algorithm: Option<&str>, crv: &str| {
            let mut key = serde_json::json!({
                "kid": "k", "alias": "a",
                "public_key_jwk": {"kty": "EC", "crv": crv, "x": "AA", "y": "AA"},
                "certificates": [], "client_data_hash": [],
                "security_level": "TrustedExecution",
                "user_authentication_methods": [], "created_at": 0
            });
            if let Some(algorithm) = algorithm {
                key["algorithm"] = algorithm.into();
            }
            serde_json::to_vec(&serde_json::json!({ "keys": [key] })).unwrap()
        };
        async fn load(bytes: Vec<u8>) -> Result<AndroidKeystorePlugin> {
            restore(Box::new(FakeCallback::new(true)), &bytes, &[7u8; 32]).await
        }

        // Even structurally plausible legacy records cannot be restored:
        // their alias is outside the namespace, their point/kid are invalid,
        // and no live backend key agrees with them.
        assert!(load(record(None, "P-256")).await.is_err());
        assert!(load(record(Some("ES384"), "P-384")).await.is_err());
        assert!(load(record(Some("ES384"), "P-256")).await.is_err());
        assert!(load(record(None, "P-384")).await.is_err());
        assert!(load(record(Some("EdDSA"), "P-256")).await.is_err());
    }

    /// Thin `Arc` forwarder so a test can keep its own handle to a
    /// [`FakeCallback`] (to assert on its state) while also handing the
    /// plugin a `Box<dyn AndroidKeystoreCallback>` it owns.
    struct ArcCallback(std::sync::Arc<FakeCallback>);
    #[async_trait]
    impl AndroidKeystoreCallback for ArcCallback {
        async fn generate(
            &self,
            alias: &str,
            algorithm: Algorithm,
            attestation_challenge: Option<&[u8]>,
            strong_box: bool,
            user_authentication_methods: &[String],
            authentication_validity_seconds: u32,
            unlocked_device_required: bool,
        ) -> Result<AndroidKeystoreSecurityLevel> {
            self.0
                .generate(
                    alias,
                    algorithm,
                    attestation_challenge,
                    strong_box,
                    user_authentication_methods,
                    authentication_validity_seconds,
                    unlocked_device_required,
                )
                .await
        }
        async fn certificate_chain(&self, alias: &str) -> Result<Vec<Vec<u8>>> {
            self.0.certificate_chain(alias).await
        }
        async fn public_key_jwk(&self, alias: &str) -> Result<serde_json::Value> {
            self.0.public_key_jwk(alias).await
        }
        async fn security_level(&self, alias: &str) -> Result<AndroidKeystoreSecurityLevel> {
            self.0.security_level(alias).await
        }
        async fn user_authentication_methods(&self, alias: &str) -> Result<Vec<String>> {
            self.0.user_authentication_methods(alias).await
        }
        async fn sign(&self, alias: &str, algorithm: Algorithm, data: &[u8]) -> Result<Vec<u8>> {
            self.0.sign(alias, algorithm, data).await
        }
        async fn aliases(&self) -> Result<Vec<String>> {
            self.0.aliases().await
        }
        async fn delete(&self, alias: &str) -> Result<()> {
            self.0.delete(alias).await
        }
    }
}
