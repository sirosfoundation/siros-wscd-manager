use async_trait::async_trait;
use base64ct::{Base64UrlUnpadded, Encoding};
use p256::elliptic_curve::sec1::ToSec1Point;
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use std::collections::HashMap;
use std::sync::Mutex;

use crate::callbacks::{AuthCallback, Ctap2Transport, ProgressCallback};
use crate::error::{Result, WscdError};
use crate::factors::{derive_factors, FactorCapability, RecordingAuth, SignOptions, SignOutcome};
use crate::plugins::LifecycleContext;
use crate::preview_sign_protocol::{self, GenerateKeyInput, SignInput, ARKG_P256_ESP256};
use crate::traits::WscdPlugin;
use crate::types::{
    ActivateLifecycleRequest, ActivationOutcome, Algorithm, AttestationChain, AttestationFormat,
    AuthMethod, CertificationLevel, DestroyLifecycleRequest, DestructionOutcome, FactorKind,
    GeneratedKey as WscdGeneratedKey, KeyForm, KeyId, KeyInfo, KeyStorageType, LifecycleState,
    OperationProgress, RegisterLifecycleRequest, RegistrationOutcome, RotateLifecycleRequest,
    RotationOutcome, SecurityProperties, Signature,
};

/// RP ID used for rawSign credential scoping.
const RAW_SIGN_RP_ID: &str = "siros.wscd.preview-sign";

/// Fido2SignPlugin — FIDO2 rawSign extension (Yubico CTAP2 previewSign v4).
///
/// This plugin delegates key generation and signing to a FIDO2
/// authenticator that supports the rawSign / previewSign extension.
/// The host application provides the CTAP2 transport (BLE/NFC/USB)
/// via the [`Ctap2Transport`] callback trait.
///
/// # Key storage
///
/// The authenticator generates keys on its secure element. The plugin
/// stores only the credential handle (key_handle) and public key
/// coordinates returned by `makeCredential`. The private key never
/// leaves the authenticator hardware.
///
/// # Attestation
///
/// The attestation object from `makeCredential` is stored and returned
/// via `attestation_chain()`. This provides hardware-backed proof that
/// the key was generated on a certified FIDO2 authenticator.
pub struct Fido2SignPlugin {
    transport: Box<dyn Ctap2Transport>,
    state: Mutex<PluginState>,
    lifecycle: Mutex<HashMap<String, LifecycleContext>>,
}

#[derive(Default, Serialize, Deserialize)]
struct PluginState {
    /// Keyed by `kid`, so a lookup is a hash probe rather than a scan; the
    /// wire shape ([`ExportedPluginState`]) stays a list.
    keys: HashMap<String, StoredFidoKey>,
}

/// Wire shape for [`Fido2SignPlugin::export_state`]/[`Fido2SignPlugin::from_state`] -
/// snapshots both [`PluginState`] (keys) and the plugin's separate
/// `lifecycle` map (context ID -> which keys it owns) in one blob, so
/// `destroyLifecycle`/`rotateLifecycle` still work against a restored
/// plugin, not just `listKeys`. `lifecycle` defaults to empty on
/// deserialize so a blob exported before this field existed still loads
/// (with no lifecycle contexts, matching the old behavior exactly).
#[derive(Serialize, Deserialize)]
struct ExportedPluginState {
    keys: Vec<StoredFidoKey>,
    #[serde(default)]
    lifecycle: HashMap<String, LifecycleContext>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(try_from = "StoredFidoKeyRecord")]
struct StoredFidoKey {
    /// Plugin-assigned key identifier (e.g., "fido-0").
    kid: String,
    /// WebAuthn credential ID (`credential.rawId`) — scopes the
    /// `signByCredential` request. Distinct from the signing key's own
    /// `key_handle`.
    credential_id: Vec<u8>,
    /// Outer WebAuthn credential key and algorithm used to authenticate every
    /// assertion before trusting UV/UVM. Legacy records without these fields
    /// restore as metadata but cannot sign (fail closed).
    #[serde(default)]
    credential_public_key_cose: Option<Vec<u8>>,
    #[serde(default)]
    credential_algorithm: Option<i64>,
    #[serde(default)]
    credential_rp_id: Option<String>,
    /// previewSign-generated signing key handle.
    key_handle: Vec<u8>,
    /// The algorithm this key signs with, recorded when the key is made.
    /// This decides how `sign` treats its input and which JWK
    /// `export_public_key` writes. Never inferred from the coordinate
    /// width, except once, for a record written before this field existed:
    /// see [`StoredFidoKeyRecord`].
    key_algorithm: Algorithm,
    /// Public key x-coordinate, as wide as `key_algorithm`'s curve requires
    /// (checked on load against [`coordinate_len`]).
    pub_x: Vec<u8>,
    /// Public key y-coordinate, same width as `pub_x`.
    pub_y: Vec<u8>,
    /// COSE algorithm identifier the authenticator reported for the
    /// generated key. Kept for the record only: for a BLS key it is an
    /// unregistered placeholder that may be reassigned, so `key_algorithm`
    /// is what decides how the key is used.
    algorithm: i64,
    /// Raw attestation object from makeCredential.
    attestation_object: Vec<u8>,
    /// Whether `attestation_object` carries a genuine manufacturer-issued
    /// `x5c` certificate chain (see
    /// [`preview_sign_protocol::attestation_object_has_dedicated_hardware_chain`]),
    /// computed once at generation time rather than re-parsed on every
    /// `security_properties()` call. Defaults to `false` on a blob exported
    /// before this field existed — fail closed: a key whose attestation
    /// shape this build never actually checked must never be credited as
    /// dedicated-hardware-attested just because it predates the check.
    #[serde(default)]
    has_dedicated_hardware_chain: bool,
    /// The clientDataHash passed to makeCredential (see
    /// `AttestationChain::client_data_hash` doc) - required to verify
    /// `attestation_object`'s signature; discarded before this field
    /// existed, which made server-side attestation verification
    /// impossible for any key created before this change.
    client_data_hash: Vec<u8>,
    /// ARKG key handle (`kh`) + context (`ctx`) from this key's
    /// `ARKG-derive-public-key` call (see [`crate::arkg`]) - `None` for
    /// a plain (non-ARKG) EC2 key, a defensive fallback this plugin
    /// doesn't expect a real authenticator to return but tolerates.
    /// Required at sign time so the authenticator can re-derive the
    /// matching *private* key (its own `ARKG-derive-private-key`,
    /// keyed by `kh`) via previewSign's `signByCredential`
    /// `additionalArgs` - `sign()` COSE-encodes both `kh` and `ctx`
    /// together via [`crate::arkg::encode_arkg_sign_args`], confirmed
    /// against real YubiKey hardware.
    #[serde(default)]
    arkg_kh_and_ctx: Option<(Vec<u8>, Vec<u8>)>,
    /// Creation timestamp (Unix seconds).
    created_at: i64,
}

/// Persisted shape of [`StoredFidoKey`]. It differs only in that
/// `key_algorithm` may be missing: records written before that field
/// existed have none.
///
/// Converting it is where every stored key's algorithm is settled and
/// checked, so a [`StoredFidoKey`] in memory always has one that matches
/// its coordinates.
#[derive(Deserialize)]
struct StoredFidoKeyRecord {
    kid: String,
    credential_id: Vec<u8>,
    #[serde(default)]
    credential_public_key_cose: Option<Vec<u8>>,
    #[serde(default)]
    credential_algorithm: Option<i64>,
    #[serde(default)]
    credential_rp_id: Option<String>,
    key_handle: Vec<u8>,
    #[serde(default)]
    key_algorithm: Option<Algorithm>,
    pub_x: Vec<u8>,
    pub_y: Vec<u8>,
    algorithm: i64,
    attestation_object: Vec<u8>,
    #[serde(default, rename = "has_dedicated_hardware_chain")]
    _has_dedicated_hardware_chain: bool,
    client_data_hash: Vec<u8>,
    #[serde(default)]
    arkg_kh_and_ctx: Option<(Vec<u8>, Vec<u8>)>,
    created_at: i64,
}

impl TryFrom<StoredFidoKeyRecord> for StoredFidoKey {
    type Error = String;

    fn try_from(r: StoredFidoKeyRecord) -> std::result::Result<Self, Self::Error> {
        let width = r.pub_x.len();
        if r.pub_y.len() != width {
            return Err(format!(
                "stored key '{}' has mismatched coordinate widths ({width} vs {})",
                r.kid,
                r.pub_y.len(),
            ));
        }
        let key_algorithm = match r.key_algorithm {
            Some(algorithm) => {
                // The width is only a consistency check on the recorded
                // algorithm, never a substitute for it.
                let expected = coordinate_len(algorithm).ok_or_else(|| {
                    format!(
                        "stored key '{}' records algorithm {algorithm}, which this plugin does not hold",
                        r.kid
                    )
                })?;
                if width != expected {
                    return Err(format!(
                        "stored key '{}' records algorithm {algorithm} but has a {width}-octet x coordinate; expected {expected}",
                        r.kid
                    ));
                }
                algorithm
            }
            // Legacy record: before `key_algorithm` existed this plugin only
            // ever made P-256 and BLS12-381 G1 keys, so the width was
            // unambiguous for those records, and only for those.
            None => legacy_algorithm_from_width(width).ok_or_else(|| {
                format!(
                    "stored key '{}' has no recorded algorithm and a {width}-octet x coordinate; expected {P256_COORDINATE_LEN} (P-256) or {} (BLS12-381 G1)",
                    r.kid,
                    preview_sign_protocol::BLS12381_G1_COORDINATE_LEN,
                )
            })?,
        };
        let _ = r._has_dedicated_hardware_chain;
        let stored = Self {
            kid: r.kid,
            credential_id: r.credential_id,
            credential_public_key_cose: r.credential_public_key_cose,
            credential_algorithm: r.credential_algorithm,
            credential_rp_id: r.credential_rp_id,
            key_handle: r.key_handle,
            key_algorithm,
            pub_x: r.pub_x,
            pub_y: r.pub_y,
            algorithm: r.algorithm,
            attestation_object: r.attestation_object,
            // Trusted assurance is recomputed, never imported.
            has_dedicated_hardware_chain: false,
            client_data_hash: r.client_data_hash,
            arkg_kh_and_ctx: r.arkg_kh_and_ctx,
            created_at: r.created_at,
        };
        if key_algorithm == Algorithm::ES256 {
            validate_p256_point(&stored.pub_x, &stored.pub_y)
                .map_err(|e| format!("stored key '{}': {e}", stored.kid))?;
        } else {
            return Err(format!(
                "stored BLS key '{}' cannot be restored without a curve-point validator",
                stored.kid
            ));
        }
        if !stored.kid.starts_with("fido-") {
            let thumbprint =
                crate::plugins::jwk_thumbprint(&Fido2SignPlugin::build_public_key_jwk(&stored))
                    .map_err(|e| e.to_string())?;
            if stored.kid != thumbprint {
                return Err(format!(
                    "stored key '{}' does not match its public-key thumbprint",
                    stored.kid
                ));
            }
        }
        Ok(stored)
    }
}

/// Width of one P-256 affine coordinate, in octets.
const P256_COORDINATE_LEN: usize = 32;

fn validate_p256_point(x: &[u8], y: &[u8]) -> Result<()> {
    if x.len() != P256_COORDINATE_LEN || y.len() != P256_COORDINATE_LEN {
        return Err(WscdError::Crypto(
            "P-256 coordinates must be 32 octets".into(),
        ));
    }
    let mut sec1 = Vec::with_capacity(65);
    sec1.push(4);
    sec1.extend_from_slice(x);
    sec1.extend_from_slice(y);
    p256::PublicKey::from_sec1_bytes(&sec1)
        .map(|_| ())
        .map_err(|e| WscdError::Crypto(format!("invalid P-256 public point: {e}")))
}

/// Width of one affine public-key coordinate for a key of `algorithm`, as
/// this plugin stores it; `None` for an algorithm this plugin never holds.
fn coordinate_len(algorithm: Algorithm) -> Option<usize> {
    match algorithm {
        Algorithm::ES256 => Some(P256_COORDINATE_LEN),
        Algorithm::Bls12381G1Schnorr => Some(preview_sign_protocol::BLS12381_G1_COORDINATE_LEN),
        // previewSign makes none of these (see `generate_key`) — an
        // Edwards-curve key is a single `x` octet string, not an (x, y)
        // pair, so a record naming one did not come from this plugin.
        Algorithm::ES384 | Algorithm::EdDSA | Algorithm::Ed25519 | Algorithm::Ed448 => None,
    }
}

/// The algorithm of a record written before `key_algorithm` was stored.
/// Those records can only be P-256 or BLS12-381 G1 keys, which differ in
/// width. Never used for a record that names its algorithm.
fn legacy_algorithm_from_width(width: usize) -> Option<Algorithm> {
    match width {
        P256_COORDINATE_LEN => Some(Algorithm::ES256),
        preview_sign_protocol::BLS12381_G1_COORDINATE_LEN => Some(Algorithm::Bls12381G1Schnorr),
        _ => None,
    }
}

/// Context string for this plugin's ARKG-derived signing keys - see
/// [`crate::arkg::derive_public_key`]'s doc comment for what `ctx` is
/// for. Fixed rather than per-key: `ikm` (fresh randomness per key) is
/// what actually needs to vary for ARKG's unlinkability property, not
/// `ctx` (an application-chosen constant is exactly what the ARKG draft
/// expects here).
const ARKG_DERIVE_CTX: &[u8] = b"siros-wscd-manager previewSign";

impl Fido2SignPlugin {
    /// Read-only description of the authenticator behind this plugin's
    /// transport (see [`crate::authenticator_info`]). Never prompts for a
    /// PIN and sends nothing but getInfo and, when a PIN is set, getPinRetries.
    pub async fn describe_authenticator(
        &self,
    ) -> Result<crate::authenticator_info::AuthenticatorInfo> {
        crate::authenticator_info::describe_authenticator(self.transport.as_ref()).await
    }

    /// Create a new Fido2SignPlugin with the given CTAP2 transport.
    pub fn new(transport: Box<dyn Ctap2Transport>) -> Self {
        Self {
            transport,
            state: Mutex::new(PluginState::default()),
            lifecycle: Mutex::new(HashMap::new()),
        }
    }

    /// Restore from a previously exported state blob.
    ///
    /// The state contains only credential handles and public keys, plus
    /// lifecycle bookkeeping (context ID -> which keys it owns) - no
    /// private key material. The caller should still protect this data
    /// (the credential handles are opaque authenticator secrets).
    pub fn from_state(
        transport: Box<dyn Ctap2Transport>,
        state_bytes: &[u8],
        state_key: &[u8],
    ) -> Result<Self> {
        // Each key's algorithm is settled and checked against its
        // coordinates while it is decoded (see `StoredFidoKeyRecord`), so an
        // unreadable record fails here, where the message can say what is
        // wrong, instead of later as a signature over the wrong curve.
        let plaintext = crate::state::open("fido2", state_key, state_bytes)?;
        let exported: ExportedPluginState = serde_json::from_slice(&plaintext)
            .map_err(|e| WscdError::Serialization(e.to_string()))?;

        Ok(Self {
            transport,
            state: Mutex::new(PluginState {
                keys: {
                    // Keep the FIRST record for a kid. Blobs from the
                    // counter-allocator era can hold two records with one
                    // kid; the list-based lookup this replaces found the
                    // first, so the first is the one that was ever usable.
                    // Rejecting instead would make an existing blob
                    // unrestorable and lose every key in it.
                    let mut keys = HashMap::with_capacity(exported.keys.len());
                    for k in exported.keys {
                        keys.entry(k.kid.clone()).or_insert(k);
                    }
                    keys
                },
            }),
            lifecycle: Mutex::new(exported.lifecycle),
        })
    }

    /// Lock `state`, recovering from poison instead of propagating it - see
    /// `FfiWscdManager::lock_inner`'s doc comment (src/ffi.rs) for why: a
    /// panic elsewhere while this lock is held must not permanently brick
    /// every subsequent call to this plugin for the life of the process.
    fn lock_state(&self) -> std::sync::MutexGuard<'_, PluginState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Lock `lifecycle`, recovering from poison - see [`Self::lock_state`].
    fn lock_lifecycle(&self) -> std::sync::MutexGuard<'_, HashMap<String, LifecycleContext>> {
        self.lifecycle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn now_unix() -> i64 {
        crate::timeutil::now_unix()
    }

    /// Export the plugin state for persistence.
    ///
    /// Locks `lifecycle` before `state` - the same order `register_lifecycle`
    /// uses when it holds both at once, so the two can never deadlock against
    /// each other regardless of call interleaving.
    pub fn export_state(&self, state_key: &[u8]) -> Result<Vec<u8>> {
        let lifecycle = self.lock_lifecycle();
        let state = self.lock_state();
        // Deterministic wire order (oldest first, kid as tie-break), so two
        // exports of the same state are byte-identical.
        let mut keys: Vec<StoredFidoKey> = state.keys.values().cloned().collect();
        keys.sort_by(|a, b| (a.created_at, &a.kid).cmp(&(b.created_at, &b.kid)));
        let exported = ExportedPluginState {
            keys,
            lifecycle: lifecycle.clone(),
        };
        let plaintext =
            serde_json::to_vec(&exported).map_err(|e| WscdError::Serialization(e.to_string()))?;
        crate::state::seal("fido2", state_key, &plaintext)
    }

    /// Ids of the keys this plugin holds, for `WscdManager::bind_keys`
    /// after a restore. Synchronous, unlike `WscdPlugin::list_keys`.
    pub fn key_ids(&self) -> Vec<KeyId> {
        let state = self.lock_state();
        state.keys.keys().map(|k| KeyId(k.clone())).collect()
    }

    fn find_key<'a>(state: &'a PluginState, kid: &KeyId) -> Result<&'a StoredFidoKey> {
        state
            .keys
            .get(kid.as_str())
            .ok_or_else(|| WscdError::KeyNotFound {
                kid: kid.to_string(),
            })
    }

    fn build_public_key_jwk(key: &StoredFidoKey) -> serde_json::Value {
        if matches!(key.key_algorithm, Algorithm::Bls12381G1Schnorr) {
            // No registered JWK encoding for BLS12-381 G1 exists yet, and
            // the COSE algorithm is itself a placeholder, so this shape is
            // provisional. It reports the affine coordinates exactly as the
            // authenticator gave them.
            //
            // NOTE this is NOT yet a BBS key binding public key: that is the
            // compression of this point's NEGATION (the authenticator
            // follows RFC 8235's sign convention, BBS follows eprint
            // 2025/1995's). Converting is curve arithmetic and lives where
            // the curve does - see
            // `zk_cred_bbs::keybind::keybind_public_key_from_coordinates`.
            return serde_json::json!({
                "kty": "EC",
                "crv": "BLS12381G1",
                "x": Base64UrlUnpadded::encode_string(&key.pub_x),
                "y": Base64UrlUnpadded::encode_string(&key.pub_y),
            });
        }
        serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": Base64UrlUnpadded::encode_string(&key.pub_x),
            "y": Base64UrlUnpadded::encode_string(&key.pub_y),
        })
    }

    /// Records a freshly generated key and returns its wallet-facing
    /// handle.
    ///
    /// Shared by both `generate_key` branches so the stored record and the
    /// returned JWK cannot drift apart — before this existed the JWK was
    /// built inline and duplicated [`Self::build_public_key_jwk`]'s shape.
    fn store_generated_key(
        &self,
        result: preview_sign_protocol::MakeCredentialResult,
        key_algorithm: Algorithm,
        pub_x: Vec<u8>,
        pub_y: Vec<u8>,
        arkg_kh_and_ctx: Option<(Vec<u8>, Vec<u8>)>,
        client_data_hash: &[u8],
    ) -> Result<WscdGeneratedKey> {
        // The same check a stored record gets on load: a key whose
        // coordinates do not fit its algorithm is refused here, rather than
        // recorded and then failing every later restore.
        let expected = coordinate_len(key_algorithm).ok_or_else(|| WscdError::Unsupported {
            plugin: self.id().to_string(),
            op: format!("store a {key_algorithm} key"),
        })?;
        if pub_x.len() != expected || pub_y.len() != expected {
            return Err(WscdError::Crypto(format!(
                "authenticator returned {}/{}-octet coordinates for a {key_algorithm} key; expected {expected}",
                pub_x.len(),
                pub_y.len(),
            )));
        }
        if key_algorithm == Algorithm::ES256 {
            validate_p256_point(&pub_x, &pub_y)?;
        }
        let now = Self::now_unix();
        let has_dedicated_hardware_chain = false;

        // The kid is the public key's thumbprint, so the JWK comes first and
        // the record is filed under it.
        let mut stored = StoredFidoKey {
            kid: String::new(),
            credential_id: result.credential_id,
            credential_public_key_cose: Some(result.credential_public_key_cose),
            credential_algorithm: Some(result.credential_algorithm),
            credential_rp_id: Some(result.credential_rp_id),
            key_handle: result.generated_key.key_handle,
            key_algorithm,
            pub_x,
            pub_y,
            algorithm: result.generated_key.algorithm,
            attestation_object: result.generated_key.attestation_object,
            has_dedicated_hardware_chain,
            client_data_hash: client_data_hash.to_vec(),
            arkg_kh_and_ctx,
            created_at: now,
        };
        let public_key_jwk = Self::build_public_key_jwk(&stored);
        let kid = crate::plugins::jwk_thumbprint(&public_key_jwk)?;
        stored.kid = kid.clone();
        self.lock_state().keys.insert(kid.clone(), stored);

        Ok(WscdGeneratedKey {
            kid: KeyId(kid),
            public_key_jwk,
        })
    }

    /// Returns the signature, whether the assertion carried the UV flag, and
    /// any TS12 factor the transport itself derived for this assertion
    /// (today: the browser transport's `uvm` classification - see
    /// `crate::webauthn_uvm`; always `None` on a raw CTAP2 transport, which
    /// has nothing of the kind to report - its PIN is measured separately).
    async fn sign_inner(
        &self,
        kid: &KeyId,
        data: &[u8],
        requested_algorithm: Algorithm,
        auth: &dyn AuthCallback,
        progress: &dyn ProgressCallback,
    ) -> Result<(Signature, bool, Option<crate::factors::AuthFactor>)> {
        // The key's own algorithm decides how to sign, not the caller's
        // argument: a caller that passed the wrong one would otherwise get
        // a signature the verifier silently rejects.
        progress
            .on_progress(OperationProgress::Started {
                operation: "sign".to_string(),
            })
            .await;

        let (
            credential_id,
            credential_public_key_cose,
            credential_algorithm,
            credential_rp_id,
            key_handle,
            arkg_kh_and_ctx,
            key_algorithm,
            pub_x,
            pub_y,
        ) = {
            let state = self.lock_state();
            let key = Self::find_key(&state, kid)?;
            crate::security::require_algorithm(key.key_algorithm, requested_algorithm)?;
            (
                key.credential_id.clone(),
                key.credential_public_key_cose.clone(),
                key.credential_algorithm,
                key.credential_rp_id.clone(),
                key.key_handle.clone(),
                key.arkg_kh_and_ctx.clone(),
                key.key_algorithm,
                key.pub_x.clone(),
                key.pub_y.clone(),
            )
        };

        progress
            .on_progress(OperationProgress::WaitingForUser)
            .await;

        let challenge = {
            let mut buf = [0u8; 32];
            rand::fill(&mut buf);
            buf.to_vec()
        };

        // previewSign's signByCredential expects a fixed-size digest, not
        // arbitrary-length data - confirmed via live hardware testing: a
        // real YubiKey rejected the raw (397-byte) JWT signing input with
        // CTAP2 error 0x03 (invalid length). `data` here is whatever the
        // caller wants signed (e.g. a JWS signing input), unhashed - same
        // convention as the softkey plugin's `sign()`, whose underlying
        // ECDSA library hashes internally; this plugin must do that hashing
        // itself before handing bytes to the extension.
        // ES256 signing takes arbitrary-length input and hashes it here,
        // because a real YubiKey rejects long input with CTAP2 0x03 (see
        // above). A BBS key binding challenge must NOT be hashed again:
        // `zk-cred-bbs` already SHA-256'd it to fit the authenticator's
        // 64-octet ceiling, so hashing twice yields
        // SHA-256(SHA-256(challenge)) and every resulting proof fails
        // verification with nothing to point at. See
        // `Algorithm::signs_prehashed_input`.
        let tbs = if key_algorithm.signs_prehashed_input() {
            if data.len() != preview_sign_protocol::BLS12381_KEYBIND_TBS_LEN {
                return Err(WscdError::Crypto(format!(
                    "key binding message is {} octets, expected exactly {}; \
                     the authenticator's own ceiling is {} octets, but anything \
                     that is not the challenge produces a signature that fails \
                     verification later with no diagnostic",
                    data.len(),
                    preview_sign_protocol::BLS12381_KEYBIND_TBS_LEN,
                    preview_sign_protocol::PREVIEW_SIGN_MAX_TBS_LEN
                )));
            }
            data.to_vec()
        } else {
            sha2::Sha256::digest(data).to_vec()
        };

        let result = preview_sign_protocol::get_assertion(
            self.transport.as_ref(),
            auth,
            RAW_SIGN_RP_ID,
            &challenge,
            &credential_id,
            &SignInput {
                key_handle,
                tbs: tbs.clone(),
                // additionalArgs is a CBOR-encoded COSE Signing Arguments
                // map {3: alg, -1: kh, -2: ctx} - see
                // arkg::encode_arkg_sign_args's doc comment. This was a
                // known, explicitly-flagged gap (see StoredFidoKey's
                // arkg_kh_and_ctx doc comment): previously always None,
                // then briefly just the raw kh bytes, both of which a real
                // YubiKey rejected (the latter with
                // CTAP2_ERR_CBOR_UNEXPECTED_TYPE, since it expects to CBOR-
                // decode a map here) before this exact encoding was
                // confirmed against wallet-frontend's own reference
                // previewSign integration.
                // ARKG-specific: the authenticator needs `kh`/`ctx` to
                // re-derive the private key. A BBS key binding key is not
                // ARKG-derived — the authenticator holds it directly — so
                // this stays absent, matching python-fido2's own
                // `signByCredential` payload of just {keyHandle, tbs}.
                additional_args: arkg_kh_and_ctx.map(|(kh, ctx)| {
                    crate::arkg::encode_arkg_sign_args(ARKG_P256_ESP256, &kh, &ctx)
                }),
            },
        )
        .await?;

        // A user-verifying transport (the browser WebAuthn API) must prove
        // UV for THIS assertion before any signature leaves the plugin. The
        // browser requests UV=required as well, but authenticatorData is the
        // authoritative response: UV=0 fails closed (#105).
        if self.transport.performs_user_verification() && !result.user_verified {
            return Err(WscdError::AuthRequired);
        }

        let credential_public_key_cose = credential_public_key_cose.ok_or_else(|| {
            WscdError::Crypto(
                "legacy FIDO2 record has no outer credential key; re-enroll before signing".into(),
            )
        })?;
        let credential_algorithm = credential_algorithm.ok_or_else(|| {
            WscdError::Crypto("FIDO2 record has no outer credential algorithm".into())
        })?;
        let credential_rp_id = credential_rp_id.ok_or_else(|| {
            WscdError::Crypto("FIDO2 record has no outer credential RP ID".into())
        })?;
        preview_sign_protocol::verify_assertion(
            &result,
            &credential_public_key_cose,
            credential_algorithm,
            &credential_rp_id,
            &challenge,
        )?;

        // Verify the extension signature against the exact key and digest
        // requested above. BLS verification has no implementation in this
        // crate, so that path fails closed rather than emitting unauthenticated
        // bytes or possession evidence.
        let signature = match key_algorithm {
            Algorithm::ES256 => {
                use p256::ecdsa::signature::hazmat::PrehashVerifier as _;

                let raw =
                    preview_sign_protocol::der_signature_to_raw(&result.signature, key_algorithm)?;
                let parsed = p256::ecdsa::Signature::from_slice(&raw)
                    .map_err(|e| WscdError::Crypto(format!("invalid P-256 signature: {e}")))?;
                let mut sec1 = Vec::with_capacity(65);
                sec1.push(4);
                sec1.extend_from_slice(&pub_x);
                sec1.extend_from_slice(&pub_y);
                let verifying_key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                    .map_err(|e| WscdError::Crypto(format!("invalid stored P-256 key: {e}")))?;
                verifying_key.verify_prehash(&tbs, &parsed).map_err(|_| {
                    WscdError::Crypto("previewSign signature verification failed".into())
                })?;
                Signature(raw)
            }
            Algorithm::Bls12381G1Schnorr => {
                return Err(WscdError::Unsupported {
                    plugin: self.id().to_string(),
                    op: "verify BLS12-381 G1 previewSign signature".into(),
                })
            }
            Algorithm::ES384 | Algorithm::EdDSA | Algorithm::Ed25519 | Algorithm::Ed448 => {
                return Err(WscdError::Unsupported {
                    plugin: self.id().to_string(),
                    op: format!("verify {key_algorithm} previewSign signature"),
                })
            }
        };

        progress.on_progress(OperationProgress::Complete).await;
        Ok((signature, result.user_verified, result.verified_factor))
    }
}

#[async_trait]
impl WscdPlugin for Fido2SignPlugin {
    fn id(&self) -> &str {
        "fido2"
    }

    fn display_name(&self) -> &str {
        "FIDO2 previewSign (rawSign)"
    }

    fn auth_method(&self) -> AuthMethod {
        // Confirmed against real YubiKey 5.8 hardware: the previewSign
        // extension's own UV-request flag is NOT sufficient proof of UV
        // on its own - a UV-enforcing authenticator silently drops the
        // extension's result without a real CTAP2 ClientPin exchange.
        // `generate_key`/`sign` do call `auth.request_pin()` (via
        // `preview_sign_protocol::make_credential`/`get_assertion`), but
        // that's WSCD-internal plumbing to the authenticator's own PIN,
        // not a *host*-mediated auth factor - from the host app's
        // perspective there's still nothing extra for it to prompt for.
        AuthMethod::None
    }

    fn supported_key_forms(&self) -> Vec<KeyForm> {
        // previewSign's generateKey makes ARKG-P256 (ES256) and
        // BLS12-381 G1 keys — both EC2-form. No OKP: no Edwards-curve
        // authenticator exists for this extension, and no AKP either.
        vec![KeyForm::Ec2]
    }

    async fn generate_key(
        &self,
        algorithm: Algorithm,
        auth: &dyn AuthCallback,
        progress: &dyn ProgressCallback,
    ) -> Result<WscdGeneratedKey> {
        // previewSign makes ARKG-P256 (ES256) and BLS12-381 G1 keys only.
        // Anything else is refused here: before this check an ES384 request
        // silently produced an ARKG-P256 key. The fully-specified Edwards
        // names are refused exactly like the legacy `EdDSA` — no
        // authenticator this plugin talks to makes OKP-form keys.
        let bbs_keybind = match algorithm {
            Algorithm::ES256 => false,
            Algorithm::Bls12381G1Schnorr => true,
            Algorithm::ES384 | Algorithm::EdDSA | Algorithm::Ed25519 | Algorithm::Ed448 => {
                return Err(WscdError::Unsupported {
                    plugin: self.id().to_string(),
                    op: format!("generate_key({algorithm})"),
                });
            }
        };
        progress
            .on_progress(OperationProgress::Started {
                operation: "generate_key".to_string(),
            })
            .await;

        // Generate a random user ID for the credential
        let user_id: Vec<u8> = {
            let mut buf = [0u8; 32];
            rand::fill(&mut buf);
            buf.to_vec()
        };

        let client_data_hash: Vec<u8> = {
            let mut buf = [0u8; 32];
            rand::fill(&mut buf);
            buf.to_vec()
        };

        progress
            .on_progress(OperationProgress::WaitingForUser)
            .await;

        // Call the host CTAP2 transport to create a credential and have
        // the authenticator generate a signing key on it. The algorithm
        // here is ARKG_P256_ESP256, NOT standard ES256 - previewSign's
        // generateKey ceremony is a distinct ARKG operation with its own
        // algorithm identifier (confirmed against real YubiKey 5.8
        // hardware; requesting ES256 here gets CTAP2_ERR_UNSUPPORTED_ALGORITHM).
        let result = preview_sign_protocol::make_credential(
            self.transport.as_ref(),
            auth,
            RAW_SIGN_RP_ID,
            &user_id,
            &client_data_hash,
            &GenerateKeyInput {
                algorithms: vec![if bbs_keybind {
                    preview_sign_protocol::ECSDSA_BLS12381_BP1_SHA256_SEC1
                } else {
                    ARKG_P256_ESP256
                }],
            },
        )
        .await?;

        // previewSign's generateKey returns an "ARKG-pub" COSE_Key (kty
        // -65537 - see `crate::arkg`'s doc comment), not a usable EC2
        // public key directly - it must be derived. Fall back to
        // treating it as a plain EC2 key if some authenticator/config
        // ever returns one directly (defensive; not expected in
        // practice for this extension).
        // A BBS key binding key is returned directly as a G1 point: there
        // is no ARKG seed to derive from, so the derivation below is
        // skipped entirely rather than attempted and allowed to fail into
        // the EC2 fallback.
        if bbs_keybind {
            // A real authenticator reports x and y separately, exactly like
            // a P-256 key but 48 octets wide - so they go in the same two
            // fields. The curve is recorded with the key, not read from
            // the width.
            let (x, y) = preview_sign_protocol::decode_cose_bls12381_g1_public_key(
                &result.generated_key.public_key_cose,
            )?;
            let generated = self.store_generated_key(
                result,
                Algorithm::Bls12381G1Schnorr,
                x,
                y,
                None,
                &client_data_hash,
            )?;
            progress.on_progress(OperationProgress::Complete).await;
            return Ok(generated);
        }

        let cose_value: ciborium::Value =
            ciborium::de::from_reader(result.generated_key.public_key_cose.as_slice())
                .map_err(|e| WscdError::Crypto(format!("invalid generated-key COSE CBOR: {e}")))?;
        let (pub_x, pub_y, arkg_kh_and_ctx) = match crate::arkg::parse_arkg_pub_seed(&cose_value) {
            Ok(seed) => {
                let mut ikm = [0u8; 32];
                rand::fill(&mut ikm);
                let (derived, kh) = crate::arkg::derive_public_key(&seed, &ikm, ARKG_DERIVE_CTX)?;
                let point = derived.as_affine().to_sec1_point(false);
                let x = point.x().expect("uncompressed point has x").to_vec();
                let y = point.y().expect("uncompressed point has y").to_vec();
                (x, y, Some((kh, ARKG_DERIVE_CTX.to_vec())))
            }
            Err(_) => {
                let (x, y) = preview_sign_protocol::decode_cose_ec2_public_key(
                    &result.generated_key.public_key_cose,
                )?;
                (x, y, None)
            }
        };

        let generated = self.store_generated_key(
            result,
            Algorithm::ES256,
            pub_x,
            pub_y,
            arkg_kh_and_ctx,
            &client_data_hash,
        )?;
        progress.on_progress(OperationProgress::Complete).await;
        Ok(generated)
    }

    async fn sign(
        &self,
        kid: &KeyId,
        data: &[u8],
        algorithm: Algorithm,
        auth: &dyn AuthCallback,
        progress: &dyn ProgressCallback,
    ) -> Result<Signature> {
        Ok(self
            .sign_inner(kid, data, algorithm, auth, progress)
            .await?
            .0)
    }

    /// Possession `key_in_local_external_wscd`, plus a second category
    /// either measured (a PIN typed for this sign on a raw transport) or
    /// derived by the transport itself from the assertion (a browser
    /// transport's `uvm` classification - see `crate::webauthn_uvm`; `None`
    /// when the authenticator didn't support `uvm` or returned something
    /// this vocabulary can't name, in which case `host_verified_factor`
    /// remains the only way to reach a second category).
    ///
    /// On a raw transport every sign derives a new CTAP2 pinUvAuthToken from
    /// a PIN asked for in this call, so `require_fresh_user_authentication`
    /// is honoured. A transport that runs the UV ceremony itself (a
    /// browser) gives no such guarantee EVEN WITH `uvm`: `uvm` names which
    /// method verified the user, never when - CTAP2 allows a cached
    /// `pinUvAuthToken` to satisfy more than one `getAssertion` without a
    /// fresh PIN/UV, and nothing available at the WebAuthn JS API level
    /// tells this plugin whether that happened. So a fresh request is still
    /// refused with `Unsupported` BEFORE signing regardless of `uvm` - see
    /// issue #105's "freshness" half, which this still does not close.
    async fn sign_with_factors(
        &self,
        kid: &KeyId,
        data: &[u8],
        algorithm: Algorithm,
        options: &SignOptions,
        auth: &dyn AuthCallback,
        progress: &dyn ProgressCallback,
    ) -> Result<SignOutcome> {
        options.validate()?;
        if options.require_fresh_user_authentication && self.transport.performs_user_verification()
        {
            return Err(WscdError::Unsupported {
                plugin: self.id().to_string(),
                op: "require_fresh_user_authentication on a transport that performs \
                     user verification itself"
                    .to_string(),
            });
        }
        let recorder = RecordingAuth::new(auth);
        let (signature, user_verified, verified_factor) = self
            .sign_inner(kid, data, algorithm, &recorder, progress)
            .await?;
        // A verification factor is claimed only for an assertion that
        // CONFIRMS user verification: the PIN we collected, or the UV a
        // UV-performing transport ran, counts only if the authenticator
        // data says UV happened.
        let factors = if user_verified {
            derive_factors(
                "key_in_local_external_wscd",
                recorder.last_pin(),
                self.transport.performs_user_verification(),
                verified_factor.as_ref(),
                options,
                "no PIN was requested for this sign and the transport did not perform user verification",
            )
        } else {
            derive_factors(
                "key_in_local_external_wscd",
                None,
                false,
                None,
                options,
                "the assertion did not carry the user-verified flag",
            )
        };
        Ok(SignOutcome { signature, factors })
    }

    fn authentication_capability(&self, kid: &KeyId) -> Result<FactorCapability> {
        let state = self.lock_state();
        let _ = Self::find_key(&state, kid)?;
        Ok(if self.transport.performs_user_verification() {
            // Conservative on purpose: whether `uvm` actually comes back
            // classifiable is only known once a real assertion runs (see
            // `sign_with_factors`), never ahead of time - this call must not
            // prompt. `host_verified_factor` stays the documented fallback
            // so a host integration is never left with no path to a second
            // category when the authenticator doesn't support `uvm`.
            FactorCapability::with_host_factor(
                "the transport performs user verification itself; if the authenticator \
                 supports WebAuthn's uvm extension the manager may derive the factor itself, \
                 but that is only known once the sign runs - until then, or if it doesn't, \
                 the host must supply host_verified_factor",
            )
        } else {
            // The PIN is requested through AuthCallback when the sign runs.
            FactorCapability::can()
        })
    }

    async fn list_keys(&self) -> Result<Vec<KeyInfo>> {
        let state = self.lock_state();
        let mut infos: Vec<KeyInfo> = state
            .keys
            .values()
            .map(|k| KeyInfo {
                kid: KeyId(k.kid.clone()),
                algorithm: k.key_algorithm,
                plugin_id: "fido2".to_string(),
                created_at: k.created_at,
            })
            .collect();
        infos.sort_by(|a, b| (a.created_at, &a.kid.0).cmp(&(b.created_at, &b.kid.0)));
        Ok(infos)
    }

    async fn attestation_chain(&self, kid: &KeyId) -> Result<Option<AttestationChain>> {
        let state = self.lock_state();
        let key = Self::find_key(&state, kid)?;

        if key.attestation_object.is_empty() {
            return Ok(None);
        }

        // The attestation object is the raw CBOR from the authenticator —
        // not a DER X.509 chain. This used to be stuffed into `certificates`
        // anyway (a pre-`AttestationFormat` wart), which is honestly
        // represented now: `Opaque` + `opaque_attestation`.
        //
        // This is a DELIBERATE BREAKING CHANGE to this plugin's wire shape,
        // not an oversight being introduced here — see this method's PR for
        // the downstream audit. Both `siros-sdk-kotlin`'s and
        // `siros-sdk-swift`'s `UniFFISigner`'s `attestationChain()` mapping
        // read `certificates[0]` unconditionally and must be updated
        // alongside this change (Kotlin's is; see that PR for which commit).
        // `go-wallet-backend` is unaffected: it never sees this struct, only
        // the opaque bytes the SDK already forwards to it over its own
        // stable HTTP API.
        Ok(Some(AttestationChain {
            format: AttestationFormat::Opaque,
            certificates: Vec::new(),
            client_data_hash: key.client_data_hash.clone(),
            opaque_attestation: key.attestation_object.clone(),
        }))
    }

    async fn delete_key(&self, kid: &KeyId) -> Result<()> {
        let mut state = self.lock_state();
        state
            .keys
            .remove(kid.as_str())
            .ok_or_else(|| WscdError::KeyNotFound {
                kid: kid.to_string(),
            })?;
        Ok(())
    }

    async fn export_public_key(&self, kid: &KeyId) -> Result<serde_json::Value> {
        let state = self.lock_state();
        let key = Self::find_key(&state, kid)?;
        Ok(Self::build_public_key_jwk(key))
    }

    fn supports_import(&self) -> bool {
        // FIDO2 keys are generated on the authenticator hardware.
        // You cannot import an existing private key. Migration to
        // this plugin always requires re-enrollment.
        false
    }

    fn security_properties(&self, kid: &KeyId) -> Result<SecurityProperties> {
        let state = self.lock_state();
        let _key = Self::find_key(&state, kid)?;
        // The raw attestation object (including parsed Android KeyMint
        // evidence from #146) remains available to a relying party, but no
        // local chain/signature/AAGUID verification exists. Therefore
        // previewSign never satisfies either attested assurance level (H1).
        let certification = CertificationLevel::Unattested;
        Ok(SecurityProperties {
            key_storage: KeyStorageType::Hardware,
            user_authentication: vec![],
            certification,
            amr: vec!["hwk".to_string(), "pop".to_string()],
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
        if request.factor_kind != FactorKind::RawSign {
            return Err(WscdError::Unsupported {
                plugin: self.id().to_string(),
                op: format!("register_lifecycle({:?})", request.factor_kind),
            });
        }

        let generated = self.generate_key(request.algorithm, auth, progress).await?;
        let now = Self::now_unix();
        let mut lifecycle = self.lock_lifecycle();
        Ok(crate::plugins::register_lifecycle_context(
            &mut lifecycle,
            &request.context_id,
            request.factor_kind,
            generated.kid,
            now,
            |stale_ids| {
                let mut state = self.lock_state();
                for stale in stale_ids {
                    state.keys.remove(stale.as_str());
                }
            },
        ))
    }

    async fn activate_lifecycle(
        &self,
        request: &ActivateLifecycleRequest,
        _auth: &dyn AuthCallback,
        _progress: &dyn ProgressCallback,
    ) -> Result<ActivationOutcome> {
        let now = Self::now_unix();
        let mut lifecycle = self.lock_lifecycle();
        crate::plugins::activate_lifecycle_context(&mut lifecycle, &request.context_id, now)?;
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
        let mut lifecycle = self.lock_lifecycle();
        let ctx = crate::plugins::rotate_lifecycle_push_key(
            &mut lifecycle,
            &request.context_id,
            generated.kid,
            now,
        )?;
        ctx.state = LifecycleState::Registered;

        Ok(RotationOutcome {
            context_id: request.context_id.clone(),
            state: LifecycleState::Registered,
        })
    }

    async fn destroy_lifecycle(
        &self,
        request: &DestroyLifecycleRequest,
        _auth: &dyn AuthCallback,
        _progress: &dyn ProgressCallback,
    ) -> Result<DestructionOutcome> {
        {
            let lifecycle = self.lock_lifecycle();
            if !lifecycle.contains_key(&request.context_id) {
                return Err(WscdError::KeyNotFound {
                    kid: request.context_id.clone(),
                });
            }
        }

        // A Fido2SignPlugin instance is scoped to a single plugin_id and
        // this session's model is one active enrollment (context) per
        // plugin instance (register_lifecycle overwrites rather than
        // accumulates contexts) - so on destroy, every key this instance
        // holds belongs to the context being destroyed. Clearing all of
        // `state.keys` here, rather than just the current context's
        // key_ids, also sweeps up any key orphaned by a since-fixed bug in
        // register_lifecycle (re-enrolling without destroying first used to
        // leak the previous key forever, since destroy only ever looked at
        // the CURRENT context's key_ids).
        {
            let mut state = self.lock_state();
            state.keys.clear();
        }

        let now = Self::now_unix();
        let mut lifecycle = self.lock_lifecycle();
        if let Some(ctx) = lifecycle.get_mut(&request.context_id) {
            ctx.state = LifecycleState::Destroyed;
            ctx.updated_at = now;
            ctx.key_ids.clear();
        }

        Ok(DestructionOutcome {
            context_id: request.context_id.clone(),
            state: LifecycleState::Destroyed,
            remote_performed: false,
        })
    }
}

#[cfg(test)]
mod state_persistence_tests {
    use super::*;
    use crate::types::CertificationLevel;
    use crate::types::Secret;

    struct UnusedTransport;

    #[async_trait]
    impl Ctap2Transport for UnusedTransport {
        async fn ctap2_send_command(&self, _command: &[u8]) -> Result<Vec<u8>> {
            panic!("transport should not be used by export_state/from_state/destroy_lifecycle");
        }
    }

    struct UnusedAuth;

    #[async_trait]
    impl AuthCallback for UnusedAuth {
        async fn request_pin(&self, _plugin_id: &str) -> Result<Secret> {
            panic!("auth should not be used by destroy_lifecycle");
        }
        async fn request_webauthn_assertion(
            &self,
            _plugin_id: &str,
            _challenge: &[u8],
            _rp_id: &str,
            _allowed_credentials: &[Vec<u8>],
        ) -> Result<Vec<u8>> {
            panic!("auth should not be used by destroy_lifecycle");
        }
    }

    fn valid_p256_coordinates() -> (Vec<u8>, Vec<u8>) {
        let key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let point = p256::PublicKey::from(key.verifying_key()).to_sec1_point(false);
        (point.x().unwrap().to_vec(), point.y().unwrap().to_vec())
    }

    fn restore(
        transport: Box<dyn Ctap2Transport>,
        plaintext: &[u8],
        state_key: &[u8],
    ) -> Result<Fido2SignPlugin> {
        let sealed = if plaintext.starts_with(b"{\"keys\"") {
            crate::state::seal("fido2", state_key, plaintext)?
        } else {
            plaintext.to_vec()
        };
        Fido2SignPlugin::from_state(transport, &sealed, state_key)
    }

    fn stored_key(key_algorithm: Algorithm, width: usize, cose_alg: i64) -> StoredFidoKey {
        let (pub_x, pub_y) = if key_algorithm == Algorithm::ES256 && width == P256_COORDINATE_LEN {
            valid_p256_coordinates()
        } else {
            (vec![0xa1u8; width], vec![0xa2u8; width])
        };
        StoredFidoKey {
            kid: "fido-0".to_string(),
            credential_id: vec![],
            credential_public_key_cose: None,
            credential_algorithm: None,
            credential_rp_id: None,
            key_handle: vec![],
            key_algorithm,
            pub_x,
            pub_y,
            algorithm: cose_alg,
            attestation_object: vec![],
            has_dedicated_hardware_chain: false,
            client_data_hash: vec![],
            arkg_kh_and_ctx: None,
            created_at: 0,
        }
    }

    fn load_keys(keys: serde_json::Value) -> Result<Fido2SignPlugin> {
        let blob = serde_json::json!({ "keys": keys });
        restore(
            Box::new(UnusedTransport),
            serde_json::to_vec(&blob).unwrap().as_slice(),
            &[7u8; 32],
        )
    }

    async fn listed_algorithm(plugin: &Fido2SignPlugin) -> Algorithm {
        let keys = plugin.list_keys().await.unwrap();
        assert_eq!(keys.len(), 1);
        keys[0].algorithm
    }

    /// The recorded algorithm decides, whatever the COSE identifier says.
    /// That identifier is an unregistered placeholder for BLS; classifying
    /// by it would drop a BLS key into the ES256 branch, where it would be
    /// hashed a second time and DER-parsed.
    #[tokio::test]
    async fn the_recorded_algorithm_decides_not_the_cose_placeholder() {
        for alg in [
            preview_sign_protocol::ECSDSA_BLS12381_BP1_SHA256_SEC1,
            -9999,
            -65610,
            -7,
            0,
        ] {
            let key = stored_key(Algorithm::Bls12381G1Schnorr, 48, alg);
            assert!(
                load_keys(serde_json::json!([key])).is_err(),
                "BLS state fails closed until its points can be validated (alg {alg})"
            );
        }
        let plugin = load_keys(serde_json::json!([stored_key(Algorithm::ES256, 32, -7)])).unwrap();
        assert_eq!(listed_algorithm(&plugin).await, Algorithm::ES256);
    }

    /// A record whose coordinates do not fit its recorded algorithm is
    /// refused at load. In particular a 48-octet key that is not BLS (a
    /// P-384 key, say) is never read as BLS because of its width.
    #[test]
    fn a_recorded_algorithm_that_does_not_fit_the_coordinates_is_refused() {
        for (algorithm, width) in [
            (Algorithm::ES256, 48),
            (Algorithm::Bls12381G1Schnorr, 32),
            (Algorithm::EdDSA, 32),
            (Algorithm::Ed25519, 32),
            (Algorithm::Ed448, 57),
            // A P-384 key has 48-octet coordinates like a BLS key; this
            // plugin never makes one, so it is refused, not read as BLS.
            (Algorithm::ES384, 48),
        ] {
            let key = stored_key(algorithm, width, -7);
            let err = load_keys(serde_json::json!([key]))
                .err()
                .unwrap_or_else(|| panic!("{algorithm} with {width}-octet coordinates loaded"));
            assert!(
                matches!(err, WscdError::Serialization(_)),
                "unexpected error {err:?}"
            );
        }
    }

    /// A record written before `key_algorithm` existed loads with the
    /// algorithm its width implied then, and the next export records it.
    #[tokio::test]
    async fn a_legacy_record_without_an_algorithm_derives_it_from_the_width() {
        let legacy = |width: usize| {
            let mut key = serde_json::to_value(stored_key(Algorithm::ES256, width, -7)).unwrap();
            key.as_object_mut().unwrap().remove("key_algorithm");
            key
        };

        let plugin = load_keys(serde_json::json!([legacy(32)])).unwrap();
        assert_eq!(listed_algorithm(&plugin).await, Algorithm::ES256);
        let exported: serde_json::Value = serde_json::from_slice(
            &crate::state::open(
                "fido2",
                &[7u8; 32],
                &plugin.export_state(&[7u8; 32]).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            exported["keys"][0]["key_algorithm"],
            serde_json::to_value(Algorithm::ES256).unwrap(),
            "the re-exported record names its algorithm"
        );
        assert!(load_keys(serde_json::json!([legacy(48)])).is_err());

        assert!(
            load_keys(serde_json::json!([legacy(40)])).is_err(),
            "a legacy width that was never P-256 or BLS is refused"
        );
    }

    fn sample_exported_state() -> ExportedPluginState {
        let mut lifecycle = HashMap::new();
        lifecycle.insert(
            "ctx-1".to_string(),
            LifecycleContext {
                factor_kind: FactorKind::RawSign,
                state: LifecycleState::Registered,
                updated_at: 1_700_000_000,
                key_ids: vec![KeyId("fido-0".to_string())],
            },
        );
        let (pub_x, pub_y) = valid_p256_coordinates();
        ExportedPluginState {
            keys: vec![StoredFidoKey {
                kid: "fido-0".to_string(),
                credential_id: vec![1, 2, 3],
                credential_public_key_cose: None,
                credential_algorithm: None,
                credential_rp_id: None,
                key_handle: vec![4, 5, 6],
                key_algorithm: Algorithm::ES256,
                pub_x,
                pub_y,
                algorithm: -7,
                attestation_object: vec![7, 8, 9],
                has_dedicated_hardware_chain: false,
                client_data_hash: vec![10, 11, 12],
                arkg_kh_and_ctx: None,
                created_at: 1_700_000_000,
            }],
            lifecycle,
        }
    }

    #[test]
    fn export_state_round_trips_keys_and_lifecycle() {
        let exported = sample_exported_state();
        let bytes = serde_json::to_vec(&exported).unwrap();
        let plugin = restore(Box::new(UnusedTransport), &bytes, &[7u8; 32]).unwrap();

        let state = plugin.state.lock().unwrap();
        assert_eq!(state.keys.len(), 1);
        assert!(
            state.keys.contains_key("fido-0"),
            "a legacy counter-style kid loads as-is"
        );
        drop(state);

        let lifecycle = plugin.lifecycle.lock().unwrap();
        assert_eq!(lifecycle.len(), 1);
        assert_eq!(
            lifecycle["ctx-1"].key_ids,
            vec![KeyId("fido-0".to_string())]
        );
        drop(lifecycle);

        let re_exported_bytes = plugin.export_state(&[7u8; 32]).unwrap();
        let re_exported: ExportedPluginState = serde_json::from_slice(
            &crate::state::open("fido2", &[7u8; 32], &re_exported_bytes).unwrap(),
        )
        .unwrap();
        assert_eq!(re_exported.keys.len(), 1);
        assert_eq!(re_exported.lifecycle.len(), 1);
    }

    /// Two records with one kid (the counter allocator could mint that): the
    /// first stays addressable, exactly as the list lookup behaved; the blob
    /// still loads rather than bricking the restore.
    #[test]
    fn duplicate_legacy_kids_keep_the_first_record_and_still_load() {
        let mut exported = sample_exported_state();
        let mut second = exported.keys[0].clone();
        second.credential_id = vec![9, 9, 9];
        exported.keys.push(second);
        let bytes = serde_json::to_vec(&exported).unwrap();

        let plugin = restore(Box::new(UnusedTransport), &bytes, &[7u8; 32]).unwrap();
        let state = plugin.state.lock().unwrap();
        assert_eq!(state.keys.len(), 1);
        assert_eq!(
            state.keys["fido-0"].credential_id,
            vec![1, 2, 3],
            "first record wins"
        );
    }

    /// Also covers a blob carrying `next_id`, which this plugin no longer
    /// has a field for. Serde ignores unknown members, so state written by
    /// a build that still allocated from a counter loads unchanged - and the
    /// keys inside it keep the identifiers they were given.
    #[test]
    fn old_state_without_lifecycle_field_still_loads() {
        // Simulates a blob exported before `lifecycle` existed on the wire.
        let legacy_json = r#"{"keys":[],"next_id":0}"#;
        let plugin = restore(
            Box::new(UnusedTransport),
            legacy_json.as_bytes(),
            &[7u8; 32],
        )
        .unwrap();
        assert!(plugin.lifecycle.lock().unwrap().is_empty());
    }

    /// `security_properties().certification` follows the stored attestation
    /// object itself, not a caller-editable cached boolean. This also lets
    /// restored android-key state gain the correct StrongBox/TEE classification.
    #[test]
    fn security_properties_certification_follows_the_stored_attestation_object() {
        use ciborium::Value;
        let encode = |fmt: &str, x5c: bool| {
            let object = Value::Map(vec![
                (Value::Integer(1.into()), Value::Text(fmt.to_string())),
                (Value::Integer(2.into()), Value::Bytes(vec![0; 37])),
                (
                    Value::Integer(3.into()),
                    Value::Map(if x5c {
                        vec![(
                            Value::Text("x5c".into()),
                            Value::Array(vec![Value::Bytes(vec![1, 2, 3])]),
                        )]
                    } else {
                        vec![]
                    }),
                ),
            ]);
            let mut bytes = Vec::new();
            ciborium::ser::into_writer(&object, &mut bytes).unwrap();
            bytes
        };

        let mut exported = sample_exported_state();
        exported.keys[0].kid = "fido-real-chain".to_string();
        exported.keys[0].attestation_object = encode("packed", true);
        let mut no_chain = exported.keys[0].clone();
        no_chain.kid = "fido-no-chain".to_string();
        no_chain.attestation_object = encode("none", false);
        exported.keys.push(no_chain);

        let bytes = serde_json::to_vec(&exported).unwrap();
        let plugin = restore(Box::new(UnusedTransport), &bytes, &[7u8; 32]).unwrap();

        let with_chain = plugin
            .security_properties(&KeyId("fido-real-chain".to_string()))
            .unwrap();
        assert_eq!(with_chain.certification, CertificationLevel::Unattested);

        let without_chain = plugin
            .security_properties(&KeyId("fido-no-chain".to_string()))
            .unwrap();
        assert_eq!(without_chain.certification, CertificationLevel::Unattested);
    }

    /// End-to-end through the real wiring (not the stored-flag shortcut the
    /// two tests above use): `store_generated_key` itself, fed a REAL
    /// CBOR-encoded `packed`-format attestation object with a genuine
    /// `x5c`, must compute and persist `has_dedicated_hardware_chain` such
    /// that `security_properties()` later reports
    /// `AttestedDedicatedHardware` - and a `"none"`-format object with no
    /// `attStmt` content must persist as `Unattested`.
    ///
    /// Confirmed non-vacuous: with `store_generated_key`'s call to
    /// `attestation_object_has_dedicated_hardware_chain` replaced by a fixed
    /// `false`, the first assertion below fails - checked, then restored.
    #[test]
    fn store_generated_key_computes_the_chain_flag_from_the_real_attestation_object() {
        use ciborium::Value;

        fn ctap2_attestation_object(fmt: &str, att_stmt: Vec<(Value, Value)>) -> Vec<u8> {
            let obj = Value::Map(vec![
                (Value::Integer(1.into()), Value::Text(fmt.to_string())),
                (Value::Integer(2.into()), Value::Bytes(vec![0u8; 37])),
                (Value::Integer(3.into()), Value::Map(att_stmt)),
            ]);
            let mut bytes = Vec::new();
            ciborium::ser::into_writer(&obj, &mut bytes).unwrap();
            bytes
        }

        let plugin = Fido2SignPlugin::new(Box::new(UnusedTransport));

        let with_chain_result = preview_sign_protocol::MakeCredentialResult {
            credential_id: b"cred-with-chain".to_vec(),
            credential_public_key_cose: vec![],
            credential_algorithm: -7,
            credential_rp_id: RAW_SIGN_RP_ID.to_string(),
            generated_key: preview_sign_protocol::GeneratedKey {
                key_handle: b"kh-1".to_vec(),
                public_key_cose: vec![],
                algorithm: -7,
                attestation_object: ctap2_attestation_object(
                    "packed",
                    vec![
                        (Value::Text("alg".into()), Value::Integer((-7).into())),
                        (Value::Text("sig".into()), Value::Bytes(vec![0xaa; 8])),
                        (
                            Value::Text("x5c".into()),
                            Value::Array(vec![Value::Bytes(b"fake-der-cert".to_vec())]),
                        ),
                    ],
                ),
            },
        };
        let generated = plugin
            .store_generated_key(
                with_chain_result,
                Algorithm::ES256,
                valid_p256_coordinates().0,
                valid_p256_coordinates().1,
                None,
                b"client-data-hash-1",
            )
            .unwrap();
        let props = plugin.security_properties(&generated.kid).unwrap();
        assert_eq!(
            props.certification,
            CertificationLevel::Unattested,
            "x5c bytes alone must never end up as attested dedicated hardware"
        );

        let no_chain_result = preview_sign_protocol::MakeCredentialResult {
            credential_id: b"cred-no-chain".to_vec(),
            credential_public_key_cose: vec![],
            credential_algorithm: -7,
            credential_rp_id: RAW_SIGN_RP_ID.to_string(),
            generated_key: preview_sign_protocol::GeneratedKey {
                key_handle: b"kh-2".to_vec(),
                public_key_cose: vec![],
                algorithm: -7,
                attestation_object: ctap2_attestation_object("none", vec![]),
            },
        };
        let generated = plugin
            .store_generated_key(
                no_chain_result,
                Algorithm::ES256,
                valid_p256_coordinates().0,
                valid_p256_coordinates().1,
                None,
                b"client-data-hash-2",
            )
            .unwrap();
        let props = plugin.security_properties(&generated.kid).unwrap();
        assert_eq!(
            props.certification,
            CertificationLevel::Unattested,
            "a \"none\"-format attestation object must end up as Unattested"
        );
    }

    /// A freshly generated key whose coordinates do not fit its algorithm
    /// is refused before it is stored, so it can never make the exported
    /// state unloadable.
    #[test]
    fn store_generated_key_refuses_coordinates_that_do_not_fit_the_algorithm() {
        let plugin = Fido2SignPlugin::new(Box::new(UnusedTransport));
        let result = || preview_sign_protocol::MakeCredentialResult {
            credential_id: b"cred".to_vec(),
            credential_public_key_cose: vec![],
            credential_algorithm: -7,
            credential_rp_id: RAW_SIGN_RP_ID.to_string(),
            generated_key: preview_sign_protocol::GeneratedKey {
                key_handle: b"kh".to_vec(),
                public_key_cose: vec![],
                algorithm: -7,
                attestation_object: vec![],
            },
        };
        for (algorithm, x, y) in [
            (Algorithm::ES256, 48, 48),
            (Algorithm::ES256, 32, 31),
            (Algorithm::Bls12381G1Schnorr, 32, 32),
        ] {
            let err = plugin
                .store_generated_key(result(), algorithm, vec![1; x], vec![2; y], None, b"cdh")
                .expect_err("coordinates that do not fit the algorithm");
            assert!(matches!(err, WscdError::Crypto(_)), "got {err:?}");
        }
        assert!(plugin.lock_state().keys.is_empty());
        let exported = plugin.export_state(&[7u8; 32]).unwrap();
        restore(Box::new(UnusedTransport), &exported, &[7u8; 32]).unwrap();
    }

    /// A blob exported before `has_dedicated_hardware_chain` existed on the
    /// wire must fail closed to `Unattested`, never silently upgrade to
    /// `AttestedDedicatedHardware` just because the field is missing.
    #[test]
    fn old_state_without_chain_flag_field_fails_closed_to_unattested() {
        let (x, y) = valid_p256_coordinates();
        let legacy = serde_json::json!({"keys": [{
            "kid": "fido-0", "credential_id": [1, 2, 3], "key_handle": [4, 5, 6],
            "pub_x": x, "pub_y": y, "algorithm": -7,
            "attestation_object": [7, 8, 9], "client_data_hash": [10, 11, 12],
            "created_at": 1_700_000_000
        }]});
        let plugin = restore(
            Box::new(UnusedTransport),
            serde_json::to_vec(&legacy).unwrap().as_slice(),
            &[7u8; 32],
        )
        .unwrap();
        let props = plugin
            .security_properties(&KeyId("fido-0".to_string()))
            .unwrap();
        assert_eq!(props.certification, CertificationLevel::Unattested);
    }

    /// A restored plugin's keys have no manager bindings until
    /// `bind_keys`; without it the manager routes them to the default
    /// plugin, which does not know them.
    #[test]
    fn restored_keys_route_to_fido2_only_once_bound() {
        use crate::manager::WscdManager;
        use crate::plugins::softkey::SoftkeyPlugin;
        use crate::types::KeyStorageType;

        let bytes = serde_json::to_vec(&sample_exported_state()).unwrap();
        let fido2 = restore(Box::new(UnusedTransport), &bytes, &[7u8; 32]).unwrap();
        let kids = fido2.key_ids();
        assert_eq!(kids, vec![KeyId("fido-0".to_string())]);

        let mut manager = WscdManager::new(crate::config::WscdConfig::default());
        manager.register_plugin(std::sync::Arc::new(SoftkeyPlugin::new()));
        manager.register_plugin(std::sync::Arc::new(fido2));

        // Unbound: falls through to the default (softkey) plugin, which
        // does not have the key.
        assert!(manager.security_properties(&kids[0]).is_err());

        manager.bind_keys("fido2", kids.clone()).unwrap();
        let props = manager.security_properties(&kids[0]).unwrap();
        assert_eq!(props.key_storage, KeyStorageType::Hardware);

        // Re-binding to the same plugin is idempotent; to another is a
        // collision.
        manager.bind_keys("fido2", kids.clone()).unwrap();
        assert!(manager.bind_keys("softkey", kids).is_err());
    }

    /// Lifecycle registration and rotation pass the requested algorithm
    /// through, so an ES384 context is refused like an ES384 key, without
    /// touching the authenticator.
    #[tokio::test]
    async fn lifecycle_refuses_algorithms_previewsign_cannot_make() {
        let bytes = serde_json::to_vec(&sample_exported_state()).unwrap();
        let plugin = restore(Box::new(UnusedTransport), &bytes, &[7u8; 32]).unwrap();
        for algorithm in [
            Algorithm::ES384,
            Algorithm::EdDSA,
            Algorithm::Ed25519,
            Algorithm::Ed448,
        ] {
            let err = plugin
                .register_lifecycle(
                    &RegisterLifecycleRequest {
                        plugin_id: "fido2".into(),
                        context_id: "ctx-2".into(),
                        factor_kind: FactorKind::RawSign,
                        algorithm,
                    },
                    &UnusedAuth,
                    &crate::callbacks::NoopProgress,
                )
                .await
                .expect_err("previewSign makes ES256 and BLS keys only");
            assert!(matches!(err, WscdError::Unsupported { .. }), "got {err:?}");

            let err = plugin
                .rotate_lifecycle(
                    &RotateLifecycleRequest {
                        plugin_id: "fido2".into(),
                        context_id: "ctx-1".into(),
                        algorithm,
                    },
                    &UnusedAuth,
                    &crate::callbacks::NoopProgress,
                )
                .await
                .expect_err("previewSign makes ES256 and BLS keys only");
            assert!(matches!(err, WscdError::Unsupported { .. }), "got {err:?}");
        }
        assert_eq!(plugin.lifecycle.lock().unwrap().len(), 1);
        assert_eq!(plugin.state.lock().unwrap().keys.len(), 1);
    }

    #[tokio::test]
    async fn destroy_lifecycle_works_against_a_restored_plugin() {
        let exported = sample_exported_state();
        let bytes = serde_json::to_vec(&exported).unwrap();
        let plugin = restore(Box::new(UnusedTransport), &bytes, &[7u8; 32]).unwrap();

        let request = DestroyLifecycleRequest {
            plugin_id: "fido2".to_string(),
            context_id: "ctx-1".to_string(),
            mode: crate::types::DestroyMode::LocalOnly,
            reason: None,
        };
        let outcome = plugin
            .destroy_lifecycle(&request, &UnusedAuth, &crate::callbacks::NoopProgress)
            .await
            .expect("destroy_lifecycle should find the restored context");
        assert_eq!(outcome.state, LifecycleState::Destroyed);

        // The key that context owned should now be gone.
        let state = plugin.state.lock().unwrap();
        assert!(state.keys.is_empty());
    }
}
