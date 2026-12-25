use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Identifies a key managed by the WSCD layer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct KeyId(pub String);

impl KeyId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for KeyId {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl std::fmt::Display for KeyId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Metadata for a key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyInfo {
    pub kid: KeyId,
    pub algorithm: Algorithm,
    pub plugin_id: String,
    pub created_at: i64,
}

/// Signature algorithms a key can be made for.
///
/// The algorithm is recorded on each key; nothing in this crate assumes
/// one from a constant or a byte length. A plugin that cannot serve an
/// algorithm refuses it with [`crate::error::WscdError::Unsupported`]
/// rather than making a key for a different one.
///
/// The Edwards-curve names are fully specified (RFC 8037 §3.1: JOSE
/// `Ed25519` and `Ed448`, with the key's `crv` pinning the curve — in
/// COSE, `EdDSA` (-8) is restricted to Ed25519 by RFC 9053 §2.2):
/// per the wmp-core §5.4a algorithm registry, the identifier plus the
/// key parameters determine the cryptographic operations, and a
/// polymorphic name that needs the key to name the curve is legacy.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Algorithm {
    /// ECDSA on P-256 with SHA-256 (COSE -7).
    ES256,
    /// ECDSA on P-384 with SHA-384 (COSE -35). Software keys and the
    /// Android TEE only: the Apple Secure Enclave, StrongBox and
    /// previewSign are P-256 only.
    ES384,
    /// **Legacy** polymorphic name that has always meant Ed25519 here
    /// (an OKP key with `crv` `Ed25519`, RFC 8037 §3.1): wmp-core §5.4a
    /// calls a curve-less `EdDSA` legacy, and [`Algorithm::Ed25519`] is
    /// the fully-specified name new callers should use. Kept because
    /// stored records (a softkey container, a restored plugin state)
    /// serialize algorithms by these names and must keep loading
    /// unchanged; it behaves exactly like [`Algorithm::Ed25519`].
    EdDSA,
    /// Ed25519 (RFC 8037 §3.1: OKP, `crv` `Ed25519`). The
    /// fully-specified form of [`Algorithm::EdDSA`].
    Ed25519,
    /// Ed448 (RFC 8037 §3.1: OKP, `crv` `Ed448`, RFC 8032's Ed448
    /// variant of EdDSA). Distinct from Ed25519 — the two share no key
    /// or signature format, so a request for one must never produce a
    /// key for the other. No plugin in this crate can make an Ed448 key
    /// yet: every one refuses it with
    /// [`crate::error::WscdError::Unsupported`] (fail closed), never
    /// substituting Ed25519.
    Ed448,
    /// Schnorr over BLS12-381 G1, on the curve's standard base point,
    /// SHA-256 challenge, SEC1 nonce encoding — COSE algorithm **-65609**
    /// (`EcsdsaBls12_381_BP1_Sha256_SEC1`, a placeholder identifier).
    ///
    /// This is the key binding algorithm for blind BBS credentials (see
    /// the `zk-cred-bbs` crate's `PROFILE.md`). It exists on YubiKey 5.8
    /// alpha firmware and nowhere else — **no platform secure element can
    /// do BLS12-381**, so a plugin backed by Android Keystore or the iOS
    /// Secure Enclave must reject it rather than substitute a curve.
    ///
    /// Its signing contract differs from the others: see
    /// [`Algorithm::signs_prehashed_input`].
    Bls12381G1Schnorr,
}

impl Algorithm {
    pub fn as_str(&self) -> &str {
        match self {
            Algorithm::ES256 => "ES256",
            Algorithm::ES384 => "ES384",
            Algorithm::EdDSA => "EdDSA",
            Algorithm::Ed25519 => "Ed25519",
            Algorithm::Ed448 => "Ed448",
            Algorithm::Bls12381G1Schnorr => "EcsdsaBls12381Bp1Sha256Sec1",
        }
    }

    /// The algorithm named `name` by [`Self::as_str`], or `None` for a
    /// name this crate does not know.
    pub fn from_name(name: &str) -> Option<Self> {
        [
            Algorithm::ES256,
            Algorithm::ES384,
            Algorithm::EdDSA,
            Algorithm::Ed25519,
            Algorithm::Ed448,
            Algorithm::Bls12381G1Schnorr,
        ]
        .into_iter()
        .find(|a| a.as_str() == name)
    }

    /// Checks that `jwk` is a public key of the shape this algorithm uses
    /// (`kty` and, where the key type has one, `crv`).
    ///
    /// Used wherever a public key arrives from outside this crate's own
    /// code (a host callback, a restored record), so a key on a different
    /// curve than the one asked for is refused instead of recorded under
    /// the wrong algorithm. [`Algorithm::EdDSA`] and
    /// [`Algorithm::Ed25519`] are the same key shape (`crv` `Ed25519`);
    /// [`Algorithm::Ed448`] demands `crv` `Ed448` and refuses an Ed25519
    /// key, and vice versa.
    pub fn check_public_jwk(&self, jwk: &serde_json::Value) -> crate::error::Result<()> {
        let (kty, crv) = match self {
            Algorithm::ES256 => ("EC", "P-256"),
            Algorithm::ES384 => ("EC", "P-384"),
            Algorithm::EdDSA | Algorithm::Ed25519 => ("OKP", "Ed25519"),
            Algorithm::Ed448 => ("OKP", "Ed448"),
            Algorithm::Bls12381G1Schnorr => ("EC", "BLS12381G1"),
        };
        if jwk["kty"] != kty || jwk["crv"] != crv {
            return Err(crate::error::WscdError::Crypto(format!(
                "{self} needs a {kty} {crv} public key, got kty {} crv {}",
                jwk["kty"], jwk["crv"]
            )));
        }
        Ok(())
    }

    /// The [`KeyForm`] a public key of this algorithm takes.
    ///
    /// The form is implied by the algorithm (an algorithm name always
    /// knows its key type and curve), but a plugin reports the FORMS it
    /// holds ([`crate::traits::WscdPlugin::supported_key_forms`]) and a
    /// key of a not-yet-implemented algorithm (an ML-DSA key, say) still
    /// has a form, so the mapping lives here rather than being re-derived
    /// per call site.
    pub fn key_form(&self) -> KeyForm {
        match self {
            Algorithm::ES256 | Algorithm::ES384 | Algorithm::Bls12381G1Schnorr => KeyForm::Ec2,
            Algorithm::EdDSA | Algorithm::Ed25519 | Algorithm::Ed448 => KeyForm::Okp,
        }
    }
}

/// The *form* of a public key: which JWK/COSE key-type members carry its
/// material. The vocabulary plugins report
/// ([`crate::traits::WscdPlugin::supported_key_forms`]) and the
/// [`crate::ffi::FfiPublicKey`] variants are built from.
///
/// A form says nothing about *which* curve or algorithm — it is the
/// shape, not the name: `Ed25519` and `Ed448` are both [`KeyForm::Okp`],
/// and every ML-DSA parameter set is [`KeyForm::Akp`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum KeyForm {
    /// Two affine coordinates — JWK `kty` `EC` (`crv`, `x`, `y`; RFC 7518
    /// §6.2), COSE_Key kty 2 (RFC 9053 §7.1). ES256, ES384 and the BLS
    /// key binding keys.
    Ec2,
    /// Octet key pair — JWK `kty` `OKP` (`crv`, `x`; RFC 8037 §2: an
    /// Ed448 public key is `crv` `Ed448`, never a bare `x` without one),
    /// COSE_Key kty 1 (RFC 9053 §7.2). Ed25519, Ed448.
    Okp,
    /// Algorithm key pair — JWK `kty` `AKP` (`alg` REQUIRED, `pub`
    /// REQUIRED; RFC 9964 §3), COSE_Key kty 7 with `pub` at label -1
    /// (RFC 9964 §3, §8.1.2/§8.1.3). ML-DSA-44/-65/-87; the raw public
    /// key's meaning is fixed by `alg`, so the two members must travel
    /// together (RFC 9964 §7.4).
    Akp,
}

impl Algorithm {
    /// Whether `data` passed to [`crate::traits::WscdPlugin::sign`] is the
    /// exact message to be signed, rather than input the plugin should
    /// hash first.
    ///
    /// **This distinction is load-bearing, not cosmetic.** ES256 signing
    /// here takes arbitrary-length input (a JWS signing input, say) and the
    /// plugin hashes it, because a real YubiKey rejects long input with
    /// CTAP2 `0x03`. A BBS key binding challenge arrives *already*
    /// SHA-256'd by the caller — `zk-cred-bbs` hashes it to fit the
    /// authenticator's 64-octet ceiling — so hashing it again produces
    /// `SHA-256(SHA-256(challenge))`, and every resulting proof fails
    /// verification with no indication of why.
    pub fn signs_prehashed_input(&self) -> bool {
        matches!(self, Algorithm::Bls12381G1Schnorr)
    }
}

impl std::fmt::Display for Algorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A generated key handle returned by `generate_key`.
#[derive(Debug, Clone)]
pub struct GeneratedKey {
    pub kid: KeyId,
    pub public_key_jwk: serde_json::Value,
}

/// Result of a signing operation.
#[derive(Debug, Clone)]
pub struct Signature(pub Vec<u8>);

/// Which shape [`AttestationChain`]'s attestation statement is in.
///
/// Before this enum existed, every plugin in this crate produced (or will
/// produce) a *chain of certificates* in `certificates` — softkey has none,
/// R2PS returns `None` pending HSM-vendor attestation, and the fido2_sign
/// plugin's CTAP2 attestation object (CBOR, not DER) was stuffed into
/// `certificates` as a pre-`AttestationFormat` wart. `X509Chain` is
/// therefore the default, both for `#[serde(default)]` (a JSON
/// `AttestationChain` blob *persisted by this crate* — e.g. a plugin's
/// exported state — before this field existed has no `format` key at all,
/// and must keep deserializing exactly as it always did) and for
/// `#[derive(Default)]` (so existing construction call sites that only ever
/// set `certificates` need no change).
///
/// This backward-compatibility guarantee is a **serde/JSON** one only. The
/// UniFFI surface (`FfiAttestationChain`, a `uniffi::Record`) gets the same
/// two new fields with no wire-level defaulting of its own: a Kotlin/Swift
/// binding generated before this change does not know about them and must
/// be regenerated against the updated library before it builds against it
/// again, exactly as for any other added `uniffi::Record` field. Likewise,
/// `#[derive(Default)]` only helps `..Default::default()`-style
/// construction; an existing Rust struct literal that still names every
/// field individually would need updating to add the two new ones
/// explicitly, same as always (the one pre-existing call site, fido2_sign's,
/// is updated as part of this same PR - see `Opaque`'s doc comment).
///
/// `Opaque` exists so that a format that genuinely isn't a certificate
/// chain has somewhere to go honestly, rather than being stuffed into
/// `certificates` the way fido2_sign's CBOR attestation object used to be.
/// Android's Keystore plugin (this PR's sibling work) stays `X509Chain`:
/// Android Keystore attestation really is an X.509 chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AttestationFormat {
    /// `certificates` holds the attestation statement: a DER-encoded X.509
    /// chain (leaf first) for a real PKI-rooted attestation.
    #[default]
    X509Chain,
    /// `certificates` is empty; `opaque_attestation` holds a single,
    /// format-specific attestation blob that isn't chain-shaped at all.
    /// The fido2_sign plugin emits this today (the raw CTAP2
    /// `authenticatorMakeCredential` attestation object, CBOR, not DER) -
    /// this PR fixes that plugin's `attestation_chain()` to use `Opaque`
    /// honestly rather than its old pre-`AttestationFormat` shape of
    /// stuffing the same CBOR bytes into `certificates` and claiming
    /// `X509Chain`. A future CBOR-encoded Apple App Attest assertion is the
    /// other anticipated producer.
    Opaque,
}

/// Attestation chain for a key.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AttestationChain {
    /// Discriminates what shape the attestation statement is in — see
    /// [`AttestationFormat`]. Defaults to [`AttestationFormat::X509Chain`]
    /// on deserialize, so a JSON blob persisted by this crate before this
    /// field existed keeps loading unchanged. Does not apply across UniFFI —
    /// see [`AttestationFormat`]'s doc comment.
    #[serde(default)]
    pub format: AttestationFormat,
    /// The attestation statement itself when `format` is
    /// [`AttestationFormat::X509Chain`] — see that variant's doc comment.
    /// Empty when `format` is [`AttestationFormat::Opaque`].
    pub certificates: Vec<Vec<u8>>,
    /// The clientDataHash bound into the attestation signature at key
    /// creation (CTAP2 `authenticatorMakeCredential`'s `clientDataHash`
    /// parameter, not a full WebAuthn clientDataJSON — there is no browser
    /// in this flow). Required to verify the attestation statement in
    /// `certificates` or `opaque_attestation` (the signature covers
    /// `authData || client_data_hash`); empty for plugins/attestation
    /// formats that don't need it (e.g. none/self-attestation, or Android
    /// Key Attestation, which carries its challenge inside the leaf
    /// certificate instead).
    pub client_data_hash: Vec<u8>,
    /// The attestation statement when `format` is
    /// [`AttestationFormat::Opaque`] — see that variant's doc comment.
    /// Empty (and ignored) when `format` is
    /// [`AttestationFormat::X509Chain`]. Defaults to empty on deserialize
    /// for the same backward-compatibility reason as `format`.
    #[serde(default)]
    pub opaque_attestation: Vec<u8>,
}

/// Describes the authentication method a plugin requires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthMethod {
    /// No authentication needed (e.g., softkey).
    None,
    /// OPAQUE password-authenticated key exchange (needs PIN).
    Opaque,
    /// WebAuthn passkey assertion.
    WebAuthn,
}

/// Progress state pushed to the caller during long-running operations.
#[derive(Debug, Clone)]
pub enum OperationProgress {
    /// Operation started.
    Started { operation: String },
    /// Waiting for network round-trip.
    NetworkRoundTrip { step: u32, total: u32 },
    /// Waiting for user interaction (PIN, biometric, etc.).
    WaitingForUser,
    /// Operation complete.
    Complete,
}

/// Authentication factor used for lifecycle operations.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum FactorKind {
    Opaque,
    WebAuthn,
    RawSign,
}

/// Lifecycle state for a plugin-specific registration context.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum LifecycleState {
    Uninitialized,
    Registered,
    Active,
    Suspended,
    Destroyed,
}

/// Destruction mode for lifecycle teardown.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum DestroyMode {
    LocalOnly,
    RemoteRevokeIfSupported,
    Strict,
}

/// Current lifecycle status for a context.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LifecycleStatus {
    pub context_id: String,
    pub plugin_id: String,
    pub factor_kind: FactorKind,
    pub state: LifecycleState,
    pub updated_at: i64,
}

/// Request to register a lifecycle context.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterLifecycleRequest {
    pub plugin_id: String,
    pub context_id: String,
    pub factor_kind: FactorKind,
    /// Algorithm of the key the context is registered with. A plugin that
    /// cannot make a key for it refuses the request.
    pub algorithm: Algorithm,
}

/// Request to activate a lifecycle context.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivateLifecycleRequest {
    pub plugin_id: String,
    pub context_id: String,
}

/// Request to rotate lifecycle material for a context.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotateLifecycleRequest {
    pub plugin_id: String,
    pub context_id: String,
    /// Algorithm of the replacement key.
    pub algorithm: Algorithm,
}

/// Request to destroy lifecycle material and bindings for a context.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DestroyLifecycleRequest {
    pub plugin_id: String,
    pub context_id: String,
    pub mode: DestroyMode,
    pub reason: Option<String>,
}

/// Outcome of a registration operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrationOutcome {
    pub context_id: String,
    pub state: LifecycleState,
}

/// Outcome of an activation operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivationOutcome {
    pub context_id: String,
    pub state: LifecycleState,
}

/// Outcome of a rotation operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotationOutcome {
    pub context_id: String,
    pub state: LifecycleState,
}

/// Outcome of a destruction operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DestructionOutcome {
    pub context_id: String,
    pub state: LifecycleState,
    pub remote_performed: bool,
}

/// A secret that zeroizes on drop.
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct Secret(pub Vec<u8>);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl std::ops::Deref for Secret {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Secret {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Outcome of a key migration.
#[derive(Debug, Clone)]
pub enum MigrationResult {
    /// Key migrated successfully; new key ID in target plugin.
    Migrated { new_kid: KeyId },
    /// Migration requires full re-enrollment with the issuer.
    ReEnrollmentRequired { old_kid: KeyId },
}

/// How the key is stored (CS-04 §7.1.3 `key_storage` claim).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyStorageType {
    /// Software-only key (e.g. WebCrypto, JWE container).
    Software,
    /// Hardware-backed key (e.g. Secure Element, FIDO authenticator).
    Hardware,
    /// Remote HSM accessed via R2PS or similar protocol.
    RemoteHsm,
    /// Trusted Execution Environment (TEE / StrongBox).
    TrustedExecution,
}

impl KeyStorageType {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Software => "software",
            Self::Hardware => "hardware",
            Self::RemoteHsm => "remote_hsm",
            Self::TrustedExecution => "trusted_execution",
        }
    }
}

/// What this crate can locally, structurally observe about a key's
/// generation response, for [`SecurityProperties::certification`] (CS-04
/// §7.1.3 `certification` claim).
///
/// **This is deliberately NOT a certification-scheme vocabulary.** This
/// crate has no way to know who evaluated a given piece of hardware, by what
/// process, or against which scheme — "self-assessed" vs. "third-party
/// evaluated" vs. "national scheme" describe facts about an external
/// certification process this crate cannot see and has never actually
/// looked up (see each plugin's own `security_properties()` for what it
/// really checks). Mapping THIS scale to any actual assurance/certification
/// label (e.g. ISO 18045 `BASIC`/`MODERATE`/`HIGH`) is entirely the
/// deployment-time, SDK-side policy's job — see `WscdAssuranceScheme`
/// (siros-sdk-kotlin/siros-sdk-swift) — never this crate's.
///
/// Three tiers, defined purely by what is structurally present in/alongside
/// the attestation artifact:
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CertificationLevel {
    /// No attestation artifact is available, or what is present is
    /// structurally incomplete (e.g. a single self-signed certificate with
    /// no chain to any root, or a CTAP2 `"none"`/self-attestation statement
    /// with no `x5c`) — the key's real hardware backing, if any, cannot be
    /// independently checked by anyone from what this crate has.
    Unattested,
    /// A structurally complete attestation artifact is present, and the
    /// platform's own (unverified by this crate — chain-to-root
    /// cryptographic validation is a relying party's job, not this crate's)
    /// hardware-class metadata within/alongside it claims an execution
    /// environment that SHARES silicon/attack surface with the main
    /// application processor (e.g. ARM TrustZone/TEE).
    AttestedSharedEnvironment,
    /// A structurally complete attestation artifact is present, and the
    /// platform's own hardware-class metadata claims a PHYSICALLY SEPARATE,
    /// dedicated secure element (e.g. Android StrongBox, a FIDO2
    /// authenticator's own secure chip).
    AttestedDedicatedHardware,
}

impl CertificationLevel {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Unattested => "unattested",
            Self::AttestedSharedEnvironment => "attested_shared_environment",
            Self::AttestedDedicatedHardware => "attested_dedicated_hardware",
        }
    }
}

/// Where the Android Keystore reports a key is held right now — mirrors
/// `AndroidKeystoreSigner.SecurityLevel` (siros-sdk-kotlin) exactly, since
/// [`crate::callbacks::AndroidKeystoreCallback`]'s `generate`/`security_level`
/// return this directly from that Kotlin enum.
#[cfg(feature = "plugin-android-keystore")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AndroidKeystoreSecurityLevel {
    /// A separate security chip (e.g. a Pixel's Titan M2).
    StrongBox,
    /// The TEE, or — before Android 12, which cannot tell the two apart in
    /// its own reporting — "secure hardware" of an unspecified kind.
    TrustedExecution,
    /// A software-only key (an emulator, a device with no hardware-backed
    /// keystore).
    Software,
    /// The Keystore did not say.
    Unknown,
}

/// The key policy a HOST supplies for a generation — this crate NEVER
/// invents one (AGENTS.md: "policy is never hard-coded in
/// siros-wscd-manager"). Every member is the host's decision; the platform
/// bakes exactly these into the key and its attestation chain, which the
/// backend's instance-key gate reads back — the trust decision stays the
/// backend's, which is the point.
///
/// The SDKs expose this record as settings; the sample apps expose it in
/// their settings UI. A generation entry that needs a policy takes it as a
/// REQUIRED parameter — there is no default to fall back to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPolicy {
    /// Per-use user authentication methods: [`KeyPolicy::BIOMETRIC`] (STRONG
    /// biometric on Android) and/or [`KeyPolicy::DEVICE_CREDENTIAL`].
    /// Empty = no per-use user authentication.
    pub user_authentication_methods: Vec<String>,
    /// Seconds one successful `device_credential` authentication unlocks the
    /// key (0 = per-use authentication). A window > 0 is only valid with
    /// `device_credential`-only methods — the platform has NO validity window
    /// for STRONG biometric keys.
    pub authentication_validity_seconds: u32,
    /// Whether the device must be unlocked at signing time.
    pub unlocked_device_required: bool,
}

impl KeyPolicy {
    /// `AUTH_BIOMETRIC_STRONG` on Android: a per-use strong-biometric
    /// ceremony bound to the exact signature being made.
    pub const BIOMETRIC: &str = "biometric";
    /// `AUTH_BIOMETRIC_WEAK` on Android (Class 2): the biometric class that
    /// CAN open a validity window — the documented window-compatible set is
    /// weak biometrics and/or the device credential. This is what makes the
    /// one-biometric-prompt-per-flow policy possible without ever showing
    /// the lockscreen credential UI.
    pub const BIOMETRIC_WEAK: &str = "biometric_weak";
    /// `AUTH_DEVICE_CREDENTIAL` on Android: PIN/pattern/password (or a
    /// biometric unlock) at the lock screen, with an optional
    /// [`Self::authentication_validity_seconds`] window.
    pub const DEVICE_CREDENTIAL: &str = "device_credential";

    /// The methods a validity window may name: weak biometrics and the
    /// device credential — the platform's documented window-compatible set.
    fn window_compatible(method: &str) -> bool {
        method == Self::BIOMETRIC_WEAK || method == Self::DEVICE_CREDENTIAL
    }

    /// Refuses the shapes the platform cannot enforce — fail at the boundary
    /// with a clear error, never a silent downgrade (AGENTS.md). The
    /// historical cost of not doing so was eight per-use biometric
    /// ceremonies per diploma issuance (issue #183). `plugin_id` names the
    /// plugin the policy is for: the refusals are that plugin's
    /// `Unsupported`, not a generic failure — SDK callers distinguish them.
    pub fn validate(&self, plugin_id: &str) -> Result<(), crate::error::WscdError> {
        for method in &self.user_authentication_methods {
            if method != Self::BIOMETRIC
                && method != Self::BIOMETRIC_WEAK
                && method != Self::DEVICE_CREDENTIAL
            {
                return Err(crate::error::WscdError::Unsupported {
                    plugin: plugin_id.to_string(),
                    op: format!(
                        "key policy with user authentication method '{method}': this crate knows only '{}', '{}' and '{}'",
                        Self::BIOMETRIC,
                        Self::BIOMETRIC_WEAK,
                        Self::DEVICE_CREDENTIAL,
                    ),
                });
            }
        }
        if self.authentication_validity_seconds > 0 {
            // The platform's window-compatible set is weak biometrics and the
            // device credential; STRONG biometrics are per-use by design, and
            // an empty methods list names nothing for a window to unlock.
            for method in &self.user_authentication_methods {
                if !Self::window_compatible(method) {
                    return Err(crate::error::WscdError::Unsupported {
                        plugin: plugin_id.to_string(),
                        op: format!(
                            "key policy with a {}s authentication validity window and '{method}' methods: \
                             only '{}' and '{}' may open a window (strong biometrics are per-use by platform design)",
                            self.authentication_validity_seconds,
                            Self::BIOMETRIC_WEAK,
                            Self::DEVICE_CREDENTIAL,
                        ),
                    });
                }
            }
            if self.user_authentication_methods.is_empty() {
                return Err(crate::error::WscdError::Unsupported {
                    plugin: plugin_id.to_string(),
                    op: format!(
                        "key policy with a {}s authentication validity window but no user authentication methods: \
                         a window must name what one authentication unlocks",
                        self.authentication_validity_seconds,
                    ),
                });
            }
        }
        Ok(())
    }

    /// The Secure Enclave's own policy vocabulary (issue #185, #183's
    /// twin): the platform's one per-use knob is the key's
    /// `SecAccessControl` user-presence bit — `.userPresence` prompts on
    /// every use (the iOS face of the eight-ceremonies-per-issuance cost);
    /// without it the key signs silently, trading prompts for a weaker
    /// attestation, and the backend's instance-key gate reads whichever
    /// the host chose, which is the point.
    pub const USER_PRESENCE: &str = "user_presence";

    /// [`Self::validate`]'s Secure Enclave counterpart, for the `apple-se`
    /// plugin's policy-carrying generation. Refuses the shapes that
    /// platform cannot enforce, at the boundary — never a silent
    /// downgrade: the Secure Enclave has no authentication validity
    /// window (no `SecAccessControl` shape opens one), no unlocked-device
    /// rule, and no method vocabulary beyond user presence.
    pub fn validate_apple_se(&self, plugin_id: &str) -> Result<(), crate::error::WscdError> {
        for method in &self.user_authentication_methods {
            if method != Self::USER_PRESENCE {
                return Err(crate::error::WscdError::Unsupported {
                    plugin: plugin_id.to_string(),
                    op: format!(
                        "key policy with user authentication method '{method}': \
                         the Secure Enclave's only per-use method is '{}'",
                        Self::USER_PRESENCE,
                    ),
                });
            }
        }
        if self.authentication_validity_seconds > 0 {
            return Err(crate::error::WscdError::Unsupported {
                plugin: plugin_id.to_string(),
                op: format!(
                    "key policy with a {}s authentication validity window: \
                     the Secure Enclave has no validity-window key shape",
                    self.authentication_validity_seconds,
                ),
            });
        }
        if self.unlocked_device_required {
            return Err(crate::error::WscdError::Unsupported {
                plugin: plugin_id.to_string(),
                op: "key policy requiring an unlocked device: the Secure Enclave's key shape has no unlocked-device rule".to_string(),
            });
        }
        Ok(())
    }
}

#[cfg(feature = "plugin-android-keystore")]
impl AndroidKeystoreSecurityLevel {
    /// Maps to the generic [`KeyStorageType`] CS-04 §7.1.3 vocabulary, for
    /// [`SecurityProperties::key_storage`]. `Unknown` becomes [`KeyStorageType::Software`]
    /// — fail closed: a level the Keystore would not confirm must never be
    /// reported as hardware-backed.
    pub fn as_key_storage_type(self) -> KeyStorageType {
        match self {
            Self::StrongBox => KeyStorageType::Hardware,
            Self::TrustedExecution => KeyStorageType::TrustedExecution,
            Self::Software | Self::Unknown => KeyStorageType::Software,
        }
    }

    /// Maps to [`CertificationLevel`] for [`SecurityProperties::certification`].
    ///
    /// Purely structural, matching what the Android Keystore attestation
    /// itself claims about where the key lives: `StrongBox` is a physically
    /// separate, dedicated secure element, so it maps to
    /// [`CertificationLevel::AttestedDedicatedHardware`]. The TEE shares
    /// silicon/attack surface with the application processor, so it maps to
    /// [`CertificationLevel::AttestedSharedEnvironment`]. `Unknown` and
    /// `Software` both map to [`CertificationLevel::Unattested`] for the
    /// same fail-closed reason as [`Self::as_key_storage_type`] — a level
    /// the Keystore would not confirm, or confirmed as software-only, must
    /// never be reported as hardware-attested.
    pub fn as_certification_level(self) -> CertificationLevel {
        match self {
            Self::StrongBox => CertificationLevel::AttestedDedicatedHardware,
            Self::TrustedExecution => CertificationLevel::AttestedSharedEnvironment,
            Self::Software | Self::Unknown => CertificationLevel::Unattested,
        }
    }
}

/// Security properties of a key, as reported by the WSCD plugin.
///
/// Used by the wallet backend to populate KA JWT claims per CS-04 §7.1.3.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityProperties {
    /// How the key material is stored.
    pub key_storage: KeyStorageType,
    /// ISO 18045 user authentication mechanisms protecting key use.
    pub user_authentication: Vec<String>,
    /// Certification level of the WSCD.
    pub certification: CertificationLevel,
    /// Authentication methods used in the last signing operation (RFC 8176 `amr` values).
    pub amr: Vec<String>,
}

#[cfg(test)]
mod attestation_chain_tests {
    use super::*;

    /// A blob shaped exactly like what this crate emitted before `format`
    /// and `opaque_attestation` existed (no such keys at all) must still
    /// deserialize — as `X509Chain` with empty `opaque_attestation` — rather
    /// than failing to parse or silently dropping `certificates`.
    #[test]
    fn pre_discriminant_json_still_deserializes_as_x509_chain() {
        let old_wire_shape = serde_json::json!({
            "certificates": [[1u8, 2, 3]],
            "client_data_hash": [4u8, 5, 6],
        });
        let chain: AttestationChain = serde_json::from_value(old_wire_shape).unwrap();
        assert_eq!(chain.format, AttestationFormat::X509Chain);
        assert_eq!(chain.certificates, vec![vec![1u8, 2, 3]]);
        assert_eq!(chain.client_data_hash, vec![4u8, 5, 6]);
        assert!(chain.opaque_attestation.is_empty());
    }

    /// A freshly constructed `Opaque`-format chain round-trips through JSON
    /// unchanged — the new variant and field are actually wired into both
    /// directions of serde, not just added to the type.
    #[test]
    fn opaque_format_round_trips() {
        let chain = AttestationChain {
            format: AttestationFormat::Opaque,
            certificates: Vec::new(),
            client_data_hash: vec![9u8, 9, 9],
            opaque_attestation: vec![0xCBu8, 0x02, 0xFF],
        };
        let json = serde_json::to_vec(&chain).unwrap();
        let round_tripped: AttestationChain = serde_json::from_slice(&json).unwrap();
        assert_eq!(round_tripped.format, AttestationFormat::Opaque);
        assert!(round_tripped.certificates.is_empty());
        assert_eq!(round_tripped.client_data_hash, vec![9u8, 9, 9]);
        assert_eq!(round_tripped.opaque_attestation, vec![0xCBu8, 0x02, 0xFF]);
    }

    /// `AttestationChain::default()` and `AttestationFormat::default()` agree
    /// with each other and with the backward-compat deserialize default.
    #[test]
    fn default_impls_agree_on_x509_chain() {
        assert_eq!(AttestationFormat::default(), AttestationFormat::X509Chain);
        assert_eq!(
            AttestationChain::default().format,
            AttestationFormat::X509Chain
        );
    }
}

#[cfg(test)]
mod algorithm_tests {
    use super::*;

    /// Every algorithm's name round-trips through `from_name`, and the
    /// fully-specified Edwards names exist alongside the legacy one.
    #[test]
    fn names_round_trip() {
        for algorithm in [
            Algorithm::ES256,
            Algorithm::ES384,
            Algorithm::EdDSA,
            Algorithm::Ed25519,
            Algorithm::Ed448,
            Algorithm::Bls12381G1Schnorr,
        ] {
            assert_eq!(
                Algorithm::from_name(algorithm.as_str()),
                Some(algorithm),
                "{algorithm} must round-trip through its name"
            );
        }
        assert_eq!(Algorithm::Ed25519.as_str(), "Ed25519");
        assert_eq!(Algorithm::Ed448.as_str(), "Ed448");
        assert_eq!(Algorithm::from_name("Ed448"), Some(Algorithm::Ed448));
    }

    /// `check_public_jwk` pins the curve: the fully-specified names and
    /// the legacy `EdDSA` all demand an OKP `Ed25519` key (they are the
    /// same key shape), while `Ed448` demands `crv` `Ed448` and refuses
    /// an Ed25519 key — the two curves must never be conflated.
    #[test]
    fn edwards_algorithms_pin_their_curve() {
        let ed25519 = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "AAAA"});
        let ed448 = serde_json::json!({"kty": "OKP", "crv": "Ed448", "x": "BBBB"});

        for algorithm in [Algorithm::EdDSA, Algorithm::Ed25519] {
            assert!(algorithm.check_public_jwk(&ed25519).is_ok());
            assert!(
                algorithm.check_public_jwk(&ed448).is_err(),
                "{algorithm} must not accept an Ed448 key"
            );
        }
        assert!(Algorithm::Ed448.check_public_jwk(&ed448).is_ok());
        assert!(
            Algorithm::Ed448.check_public_jwk(&ed25519).is_err(),
            "Ed448 must not accept an Ed25519 key"
        );
    }

    /// `key_form` maps every algorithm to the JWK/COSE key-type shape its
    /// public key takes — the same mapping the thumbprint and the FFI
    /// public-key type switch on, asserted here so a new algorithm that
    /// forgets to pick a form fails loudly.
    #[test]
    fn key_form_covers_every_algorithm() {
        for algorithm in [
            Algorithm::ES256,
            Algorithm::ES384,
            Algorithm::EdDSA,
            Algorithm::Ed25519,
            Algorithm::Ed448,
            Algorithm::Bls12381G1Schnorr,
        ] {
            let form = algorithm.key_form();
            assert_eq!(
                form,
                match algorithm {
                    Algorithm::ES256 | Algorithm::ES384 | Algorithm::Bls12381G1Schnorr => {
                        KeyForm::Ec2
                    }
                    Algorithm::EdDSA | Algorithm::Ed25519 | Algorithm::Ed448 => KeyForm::Okp,
                },
                "{algorithm} must map to a key form"
            );
        }
    }
}
