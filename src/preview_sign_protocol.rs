//! Shared protocol types and CBOR/COSE parsing for the WebAuthn "sign
//! extension" (draft v4: <https://yubicolabs.github.io/webauthn-sign-extension/4/>,
//! implemented by YubiKey firmware ≥5.8 under the extension identifier
//! `previewSign`).
//!
//! This module is the single place that understands the extension's wire
//! shapes. It is used by both [`crate::wasm_fido2`] (browser, via
//! `navigator.credentials`) and the native FFI transport bridge in
//! [`crate::ffi`] (raw CTAP2 over BLE/NFC/USB) — the two platforms differ in
//! how they *obtain* a public key or signature, but not in how those values
//! are shaped or decoded, so that decoding logic lives here exactly once.
//!
//! The native-transport request-building/response-parsing in this module
//! (everything below [`decode_cose_ec2_public_key`]/
//! [`extract_previewsign_signature`]) had its `generateKey` half CONFIRMED
//! against real hardware early on (a YubiKey 5.8 Early Access unit,
//! 2026-08-04), cross-checked against Yubico's own `python-fido2` library
//! (`fido2/ctap2/extensions.py`'s `PreviewSignExtension`). The raw wire
//! shape uses flat INTEGER CBOR keys - NOT the nested string-keyed
//! `{"generateKey": {"algorithms": [...]}}` shape the browser/WebAuthn JS
//! API exposes (that shape is client-side only; a real browser's own
//! WebAuthn client translates it to this before it ever reaches the
//! authenticator).
//!
//! The `signByCredential`/`get_assertion` half was NOT actually exercised
//! end-to-end against real hardware until 2026-08-10, when doing so
//! surfaced four real, independent bugs in this exact path: wrong
//! `authenticatorGetAssertion` CBOR parameter numbers (copy-pasted from
//! `authenticatorMakeCredential`'s different layout - see
//! [`build_get_assertion_request`]), an unhashed `tbs` (the extension
//! needs a SHA-256 digest, not raw signing input), a missing/then
//! incorrectly-encoded ARKG `additionalArgs` (see
//! [`crate::arkg::encode_arkg_sign_args`]), and a DER-vs-raw signature
//! encoding mismatch (see [`crate::plugins::fido2_sign`]'s `sign()`). All
//! four are now fixed and the full ceremony verified end-to-end against a
//! real YubiKey and go-wallet-backend's own JWS verifier.

use ciborium::Value;

use crate::error::{Result, WscdError};
use crate::factors::{AuthFactor, FactorCategory};

/// Input to a makeCredential ceremony's `generateKey` request: the set of
/// COSE algorithm identifiers the caller is willing to accept for the
/// signing key the authenticator will generate.
#[derive(Debug, Clone)]
pub struct GenerateKeyInput {
    pub algorithms: Vec<i64>,
}

/// The signing key an authenticator generated during `generateKey`.
#[derive(Debug, Clone)]
pub struct GeneratedKey {
    /// Opaque handle the authenticator uses to identify this signing key on
    /// later `sign` calls. Distinct from the WebAuthn credential ID.
    pub key_handle: Vec<u8>,
    /// Raw COSE_Key CBOR bytes for the generated public key.
    pub public_key_cose: Vec<u8>,
    /// COSE algorithm identifier of the generated key.
    pub algorithm: i64,
    /// Raw attestation object proving the key was generated on this
    /// authenticator.
    pub attestation_object: Vec<u8>,
}

/// Full result of a makeCredential ceremony that requested `generateKey`.
#[derive(Debug, Clone)]
pub struct MakeCredentialResult {
    /// The WebAuthn credential ID (`credential.rawId`) — used to scope a
    /// later `signByCredential` request. Distinct from the signing key's
    /// own `key_handle`.
    pub credential_id: Vec<u8>,
    /// Outer WebAuthn credential public key, retained so every later
    /// assertion signature can be authenticated before UV/UVM is trusted.
    pub credential_public_key_cose: Vec<u8>,
    pub credential_algorithm: i64,
    /// RP ID to which this outer credential is bound. Native CTAP fills this
    /// from the request; the browser preserves the page hostname.
    pub credential_rp_id: String,
    pub generated_key: GeneratedKey,
}

/// Input to a getAssertion ceremony's `signByCredential` request for one
/// credential.
#[derive(Debug, Clone)]
pub struct SignInput {
    pub key_handle: Vec<u8>,
    /// The (possibly pre-hashed) to-be-signed bytes.
    pub tbs: Vec<u8>,
    /// COSE-encoded extra arguments some derived-key schemes (e.g. ARKG)
    /// need at signing time. `None` for plain, non-derived keys.
    pub additional_args: Option<Vec<u8>>,
}

/// Result of a getAssertion ceremony's `signByCredential` request.
#[derive(Debug, Clone)]
pub struct SignResult {
    pub signature: Vec<u8>,
    /// The assertion's authenticator data carried the user-verified (UV)
    /// flag. Says user verification took place, never how. Needed so a
    /// verification factor is reported only for an assertion that actually
    /// confirms one.
    pub user_verified: bool,
    /// A TS12 factor the TRANSPORT itself derived from the assertion's
    /// signed `authenticatorData` (today: the browser transport's WebAuthn
    /// `uvm` extension output - see `crate::webauthn_uvm`). `None` when the
    /// transport could not classify one (no `uvm` support, ambiguous
    /// output, or a native transport that never sets this at all - its PIN
    /// is already measured separately via `AuthCallback::request_pin`).
    /// Carried through [`encode_get_assertion_response`]/
    /// [`parse_get_assertion_response`]'s native-shaped round trip exactly
    /// like `user_verified` is, via a synthetic extension this crate
    /// invents for that purpose only (see
    /// [`VERIFIED_FACTOR_EXTENSION_KEY`]) - it is not a real CTAP2/WebAuthn
    /// wire value.
    pub verified_factor: Option<AuthFactor>,
    /// Standard WebAuthn assertion evidence over
    /// `authenticatorData || clientDataHash`.
    pub authenticator_data: Vec<u8>,
    pub assertion_signature: Vec<u8>,
    /// Present only for the browser transport. Its type/challenge/origin are
    /// validated before this value is accepted; native CTAP uses the expected
    /// clientDataHash directly instead.
    pub client_data_json: Option<Vec<u8>>,
    /// Browser RP ID; absent on native CTAP, where the stored request RP is
    /// used. It must agree with the registration RP before verification.
    pub rp_id: Option<String>,
}

/// Key under which [`encode_get_assertion_response`] stashes
/// [`SignResult::verified_factor`] in the synthetic `authenticatorData` it
/// builds for the browser transport's internal CTAP2-shaped round trip
/// (see [`crate::wasm_fido2`]'s module doc for why that round trip exists
/// at all). Not a registered WebAuthn/CTAP2 extension identifier - this
/// crate's own private wire format, scoped to one process's round trip.
const VERIFIED_FACTOR_EXTENSION_KEY: &str = "x-ts12-verified-factor";

/// Decode an EC2 COSE_Key (kty=2) into its (x, y) coordinates.
///
/// COSE_Key is a CBOR map with integer labels: 1=kty, 3=alg, -1=crv,
/// -2=x, -3=y (RFC 9053 §7.1).
pub fn decode_cose_ec2_public_key(cose_bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let value: Value = ciborium::de::from_reader(cose_bytes)
        .map_err(|e| WscdError::Crypto(format!("invalid COSE key CBOR: {e}")))?;
    let map = value
        .as_map()
        .ok_or_else(|| WscdError::Crypto("COSE key is not a CBOR map".into()))?;

    let get_bytes = |label: i128| -> Option<Vec<u8>> {
        map.iter().find_map(|(k, v)| {
            let key_matches = k.as_integer().map(i128::from) == Some(label);
            if key_matches {
                v.as_bytes().cloned()
            } else {
                None
            }
        })
    };

    let x =
        get_bytes(-2).ok_or_else(|| WscdError::Crypto("COSE key missing x coordinate".into()))?;
    let y =
        get_bytes(-3).ok_or_else(|| WscdError::Crypto("COSE key missing y coordinate".into()))?;

    if x.is_empty() || y.is_empty() {
        return Err(WscdError::Crypto(
            "COSE key x/y coordinate must not be empty".into(),
        ));
    }
    if x.len() != y.len() {
        return Err(WscdError::Crypto(format!(
            "COSE key x/y coordinate length mismatch: x={} y={}",
            x.len(),
            y.len()
        )));
    }

    Ok((x, y))
}

/// Extract the `previewSign` signature (extension output key `6`) from a
/// getAssertion response's `authenticatorData`.
///
/// `authenticatorData` layout (WebAuthn §6.1): `rpIdHash(32) || flags(1) ||
/// signCount(4) || [extensions]`. Assertion responses never carry
/// `attestedCredentialData` (that's makeCredential-only), so extensions —
/// present when the ED flag (`0x80`) is set — start right after the fixed
/// 37-byte header. The extensions themselves are a CBOR map keyed by
/// extension identifier; `previewSign`'s value is itself a CBOR map whose
/// key `6` holds the raw signature bytes.
pub fn extract_previewsign_signature(authenticator_data: &[u8]) -> Result<Vec<u8>> {
    const HEADER_LEN: usize = 32 + 1 + 4;
    const AT_FLAG: u8 = 0x40;
    const ED_FLAG: u8 = 0x80;

    if authenticator_data.len() <= HEADER_LEN {
        return Err(WscdError::Crypto(
            "authenticatorData too short to contain extensions".into(),
        ));
    }
    let flags = authenticator_data[32];
    if flags & AT_FLAG != 0 {
        // Assertion (getAssertion) responses never carry attestedCredentialData;
        // if AT is set here, our fixed 37-byte offset for the start of
        // extensions would be wrong, so refuse to guess.
        return Err(WscdError::Crypto(
            "authenticatorData unexpectedly has AT flag set in an assertion response".into(),
        ));
    }
    if flags & ED_FLAG == 0 {
        return Err(WscdError::Crypto(
            "authenticatorData has no extensions (ED flag not set)".into(),
        ));
    }

    let ext_bytes = &authenticator_data[HEADER_LEN..];
    let value: Value = ciborium::de::from_reader(ext_bytes).map_err(|e| {
        WscdError::Crypto(format!("invalid authenticatorData extensions CBOR: {e}"))
    })?;
    let map = value.as_map().ok_or_else(|| {
        WscdError::Crypto("authenticatorData extensions is not a CBOR map".into())
    })?;

    let preview_sign = map
        .iter()
        .find_map(|(k, v)| {
            if k.as_text() == Some("previewSign") {
                Some(v)
            } else {
                None
            }
        })
        .ok_or_else(|| WscdError::Crypto("no previewSign extension in authenticatorData".into()))?;

    let inner_map = preview_sign.as_map().ok_or_else(|| {
        WscdError::Crypto("previewSign extension output is not a CBOR map".into())
    })?;

    inner_map
        .iter()
        .find_map(|(k, v)| {
            let key_matches = k.as_integer().map(i128::from) == Some(6);
            if key_matches {
                v.as_bytes().cloned()
            } else {
                None
            }
        })
        .ok_or_else(|| WscdError::Crypto("previewSign extension missing signature (key 6)".into()))
}

/// Convert an ECDSA signature from CTAP2's native ASN.1 DER encoding
/// (`SEQUENCE{INTEGER r, INTEGER s}`, what [`extract_previewsign_signature`]
/// returns) to the raw `r || s` concatenation JWS (RFC 7518 §3.4)
/// requires, each half as wide as `algorithm`'s curve order (64 octets in
/// all for ES256, 96 for ES384). An algorithm that is not ECDSA is refused.
///
/// Confirmed necessary via live hardware testing: a real YubiKey's
/// `signByCredential` response signature decoded as an unambiguous DER
/// SEQUENCE (leading bytes `0x30 0x45 0x02 0x20 ...`), and go-wallet-
/// backend's `crypto/ecdsa`-based JWS verifier rejected the un-converted
/// DER bytes as an invalid signature even though the device-side signing
/// itself succeeded. The softkey plugin's own `sign()` already returns raw
/// bytes (`p256::ecdsa::Signature::to_bytes()`'s own format) - this brings
/// previewSign's output in line with that same contract.
pub fn der_signature_to_raw(der: &[u8], algorithm: crate::types::Algorithm) -> Result<Vec<u8>> {
    crate::security::canonicalize_ecdsa_der(der, algorithm)
}

// ─── Native-transport request building / response parsing ────────────────
//
// Everything below talks in terms of a single logical CTAP2 message: a
// leading command-code byte followed by CBOR params (request), or a
// leading status byte followed by CBOR body (response). Host transports
// (USB CTAPHID, NFC/NFCCTAP_MSG, BLE) own all their own framing around
// this - see [`crate::callbacks::Ctap2Transport::ctap2_send_command`].

const CTAP2_MAKE_CREDENTIAL: u8 = 0x01;
const CTAP2_GET_ASSERTION: u8 = 0x02;

/// ARKG_P256_ESP256, the previewSign/ARKG generateKey algorithm - a
/// distinct COSE identifier from standard ES256 (-7). Confirmed via
/// Yubico's own docs and `python-fido2`'s `ESP256_SPLIT_ARKG_PLACEHOLDER`.
pub const ARKG_P256_ESP256: i64 = -65539;

/// `EcsdsaBls12_381_BP1_Sha256_SEC1` — the previewSign `generateKey`
/// algorithm for BBS key binding keys.
///
/// A **placeholder** identifier, exactly like [`ARKG_P256_ESP256`]: it is
/// annotated `# Placeholder value` in `emlun/python-fido2`'s `cose.py`, is
/// not IANA-registered, and will change when it is. Supported on YubiKey
/// 5.8 alpha firmware, which added Schnorr signatures and the key types
/// they need.
pub const ECSDSA_BLS12381_BP1_SHA256_SEC1: i64 = -65609;

/// COSE curve identifier for BLS12-381 G1, and the placeholder some
/// prototype firmware uses instead.
///
/// `python-fido2`'s own verifier accepts either, so this does too.
const COSE_CRV_BLS12_381_G1: i64 = 13;
const COSE_CRV_BLS12_381_G1_PLACEHOLDER: i64 = -65601;

/// One affine BLS12-381 G1 coordinate, in octets. Both `x` and `y` are this
/// wide, and so is the compressed form of the whole point.
pub const BLS12381_G1_COORDINATE_LEN: usize = 48;

/// A Schnorr-over-G1 signature: two 32-octet scalars, `serialize([k_hat, c])`.
pub const BLS12381_SCHNORR_SIGNATURE_LEN: usize = 64;

/// Decodes the COSE_Key a BLS key binding `generateKey` returns, as its
/// two affine coordinates.
///
/// **Shaped by a real 5.8.1-alpha0 capture, not by inference.** An earlier
/// version of this function assumed the key arrived as a single compressed
/// point at COSE `-2`. It does not: the authenticator reports an EC2-style
/// pair of 48-octet coordinates at `-2`/`-3`, exactly like a P-256 key but
/// wider. Reading `-2` alone produced a value of the right length with the
/// right leading bytes that failed only much later, at proof verification,
/// with nothing to point at.
///
/// **What comes back here is not yet a key binding public key.** Turning it
/// into one also requires the sign conversion described in `zk-cred-bbs`'s
/// `PROFILE.md` DELTA 4 - the authenticator follows RFC 8235's convention,
/// BBS follows eprint 2025/1995's, and the two agree only after negation.
/// That is curve arithmetic and belongs where the curve already is: use
/// `zk_cred_bbs::keybind::keybind_public_key_from_coordinates`. This crate
/// deliberately does not take a pairing-library dependency to do it here.
///
/// The curve is checked; `kty` deliberately is not. `python-fido2`'s own
/// `EcsdsaBls12_381_BP1_Sha256_SEC1.verify` checks only `-1`, and this
/// identifier space is prototype-grade - rejecting an unexpected `kty`
/// would be inventing strictness the reference implementation does not
/// have. (The real capture reports `kty` 2 and curve `-65601`, the
/// placeholder rather than 13.)
pub fn decode_cose_bls12381_g1_public_key(cose_bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let value: Value = ciborium::de::from_reader(cose_bytes)
        .map_err(|e| WscdError::Crypto(format!("invalid COSE key CBOR: {e}")))?;
    let map = value
        .as_map()
        .ok_or_else(|| WscdError::Crypto("COSE key is not a CBOR map".into()))?;

    let crv = get_value_by_int(map, -1)
        .and_then(|v| v.as_integer())
        .and_then(|i| i64::try_from(i).ok())
        .ok_or_else(|| WscdError::Crypto("COSE key has no curve (label -1)".into()))?;
    if crv != COSE_CRV_BLS12_381_G1 && crv != COSE_CRV_BLS12_381_G1_PLACEHOLDER {
        return Err(WscdError::Crypto(format!(
            "unexpected curve {crv} for a BLS12-381 G1 key (expected {COSE_CRV_BLS12_381_G1} or {COSE_CRV_BLS12_381_G1_PLACEHOLDER})"
        )));
    }

    let coordinate = |label: i64, name: &str| -> Result<Vec<u8>> {
        let b = get_value_by_int(map, label)
            .and_then(|v| v.as_bytes())
            .ok_or_else(|| WscdError::Crypto(format!("COSE key has no {name} (label {label})")))?;
        if b.len() != BLS12381_G1_COORDINATE_LEN {
            return Err(WscdError::Crypto(format!(
                "BLS12-381 G1 {name} is {} octets, expected {BLS12381_G1_COORDINATE_LEN}",
                b.len()
            )));
        }
        Ok(b.clone())
    };
    Ok((
        coordinate(-2, "x coordinate")?,
        coordinate(-3, "y coordinate")?,
    ))
}

// ─── Generic COSE_Key decoding (any key form) ─────────────────────────────
//
// The decoders above pull one pre-known form out of a COSE_Key. The
// generic decoder below names the key's form first (COSE `kty`), then
// reads that form's members, so one entry point — and one FFI type built
// from it (crate::ffi::FfiPublicKey) — carries every key form this
// crate's algorithm vocabulary can name: EC2, OKP, AKP.

/// COSE key type identifiers (RFC 9053 §16.1 / RFC 9964 §8.1.2).
const COSE_KTY_OKP: i64 = 1;
const COSE_KTY_EC2: i64 = 2;
const COSE_KTY_AKP: i64 = 7;

/// COSE `crv` identifiers for the OKP curves this crate names (RFC 9053
/// §16.2: Ed25519 = 6, Ed448 = 7). X25519 (4) / X448 (5) are key
/// AGREEMENT curves — not signing keys — and are refused.
const COSE_CRV_ED25519: i64 = 6;
const COSE_CRV_ED448: i64 = 7;

/// COSE `crv` identifiers for the EC2 curves this crate names: P-256 = 1,
/// P-384 = 2 (RFC 9053 §16.2), BLS12-381 G1 = 13 and the prototype
/// placeholder -65601 (see [`decode_cose_bls12381_g1_public_key`]).
const COSE_CRV_P256: i64 = 1;
const COSE_CRV_P384: i64 = 2;

/// COSE algorithm identifiers for the AKP algorithms this crate names
/// (RFC 9964 §8.1.1): ML-DSA-44 = -48, ML-DSA-65 = -49, ML-DSA-87 = -50.
const COSE_ALG_ML_DSA_44: i64 = -48;
const COSE_ALG_ML_DSA_65: i64 = -49;
const COSE_ALG_ML_DSA_87: i64 = -50;

/// A decoded public key in whichever of the three key forms the COSE_Key
/// names — the crate-internal counterpart of [`crate::ffi::FfiPublicKey`],
/// kept JWK-named (`crv`, `x`, `y`, `alg`, `pub`) so a consumer can
/// rebuild the JWK without a mapping table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CosePublicKey {
    /// COSE kty 2 (RFC 9053 §7.1): `crv`, `x` at -2, `y` at -3.
    Ec2 { crv: String, x: Vec<u8>, y: Vec<u8> },
    /// COSE kty 1 (RFC 9053 §7.2, RFC 8037 §2): `crv`, `x` at -2.
    Okp { crv: String, x: Vec<u8> },
    /// COSE kty 7 (RFC 9964 §3, §8.1.3): `alg` REQUIRED at 3, `pub`
    /// REQUIRED at -1. `pub` is raw bytes whose meaning only `alg`
    /// fixes — the two members must travel together (RFC 9964 §7.4), so
    /// a key stating no `alg` is refused, not guessed.
    Akp { alg: String, pub_bytes: Vec<u8> },
}

/// Decode a COSE_Key into whichever key form it names — EC2, OKP or AKP —
/// checking that every required member of that form is present and
/// naming the curve/algorithm in this crate's own vocabulary (JWK `crv`
/// / JOSE `alg` names).
///
/// This generalizes [`decode_cose_ec2_public_key`] (which stays: its
/// (x, y) shape is what the previewSign plugin itself consumes) the same
/// way [`crate::types::KeyForm`] generalizes "is this an EC key": the
/// form is read from the COSE `kty` member, then the members that form
/// requires. A `kty` (or, within a known `kty`, a `crv`/`alg`) this
/// crate cannot name is refused — fail closed, never decoded as a
/// different form or curve.
pub fn decode_cose_public_key(cose_bytes: &[u8]) -> Result<CosePublicKey> {
    let value: Value = ciborium::de::from_reader(cose_bytes)
        .map_err(|e| WscdError::Crypto(format!("invalid COSE key CBOR: {e}")))?;
    let map = value
        .as_map()
        .ok_or_else(|| WscdError::Crypto("COSE key is not a CBOR map".into()))?;

    let kty = get_value_by_int(map, 1)
        .and_then(|v| v.as_integer())
        .and_then(|i| i64::try_from(i).ok())
        .ok_or_else(|| WscdError::Crypto("COSE key has no key type (label 1)".into()))?;

    let crv_name = |accepted: &[(i64, &str)]| -> Result<String> {
        let crv = get_value_by_int(map, -1)
            .and_then(|v| v.as_integer())
            .and_then(|i| i64::try_from(i).ok())
            .ok_or_else(|| WscdError::Crypto("COSE key has no curve (label -1)".into()))?;
        let name = accepted
            .iter()
            .find(|(id, _)| *id == crv)
            .map(|(_, name)| *name)
            .ok_or_else(|| {
                WscdError::Crypto(format!(
                    "COSE key states curve {crv}, which this crate cannot name"
                ))
            })?;
        Ok(name.to_string())
    };

    let bytes_at = |label: i64, name: &str| -> Result<Vec<u8>> {
        let b = get_value_by_int(map, label)
            .and_then(|v| v.as_bytes())
            .ok_or_else(|| WscdError::Crypto(format!("COSE key has no {name} (label {label})")))?;
        if b.is_empty() {
            return Err(WscdError::Crypto(format!(
                "COSE key {name} must not be empty"
            )));
        }
        Ok(b.clone())
    };

    match kty {
        COSE_KTY_EC2 => {
            let x = bytes_at(-2, "x coordinate")?;
            let y = bytes_at(-3, "y coordinate")?;
            if x.len() != y.len() {
                return Err(WscdError::Crypto(format!(
                    "COSE key x/y coordinate length mismatch: x={} y={}",
                    x.len(),
                    y.len()
                )));
            }
            Ok(CosePublicKey::Ec2 {
                crv: crv_name(&[
                    (COSE_CRV_P256, "P-256"),
                    (COSE_CRV_P384, "P-384"),
                    (COSE_CRV_BLS12_381_G1, "BLS12381G1"),
                    (COSE_CRV_BLS12_381_G1_PLACEHOLDER, "BLS12381G1"),
                ])?,
                x,
                y,
            })
        }
        COSE_KTY_OKP => Ok(CosePublicKey::Okp {
            crv: crv_name(&[(COSE_CRV_ED25519, "Ed25519"), (COSE_CRV_ED448, "Ed448")])?,
            x: bytes_at(-2, "x coordinate")?,
        }),
        COSE_KTY_AKP => {
            // RFC 9964 §3: `alg` is REQUIRED for an AKP key, and `pub`'s
            // raw bytes only mean something under a named algorithm.
            let alg = get_value_by_int(map, 3)
                .and_then(|v| v.as_integer())
                .and_then(|i| i64::try_from(i).ok())
                .ok_or_else(|| {
                    WscdError::Crypto(
                        "AKP COSE key states no algorithm (label 3, REQUIRED by RFC 9964 §3)"
                            .into(),
                    )
                })?;
            let alg = match alg {
                COSE_ALG_ML_DSA_44 => "ML-DSA-44",
                COSE_ALG_ML_DSA_65 => "ML-DSA-65",
                COSE_ALG_ML_DSA_87 => "ML-DSA-87",
                other => {
                    return Err(WscdError::Crypto(format!(
                        "AKP COSE key states algorithm {other}, which this crate cannot name"
                    )))
                }
            };
            Ok(CosePublicKey::Akp {
                alg: alg.to_string(),
                pub_bytes: bytes_at(-1, "pub")?,
            })
        }
        other => Err(WscdError::Crypto(format!(
            "COSE key states kty {other}, which this crate cannot name"
        ))),
    }
}

/// Validates a Schnorr-over-G1 signature's shape.
///
/// The counterpart of [`der_signature_to_raw`], which must **not** be
/// applied here: this algorithm returns two raw 32-octet scalars, not a DER
/// `SEQUENCE`, so DER parsing would fail on every valid signature.
pub fn validate_bls12381_schnorr_signature(sig: &[u8]) -> Result<Vec<u8>> {
    if sig.len() != BLS12381_SCHNORR_SIGNATURE_LEN {
        return Err(WscdError::Crypto(format!(
            "BLS12-381 Schnorr signature is {} octets, expected {BLS12381_SCHNORR_SIGNATURE_LEN}",
            sig.len()
        )));
    }
    Ok(sig.to_vec())
}

/// The largest `tbs` the prototype firmware accepts.
///
/// A BBS key binding challenge is a 48-octet point plus a 32-octet scalar =
/// 80 octets, which is over this — which is why the caller hands over a
/// SHA-256 digest instead (`zk-cred-bbs`'s `PROFILE.md` DELTA 3).
pub const PREVIEW_SIGN_MAX_TBS_LEN: usize = 64;

/// The exact `tbs` length a BBS key binding signature takes.
///
/// Both of the messages this algorithm ever signs are 32 octets, though for
/// different reasons: the *commitment* challenge is a bare BBS scalar, and
/// the *presentation* challenge is a SHA-256 digest of an 80-octet value
/// that would not otherwise fit under [`PREVIEW_SIGN_MAX_TBS_LEN`].
///
/// Requiring it exactly, rather than merely capping at the firmware ceiling,
/// is what turns "caller passed the wrong thing" into an error here instead
/// of a proof that fails verification much later with nothing to point at —
/// a 48-octet compressed point, say, is under the ceiling but is not a
/// challenge. Note this is a constraint of the BBS key binding *profile*,
/// not of Schnorr-over-G1 itself: relaxing it is a deliberate code change,
/// which is the point.
pub const BLS12381_KEYBIND_TBS_LEN: usize = 32;

/// Standard WebAuthn/CTAP2 algorithms for the OUTER credential's own
/// `pubKeyCredParams` - a DIFFERENT thing from the previewSign extension's
/// own `generateKey.algorithms` (which should be [`ARKG_P256_ESP256`]).
/// Matches the set a real `python-fido2` `Fido2Server` sends by default,
/// confirmed via a captured real request against this same hardware.
const DEFAULT_PUB_KEY_CRED_ALGS: &[i64] = &[-7, -8, -35, -36, -37, -257, -47, -48, -49, -50];

fn int_key(n: i64) -> Value {
    Value::Integer(n.into())
}

fn get_bytes_by_int(map: &[(Value, Value)], key: i64) -> Option<&Vec<u8>> {
    map.iter()
        .find(|(k, _)| k.as_integer().map(i128::from) == Some(key as i128))
        .and_then(|(_, v)| v.as_bytes())
}

fn get_value_by_int(map: &[(Value, Value)], key: i64) -> Option<&Value> {
    map.iter()
        .find(|(k, _)| k.as_integer().map(i128::from) == Some(key as i128))
        .map(|(_, v)| v)
}

fn get_value_by_text<'a>(map: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    map.iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v)
}

/// Whether a generated key's attestation object — the CTAP2
/// `authenticatorMakeCredential`-response-shaped CBOR this module stores
/// verbatim as [`GeneratedKey::attestation_object`] (integer keys: `1` =
/// `fmt`, `2` = `authData`, `3` = `attStmt`) — carries a genuine
/// manufacturer-issued certificate chain, as opposed to a `"none"` format or
/// bare self-attestation statement with nothing independently checkable in
/// it.
///
/// This checks `attStmt`'s own `x5c` member being present and non-empty,
/// NOT the `fmt` string alone: WebAuthn §8.2's "packed" attestation
/// statement format is explicitly allowed to carry EITHER a real `x5c` chain
/// OR bare self-attestation (an `alg` + `sig` pair over the credential's own
/// key, no `x5c` at all) — so the format name by itself cannot distinguish
/// the two, and the member actually present or absent is what does. Any
/// parse failure (truncated/malformed CBOR, unexpected shape, no `attStmt`)
/// is treated the same as "no chain" — fail closed, consistent with this
/// crate's certification-level philosophy (see `CertificationLevel`'s own
/// doc comment, `crate::types`) of crediting hardware evidence only when it
/// is actually, structurally present.
///
/// `"android-key"` needs one additional check: its `x5c` chain alone cannot
/// distinguish StrongBox from a TEE. The leaf certificate's KeyMint
/// KeyDescription extension (OID `1.3.6.1.4.1.11129.2.1.17`) carries the
/// authoritative `attestationSecurityLevel`; malformed certificates,
/// missing/duplicate extensions and unknown levels all fail closed.
pub fn attestation_object_certification_level(
    attestation_object: &[u8],
) -> crate::types::CertificationLevel {
    use crate::types::CertificationLevel;

    let Ok(value) = ciborium::de::from_reader::<Value, _>(attestation_object) else {
        return CertificationLevel::Unattested;
    };
    let Some(map) = value.as_map() else {
        return CertificationLevel::Unattested;
    };
    let Some(att_stmt) = get_value_by_int(map, 3).and_then(|v| v.as_map()) else {
        return CertificationLevel::Unattested;
    };
    let Some(certs) = get_value_by_text(att_stmt, "x5c").and_then(|v| v.as_array()) else {
        return CertificationLevel::Unattested;
    };
    if certs.is_empty()
        || !certs
            .iter()
            .all(|c| c.as_bytes().is_some_and(|b| !b.is_empty()))
    {
        return CertificationLevel::Unattested;
    }

    if get_value_by_int(map, 1).and_then(|v| v.as_text()) == Some("android-key") {
        let Some(leaf) = certs[0].as_bytes() else {
            return CertificationLevel::Unattested;
        };
        return match android_key_attestation_security_level(leaf) {
            Some(2) => CertificationLevel::AttestedDedicatedHardware,
            Some(1) => CertificationLevel::AttestedSharedEnvironment,
            _ => CertificationLevel::Unattested,
        };
    }

    CertificationLevel::AttestedDedicatedHardware
}

/// Extract `KeyDescription.attestationSecurityLevel`, the second field of
/// the Android Key Attestation extension. Parsing the X.509 certificate and
/// every element of KeyDescription (rather than searching for bytes) keeps
/// malformed or lookalike input from producing an assurance claim.
fn android_key_attestation_security_level(certificate_der: &[u8]) -> Option<u8> {
    use x509_cert::der::{asn1::AnyRef, Decode, Reader, Tag, Tagged};
    use x509_cert::Certificate;

    const KEY_DESCRIPTION_OID: x509_cert::der::oid::ObjectIdentifier =
        x509_cert::der::oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11129.2.1.17");

    let certificate = Certificate::from_der(certificate_der).ok()?;
    let tbs_certificate = certificate.tbs_certificate();
    let all_extensions = tbs_certificate.extensions();
    let extensions = all_extensions.as_ref()?;
    let mut matching = extensions
        .iter()
        .filter(|extension| extension.extn_id == KEY_DESCRIPTION_OID);
    let extension = matching.next()?;
    if matching.next().is_some() {
        return None;
    }

    let description = AnyRef::from_der(extension.extn_value.as_bytes()).ok()?;
    description
        .sequence(|reader| {
            let _attestation_version = AnyRef::decode(reader)?;
            let level = AnyRef::decode(reader)?;
            if level.tag() != Tag::Enumerated || level.value().len() != 1 {
                return Err(Tag::Enumerated.unexpected_error(None).to_error());
            }
            // The remaining KeyMint fields are not interpreted here, but
            // decode them all so trailing garbage cannot be accepted.
            while !reader.is_finished() {
                let _ = AnyRef::decode(reader)?;
            }
            Ok(level.value()[0])
        })
        .ok()
}

/// Whether previewSign attestation has been cryptographically verified as
/// dedicated hardware. Always `false`: structural `x5c`/KeyMint presence is
/// evidence for a relying party, not local verification. Local assurance
/// requires signature/challenge/generated-key verification, an X.509 chain
/// to deployment trust roots, and AAGUID/model policy (H1).
pub fn attestation_object_has_dedicated_hardware_chain(_attestation_object: &[u8]) -> bool {
    false
}

/// Build the `previewSign.generateKey` CTAP2 extension input:
/// `{"previewSign": {3: [algorithms...], 4: flags}}`. `flags` is a
/// bitmask (`0b001`=UP, `0b101`=UP+UV) - this field is the ENTIRE UV
/// signaling mechanism for this extension. Do NOT also attach an outer
/// `pinUvAuthParam`/`pinUvAuthProtocol` for it - confirmed via real
/// hardware that doing so produces `CTAP2_ERR_PIN_AUTH_BLOCKED` even with
/// a cryptographically valid PIN/UV token.
fn build_generate_key_extension(algorithms: &[i64], require_uv: bool) -> Value {
    let algs = Value::Array(algorithms.iter().map(|a| int_key(*a)).collect());
    let flags: i64 = if require_uv { 0b101 } else { 0b001 };
    Value::Map(vec![(
        Value::Text("previewSign".into()),
        Value::Map(vec![(int_key(3), algs), (int_key(4), int_key(flags))]),
    )])
}

/// Build the `previewSign.signByCredential` CTAP2 extension input:
/// `{"previewSign": {2: key-handle, 6: tbs, 7?: additional-args}}`.
fn build_sign_by_credential_extension(sign: &SignInput) -> Value {
    let mut inner = vec![
        (int_key(2), Value::Bytes(sign.key_handle.clone())),
        (int_key(6), Value::Bytes(sign.tbs.clone())),
    ];
    if let Some(args) = &sign.additional_args {
        inner.push((int_key(7), Value::Bytes(args.clone())));
    }
    Value::Map(vec![(Value::Text("previewSign".into()), Value::Map(inner))])
}

/// Build a full `authenticatorMakeCredential` (0x01) command: leading
/// command byte + CBOR params map (keys 1-6). `pubKeyCredParams` (key 4)
/// uses the standard algorithm list, NOT `generate_key.algorithms` - see
/// [`DEFAULT_PUB_KEY_CRED_ALGS`]'s doc comment for why conflating the two
/// is wrong.
pub fn build_make_credential_request(
    rp_id: &str,
    user_id: &[u8],
    client_data_hash: &[u8],
    generate_key: &GenerateKeyInput,
    pin_uv_auth: Option<(&[u8], i64)>,
) -> Vec<u8> {
    let rp = Value::Map(vec![
        (Value::Text("id".into()), Value::Text(rp_id.into())),
        (Value::Text("name".into()), Value::Text(rp_id.into())),
    ]);
    let user = Value::Map(vec![
        (Value::Text("id".into()), Value::Bytes(user_id.to_vec())),
        (Value::Text("name".into()), Value::Text("wscd-user".into())),
        (
            Value::Text("displayName".into()),
            Value::Text("WSCD User".into()),
        ),
    ]);
    // CTAP2 Canonical CBOR (RFC 7049 §3.9) orders text-string map keys by
    // byte length first, then lexicographically: "alg" (3 bytes) precedes
    // "type" (4 bytes). Strict CTAP2 decoders such as OpenSK (`sk_cbor`)
    // reject non-canonical map key ordering with CTAP2_ERR_INVALID_CBOR (0x12).
    let pub_key_cred_params = Value::Array(
        DEFAULT_PUB_KEY_CRED_ALGS
            .iter()
            .map(|alg| {
                Value::Map(vec![
                    (Value::Text("alg".into()), int_key(*alg)),
                    (Value::Text("type".into()), Value::Text("public-key".into())),
                ])
            })
            .collect(),
    );
    let mut params = vec![
        (int_key(1), Value::Bytes(client_data_hash.to_vec())),
        (int_key(2), rp),
        (int_key(3), user),
        (int_key(4), pub_key_cred_params),
        (
            int_key(6),
            build_generate_key_extension(&generate_key.algorithms, true),
        ),
    ];
    if let Some((param, protocol)) = pin_uv_auth {
        params.push((int_key(8), Value::Bytes(param.to_vec())));
        params.push((int_key(9), int_key(protocol)));
    }
    encode_command(CTAP2_MAKE_CREDENTIAL, &Value::Map(params))
}

/// Build a full `authenticatorGetAssertion` (0x02) command.
pub fn build_get_assertion_request(
    rp_id: &str,
    challenge: &[u8],
    credential_id: &[u8],
    sign: &SignInput,
    pin_uv_auth: Option<(&[u8], i64)>,
) -> Vec<u8> {
    // CTAP2 Canonical CBOR (RFC 7049 §3.9): "id" (2 bytes) precedes
    // "type" (4 bytes).
    let allow_list = Value::Array(vec![Value::Map(vec![
        (
            Value::Text("id".into()),
            Value::Bytes(credential_id.to_vec()),
        ),
        (Value::Text("type".into()), Value::Text("public-key".into())),
    ])]);
    // authenticatorGetAssertion params (CTAP2.1 §6.2): 1=rpId,
    // 2=clientDataHash, 3=allowList, 4=extensions, 5=options,
    // 6=pinUvAuthParam, 7=pinUvAuthProtocol - a DIFFERENT layout from
    // authenticatorMakeCredential's (where extensions=6, pinUvAuthParam=8,
    // pinUvAuthProtocol=9), confirmed via live hardware testing: this
    // function previously reused MakeCredential's key numbers here,
    // which a real YubiKey correctly rejected as CTAP2 error 0x02
    // (invalid parameter) - the sign step failed every time, even
    // though key generation (MakeCredential) itself worked fine.
    let mut params = vec![
        (int_key(1), Value::Text(rp_id.into())),
        (int_key(2), Value::Bytes(challenge.to_vec())),
        (int_key(3), allow_list),
        (int_key(4), build_sign_by_credential_extension(sign)),
    ];
    if let Some((param, protocol)) = pin_uv_auth {
        params.push((int_key(6), Value::Bytes(param.to_vec())));
        params.push((int_key(7), int_key(protocol)));
    }
    encode_command(CTAP2_GET_ASSERTION, &Value::Map(params))
}

pub(crate) fn encode_command(command: u8, params: &Value) -> Vec<u8> {
    let mut buf = vec![command];
    ciborium::ser::into_writer(params, &mut buf).expect("CBOR encoding is infallible for Value");
    buf
}

fn encode_value(value: &Value) -> Vec<u8> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(value, &mut buf).expect("CBOR encoding is infallible for Value");
    buf
}

/// Parsed `authenticatorMakeCredential` request fields - the inverse of
/// [`build_make_credential_request`]. Useful for a transport that
/// RECEIVES a raw command rather than sends one to real hardware (the
/// WASM browser transport, which decodes this to make the equivalent
/// `navigator.credentials.create()` call).
pub struct MakeCredentialRequest {
    pub rp_id: String,
    pub user_id: Vec<u8>,
    pub client_data_hash: Vec<u8>,
    pub generate_key: GenerateKeyInput,
}

pub fn parse_make_credential_request(command: &[u8]) -> Result<MakeCredentialRequest> {
    if command.first() != Some(&CTAP2_MAKE_CREDENTIAL) {
        return Err(WscdError::Crypto(
            "not an authenticatorMakeCredential command".into(),
        ));
    }
    let params: Value = ciborium::de::from_reader(&command[1..])
        .map_err(|e| WscdError::Crypto(format!("invalid MakeCredential params CBOR: {e}")))?;
    let map = params
        .as_map()
        .ok_or_else(|| WscdError::Crypto("MakeCredential params is not a map".into()))?;

    let client_data_hash = get_bytes_by_int(map, 1)
        .ok_or_else(|| WscdError::Crypto("missing clientDataHash".into()))?
        .clone();
    let rp = get_value_by_int(map, 2)
        .and_then(|v| v.as_map())
        .ok_or_else(|| WscdError::Crypto("missing rp".into()))?;
    let rp_id = get_value_by_text(rp, "id")
        .and_then(|v| v.as_text())
        .ok_or_else(|| WscdError::Crypto("missing rp.id".into()))?
        .to_string();
    let user = get_value_by_int(map, 3)
        .and_then(|v| v.as_map())
        .ok_or_else(|| WscdError::Crypto("missing user".into()))?;
    let user_id = get_value_by_text(user, "id")
        .and_then(|v| v.as_bytes())
        .ok_or_else(|| WscdError::Crypto("missing user.id".into()))?
        .clone();
    let extensions = get_value_by_int(map, 6)
        .and_then(|v| v.as_map())
        .ok_or_else(|| WscdError::Crypto("missing extensions".into()))?;
    let preview_sign = get_value_by_text(extensions, "previewSign")
        .and_then(|v| v.as_map())
        .ok_or_else(|| WscdError::Crypto("missing previewSign extension".into()))?;
    let algorithms = get_value_by_int(preview_sign, 3)
        .and_then(|v| v.as_array())
        .ok_or_else(|| WscdError::Crypto("missing generateKey algorithms".into()))?
        .iter()
        .filter_map(|v| v.as_integer().and_then(|i| i64::try_from(i).ok()))
        .collect();

    Ok(MakeCredentialRequest {
        rp_id,
        user_id,
        client_data_hash,
        generate_key: GenerateKeyInput { algorithms },
    })
}

/// Parsed `authenticatorGetAssertion` request fields - the inverse of
/// [`build_get_assertion_request`].
pub struct GetAssertionRequest {
    pub rp_id: String,
    pub challenge: Vec<u8>,
    pub credential_id: Vec<u8>,
    pub sign: SignInput,
}

pub fn parse_get_assertion_request(command: &[u8]) -> Result<GetAssertionRequest> {
    if command.first() != Some(&CTAP2_GET_ASSERTION) {
        return Err(WscdError::Crypto(
            "not an authenticatorGetAssertion command".into(),
        ));
    }
    let params: Value = ciborium::de::from_reader(&command[1..])
        .map_err(|e| WscdError::Crypto(format!("invalid GetAssertion params CBOR: {e}")))?;
    let map = params
        .as_map()
        .ok_or_else(|| WscdError::Crypto("GetAssertion params is not a map".into()))?;

    let rp_id = get_value_by_int(map, 1)
        .and_then(|v| v.as_text())
        .ok_or_else(|| WscdError::Crypto("missing rpId".into()))?
        .to_string();
    let challenge = get_bytes_by_int(map, 2)
        .ok_or_else(|| WscdError::Crypto("missing challenge".into()))?
        .clone();
    let allow_list = get_value_by_int(map, 3)
        .and_then(|v| v.as_array())
        .ok_or_else(|| WscdError::Crypto("missing allowList".into()))?;
    let first = allow_list
        .first()
        .and_then(|v| v.as_map())
        .ok_or_else(|| WscdError::Crypto("empty allowList".into()))?;
    let credential_id = get_value_by_text(first, "id")
        .and_then(|v| v.as_bytes())
        .ok_or_else(|| WscdError::Crypto("missing allowList[0].id".into()))?
        .clone();

    // GetAssertion's extensions live at key 4, NOT 6 (that's MakeCredential's
    // layout) - see build_get_assertion_request's doc comment.
    let extensions = get_value_by_int(map, 4)
        .and_then(|v| v.as_map())
        .ok_or_else(|| WscdError::Crypto("missing extensions".into()))?;
    let preview_sign = get_value_by_text(extensions, "previewSign")
        .and_then(|v| v.as_map())
        .ok_or_else(|| WscdError::Crypto("missing previewSign extension".into()))?;
    let key_handle = get_value_by_int(preview_sign, 2)
        .and_then(|v| v.as_bytes())
        .ok_or_else(|| WscdError::Crypto("missing signByCredential keyHandle".into()))?
        .clone();
    let tbs = get_value_by_int(preview_sign, 6)
        .and_then(|v| v.as_bytes())
        .ok_or_else(|| WscdError::Crypto("missing signByCredential tbs".into()))?
        .clone();
    let additional_args = get_value_by_int(preview_sign, 7)
        .and_then(|v| v.as_bytes())
        .cloned();

    Ok(GetAssertionRequest {
        rp_id,
        challenge,
        credential_id,
        sign: SignInput {
            key_handle,
            tbs,
            additional_args,
        },
    })
}

fn build_attested_auth_data(
    aaguid: &[u8; 16],
    cred_id: &[u8],
    cose_key_bytes: &[u8],
    signed_extensions: Option<Value>,
) -> Vec<u8> {
    let mut buf = vec![0u8; 32]; // rpIdHash - not validated by parsers on this side
    let mut flags = 0x40u8; // AT
    if signed_extensions.is_some() {
        flags |= 0x80; // ED
    }
    buf.push(flags);
    buf.extend_from_slice(&[0, 0, 0, 1]); // signCount
    buf.extend_from_slice(aaguid);
    let len = cred_id.len() as u16;
    buf.push((len >> 8) as u8);
    buf.push((len & 0xFF) as u8);
    buf.extend_from_slice(cred_id);
    buf.extend_from_slice(cose_key_bytes);
    if let Some(ext) = signed_extensions {
        ciborium::ser::into_writer(&ext, &mut buf).expect("CBOR encoding is infallible for Value");
    }
    buf
}

fn build_unattested_auth_data(signed_extensions: Option<Value>) -> Vec<u8> {
    let mut buf = vec![0u8; 32];
    let flags: u8 = if signed_extensions.is_some() {
        0x80
    } else {
        0x00
    };
    buf.push(flags);
    buf.extend_from_slice(&[0, 0, 0, 1]);
    if let Some(ext) = signed_extensions {
        ciborium::ser::into_writer(&ext, &mut buf).expect("CBOR encoding is infallible for Value");
    }
    buf
}

#[cfg(test)]
fn placeholder_cose_key() -> Vec<u8> {
    encode_value(&Value::Map(vec![
        (int_key(1), int_key(2)),
        (int_key(3), int_key(-7)),
        (int_key(-1), int_key(1)),
        (int_key(-2), Value::Bytes(vec![1u8; 32])),
        (int_key(-3), Value::Bytes(vec![2u8; 32])),
    ]))
}

/// Encode a full `authenticatorMakeCredential` response - the inverse of
/// [`parse_make_credential_response`]. Used by transports that don't talk
/// to real CTAP2 hardware but still need to hand back a CTAP2-shaped
/// response (the WASM browser transport, after calling
/// `navigator.credentials.create()`).
pub fn encode_make_credential_response(result: &MakeCredentialResult) -> Vec<u8> {
    // Prefer the REAL attestation object the browser actually reported
    // (`wasm_fido2.rs`'s `read_generated_key` already captures it verbatim
    // into `result.generated_key.attestation_object`, exactly as the native
    // transport does) over fabricating a synthetic `"none"`-format one here.
    // Discarding the real bytes and always re-synthesizing `"none"` used to
    // be harmless (every certification value was a hardcoded constant
    // regardless of input) but is a real regression now that
    // `attestation_object_has_dedicated_hardware_chain` depends on the
    // actual content: it would silently report EVERY browser-generated key
    // as `Unattested`, even one a real hardware authenticator genuinely
    // attested with a real `x5c` chain.
    let inner_bytes = if result.generated_key.attestation_object.is_empty() {
        // No real attestation object to preserve (e.g. a test fixture, or an
        // authenticator that genuinely returned none) - fall back to the
        // same synthetic `"none"`-shaped object this function always built.
        let inner_auth_data = build_attested_auth_data(
            &[0u8; 16],
            &result.generated_key.key_handle,
            &result.generated_key.public_key_cose,
            None,
        );
        encode_value(&Value::Map(vec![
            (int_key(1), Value::Text("none".into())),
            (int_key(2), Value::Bytes(inner_auth_data)),
            (int_key(3), Value::Map(vec![])),
        ]))
    } else {
        result.generated_key.attestation_object.clone()
    };

    let signed_extensions = Value::Map(vec![(
        Value::Text("previewSign".into()),
        Value::Map(vec![(int_key(3), int_key(result.generated_key.algorithm))]),
    )]);
    let outer_auth_data = build_attested_auth_data(
        &[0u8; 16],
        &result.credential_id,
        &result.credential_public_key_cose,
        Some(signed_extensions),
    );
    let outer_att_obj = Value::Map(vec![
        (int_key(1), Value::Text("none".into())),
        (int_key(2), Value::Bytes(outer_auth_data)),
        (int_key(3), Value::Map(vec![])),
        (int_key(7), Value::Bytes(inner_bytes)),
        (int_key(8), Value::Text(result.credential_rp_id.clone())),
    ]);

    let mut response = vec![0x00u8];
    response.extend(encode_value(&outer_att_obj));
    response
}

/// Encode a full `authenticatorGetAssertion` response - the inverse of
/// [`parse_get_assertion_response`].
pub fn encode_get_assertion_response(result: &SignResult) -> Vec<u8> {
    let mut extensions = vec![(
        Value::Text("previewSign".into()),
        Value::Map(vec![(int_key(6), Value::Bytes(result.signature.clone()))]),
    )];
    if let Some(factor) = &result.verified_factor {
        extensions.push((
            Value::Text(VERIFIED_FACTOR_EXTENSION_KEY.into()),
            Value::Map(vec![
                (
                    Value::Text("category".into()),
                    Value::Text(factor.category().as_str().into()),
                ),
                (
                    Value::Text("method".into()),
                    Value::Text(factor.method().into()),
                ),
            ]),
        ));
    }
    let signed_extensions = Value::Map(extensions);
    let auth_data = if result.authenticator_data.is_empty() {
        let mut synthetic = build_unattested_auth_data(Some(signed_extensions));
        synthetic[32] |= 0x01; // UP
        if result.user_verified {
            synthetic[32] |= AUTH_DATA_FLAG_UV;
        }
        synthetic
    } else {
        result.authenticator_data.clone()
    };
    let mut assert_obj = vec![
        (int_key(2), Value::Bytes(auth_data.clone())),
        (int_key(3), Value::Bytes(result.assertion_signature.clone())),
    ];
    if let Some(client_data_json) = &result.client_data_json {
        assert_obj.push((int_key(4), Value::Bytes(client_data_json.clone())));
    }
    if let Some(rp_id) = &result.rp_id {
        assert_obj.push((int_key(5), Value::Text(rp_id.clone())));
    }
    let assert_obj = Value::Map(assert_obj);

    let mut response = vec![0x00u8];
    response.extend(encode_value(&assert_obj));
    response
}

/// Authenticator-data flag: user verified (bit 2).
pub const AUTH_DATA_FLAG_UV: u8 = 0x04;

pub(crate) fn ctap2_status_name(status: u8) -> &'static str {
    match status {
        0x11 => "CTAP2_ERR_CBOR_UNEXPECTED_TYPE",
        0x12 => "CTAP2_ERR_INVALID_CBOR",
        0x14 => "CTAP2_ERR_MISSING_PARAMETER",
        0x19 => "CTAP2_ERR_UNSUPPORTED_EXTENSION",
        0x26 => "CTAP2_ERR_UNSUPPORTED_ALGORITHM",
        0x27 => "CTAP2_ERR_OPERATION_DENIED",
        0x30 => "CTAP2_ERR_NOT_ALLOWED",
        0x31 => "CTAP2_ERR_PIN_INVALID",
        0x33 => "CTAP2_ERR_PIN_AUTH_INVALID",
        0x34 => "CTAP2_ERR_PIN_AUTH_BLOCKED",
        0x35 => "CTAP2_ERR_PIN_NOT_SET",
        0x36 => "CTAP2_ERR_PUAT_REQUIRED",
        0x37 => "CTAP2_ERR_PIN_POLICY_VIOLATION",
        _ => "unknown",
    }
}

pub(crate) fn split_status(response: &[u8]) -> Result<&[u8]> {
    let status = *response
        .first()
        .ok_or_else(|| WscdError::Crypto("empty CTAP2 response".into()))?;
    if status != 0x00 {
        return Err(WscdError::Crypto(format!(
            "CTAP2 error 0x{status:02x} ({})",
            ctap2_status_name(status)
        )));
    }
    Ok(&response[1..])
}

/// Parse `authData`'s `attestedCredentialData`
/// (`aaguid(16) || credIdLen(2) || credId(N) || credPubKey(COSE)`) into
/// the credential ID and the raw COSE_Key bytes (re-encoded rather than
/// hand-sliced, so this is exact regardless of what follows - a trailing
/// extensions map, if the ED flag is also set).
fn parse_attested_credential_data(auth_data: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Option<i64>)> {
    if auth_data.len() < 37 {
        return Err(WscdError::Crypto(format!(
            "authData too short: {}",
            auth_data.len()
        )));
    }
    let flags = auth_data[32];
    if flags & 0x40 == 0 {
        return Err(WscdError::Crypto(
            "authData does not contain attested credential data".into(),
        ));
    }

    let mut offset = 37 + 16; // header + aaguid
    if auth_data.len() < offset + 2 {
        return Err(WscdError::Crypto(
            "authData truncated before credIdLen".into(),
        ));
    }
    let cred_id_len = ((auth_data[offset] as usize) << 8) | (auth_data[offset + 1] as usize);
    offset += 2;
    if auth_data.len() < offset + cred_id_len {
        return Err(WscdError::Crypto("authData truncated before credId".into()));
    }
    let cred_id = auth_data[offset..offset + cred_id_len].to_vec();
    offset += cred_id_len;

    // The COSE key may be followed by an extensions map (ED flag also
    // set) - decode via a cursor so we consume exactly one CBOR item.
    let mut cursor = &auth_data[offset..];
    let cose_key: Value = ciborium::de::from_reader(&mut cursor)
        .map_err(|e| WscdError::Crypto(format!("invalid COSE key CBOR: {e}")))?;
    let mut cose_bytes = Vec::new();
    ciborium::ser::into_writer(&cose_key, &mut cose_bytes)
        .expect("CBOR encoding is infallible for Value");

    let algorithm = cose_key
        .as_map()
        .and_then(|m| get_value_by_int(m, 3))
        .and_then(|v| v.as_integer())
        .map(i64::try_from)
        .and_then(std::result::Result::ok);

    Ok((cred_id, cose_bytes, algorithm))
}

/// Read the previewSign extension's signed output (`{3: algorithm}`) from
/// `authData`'s own extensions map, present when the ED flag (`0x80`) is
/// set. Returns `None` if absent - callers fall back to the COSE key's
/// own `alg` label, and refuse the credential if that is absent too (the
/// algorithm is data, never a default; see
/// [`parse_make_credential_response`]).
fn extract_signed_previewsign_algorithm(auth_data: &[u8]) -> Option<i64> {
    if auth_data.len() <= 37 {
        return None;
    }
    let flags = auth_data[32];
    if flags & 0x80 == 0 {
        return None; // ED flag not set - no extensions
    }

    let mut offset = 37;
    if flags & 0x40 != 0 {
        offset += 16; // aaguid
        if auth_data.len() < offset + 2 {
            return None;
        }
        let cred_id_len = ((auth_data[offset] as usize) << 8) | (auth_data[offset + 1] as usize);
        offset += 2 + cred_id_len;
        if auth_data.len() <= offset {
            return None;
        }
        let mut cursor = &auth_data[offset..];
        let before = cursor.len();
        let _: Value = ciborium::de::from_reader(&mut cursor).ok()?;
        offset += before - cursor.len();
    }

    let extensions: Value = ciborium::de::from_reader(&auth_data[offset..]).ok()?;
    let map = extensions.as_map()?;
    let preview_sign_map = get_value_by_text(map, "previewSign")?.as_map()?;
    get_value_by_int(preview_sign_map, 3)
        .and_then(|v| v.as_integer())
        .and_then(|i| i64::try_from(i).ok())
}

/// Extract the outer credential key from a browser WebAuthn attestation
/// object (string-keyed `authData`) or its native integer-keyed equivalent.
pub fn parse_outer_credential(attestation_object: &[u8]) -> Result<(Vec<u8>, Vec<u8>, i64)> {
    let value: Value = ciborium::de::from_reader(attestation_object)
        .map_err(|e| WscdError::Crypto(format!("invalid attestation object CBOR: {e}")))?;
    let map = value
        .as_map()
        .ok_or_else(|| WscdError::Crypto("attestation object is not a map".into()))?;
    let auth_data = get_value_by_text(map, "authData")
        .and_then(|v| v.as_bytes())
        .or_else(|| get_bytes_by_int(map, 2))
        .ok_or_else(|| WscdError::Crypto("missing authData in attestation object".into()))?;
    let (credential_id, cose, algorithm) = parse_attested_credential_data(auth_data)?;
    let algorithm = algorithm
        .ok_or_else(|| WscdError::Crypto("outer WebAuthn credential states no algorithm".into()))?;
    Ok((credential_id, cose, algorithm))
}

/// Parse an `authenticatorMakeCredential` response into the real WebAuthn
/// credential ID plus the previewSign-generated signing key.
///
/// The generated key's own attestation is CTAP2.1's
/// `unsignedExtensionOutputs` mechanism (response key `6`, a map keyed by
/// extension name) - `{6: {"previewSign": {7: <attestation object
/// bytes>}}}` - NOT a flat integer key `7` on the outer response map, per
/// `python-fido2`'s real-hardware hardware test
/// (`tests/device/test_sign_extension_v4.py`,
/// `AttestationResponse.unsigned_extension_outputs`). Falls back to the
/// flat key 7 shape for compatibility with the original (pre-UV,
/// pre-ClientPin) 2026-08-04 hardware capture, in case some
/// configuration still returns it that way.
pub fn parse_make_credential_response(response: &[u8]) -> Result<MakeCredentialResult> {
    let body = split_status(response)?;
    let att_obj: Value = ciborium::de::from_reader(body)
        .map_err(|e| WscdError::Crypto(format!("invalid attestation object CBOR: {e}")))?;
    let att_obj_map = att_obj
        .as_map()
        .ok_or_else(|| WscdError::Crypto("attestation object is not a CBOR map".into()))?;

    let auth_data = get_bytes_by_int(att_obj_map, 2)
        .ok_or_else(|| WscdError::Crypto("missing authData in attestation object".into()))?;
    let (credential_id, credential_public_key_cose, credential_algorithm) =
        parse_attested_credential_data(auth_data)?;
    let credential_algorithm = credential_algorithm
        .ok_or_else(|| WscdError::Crypto("outer WebAuthn credential states no algorithm".into()))?;
    let credential_rp_id = get_value_by_int(att_obj_map, 8)
        .and_then(|v| v.as_text())
        .unwrap_or_default()
        .to_string();

    let unsigned_extension_output_att_obj = get_value_by_int(att_obj_map, 6)
        .and_then(|v| v.as_map())
        .and_then(|m| get_value_by_text(m, "previewSign"))
        .and_then(|v| v.as_map())
        .and_then(|m| get_bytes_by_int(m, 7));

    let generated_key_att_obj_bytes = unsigned_extension_output_att_obj
        .or_else(|| get_bytes_by_int(att_obj_map, 7))
        .ok_or_else(|| {
            WscdError::Crypto(
                "no previewSign generateKey result (checked unsignedExtensionOutputs' key 6 \
                 and the legacy flat key 7) - authenticator may not support the previewSign \
                 extension"
                    .into(),
            )
        })?;
    let generated_key_att_obj: Value =
        ciborium::de::from_reader(generated_key_att_obj_bytes.as_slice()).map_err(|e| {
            WscdError::Crypto(format!(
                "invalid generated-key attestation object CBOR: {e}"
            ))
        })?;
    let generated_key_auth_data = get_bytes_by_int(
        generated_key_att_obj.as_map().ok_or_else(|| {
            WscdError::Crypto("generated-key attestation object is not a map".into())
        })?,
        2,
    )
    .ok_or_else(|| {
        WscdError::Crypto("missing authData in generated-key attestation object".into())
    })?;
    let (key_handle, public_key_cose, algorithm_from_cose) =
        parse_attested_credential_data(generated_key_auth_data)?;

    // The generated key's COSE bytes may be either a plain EC2 key or a
    // composite ARKG-pub seed (kty=-65537) - only the caller
    // (plugins/fido2_sign.rs's generate_key) knows how to tell those
    // apart and decode each correctly, so no shape validation happens here.

    // The algorithm is data, never a default. Draft v4 §10.2.1's
    // "Authenticator extension processing (registration)" MUST state it
    // in the signed `authData.extensions["previewSign"]` output (CBOR
    // key `alg`, alias 3), and the generated key's inner COSE_Key MAY
    // repeat it (RFC 9052 §7.1's alg is optional there). When neither
    // states it, refuse rather than assume ES256: this value is recorded
    // verbatim into the stored key record
    // (plugins/fido2_sign.rs's `store_generated_key`), so a default
    // would silently misrecord every other algorithm's key as ES256 -
    // the exact silent-failure mode siros-wallet-core #270 rules out.
    let algorithm = extract_signed_previewsign_algorithm(auth_data)
        .or(algorithm_from_cose)
        .ok_or_else(|| {
            WscdError::Crypto(
                "previewSign generated key states no COSE algorithm - neither the \
                 signed previewSign extension output (authData key 3) nor the \
                 generated key's COSE_Key alg label (3) carries one; refusing to \
                 assume a default"
                    .into(),
            )
        })?;

    Ok(MakeCredentialResult {
        credential_id,
        credential_public_key_cose,
        credential_algorithm,
        credential_rp_id,
        generated_key: GeneratedKey {
            key_handle,
            public_key_cose,
            algorithm,
            attestation_object: generated_key_att_obj_bytes.clone(),
        },
    })
}

/// Parse an `authenticatorGetAssertion` response's signature out of the
/// previewSign extension output, via [`extract_previewsign_signature`].
pub fn parse_get_assertion_response(response: &[u8]) -> Result<SignResult> {
    let body = split_status(response)?;
    let assert_obj: Value = ciborium::de::from_reader(body)
        .map_err(|e| WscdError::Crypto(format!("invalid assertion response CBOR: {e}")))?;
    let map = assert_obj
        .as_map()
        .ok_or_else(|| WscdError::Crypto("assertion response is not a map".into()))?;
    let auth_data = get_bytes_by_int(map, 2)
        .ok_or_else(|| WscdError::Crypto("missing authData in assertion response".into()))?;
    let assertion_signature = get_bytes_by_int(map, 3)
        .ok_or_else(|| WscdError::Crypto("missing outer assertion signature".into()))?;
    Ok(SignResult {
        signature: extract_previewsign_signature(auth_data)?,
        user_verified: auth_data
            .get(32)
            .is_some_and(|flags| flags & AUTH_DATA_FLAG_UV != 0),
        verified_factor: extract_verified_factor_extension(auth_data).or_else(|| {
            crate::webauthn_uvm::parse_uvm_extension(auth_data)
                .and_then(|entries| crate::webauthn_uvm::classify_uvm_for_ts12(&entries))
        }),
        authenticator_data: auth_data.clone(),
        assertion_signature: assertion_signature.clone(),
        client_data_json: get_bytes_by_int(map, 4).cloned(),
        rp_id: get_value_by_int(map, 5)
            .and_then(|v| v.as_text())
            .map(str::to_string),
    })
}

/// Authenticate the outer WebAuthn assertion before any signature, UV flag,
/// or UVM-derived factor is trusted. The expected challenge is the fresh
/// native clientDataHash, or the raw browser challenge carried by the
/// validated clientDataJSON.
pub fn verify_assertion(
    result: &SignResult,
    credential_public_key_cose: &[u8],
    credential_algorithm: i64,
    credential_rp_id: &str,
    expected_challenge: &[u8],
) -> Result<()> {
    use base64ct::Encoding as _;
    use sha2::Digest as _;

    if result.authenticator_data.len() < 37 {
        return Err(WscdError::Crypto(
            "assertion authenticatorData too short".into(),
        ));
    }
    if let Some(rp_id) = &result.rp_id {
        if rp_id != credential_rp_id {
            return Err(WscdError::Crypto(
                "assertion relying-party ID differs from registration".into(),
            ));
        }
    }
    let expected_rp_hash = sha2::Sha256::digest(credential_rp_id.as_bytes());
    if result.authenticator_data[..32] != expected_rp_hash[..] {
        return Err(WscdError::Crypto("assertion RP ID hash mismatch".into()));
    }
    let flags = result.authenticator_data[32];
    if flags & 0x01 == 0 {
        return Err(WscdError::Crypto("assertion lacks user presence".into()));
    }
    if flags & AUTH_DATA_FLAG_UV == 0 || !result.user_verified {
        return Err(WscdError::AuthRequired);
    }

    let client_data_hash = if let Some(json) = &result.client_data_json {
        let client_data: serde_json::Value = serde_json::from_slice(json)
            .map_err(|e| WscdError::Crypto(format!("invalid clientDataJSON: {e}")))?;
        if client_data.get("type").and_then(|v| v.as_str()) != Some("webauthn.get") {
            return Err(WscdError::Crypto(
                "clientDataJSON type is not webauthn.get".into(),
            ));
        }
        let encoded_challenge = client_data
            .get("challenge")
            .and_then(|v| v.as_str())
            .ok_or_else(|| WscdError::Crypto("clientDataJSON has no challenge".into()))?;
        let actual_challenge = base64ct::Base64UrlUnpadded::decode_vec(encoded_challenge)
            .map_err(|e| WscdError::Crypto(format!("invalid clientData challenge: {e}")))?;
        if actual_challenge != expected_challenge {
            return Err(WscdError::Crypto(
                "assertion client challenge mismatch".into(),
            ));
        }
        sha2::Sha256::digest(json).to_vec()
    } else {
        expected_challenge.to_vec()
    };

    let mut signed = Vec::with_capacity(result.authenticator_data.len() + client_data_hash.len());
    signed.extend_from_slice(&result.authenticator_data);
    signed.extend_from_slice(&client_data_hash);
    let key = decode_cose_public_key(credential_public_key_cose)?;
    match (credential_algorithm, key) {
        (-7, CosePublicKey::Ec2 { crv, x, y }) if crv == "P-256" => {
            use p256::ecdsa::signature::Verifier as _;
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(4);
            sec1.extend_from_slice(&x);
            sec1.extend_from_slice(&y);
            let verifying_key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                .map_err(|e| WscdError::Crypto(format!("invalid outer P-256 key: {e}")))?;
            let signature =
                p256::ecdsa::Signature::from_der(&result.assertion_signature).map_err(|e| {
                    WscdError::Crypto(format!("invalid outer assertion signature: {e}"))
                })?;
            verifying_key.verify(&signed, &signature).map_err(|_| {
                WscdError::Crypto("outer assertion signature verification failed".into())
            })?;
        }
        (-35, CosePublicKey::Ec2 { crv, x, y }) if crv == "P-384" => {
            use p384::ecdsa::signature::Verifier as _;
            let mut sec1 = Vec::with_capacity(97);
            sec1.push(4);
            sec1.extend_from_slice(&x);
            sec1.extend_from_slice(&y);
            let verifying_key = p384::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                .map_err(|e| WscdError::Crypto(format!("invalid outer P-384 key: {e}")))?;
            let signature =
                p384::ecdsa::Signature::from_der(&result.assertion_signature).map_err(|e| {
                    WscdError::Crypto(format!("invalid outer assertion signature: {e}"))
                })?;
            verifying_key.verify(&signed, &signature).map_err(|_| {
                WscdError::Crypto("outer assertion signature verification failed".into())
            })?;
        }
        (-8, CosePublicKey::Okp { crv, x }) if crv == "Ed25519" => {
            use ed25519_dalek::Verifier as _;
            let bytes: [u8; 32] = x
                .as_slice()
                .try_into()
                .map_err(|_| WscdError::Crypto("outer Ed25519 key must be 32 octets".into()))?;
            let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
                .map_err(|e| WscdError::Crypto(format!("invalid outer Ed25519 key: {e}")))?;
            let signature = ed25519_dalek::Signature::from_slice(&result.assertion_signature)
                .map_err(|e| {
                    WscdError::Crypto(format!("invalid outer assertion signature: {e}"))
                })?;
            verifying_key.verify(&signed, &signature).map_err(|_| {
                WscdError::Crypto("outer assertion signature verification failed".into())
            })?;
        }
        (algorithm, _) => {
            return Err(WscdError::Unsupported {
                plugin: "fido2".into(),
                op: format!("verify outer assertion algorithm {algorithm}"),
            })
        }
    }
    Ok(())
}

/// Read back [`SignResult::verified_factor`] from the synthetic extension
/// [`encode_get_assertion_response`] stashes it under - the inverse of that
/// function's `VERIFIED_FACTOR_EXTENSION_KEY` branch. `None` on anything
/// unexpected (absent, malformed, an off-vocabulary category/method): a
/// factor this manager cannot fully justify must never be reported.
fn extract_verified_factor_extension(auth_data: &[u8]) -> Option<AuthFactor> {
    if auth_data.len() <= 37 {
        return None;
    }
    let flags = auth_data[32];
    if flags & 0x80 == 0 || flags & 0x40 != 0 {
        return None;
    }
    let extensions: Value = ciborium::de::from_reader(&auth_data[37..]).ok()?;
    let map = extensions.as_map()?;
    let entry = get_value_by_text(map, VERIFIED_FACTOR_EXTENSION_KEY)?.as_map()?;
    let category = get_value_by_text(entry, "category")?.as_text()?;
    let method = get_value_by_text(entry, "method")?.as_text()?;
    let category = match category {
        "knowledge" => FactorCategory::Knowledge,
        "inherence" => FactorCategory::Inherence,
        _ => return None,
    };
    AuthFactor::new(category, method).ok()
}

/// Perform a full `generateKey` ceremony over the given transport: obtain
/// a `pinUvAuthToken` from the user's PIN (via `auth.request_pin_for()`;
/// a fresh authenticator with no PIN gets one SET first),
/// build the request, send it, and parse the result. This is the ONLY
/// place that needs to know both the wire shapes AND how to invoke a
/// transport - individual transports (USB/NFC/BLE) only ever see the raw
/// bytes of [`crate::callbacks::Ctap2Transport::ctap2_send_command`].
///
/// A real `pinUvAuthParam` (not just the `previewSign` extension's own
/// UV-request flag) is required - confirmed against real YubiKey 5.8
/// hardware: without it, a UV-enforcing authenticator creates the base
/// credential but silently omits the extension's generateKey result.
pub async fn make_credential(
    transport: &dyn crate::callbacks::Ctap2Transport,
    auth: &dyn crate::callbacks::AuthCallback,
    rp_id: &str,
    user_id: &[u8],
    client_data_hash: &[u8],
    generate_key: &GenerateKeyInput,
) -> Result<MakeCredentialResult> {
    // A transport that performs UV itself (a browser's WebAuthn API) gets
    // no ClientPin exchange and no pinUvAuthParam - see
    // `Ctap2Transport::performs_user_verification`.
    let pin_uv_auth = if transport.performs_user_verification() {
        None
    } else {
        Some(
            crate::ctap2_client_pin::acquire_pin_uv_auth_token(
                transport,
                auth,
                "fido2",
                crate::ctap2_client_pin::PERMISSION_MAKE_CREDENTIAL,
                Some(rp_id),
            )
            .await?,
        )
    };
    let pin_uv_auth_param = pin_uv_auth
        .as_ref()
        .map(|t| (t.authenticate(client_data_hash), t.protocol_int()));
    let command = build_make_credential_request(
        rp_id,
        user_id,
        client_data_hash,
        generate_key,
        pin_uv_auth_param
            .as_ref()
            .map(|(p, proto)| (p.as_slice(), *proto)),
    );
    let response = transport.ctap2_send_command(&command).await?;
    let mut result = parse_make_credential_response(&response)?;
    if result.credential_rp_id.is_empty() {
        result.credential_rp_id = rp_id.to_string();
    }
    if result.credential_rp_id != rp_id && !transport.performs_user_verification() {
        return Err(WscdError::Crypto(
            "makeCredential response changed the relying-party ID".into(),
        ));
    }
    Ok(result)
}

/// Perform a full `signByCredential` ceremony over the given transport.
/// Like [`make_credential`], obtains a real `pinUvAuthToken` scoped to
/// `getAssertion` rather than relying on the extension's own UV flag.
pub async fn get_assertion(
    transport: &dyn crate::callbacks::Ctap2Transport,
    auth: &dyn crate::callbacks::AuthCallback,
    rp_id: &str,
    challenge: &[u8],
    credential_id: &[u8],
    sign: &SignInput,
) -> Result<SignResult> {
    let pin_uv_auth = if transport.performs_user_verification() {
        None
    } else {
        Some(
            crate::ctap2_client_pin::acquire_pin_uv_auth_token(
                transport,
                auth,
                "fido2",
                crate::ctap2_client_pin::PERMISSION_GET_ASSERTION,
                Some(rp_id),
            )
            .await?,
        )
    };
    let pin_uv_auth_param = pin_uv_auth
        .as_ref()
        .map(|t| (t.authenticate(challenge), t.protocol_int()));
    let command = build_get_assertion_request(
        rp_id,
        challenge,
        credential_id,
        sign,
        pin_uv_auth_param
            .as_ref()
            .map(|(p, proto)| (p.as_slice(), *proto)),
    );
    let response = transport.ctap2_send_command(&command).await?;
    parse_get_assertion_response(&response)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A transport that performs UV itself (the browser) must see exactly
    /// one command - the makeCredential itself, with no pinUvAuthParam -
    /// and the auth callback must never be asked for a PIN.
    #[tokio::test]
    async fn uv_performing_transport_skips_client_pin_and_pin_uv_auth_param() {
        use std::sync::Mutex;

        struct Recorder(Mutex<Vec<Vec<u8>>>);
        #[async_trait::async_trait]
        impl crate::callbacks::Ctap2Transport for Recorder {
            async fn ctap2_send_command(&self, command: &[u8]) -> Result<Vec<u8>> {
                self.0.lock().unwrap().push(command.to_vec());
                Err(crate::error::WscdError::Callback("stop here".into()))
            }
            fn performs_user_verification(&self) -> bool {
                true
            }
        }
        struct NoPin;
        #[async_trait::async_trait]
        impl crate::callbacks::AuthCallback for NoPin {
            async fn request_pin(&self, _: &str) -> Result<crate::types::Secret> {
                panic!("a UV-performing transport must not trigger a PIN prompt")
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

        let transport = Recorder(Mutex::new(Vec::new()));
        let gk = GenerateKeyInput {
            algorithms: vec![-7],
        };
        let err = make_credential(&transport, &NoPin, "example.test", b"user", &[0u8; 32], &gk)
            .await
            .expect_err("recorder stops the ceremony");
        assert!(err.to_string().contains("stop here"));

        let sent = transport.0.lock().unwrap();
        assert_eq!(sent.len(), 1, "no ClientPin commands before makeCredential");
        assert_eq!(sent[0][0], 0x01, "the one command is makeCredential");
        let params: Value = ciborium::de::from_reader(&sent[0][1..]).unwrap();
        let map = params.as_map().unwrap();
        assert!(
            get_value_by_int(map, 8).is_none() && get_value_by_int(map, 9).is_none(),
            "no pinUvAuthParam (8) / pinUvAuthProtocol (9) in the request"
        );
    }

    fn cose_ec2_key_with_alg(x: &[u8], y: &[u8], alg: Option<i64>) -> Vec<u8> {
        // CTAP2 canonical map-key order: 1, 3, -1, -2, -3 (shortest
        // encoded form first, then bytewise).
        let mut entries = vec![(Value::Integer(1.into()), Value::Integer(2.into()))]; // kty: EC2
        if let Some(alg) = alg {
            // alg - optional in a COSE_Key (RFC 9052 §7.1)
            entries.push((Value::Integer(3.into()), Value::Integer(alg.into())));
        }
        entries.extend(vec![
            (Value::Integer((-1).into()), Value::Integer(1.into())), // crv: P-256
            (Value::Integer((-2).into()), Value::Bytes(x.to_vec())),
            (Value::Integer((-3).into()), Value::Bytes(y.to_vec())),
        ]);
        let value = Value::Map(entries);
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&value, &mut buf).unwrap();
        buf
    }

    fn cose_ec2_key(x: &[u8], y: &[u8]) -> Vec<u8> {
        cose_ec2_key_with_alg(x, y, Some(-7)) // alg: ES256
    }

    #[test]
    fn decodes_ec2_public_key() {
        let x = vec![1u8; 32];
        let y = vec![2u8; 32];
        let bytes = cose_ec2_key(&x, &y);
        let (dx, dy) = decode_cose_ec2_public_key(&bytes).unwrap();
        assert_eq!(dx, x);
        assert_eq!(dy, y);
    }

    #[test]
    fn rejects_key_missing_coordinates() {
        let value = Value::Map(vec![(Value::Integer(1.into()), Value::Integer(2.into()))]);
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&value, &mut buf).unwrap();
        assert!(decode_cose_ec2_public_key(&buf).is_err());
    }

    /// Serializes a COSE_Key map, in CTAP2's canonical key order.
    fn cose_key(entries: Vec<(i64, Value)>) -> Vec<u8> {
        let value = Value::Map(
            entries
                .into_iter()
                .map(|(k, v)| (Value::Integer(k.into()), v))
                .collect(),
        );
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&value, &mut buf).unwrap();
        buf
    }

    #[test]
    fn decodes_each_key_form_from_cose() {
        // EC2, on each curve this crate names (P-256, P-384, BLS12-381 G1
        // — plus its prototype placeholder, which the dedicated BLS
        // decoder also accepts).
        for (crv, name) in [
            (1, "P-256"),
            (2, "P-384"),
            (13, "BLS12381G1"),
            (-65601, "BLS12381G1"),
        ] {
            let bytes = cose_key(vec![
                (1, Value::Integer(2.into())),
                (-1, Value::Integer(crv.into())),
                (-2, Value::Bytes(vec![1u8; 32])),
                (-3, Value::Bytes(vec![2u8; 32])),
            ]);
            match decode_cose_public_key(&bytes).unwrap() {
                CosePublicKey::Ec2 { crv, x, y } => {
                    assert_eq!(crv, name);
                    assert_eq!(x, vec![1u8; 32]);
                    assert_eq!(y, vec![2u8; 32]);
                }
                other => panic!("EC2 curve {crv} decoded as {other:?}"),
            }
        }

        // OKP: Ed25519 (crv 6) and Ed448 (crv 7) — RFC 8037 §2/§3.1, one
        // `x` member, no `y`.
        for (crv, name) in [(6, "Ed25519"), (7, "Ed448")] {
            let bytes = cose_key(vec![
                (1, Value::Integer(1.into())),
                (-1, Value::Integer(crv.into())),
                (-2, Value::Bytes(vec![3u8; 57])),
            ]);
            match decode_cose_public_key(&bytes).unwrap() {
                CosePublicKey::Okp { crv, x } => {
                    assert_eq!(crv, name);
                    assert_eq!(x, vec![3u8; 57]);
                }
                other => panic!("OKP curve {crv} decoded as {other:?}"),
            }
        }

        // AKP (kty 7): ML-DSA-44/-65/-87 (COSE -48/-49/-50, RFC 9964
        // §8.1.1) with `pub` at -1. Synthetic `pub` bytes suffice — the
        // decoder reads members, it does not validate the key.
        for (alg, name) in [(-48, "ML-DSA-44"), (-49, "ML-DSA-65"), (-50, "ML-DSA-87")] {
            let bytes = cose_key(vec![
                (1, Value::Integer(7.into())),
                (3, Value::Integer(alg.into())),
                (-1, Value::Bytes(vec![4u8; 42])),
            ]);
            match decode_cose_public_key(&bytes).unwrap() {
                CosePublicKey::Akp { alg, pub_bytes } => {
                    assert_eq!(alg, name);
                    assert_eq!(pub_bytes, vec![4u8; 42]);
                }
                other => panic!("AKP alg {alg} decoded as {other:?}"),
            }
        }
    }

    #[test]
    fn generic_decode_fails_closed_on_unnameable_keys() {
        // No kty at all.
        assert!(decode_cose_public_key(&cose_key(vec![(-2, Value::Bytes(vec![1u8]))])).is_err());
        // A kty this crate cannot name (octet keys, kty 4 — and
        // previewSign's ARKG-pub, kty -65537, which is not a public key).
        for kty in [4, -65537] {
            let bytes = cose_key(vec![(1, Value::Integer(kty.into()))]);
            assert!(
                decode_cose_public_key(&bytes).is_err(),
                "kty {kty} must be refused"
            );
        }
        // EC2 on a curve this crate cannot name (P-521, crv 3).
        let p521 = cose_key(vec![
            (1, Value::Integer(2.into())),
            (-1, Value::Integer(3.into())),
            (-2, Value::Bytes(vec![1u8; 66])),
            (-3, Value::Bytes(vec![2u8; 66])),
        ]);
        assert!(decode_cose_public_key(&p521).is_err());
        // OKP on a key-AGREEMENT curve (X25519, crv 4; X448, crv 5): not
        // signing keys, so this crate cannot name them.
        for crv in [4, 5] {
            let bytes = cose_key(vec![
                (1, Value::Integer(1.into())),
                (-1, Value::Integer(crv.into())),
                (-2, Value::Bytes(vec![1u8; 32])),
            ]);
            assert!(
                decode_cose_public_key(&bytes).is_err(),
                "OKP crv {crv} must be refused"
            );
        }
        // AKP with no `alg`: REQUIRED (RFC 9964 §3) — `pub` alone would
        // be raw bytes of unknown meaning (RFC 9964 §7.4).
        let no_alg = cose_key(vec![
            (1, Value::Integer(7.into())),
            (-1, Value::Bytes(vec![4u8; 42])),
        ]);
        assert!(decode_cose_public_key(&no_alg).is_err());
        // AKP with an `alg` this crate cannot name (some future
        // algorithm registered after RFC 9964's three).
        let unknown_alg = cose_key(vec![
            (1, Value::Integer(7.into())),
            (3, Value::Integer((-51).into())),
            (-1, Value::Bytes(vec![4u8; 42])),
        ]);
        assert!(decode_cose_public_key(&unknown_alg).is_err());
        // Missing/empty members within a known form.
        let okp_no_x = cose_key(vec![
            (1, Value::Integer(1.into())),
            (-1, Value::Integer(6.into())),
        ]);
        assert!(decode_cose_public_key(&okp_no_x).is_err());
        let akp_empty_pub = cose_key(vec![
            (1, Value::Integer(7.into())),
            (3, Value::Integer((-49).into())),
            (-1, Value::Bytes(Vec::new())),
        ]);
        assert!(decode_cose_public_key(&akp_empty_pub).is_err());
    }

    #[test]
    fn rejects_empty_coordinate() {
        let bytes = cose_ec2_key(&[], &[2u8; 32]);
        assert!(decode_cose_ec2_public_key(&bytes).is_err());
    }

    #[test]
    fn rejects_mismatched_coordinate_lengths() {
        let bytes = cose_ec2_key(&[1u8; 32], &[2u8; 16]);
        assert!(decode_cose_ec2_public_key(&bytes).is_err());
    }

    fn authenticator_data_with_signature(sig: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 32]; // rpIdHash
        buf.push(0x80); // flags: ED set, AT clear
        buf.extend_from_slice(&[0, 0, 0, 1]); // signCount

        let extensions = Value::Map(vec![(
            Value::Text("previewSign".into()),
            Value::Map(vec![(Value::Integer(6.into()), Value::Bytes(sig.to_vec()))]),
        )]);
        ciborium::ser::into_writer(&extensions, &mut buf).unwrap();
        buf
    }

    #[test]
    fn extracts_signature_from_authenticator_data() {
        let sig = vec![9u8; 64];
        let auth_data = authenticator_data_with_signature(&sig);
        let extracted = extract_previewsign_signature(&auth_data).unwrap();
        assert_eq!(extracted, sig);
    }

    #[test]
    fn rejects_authenticator_data_without_ed_flag() {
        let mut buf = vec![0u8; 32];
        buf.push(0x00); // no ED flag
        buf.extend_from_slice(&[0, 0, 0, 1]);
        assert!(extract_previewsign_signature(&buf).is_err());
    }

    #[test]
    fn rejects_authenticator_data_with_at_flag_set() {
        let mut buf = vec![0u8; 32]; // rpIdHash
        buf.push(0x80 | 0x40); // flags: ED set AND AT set (unexpected in an assertion)
        buf.extend_from_slice(&[0, 0, 0, 1]); // signCount

        let extensions = Value::Map(vec![(
            Value::Text("previewSign".into()),
            Value::Map(vec![(
                Value::Integer(6.into()),
                Value::Bytes(vec![9u8; 64]),
            )]),
        )]);
        ciborium::ser::into_writer(&extensions, &mut buf).unwrap();

        assert!(extract_previewsign_signature(&buf).is_err());
    }

    #[test]
    fn der_signature_to_raw_matches_a_real_yubikey_response() {
        // Captured verbatim from a real signByCredential response's
        // previewSign extension output (2026-08-10) - an unambiguous DER
        // SEQUENCE{INTEGER r, INTEGER s}. go-wallet-backend's crypto/ecdsa
        // JWS verifier rejected this un-converted, confirming raw r||s is
        // required.
        let der = hex_decode(
            "304502205beb9ada92bb062a5980339f7984d1036c45201758414546c52b213f2d811bb8\
             022100ef598e4f6d3d99a42c6a798a6ff8686ee4d50230cdfdca9ced56cdaf287cb8e5",
        );
        let raw = der_signature_to_raw(&der, crate::types::Algorithm::ES256).unwrap();

        assert_eq!(
            raw.len(),
            64,
            "P-256 raw signature must be exactly 64 bytes"
        );
        let expected_r =
            hex_decode("5beb9ada92bb062a5980339f7984d1036c45201758414546c52b213f2d811bb8");
        let expected_s = p256::ecdsa::Signature::from_der(&der)
            .unwrap()
            .normalize_s()
            .to_bytes()
            .to_vec()[32..]
            .to_vec();
        assert_eq!(&raw[..32], expected_r.as_slice());
        assert_eq!(&raw[32..], expected_s.as_slice());
    }

    #[test]
    fn der_signature_to_raw_rejects_garbage() {
        use crate::types::Algorithm;
        for alg in [Algorithm::ES256, Algorithm::ES384] {
            assert!(der_signature_to_raw(&[0x01, 0x02, 0x03], alg).is_err());
        }
    }

    /// The raw form is as wide as the curve: 96 octets for P-384, with r and
    /// s each left-padded to 48 even when DER drops their leading zeros.
    #[test]
    fn der_signature_to_raw_handles_p384() {
        use crate::types::Algorithm;
        use p384::ecdsa::signature::Signer;
        use p384::elliptic_curve::Generate;

        let key = p384::ecdsa::SigningKey::generate();
        for i in 0u8..32 {
            let sig: p384::ecdsa::Signature = key.sign(&[i]);
            let raw = der_signature_to_raw(sig.to_der().as_bytes(), Algorithm::ES384).unwrap();
            assert_eq!(raw.len(), 96);
            assert_eq!(raw, sig.normalize_s().to_bytes().to_vec());
        }

        // A non-ECDSA algorithm has no DER form to convert.
        let sig: p384::ecdsa::Signature = key.sign(b"x");
        for alg in [
            Algorithm::EdDSA,
            Algorithm::Ed25519,
            Algorithm::Ed448,
            Algorithm::Bls12381G1Schnorr,
        ] {
            assert!(der_signature_to_raw(sig.to_der().as_bytes(), alg).is_err());
        }
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Golden byte test: this exact hex is the `previewSign` extension
    /// value captured from a REAL, working `python-fido2` request sent
    /// over USB CTAP2 HID to a physical YubiKey 5.8 EAP unit
    /// (2026-08-04), decoding to `{"previewSign": {3: [-65539], 4: 1}}`.
    /// Locks in the confirmed wire shape so a future refactor can't
    /// silently regress it back to the wrong nested string-keyed shape.
    #[test]
    fn generate_key_extension_matches_real_hardware_capture() {
        let expected = hex_decode("a16b707265766965775369676ea203813a000100020401");
        let mut actual = Vec::new();
        ciborium::ser::into_writer(
            &build_generate_key_extension(&[ARKG_P256_ESP256], false),
            &mut actual,
        )
        .unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn generate_key_extension_sets_uv_flag_when_required() {
        let value = build_generate_key_extension(&[ARKG_P256_ESP256], true);
        let map = value.as_map().unwrap();
        let preview_sign = get_value_by_text(map, "previewSign")
            .unwrap()
            .as_map()
            .unwrap();
        let flags = get_value_by_int(preview_sign, 4)
            .unwrap()
            .as_integer()
            .unwrap();
        assert_eq!(i64::try_from(flags).unwrap(), 0b101);
    }

    #[test]
    fn make_credential_request_uses_arkg_algorithm_and_standard_pub_key_cred_params() {
        let request = build_make_credential_request(
            "example.com",
            b"user-id",
            &[0x11u8; 32],
            &GenerateKeyInput {
                algorithms: vec![ARKG_P256_ESP256],
            },
            None,
        );
        assert_eq!(request[0], CTAP2_MAKE_CREDENTIAL);
        let params: Value = ciborium::de::from_reader(&request[1..]).unwrap();
        let map = params.as_map().unwrap();

        // pubKeyCredParams (key 4) is the standard algorithm list, NOT
        // just the ARKG algorithm - a real, previously-conflated bug.
        let pub_key_cred_params = get_value_by_int(map, 4).unwrap().as_array().unwrap();
        assert_eq!(pub_key_cred_params.len(), DEFAULT_PUB_KEY_CRED_ALGS.len());

        // previewSign extension's OWN algorithms (key 6 -> previewSign -> 3)
        // is the ARKG algorithm alone.
        let extensions = get_value_by_int(map, 6).unwrap().as_map().unwrap();
        let preview_sign = get_value_by_text(extensions, "previewSign")
            .unwrap()
            .as_map()
            .unwrap();
        let algorithms = get_value_by_int(preview_sign, 3)
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(algorithms.len(), 1);
        assert_eq!(
            i64::try_from(algorithms[0].as_integer().unwrap()).unwrap(),
            ARKG_P256_ESP256
        );
    }

    #[test]
    fn get_assertion_request_uses_getassertion_param_numbers_not_makecredentials() {
        // Real-hardware regression test: this function previously reused
        // authenticatorMakeCredential's key numbers (extensions=6,
        // pinUvAuthParam=8, pinUvAuthProtocol=9) instead of
        // authenticatorGetAssertion's own layout (CTAP2.1 §6.2:
        // extensions=4, pinUvAuthParam=6, pinUvAuthProtocol=7) - a real
        // YubiKey correctly rejected the wrong numbering with CTAP2 error
        // 0x02 (invalid parameter), failing every sign attempt even though
        // key generation (MakeCredential) worked fine.
        let sign = SignInput {
            key_handle: vec![0xAA; 34],
            tbs: vec![0xBB; 32],
            additional_args: None,
        };
        let request = build_get_assertion_request(
            "example.com",
            &[0x22u8; 32],
            &[0x33u8; 16],
            &sign,
            Some((&[0x44u8; 32], 2)),
        );
        assert_eq!(request[0], CTAP2_GET_ASSERTION);
        let params: Value = ciborium::de::from_reader(&request[1..]).unwrap();
        let map = params.as_map().unwrap();

        let extensions = get_value_by_int(map, 4)
            .expect("extensions must be at key 4 for GetAssertion")
            .as_map()
            .unwrap();
        let preview_sign = get_value_by_text(extensions, "previewSign")
            .unwrap()
            .as_map()
            .unwrap();
        assert_eq!(
            get_value_by_int(preview_sign, 2)
                .unwrap()
                .as_bytes()
                .unwrap(),
            &sign.key_handle,
        );

        let pin_uv_auth_param = get_value_by_int(map, 6)
            .expect("pinUvAuthParam must be at key 6 for GetAssertion")
            .as_bytes()
            .unwrap();
        assert_eq!(pin_uv_auth_param, &[0x44u8; 32]);
        let pin_uv_auth_protocol = get_value_by_int(map, 7)
            .expect("pinUvAuthProtocol must be at key 7 for GetAssertion")
            .as_integer()
            .unwrap();
        assert_eq!(i64::try_from(pin_uv_auth_protocol).unwrap(), 2);

        // Round-trips through the reverse parser too.
        let parsed = parse_get_assertion_request(&request).unwrap();
        assert_eq!(parsed.sign.key_handle, sign.key_handle);
        assert_eq!(parsed.sign.tbs, sign.tbs);
    }

    fn assert_canonical_cbor_keys_recursive(value: &Value, path: &str) {
        match value {
            Value::Map(entries) => {
                let mut prev: Option<Vec<u8>> = None;
                for (k, v) in entries {
                    let encoded_key = encode_value(k);
                    if let Some(prev_key) = &prev {
                        let cmp = (prev_key.len(), prev_key.as_slice())
                            .cmp(&(encoded_key.len(), encoded_key.as_slice()));
                        assert!(
                            cmp.is_lt(),
                            "non-canonical CBOR map key order at {path}: prev={prev_key:02x?} >= curr={encoded_key:02x?}"
                        );
                    }
                    prev = Some(encoded_key);
                    assert_canonical_cbor_keys_recursive(v, &format!("{path}.{k:?}"));
                }
            }
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    assert_canonical_cbor_keys_recursive(item, &format!("{path}[{i}]"));
                }
            }
            _ => {}
        }
    }

    #[test]
    fn ctap2_request_builders_emit_canonical_cbor_map_key_order() {
        let make_cred = build_make_credential_request(
            "example.com",
            b"user-id",
            &[0x11u8; 32],
            &GenerateKeyInput {
                algorithms: vec![ARKG_P256_ESP256],
            },
            Some((&[0x44u8; 32], 2)),
        );
        let make_cred_val: Value = ciborium::de::from_reader(&make_cred[1..]).unwrap();
        assert_canonical_cbor_keys_recursive(&make_cred_val, "MakeCredential");

        let arkg_args = crate::arkg::encode_arkg_sign_args(-7, &[0x66u8; 65], b"ctx");
        let arkg_args_val: Value = ciborium::de::from_reader(arkg_args.as_slice()).unwrap();
        assert_canonical_cbor_keys_recursive(&arkg_args_val, "arkg_sign_args");

        let sign = SignInput {
            key_handle: vec![0xAA; 34],
            tbs: vec![0xBB; 32],
            additional_args: Some(arkg_args),
        };
        let get_assertion = build_get_assertion_request(
            "example.com",
            &[0x22u8; 32],
            &[0x33u8; 16],
            &sign,
            Some((&[0x44u8; 32], 2)),
        );
        let get_assertion_val: Value = ciborium::de::from_reader(&get_assertion[1..]).unwrap();
        assert_canonical_cbor_keys_recursive(&get_assertion_val, "GetAssertion");
    }

    fn synthetic_attested_auth_data(
        cred_id: &[u8],
        cose_key: &[u8],
        signed_extensions: Option<Value>,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 32]; // rpIdHash
        let mut flags = 0x40u8; // AT
        if signed_extensions.is_some() {
            flags |= 0x80; // ED
        }
        buf.push(flags);
        buf.extend_from_slice(&[0, 0, 0, 1]); // signCount
        buf.extend_from_slice(&[0u8; 16]); // aaguid
        let len = cred_id.len() as u16;
        buf.push((len >> 8) as u8);
        buf.push((len & 0xFF) as u8);
        buf.extend_from_slice(cred_id);
        buf.extend_from_slice(cose_key);
        if let Some(ext) = signed_extensions {
            ciborium::ser::into_writer(&ext, &mut buf).unwrap();
        }
        buf
    }

    #[test]
    fn parse_make_credential_response_roundtrip_legacy_flat_key7() {
        let cose_key = cose_ec2_key(&[1u8; 32], &[2u8; 32]);
        let generated_auth_data = synthetic_attested_auth_data(b"key-handle-1", &cose_key, None);
        let inner_att_obj = Value::Map(vec![
            (Value::Integer(1.into()), Value::Text("none".into())),
            (Value::Integer(2.into()), Value::Bytes(generated_auth_data)),
            (Value::Integer(3.into()), Value::Map(vec![])),
        ]);
        let mut inner_bytes = Vec::new();
        ciborium::ser::into_writer(&inner_att_obj, &mut inner_bytes).unwrap();

        let signed_extensions = Value::Map(vec![(
            Value::Text("previewSign".into()),
            Value::Map(vec![(int_key(3), int_key(ARKG_P256_ESP256))]),
        )]);
        let outer_auth_data =
            synthetic_attested_auth_data(b"credential-id-1", &cose_key, Some(signed_extensions));
        let outer_att_obj = Value::Map(vec![
            (Value::Integer(1.into()), Value::Text("none".into())),
            (Value::Integer(2.into()), Value::Bytes(outer_auth_data)),
            (Value::Integer(3.into()), Value::Map(vec![])),
            (Value::Integer(7.into()), Value::Bytes(inner_bytes)),
        ]);

        let mut response = vec![0x00u8];
        ciborium::ser::into_writer(&outer_att_obj, &mut response).unwrap();

        let result = parse_make_credential_response(&response).unwrap();
        assert_eq!(result.credential_id, b"credential-id-1");
        assert_eq!(result.generated_key.key_handle, b"key-handle-1");
        assert_eq!(result.generated_key.algorithm, ARKG_P256_ESP256);
    }

    /// The real, CTAP2.1-spec-correct shape: the generateKey attestation
    /// object lives inside `unsignedExtensionOutputs` (response key 6, a
    /// map keyed by extension name), not a flat key 7 on the outer
    /// response map - confirmed via `python-fido2`'s real-hardware test
    /// `tests/device/test_sign_extension_v4.py`
    /// (`AttestationResponse.unsigned_extension_outputs`).
    #[test]
    fn parse_make_credential_response_roundtrip_unsigned_extension_outputs() {
        let cose_key = cose_ec2_key(&[1u8; 32], &[2u8; 32]);
        let generated_auth_data = synthetic_attested_auth_data(b"key-handle-2", &cose_key, None);
        let inner_att_obj = Value::Map(vec![
            (Value::Integer(1.into()), Value::Text("none".into())),
            (Value::Integer(2.into()), Value::Bytes(generated_auth_data)),
            (Value::Integer(3.into()), Value::Map(vec![])),
        ]);
        let mut inner_bytes = Vec::new();
        ciborium::ser::into_writer(&inner_att_obj, &mut inner_bytes).unwrap();

        let signed_extensions = Value::Map(vec![(
            Value::Text("previewSign".into()),
            Value::Map(vec![(int_key(3), int_key(ARKG_P256_ESP256))]),
        )]);
        let outer_auth_data =
            synthetic_attested_auth_data(b"credential-id-2", &cose_key, Some(signed_extensions));
        let unsigned_extension_outputs = Value::Map(vec![(
            Value::Text("previewSign".into()),
            Value::Map(vec![(Value::Integer(7.into()), Value::Bytes(inner_bytes))]),
        )]);
        let outer_att_obj = Value::Map(vec![
            (Value::Integer(1.into()), Value::Text("none".into())),
            (Value::Integer(2.into()), Value::Bytes(outer_auth_data)),
            (Value::Integer(3.into()), Value::Map(vec![])),
            (Value::Integer(6.into()), unsigned_extension_outputs),
        ]);

        let mut response = vec![0x00u8];
        ciborium::ser::into_writer(&outer_att_obj, &mut response).unwrap();

        let result = parse_make_credential_response(&response).unwrap();
        assert_eq!(result.credential_id, b"credential-id-2");
        assert_eq!(result.generated_key.key_handle, b"key-handle-2");
        assert_eq!(result.generated_key.algorithm, ARKG_P256_ESP256);
    }

    /// A CTAP2 makeCredential response in the CTAP2.1-spec-correct shape
    /// (the generated key's attestation object inside
    /// `unsignedExtensionOutputs`, response key 6), with direct control
    /// over the only two places a generated key can state its algorithm:
    /// the OUTER authData's signed previewSign output (`alg`, CBOR key 3)
    /// and the generated key's own COSE_Key `alg` label. `None` means that
    /// source states no algorithm at all.
    fn generated_key_response(signed_alg: Option<i64>, cose_alg: Option<i64>) -> Vec<u8> {
        let generated_cose = cose_ec2_key_with_alg(&[1u8; 32], &[2u8; 32], cose_alg);
        let generated_auth_data =
            synthetic_attested_auth_data(b"key-handle-alg", &generated_cose, None);
        let inner_att_obj = Value::Map(vec![
            (Value::Integer(1.into()), Value::Text("none".into())),
            (Value::Integer(2.into()), Value::Bytes(generated_auth_data)),
            (Value::Integer(3.into()), Value::Map(vec![])),
        ]);
        let mut inner_bytes = Vec::new();
        ciborium::ser::into_writer(&inner_att_obj, &mut inner_bytes).unwrap();

        let signed_extensions = signed_alg.map(|alg| {
            Value::Map(vec![(
                Value::Text("previewSign".into()),
                Value::Map(vec![(int_key(3), int_key(alg))]),
            )])
        });
        // The OUTER credential's own COSE key is discarded by
        // `parse_make_credential_response` (only the previewSign-generated
        // key matters), so its alg label must not leak into what the
        // tests below assert about the generated key's algorithm.
        let outer_auth_data = synthetic_attested_auth_data(
            b"credential-id-alg",
            &cose_ec2_key(&[3u8; 32], &[4u8; 32]),
            signed_extensions,
        );
        let unsigned_extension_outputs = Value::Map(vec![(
            Value::Text("previewSign".into()),
            Value::Map(vec![(Value::Integer(7.into()), Value::Bytes(inner_bytes))]),
        )]);
        let outer_att_obj = Value::Map(vec![
            (Value::Integer(1.into()), Value::Text("none".into())),
            (Value::Integer(2.into()), Value::Bytes(outer_auth_data)),
            (Value::Integer(3.into()), Value::Map(vec![])),
            (Value::Integer(6.into()), unsigned_extension_outputs),
        ]);

        let mut response = vec![0x00u8];
        ciborium::ser::into_writer(&outer_att_obj, &mut response).unwrap();
        response
    }

    /// Neither the signed previewSign extension output nor the generated
    /// key's COSE_Key states an algorithm. This used to default to ES256
    /// (`.unwrap_or(-7)`), silently recording, say, an ES384 key as
    /// ES256 - the algorithm is data, never a default
    /// (siros-wallet-core #270), so the credential must be refused
    /// through the normal error path, not defaulted and not panicked on.
    #[test]
    fn parse_make_credential_response_refuses_a_key_with_no_stated_algorithm() {
        let response = generated_key_response(None, None);
        let err = parse_make_credential_response(&response)
            .expect_err("a key stating no algorithm must be refused, not defaulted");
        assert!(
            matches!(err, WscdError::Crypto(_)),
            "the refusal must be the module's explicit error path, got: {err}"
        );
        assert!(
            err.to_string().contains("states no COSE algorithm"),
            "the refusal must name what was checked, got: {err}"
        );
    }

    /// Draft v4 §10.2.1: the signed previewSign output's `alg` is the
    /// authoritative statement of the generated key's algorithm (the
    /// client extension output's `algorithm` is "a copy of
    /// `authData.extensions["previewSign"][alg]`"). Stating ES256 there
    /// records ES256 even when the COSE_Key itself is silent.
    #[test]
    fn parse_make_credential_response_records_a_stated_es256_algorithm() {
        let response = generated_key_response(Some(-7), None);
        let result = parse_make_credential_response(&response).unwrap();
        assert_eq!(result.generated_key.key_handle, b"key-handle-alg");
        assert_eq!(result.generated_key.algorithm, -7);
    }

    /// v0.15.0 added ES384 holder keys: a generated key stating ES384
    /// must be recorded as ES384 - exactly the kind of key the old
    /// `.unwrap_or(-7)` default existed to silently misrecord.
    #[test]
    fn parse_make_credential_response_records_a_stated_es384_algorithm() {
        let response = generated_key_response(Some(-47), None);
        let result = parse_make_credential_response(&response).unwrap();
        assert_eq!(result.generated_key.algorithm, -47);
    }

    /// No signed previewSign `alg` (ED flag clear, no signed output):
    /// the generated key's own COSE_Key `alg` label - optional per RFC
    /// 9052 §7.1 - is the only remaining statement, and it is data too:
    /// stated ES384 records ES384, with no default in sight.
    #[test]
    fn parse_make_credential_response_falls_back_to_the_cose_key_alg_label() {
        let response = generated_key_response(None, Some(-47));
        let result = parse_make_credential_response(&response).unwrap();
        assert_eq!(result.generated_key.algorithm, -47);
    }

    #[test]
    fn parse_make_credential_response_rejects_nonzero_status() {
        let response = [0x34u8]; // CTAP2_ERR_PIN_AUTH_BLOCKED
        assert!(parse_make_credential_response(&response).is_err());
    }

    #[test]
    fn parse_get_assertion_response_roundtrip() {
        let signed_extensions = Value::Map(vec![(
            Value::Text("previewSign".into()),
            Value::Map(vec![(int_key(6), Value::Bytes(vec![9u8; 64]))]),
        )]);
        let mut auth_data = vec![0u8; 32];
        auth_data.push(0x80); // ED only
        auth_data.extend_from_slice(&[0, 0, 0, 1]);
        ciborium::ser::into_writer(&signed_extensions, &mut auth_data).unwrap();

        let assert_obj = Value::Map(vec![
            (int_key(2), Value::Bytes(auth_data)),
            (int_key(3), Value::Bytes(vec![7u8; 64])),
        ]);
        let mut response = vec![0x00u8];
        ciborium::ser::into_writer(&assert_obj, &mut response).unwrap();

        let result = parse_get_assertion_response(&response).unwrap();
        assert_eq!(result.signature, vec![9u8; 64]);
        assert!(!result.user_verified, "ED only: no UV flag");
    }

    // ── attestation_object_has_dedicated_hardware_chain ───────────────────
    //
    // Each fixture below is a REAL CBOR-encoded attestation object (built
    // with `ciborium::Value` and actually serialized, then handed to the
    // function under test to actually decode) - never a pre-decided bool
    // asserted in isolation. The three cases are exactly the ones
    // `CertificationLevel`'s redesign turns on: a genuine `x5c` chain, a
    // `"none"`-format statement with nothing in `attStmt`, and a `"packed"`
    // SELF-attestation statement (real `alg`+`sig`, deliberately no `x5c`) -
    // the case that proves this function keys off `x5c`'s presence, not the
    // `fmt` string, since WebAuthn allows "packed" to be either shape.

    /// `fmt`/`attStmt` CTAP2-shaped (integer keys 1/2/3), matching exactly
    /// what `parse_make_credential_response` stores as
    /// `GeneratedKey::attestation_object` - see that function's own
    /// `inner_att_obj`-shaped fixtures above.
    fn encode_attestation_object(fmt: &str, att_stmt: Vec<(Value, Value)>) -> Vec<u8> {
        let obj = Value::Map(vec![
            (int_key(1), Value::Text(fmt.to_string())),
            (int_key(2), Value::Bytes(vec![0u8; 37])), // authData, contents irrelevant here
            (int_key(3), Value::Map(att_stmt)),
        ]);
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&obj, &mut bytes).unwrap();
        bytes
    }

    #[test]
    fn android_key_format_with_genuine_x5c_still_fails_closed_to_no_chain() {
        // `android-key`'s x5c chain alone cannot tell a StrongBox-backed key
        // from a TEE-backed one (see the function's own doc comment) - a
        // real chain here must NOT be credited as AttestedDedicatedHardware
        // without the certificate-extension parsing this crate doesn't do.
        //
        // Confirmed non-vacuous: with the `fmt == "android-key"` exclusion
        // removed, this test fails because a real x5c chain here is wrongly
        // credited as a dedicated hardware chain - checked, then restored.
        let att_stmt = vec![
            (Value::Text("alg".into()), Value::Integer((-7).into())),
            (Value::Text("sig".into()), Value::Bytes(vec![0xaa; 8])),
            (
                Value::Text("x5c".into()),
                Value::Array(vec![
                    Value::Bytes(b"fake-leaf-der-cert".to_vec()),
                    Value::Bytes(b"fake-intermediate-der-cert".to_vec()),
                ]),
            ),
        ];
        let bytes = encode_attestation_object("android-key", att_stmt);

        assert!(
            !attestation_object_has_dedicated_hardware_chain(&bytes),
            "android-key's x5c alone must not be credited as a dedicated hardware chain"
        );
    }

    #[test]
    fn none_format_with_empty_att_stmt_has_no_chain() {
        let bytes = encode_attestation_object("none", vec![]);

        assert!(
            !attestation_object_has_dedicated_hardware_chain(&bytes),
            "\"none\" format carries no attestation evidence at all"
        );
    }

    /// WebAuthn §8.2: "packed" is explicitly allowed to be bare
    /// self-attestation (`alg`+`sig` over the credential's own key, no
    /// `x5c`) - this must NOT be credited as a dedicated hardware chain just
    /// because the format name is the same one real attestation also uses.
    ///
    /// Confirmed non-vacuous: with the check changed to key off `fmt ==
    /// "packed"` instead of `x5c`'s presence (the wrong, naive
    /// implementation this test exists to rule out), this test fails
    /// because "packed" self-attestation is wrongly credited - checked by
    /// hand, then this comment and the real check restored.
    #[test]
    fn packed_self_attestation_with_no_x5c_has_no_chain() {
        let att_stmt = vec![
            (Value::Text("alg".into()), Value::Integer((-7).into())),
            (Value::Text("sig".into()), Value::Bytes(vec![0xbb; 8])),
        ];
        let bytes = encode_attestation_object("packed", att_stmt);

        assert!(
            !attestation_object_has_dedicated_hardware_chain(&bytes),
            "packed self-attestation (no x5c) must not be credited as a real chain"
        );
    }

    #[test]
    fn packed_format_with_arbitrary_x5c_bytes_is_not_a_dedicated_hardware_chain() {
        let att_stmt = vec![
            (Value::Text("alg".into()), Value::Integer((-7).into())),
            (Value::Text("sig".into()), Value::Bytes(vec![0xcc; 8])),
            (
                Value::Text("x5c".into()),
                Value::Array(vec![Value::Bytes(b"fake-leaf-der-cert".to_vec())]),
            ),
        ];
        let bytes = encode_attestation_object("packed", att_stmt);

        assert!(!attestation_object_has_dedicated_hardware_chain(&bytes));
    }

    #[test]
    fn empty_x5c_array_has_no_chain() {
        let att_stmt = vec![
            (Value::Text("alg".into()), Value::Integer((-7).into())),
            (Value::Text("sig".into()), Value::Bytes(vec![0xdd; 8])),
            (Value::Text("x5c".into()), Value::Array(vec![])),
        ];
        let bytes = encode_attestation_object("packed", att_stmt);

        assert!(
            !attestation_object_has_dedicated_hardware_chain(&bytes),
            "a present-but-empty x5c array must not count as a chain"
        );
    }

    /// `x5c: [h'']` (one entry, zero certificate bytes) must not count as a
    /// chain either - structurally present but carries no real certificate,
    /// same as an empty array.
    ///
    /// Confirmed non-vacuous: with the per-entry non-empty check removed
    /// (reverting to `!certs.is_empty()` alone), this test fails because a
    /// single empty byte-string entry is wrongly credited as a chain -
    /// checked, then restored.
    #[test]
    fn x5c_entry_with_zero_bytes_has_no_chain() {
        let att_stmt = vec![
            (Value::Text("alg".into()), Value::Integer((-7).into())),
            (Value::Text("sig".into()), Value::Bytes(vec![0xee; 8])),
            (
                Value::Text("x5c".into()),
                Value::Array(vec![Value::Bytes(vec![])]),
            ),
        ];
        let bytes = encode_attestation_object("packed", att_stmt);

        assert!(
            !attestation_object_has_dedicated_hardware_chain(&bytes),
            "a zero-length certificate entry must not count as a chain"
        );
    }

    /// `x5c: [null]` - a present entry that is not even a byte string -
    /// must not count as a chain. Exercises the `as_bytes()` type check
    /// itself, not just the length check the sibling test above covers.
    #[test]
    fn x5c_entry_that_is_not_bytes_has_no_chain() {
        let att_stmt = vec![
            (Value::Text("alg".into()), Value::Integer((-7).into())),
            (Value::Text("sig".into()), Value::Bytes(vec![0xff; 8])),
            (Value::Text("x5c".into()), Value::Array(vec![Value::Null])),
        ];
        let bytes = encode_attestation_object("packed", att_stmt);

        assert!(
            !attestation_object_has_dedicated_hardware_chain(&bytes),
            "a non-bytes x5c entry must not count as a chain"
        );
    }

    /// A chain with one genuine certificate AND one malformed entry must
    /// still fail closed - a mix is not "mostly a real chain," it is an
    /// attestation statement this plugin cannot actually verify the shape
    /// of.
    #[test]
    fn x5c_mixing_a_genuine_entry_with_a_malformed_one_has_no_chain() {
        let att_stmt = vec![
            (Value::Text("alg".into()), Value::Integer((-7).into())),
            (Value::Text("sig".into()), Value::Bytes(vec![0x11; 8])),
            (
                Value::Text("x5c".into()),
                Value::Array(vec![
                    Value::Bytes(b"fake-leaf-der-cert".to_vec()),
                    Value::Bytes(vec![]),
                ]),
            ),
        ];
        let bytes = encode_attestation_object("packed", att_stmt);

        assert!(
            !attestation_object_has_dedicated_hardware_chain(&bytes),
            "one malformed entry must disqualify the whole chain, not be silently skipped"
        );
    }

    #[test]
    fn malformed_cbor_fails_closed_to_no_chain() {
        assert!(!attestation_object_has_dedicated_hardware_chain(&[
            0xff, 0x00, 0x01
        ]));
    }

    #[test]
    fn empty_attestation_object_fails_closed_to_no_chain() {
        assert!(!attestation_object_has_dedicated_hardware_chain(&[]));
    }
}

/// Tests for the half of this module the WASM browser transport uses: the
/// request *parsers* and response *encoders*
/// ([`parse_make_credential_request`], [`parse_get_assertion_request`],
/// [`encode_make_credential_response`], [`encode_get_assertion_response`]).
///
/// The native transport only ever builds requests and parses responses, so
/// nothing above exercised this direction at all. It is not symmetric
/// bookkeeping either — `src/wasm_fido2.rs` decodes a command this crate
/// itself built, calls `navigator.credentials`, and re-encodes a
/// CTAP2-shaped response that this crate then parses. If the encoders and
/// parsers drift apart, every browser-side previewSign ceremony breaks
/// while the native path stays green.
#[cfg(test)]
mod wasm_transport_shape_tests {
    use super::*;

    #[test]
    fn make_credential_request_round_trips_through_its_own_parser() {
        let command = build_make_credential_request(
            "siros.wscd.preview-sign",
            b"user-id-bytes",
            &[0x11u8; 32],
            &GenerateKeyInput {
                algorithms: vec![ARKG_P256_ESP256, ECSDSA_BLS12381_BP1_SHA256_SEC1],
            },
            Some((&[0x44u8; 32], 2)),
        );

        let parsed = parse_make_credential_request(&command).unwrap();
        assert_eq!(parsed.rp_id, "siros.wscd.preview-sign");
        assert_eq!(parsed.user_id, b"user-id-bytes");
        assert_eq!(parsed.client_data_hash, vec![0x11u8; 32]);
        assert_eq!(
            parsed.generate_key.algorithms,
            vec![ARKG_P256_ESP256, ECSDSA_BLS12381_BP1_SHA256_SEC1],
            "the browser transport picks the credential algorithm from this \
             list; losing or reordering it silently creates the wrong key type"
        );
    }

    /// Every field this parser requires, dropped one at a time.
    ///
    /// These commands arrive from a host SDK, not from this crate, so a
    /// missing field is reachable. Each must be a clean error — the danger
    /// is not a panic here so much as a parser that quietly substitutes a
    /// default and proceeds to create a credential nobody asked for.
    #[test]
    fn make_credential_request_rejects_missing_fields() {
        let command = build_make_credential_request(
            "example.com",
            b"user",
            &[0x11u8; 32],
            &GenerateKeyInput {
                algorithms: vec![ARKG_P256_ESP256],
            },
            None,
        );
        let params: Value = ciborium::de::from_reader(&command[1..]).unwrap();
        let map = params.as_map().unwrap().clone();

        // Wrong command byte: a GetAssertion must never parse as a
        // MakeCredential, or the two ceremonies get conflated.
        let mut wrong_command = command.clone();
        wrong_command[0] = CTAP2_GET_ASSERTION;
        assert!(parse_make_credential_request(&wrong_command).is_err());
        assert!(parse_make_credential_request(&[]).is_err());
        assert!(parse_make_credential_request(&[CTAP2_MAKE_CREDENTIAL, 0xff]).is_err());

        // clientDataHash (1), rp (2), user (3), extensions (6).
        for missing in [1i128, 2, 3, 6] {
            let stripped: Vec<_> = map
                .iter()
                .filter(|(k, _)| k.as_integer().map(i128::from) != Some(missing))
                .cloned()
                .collect();
            assert!(
                parse_make_credential_request(&encode_command(
                    CTAP2_MAKE_CREDENTIAL,
                    &Value::Map(stripped)
                ))
                .is_err(),
                "a request missing param {missing} must be rejected"
            );
        }

        // Extensions present but carrying a different extension entirely -
        // an authenticator/client that does not implement previewSign.
        let no_preview_sign: Vec<_> = map
            .iter()
            .map(|(k, v)| {
                if k.as_integer().map(i128::from) == Some(6) {
                    (
                        k.clone(),
                        Value::Map(vec![(Value::Text("credProtect".into()), int_key(2))]),
                    )
                } else {
                    (k.clone(), v.clone())
                }
            })
            .collect();
        assert!(parse_make_credential_request(&encode_command(
            CTAP2_MAKE_CREDENTIAL,
            &Value::Map(no_preview_sign)
        ))
        .is_err());
    }

    #[test]
    fn get_assertion_request_rejects_missing_fields() {
        let sign = SignInput {
            key_handle: vec![0xAA; 34],
            tbs: vec![0xBB; 32],
            additional_args: Some(vec![0xCC; 8]),
        };
        let command =
            build_get_assertion_request("example.com", &[0x22u8; 32], &[0x33u8; 16], &sign, None);

        // additionalArgs survives the round trip: without it the
        // authenticator cannot re-derive an ARKG private key and refuses to
        // sign (confirmed on real hardware).
        let parsed = parse_get_assertion_request(&command).unwrap();
        assert_eq!(parsed.sign.additional_args, sign.additional_args);
        assert_eq!(parsed.credential_id, vec![0x33u8; 16]);
        assert_eq!(parsed.challenge, vec![0x22u8; 32]);

        let mut wrong_command = command.clone();
        wrong_command[0] = CTAP2_MAKE_CREDENTIAL;
        assert!(parse_get_assertion_request(&wrong_command).is_err());
        assert!(parse_get_assertion_request(&[]).is_err());
        assert!(parse_get_assertion_request(&[CTAP2_GET_ASSERTION, 0xff]).is_err());

        let params: Value = ciborium::de::from_reader(&command[1..]).unwrap();
        let map = params.as_map().unwrap().clone();
        // rpId (1), challenge (2), allowList (3), extensions (4).
        for missing in [1i128, 2, 3, 4] {
            let stripped: Vec<_> = map
                .iter()
                .filter(|(k, _)| k.as_integer().map(i128::from) != Some(missing))
                .cloned()
                .collect();
            assert!(
                parse_get_assertion_request(&encode_command(
                    CTAP2_GET_ASSERTION,
                    &Value::Map(stripped)
                ))
                .is_err(),
                "a request missing param {missing} must be rejected"
            );
        }

        // An empty allowList: previewSign always scopes to one credential,
        // so this is malformed rather than a discoverable-credential request.
        let empty_allow_list: Vec<_> = map
            .iter()
            .map(|(k, v)| {
                if k.as_integer().map(i128::from) == Some(3) {
                    (k.clone(), Value::Array(vec![]))
                } else {
                    (k.clone(), v.clone())
                }
            })
            .collect();
        assert!(parse_get_assertion_request(&encode_command(
            CTAP2_GET_ASSERTION,
            &Value::Map(empty_allow_list)
        ))
        .is_err());
    }

    /// The browser transport's encoder feeding this crate's own parser.
    ///
    /// `wasm_fido2.rs` synthesises this response out of a
    /// `navigator.credentials.create()` result; nothing else produces it and
    /// nothing but `parse_make_credential_response` consumes it, so the two
    /// can only be checked against each other. Note the encoder writes the
    /// generated key's attestation object at the legacy flat key 7, which
    /// the parser must still accept.
    #[test]
    fn encoded_make_credential_response_parses_back() {
        let cose_key = {
            let value = Value::Map(vec![
                (int_key(1), int_key(2)),
                (int_key(3), int_key(-7)),
                (int_key(-1), int_key(1)),
                (int_key(-2), Value::Bytes(vec![7u8; 32])),
                (int_key(-3), Value::Bytes(vec![8u8; 32])),
            ]);
            encode_value(&value)
        };
        let result = MakeCredentialResult {
            credential_id: b"webauthn-credential-id".to_vec(),
            credential_public_key_cose: cose_key.clone(),
            credential_algorithm: -7,
            credential_rp_id: "example.test".to_string(),
            generated_key: GeneratedKey {
                key_handle: b"previewsign-key-handle".to_vec(),
                public_key_cose: cose_key.clone(),
                algorithm: ARKG_P256_ESP256,
                attestation_object: vec![],
            },
        };

        let parsed = parse_make_credential_response(&encode_make_credential_response(&result))
            .expect("this crate must be able to parse what it encodes");

        // The credential ID and the signing key handle are different values
        // and must not be swapped: the first scopes the getAssertion, the
        // second selects the previewSign key inside it.
        assert_eq!(parsed.credential_id, b"webauthn-credential-id");
        assert_eq!(parsed.generated_key.key_handle, b"previewsign-key-handle");
        assert_eq!(parsed.generated_key.public_key_cose, cose_key);
        assert_eq!(
            parsed.generated_key.algorithm, ARKG_P256_ESP256,
            "the algorithm must survive the round trip; falling back to the \
             -7 default would send a plain EC2 key down the ARKG path"
        );
    }

    /// A REAL attestation object (genuine `x5c` chain, as `wasm_fido2.rs`'s
    /// `read_generated_key` would have captured from the browser) must
    /// survive `encode_make_credential_response` -> `parse_make_credential_response`
    /// intact, not get replaced by a synthetic `"none"` one.
    ///
    /// Confirmed non-vacuous: with `encode_make_credential_response`
    /// reverted to always fabricating a synthetic `"none"`/empty-`attStmt`
    /// inner attestation object (discarding
    /// `result.generated_key.attestation_object` entirely, this function's
    /// old behavior), the final assertion fails because the real `x5c`
    /// chain never survives the round trip - checked, then restored.
    #[test]
    fn encoded_make_credential_response_preserves_a_real_attestation_chain() {
        let key_handle = b"previewsign-key-handle-2".to_vec();
        let public_key_cose = {
            let value = Value::Map(vec![
                (int_key(1), int_key(2)),
                (int_key(3), int_key(-7)),
                (int_key(-1), int_key(1)),
                (int_key(-2), Value::Bytes(vec![1u8; 32])),
                (int_key(-3), Value::Bytes(vec![2u8; 32])),
            ]);
            encode_value(&value)
        };
        let real_attestation_object = {
            // A properly-shaped `authData` (attested credential data present,
            // same helper the synthetic path itself uses) - the fix under
            // test only changes which `fmt`/`attStmt` wraps it, not whether
            // `parse_attested_credential_data` can read it.
            let inner_auth_data =
                build_attested_auth_data(&[0u8; 16], &key_handle, &public_key_cose, None);
            let att_stmt = vec![
                (Value::Text("alg".into()), Value::Integer((-7).into())),
                (Value::Text("sig".into()), Value::Bytes(vec![0xaa; 8])),
                (
                    Value::Text("x5c".into()),
                    Value::Array(vec![Value::Bytes(b"fake-browser-leaf-cert".to_vec())]),
                ),
            ];
            let obj = Value::Map(vec![
                (int_key(1), Value::Text("packed".into())),
                (int_key(2), Value::Bytes(inner_auth_data)),
                (int_key(3), Value::Map(att_stmt)),
            ]);
            encode_value(&obj)
        };

        let result = MakeCredentialResult {
            credential_id: b"webauthn-credential-id-2".to_vec(),
            credential_public_key_cose: public_key_cose.clone(),
            credential_algorithm: -7,
            credential_rp_id: "example.test".to_string(),
            generated_key: GeneratedKey {
                key_handle,
                public_key_cose,
                algorithm: -7,
                attestation_object: real_attestation_object,
            },
        };

        let parsed = parse_make_credential_response(&encode_make_credential_response(&result))
            .expect("this crate must be able to parse what it encodes");

        assert_eq!(
            parsed.generated_key.attestation_object, result.generated_key.attestation_object,
            "attestation bytes survive for a later relying-party check"
        );
        assert!(
            !attestation_object_has_dedicated_hardware_chain(
                &parsed.generated_key.attestation_object
            ),
            "H1: even a preserved x5c shape earns no local assurance"
        );
    }

    #[test]
    fn encoded_get_assertion_response_parses_back() {
        let signature = (0..64u8).collect::<Vec<_>>();
        for user_verified in [false, true] {
            let parsed =
                parse_get_assertion_response(&encode_get_assertion_response(&SignResult {
                    signature: signature.clone(),
                    user_verified,
                    verified_factor: None,
                    authenticator_data: vec![],
                    assertion_signature: vec![1, 2, 3],
                    client_data_json: None,
                    rp_id: None,
                }))
                .unwrap();
            assert_eq!(parsed.signature, signature);
            assert_eq!(parsed.user_verified, user_verified);
            assert!(parsed.verified_factor.is_none());
        }
    }

    /// A `uvm`-classified factor the browser transport attached must survive
    /// the same synthetic CTAP2-shaped round trip the UV flag and the
    /// signature already do (see `SignResult::verified_factor`'s doc
    /// comment) - this is how `Fido2SignPlugin::sign_inner` ever sees it,
    /// since it only ever calls the generic `get_assertion()`, never the
    /// browser transport's `SignResult` directly.
    #[test]
    fn encoded_get_assertion_response_carries_the_verified_factor() {
        let factor = AuthFactor::new(FactorCategory::Knowledge, "other").unwrap();
        let encoded = encode_get_assertion_response(&SignResult {
            signature: vec![1, 2, 3],
            user_verified: true,
            verified_factor: Some(factor.clone()),
            authenticator_data: vec![],
            assertion_signature: vec![1, 2, 3],
            client_data_json: None,
            rp_id: None,
        });
        let parsed = parse_get_assertion_response(&encoded).unwrap();
        assert_eq!(parsed.verified_factor, Some(factor));
    }
}

/// Malformed and truncated responses, which come straight off a physical
/// transport (BLE/NFC/USB) and are therefore attacker- or noise-reachable.
///
/// Every case here must produce a `WscdError`, never a panic and never a
/// wrong-but-plausible parse. A panic across the UniFFI boundary is not a
/// catchable exception in the host app — it aborts or poisons a lock — so
/// "returns an error" is the actual security property, not a nicety.
#[cfg(test)]
mod malformed_response_tests {
    use super::*;

    fn attested_auth_data(cred_id_len: u16, trailing: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 32];
        buf.push(0x40); // AT
        buf.extend_from_slice(&[0, 0, 0, 1]);
        buf.extend_from_slice(&[0u8; 16]); // aaguid
        buf.push((cred_id_len >> 8) as u8);
        buf.push((cred_id_len & 0xFF) as u8);
        buf.extend_from_slice(trailing);
        buf
    }

    fn response_with_auth_data(auth_data: Vec<u8>) -> Vec<u8> {
        let att_obj = Value::Map(vec![
            (int_key(1), Value::Text("none".into())),
            (int_key(2), Value::Bytes(auth_data)),
            (int_key(3), Value::Map(vec![])),
        ]);
        let mut response = vec![0x00u8];
        response.extend(encode_value(&att_obj));
        response
    }

    /// A `credIdLen` larger than the bytes that follow it is the classic
    /// length-prefix overread. The parser slices `auth_data` at offsets
    /// derived from this field, so an unchecked one is an out-of-bounds
    /// panic on a hostile or merely truncated response.
    #[test]
    fn attested_credential_data_length_prefix_cannot_overrun() {
        for (declared, trailing) in [(0xFFFFu16, vec![1, 2, 3]), (64, vec![0u8; 8]), (1, vec![])] {
            let response = response_with_auth_data(attested_auth_data(declared, &trailing));
            assert!(
                parse_make_credential_response(&response).is_err(),
                "credIdLen {declared} with {} trailing bytes must be rejected",
                trailing.len()
            );
        }
    }

    #[test]
    fn truncated_and_flagless_auth_data_is_rejected() {
        // Shorter than the fixed 37-byte header.
        for len in [0usize, 1, 32, 36] {
            assert!(
                parse_make_credential_response(&response_with_auth_data(vec![0u8; len])).is_err()
            );
        }

        // Long enough, but the AT flag is clear: there is no attested
        // credential data to read, and guessing an offset anyway would
        // produce a credential ID made of whatever followed.
        let mut no_at = vec![0u8; 32];
        no_at.push(0x00);
        no_at.extend_from_slice(&[0, 0, 0, 1]);
        no_at.extend_from_slice(&[0u8; 64]);
        assert!(parse_make_credential_response(&response_with_auth_data(no_at)).is_err());

        // Header plus aaguid, but the two credIdLen bytes never arrived.
        let mut cut_before_len = vec![0u8; 32];
        cut_before_len.push(0x40);
        cut_before_len.extend_from_slice(&[0, 0, 0, 1]);
        cut_before_len.extend_from_slice(&[0u8; 16]);
        assert!(parse_make_credential_response(&response_with_auth_data(cut_before_len)).is_err());
    }

    #[test]
    fn responses_that_are_not_shaped_like_responses_are_rejected() {
        assert!(parse_make_credential_response(&[]).is_err());
        assert!(parse_get_assertion_response(&[]).is_err());
        // Status byte present, body is not CBOR / not a map.
        assert!(parse_make_credential_response(&[0x00, 0xff]).is_err());
        assert!(parse_get_assertion_response(&[0x00, 0xff]).is_err());
        assert!(
            parse_make_credential_response(&encode_command(0x00, &Value::Text("x".into())))
                .is_err()
        );
        // Well-formed map, but no authData at key 2.
        let empty_map = {
            let mut r = vec![0x00u8];
            r.extend(encode_value(&Value::Map(vec![(
                int_key(1),
                Value::Text("none".into()),
            )])));
            r
        };
        assert!(parse_make_credential_response(&empty_map).is_err());
        assert!(parse_get_assertion_response(&empty_map).is_err());
    }

    /// A well-formed response whose attestation object carries no previewSign
    /// generateKey result at all — what an authenticator without the
    /// extension, or one that silently dropped it for lack of UV, actually
    /// returns. This must be an error naming the extension, because it is the
    /// single most common real-world failure of this ceremony and the message
    /// is all a field engineer gets.
    #[test]
    fn missing_generate_key_result_names_the_extension() {
        let auth_data = {
            let mut buf = vec![0u8; 32];
            buf.push(0x40);
            buf.extend_from_slice(&[0, 0, 0, 1]);
            buf.extend_from_slice(&[0u8; 16]);
            buf.extend_from_slice(&[0, 4]);
            buf.extend_from_slice(b"cred");
            buf.extend(placeholder_cose_key());
            buf
        };
        let err = parse_make_credential_response(&response_with_auth_data(auth_data))
            .expect_err("no generateKey output must not parse as success");
        assert!(
            format!("{err}").contains("previewSign"),
            "error should name the extension, got: {err}"
        );
    }

    /// CTAP2 error statuses must surface as errors carrying the spec's own
    /// name for the status. `0x34` in particular (PIN_AUTH_BLOCKED) is what a
    /// real YubiKey returns when the extension's UV flag and an outer
    /// `pinUvAuthParam` are both sent — a bug this crate has actually hit.
    #[test]
    fn ctap2_error_statuses_are_reported_by_name() {
        for (status, name) in [
            (0x11u8, "CTAP2_ERR_CBOR_UNEXPECTED_TYPE"),
            (0x19, "CTAP2_ERR_UNSUPPORTED_EXTENSION"),
            (0x26, "CTAP2_ERR_UNSUPPORTED_ALGORITHM"),
            (0x31, "CTAP2_ERR_PIN_INVALID"),
            (0x34, "CTAP2_ERR_PIN_AUTH_BLOCKED"),
        ] {
            let err = split_status(&[status]).expect_err("non-zero status must be an error");
            let text = format!("{err}");
            assert!(text.contains(name), "status {status:#04x}: got {text}");
            assert!(
                text.contains(&format!("{status:02x}")),
                "status {status:#04x} should appear numerically too: {text}"
            );
        }
        // An unrecognised status still reports its numeric value.
        assert!(format!("{}", split_status(&[0x7f]).unwrap_err()).contains("7f"));
        assert!(split_status(&[]).is_err());
        assert!(split_status(&[0x00]).is_ok());
    }

    /// `extract_previewsign_signature` reaching a response that has the ED
    /// flag but not the payload behind it.
    #[test]
    fn signature_extraction_rejects_incomplete_extension_output() {
        let with_extensions = |ext: Value| {
            let mut buf = vec![0u8; 32];
            buf.push(0x80); // ED, no AT
            buf.extend_from_slice(&[0, 0, 0, 1]);
            buf.extend(encode_value(&ext));
            buf
        };

        // ED set but the extensions bytes are garbage.
        let mut garbage = vec![0u8; 32];
        garbage.push(0x80);
        garbage.extend_from_slice(&[0, 0, 0, 1]);
        garbage.extend_from_slice(&[0xff, 0xff]);
        assert!(extract_previewsign_signature(&garbage).is_err());

        // Extensions map present, but a different extension.
        assert!(
            extract_previewsign_signature(&with_extensions(Value::Map(vec![(
                Value::Text("hmac-secret".into()),
                Value::Bytes(vec![1, 2, 3]),
            )])))
            .is_err()
        );

        // previewSign present but not a map.
        assert!(
            extract_previewsign_signature(&with_extensions(Value::Map(vec![(
                Value::Text("previewSign".into()),
                Value::Bytes(vec![1, 2, 3]),
            )])))
            .is_err()
        );

        // previewSign map present, but key 6 (the signature) is missing -
        // exactly what a generateKey-only output looks like.
        assert!(
            extract_previewsign_signature(&with_extensions(Value::Map(vec![(
                Value::Text("previewSign".into()),
                Value::Map(vec![(int_key(3), int_key(ARKG_P256_ESP256))]),
            )])))
            .is_err()
        );
    }
}

#[cfg(test)]
mod bls_keybind_tests {
    use super::*;

    /// The real 5.8.1-alpha0 `generateKey` public key, verbatim.
    const REAL_COSE_KEY: &str = "a50102033a00010048203a00010040215830034afe67442f9e3be5db11617ad616f11daa37f4eb649602953779c5c7a0c47f8e925bda6dd42bf6034704e43f5ebafa2258300de0727387be67502d02bf70a2bef0618d2b3af718a259b4e1ffab748f52f98bb6292bb3093fa74dbee33763151b3781";
    const REAL_X: &str = "034afe67442f9e3be5db11617ad616f11daa37f4eb649602953779c5c7a0c47f8e925bda6dd42bf6034704e43f5ebafa";
    const REAL_Y: &str = "0de0727387be67502d02bf70a2bef0618d2b3af718a259b4e1ffab748f52f98bb6292bb3093fa74dbee33763151b3781";

    fn cose_key(crv: i64, x: Vec<u8>, y: Option<Vec<u8>>) -> Vec<u8> {
        let mut entries = vec![
            (int_key(1), int_key(2)),
            (int_key(3), int_key(ECSDSA_BLS12381_BP1_SHA256_SEC1)),
            (int_key(-1), int_key(crv)),
            (Value::Integer((-2).into()), Value::Bytes(x)),
        ];
        if let Some(y) = y {
            entries.push((Value::Integer((-3).into()), Value::Bytes(y)));
        }
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&Value::Map(entries), &mut buf).unwrap();
        buf
    }

    /// Decodes what a real authenticator actually sends. This is the case an
    /// earlier version got wrong: it read `-2` alone and treated those 48
    /// octets as a compressed point, which is the right length with the right
    /// leading bytes and fails only at proof verification.
    #[test]
    fn decodes_the_real_authenticator_key() {
        let (x, y) =
            decode_cose_bls12381_g1_public_key(&hex::decode(REAL_COSE_KEY).unwrap()).unwrap();
        assert_eq!(hex::encode(&x), REAL_X);
        assert_eq!(hex::encode(&y), REAL_Y);
    }

    /// The real capture reports the placeholder curve id, not 13, so
    /// accepting only 13 would reject every key a real token produces.
    #[test]
    fn the_real_key_uses_the_placeholder_curve_id() {
        let raw = hex::decode(REAL_COSE_KEY).unwrap();
        let value: Value = ciborium::de::from_reader(raw.as_slice()).unwrap();
        let crv = get_value_by_int(value.as_map().unwrap(), -1)
            .and_then(|v| v.as_integer())
            .and_then(|i| i64::try_from(i).ok())
            .unwrap();
        assert_eq!(crv, COSE_CRV_BLS12_381_G1_PLACEHOLDER);
    }

    #[test]
    fn accepts_either_curve_id() {
        let x = hex::decode(REAL_X).unwrap();
        let y = hex::decode(REAL_Y).unwrap();
        for crv in [COSE_CRV_BLS12_381_G1, COSE_CRV_BLS12_381_G1_PLACEHOLDER] {
            assert!(
                decode_cose_bls12381_g1_public_key(&cose_key(crv, x.clone(), Some(y.clone())))
                    .is_ok()
            );
        }
    }

    #[test]
    fn rejects_a_different_curve() {
        // crv 1 is P-256: a key on the wrong curve must not be accepted.
        let x = hex::decode(REAL_X).unwrap();
        let y = hex::decode(REAL_Y).unwrap();
        assert!(decode_cose_bls12381_g1_public_key(&cose_key(1, x, Some(y))).is_err());
    }

    /// A key with no `-3` is not this format. Silently accepting it is how
    /// the single-compressed-point assumption survived as long as it did.
    #[test]
    fn rejects_a_key_with_no_y_coordinate() {
        let x = hex::decode(REAL_X).unwrap();
        assert!(decode_cose_bls12381_g1_public_key(&cose_key(13, x, None)).is_err());
    }

    #[test]
    fn rejects_wrong_length_coordinates() {
        let x = hex::decode(REAL_X).unwrap();
        let y = hex::decode(REAL_Y).unwrap();
        for len in [0usize, 32, 47, 49, 96] {
            assert!(
                decode_cose_bls12381_g1_public_key(&cose_key(13, vec![0u8; len], Some(y.clone())))
                    .is_err(),
                "{len}-octet x was accepted"
            );
            assert!(
                decode_cose_bls12381_g1_public_key(&cose_key(13, x.clone(), Some(vec![0u8; len])))
                    .is_err(),
                "{len}-octet y was accepted"
            );
        }
    }

    #[test]
    fn rejects_malformed_input() {
        assert!(decode_cose_bls12381_g1_public_key(&[]).is_err());
        assert!(decode_cose_bls12381_g1_public_key(&[0x01, 0x02, 0x03]).is_err());
    }

    #[test]
    fn signature_must_be_two_raw_scalars() {
        let sig = vec![0x5au8; BLS12381_SCHNORR_SIGNATURE_LEN];
        assert_eq!(validate_bls12381_schnorr_signature(&sig).unwrap(), sig);
        for len in [0, 63, 65, 71] {
            assert!(
                validate_bls12381_schnorr_signature(&vec![0u8; len][..]).is_err(),
                "{len}-octet signature was accepted"
            );
        }
    }

    /// A DER-encoded ECDSA signature must not pass as a Schnorr one. Real
    /// DER signatures are typically 70-72 octets, but a short one can land
    /// on 64 - the length check alone would accept it, which is worth
    /// knowing rather than assuming otherwise.
    #[test]
    fn der_and_raw_are_not_interchangeable() {
        let der = [
            0x30, 0x44, 0x02, 0x20, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        ];
        assert!(validate_bls12381_schnorr_signature(&der).is_err());
        assert!(der_signature_to_raw(&[0x5au8; 64], crate::types::Algorithm::ES256).is_err());
    }
}
