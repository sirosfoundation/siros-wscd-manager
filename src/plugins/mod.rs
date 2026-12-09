#[cfg(feature = "plugin-android-keystore")]
pub mod android_keystore;
#[cfg(feature = "plugin-apple-se")]
pub mod apple_secure_enclave;
#[cfg(feature = "plugin-fido2")]
pub mod fido2_sign;
pub mod softkey;

#[cfg(feature = "plugin-r2ps")]
pub mod r2ps;

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::error::{Result, WscdError};
use crate::types::{FactorKind, KeyId, LifecycleState, LifecycleStatus, RegistrationOutcome};

/// Per-context lifecycle bookkeeping shared by the softkey and fido2
/// plugins: which keys back a registered context, what TS12 factor it
/// registered with, and when it last changed state. Factored out of both
/// plugins (siros-wscd-manager#136) where it was declared and used
/// near-identically. R2PS keeps its own narrower, non-`Serialize` variant
/// of this type (it has no local `key_ids` - the keys it tracks live on
/// the remote HSM - and never persists its lifecycle map to a container
/// blob), so it is not shared here.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct LifecycleContext {
    pub(crate) factor_kind: FactorKind,
    pub(crate) state: LifecycleState,
    pub(crate) updated_at: i64,
    pub(crate) key_ids: Vec<KeyId>,
}

/// Shared `lifecycle_status()` body for every plugin that keeps its
/// contexts in a `HashMap<String, _>` keyed by context id: look up
/// `context_id` and report its factor kind / state / timestamp, or
/// `KeyNotFound` if there is no such context. Takes the already-extracted
/// fields rather than a `&LifecycleContext` so R2PS's distinct lifecycle
/// context type (see [`LifecycleContext`]'s doc comment) can share this
/// too instead of needing its own copy of this logic.
pub(crate) fn lifecycle_status_fields(
    plugin_id: &str,
    context_id: &str,
    found: Option<(FactorKind, LifecycleState, i64)>,
) -> Result<LifecycleStatus> {
    let (factor_kind, state, updated_at) = found.ok_or_else(|| WscdError::KeyNotFound {
        kid: context_id.to_string(),
    })?;
    Ok(LifecycleStatus {
        context_id: context_id.to_string(),
        plugin_id: plugin_id.to_string(),
        factor_kind,
        state,
        updated_at,
    })
}

/// Shared `activate_lifecycle()` body for the softkey and fido2 plugins:
/// move the named context straight to `Active` and stamp `now`. Returns
/// `KeyNotFound` if the context doesn't exist.
pub(crate) fn activate_lifecycle_context(
    lifecycle: &mut HashMap<String, LifecycleContext>,
    context_id: &str,
    now: i64,
) -> Result<()> {
    let ctx = lifecycle
        .get_mut(context_id)
        .ok_or_else(|| WscdError::KeyNotFound {
            kid: context_id.to_string(),
        })?;
    ctx.state = LifecycleState::Active;
    ctx.updated_at = now;
    Ok(())
}

/// Shared `rotate_lifecycle()` prefix for the softkey and fido2 plugins:
/// look up the context, append the freshly generated `new_kid` to its
/// `key_ids`, and stamp `now`. Returns the context so the caller can
/// finish applying its OWN state-transition rule and build the
/// `RotationOutcome` - rotation's effect on `state` genuinely differs
/// between the two: fido2 (like r2ps, which has its own, differently-
/// shaped rotate path) resets `state` to `Registered`, so a rotated
/// context always needs a fresh `activate_lifecycle` call; softkey leaves
/// `state` untouched, so a context that was `Active` stays `Active`
/// straight through a rotation. That's a real behavioral difference
/// between the plugins (not just duplicated boilerplate), so it's kept
/// explicit at each call site rather than folded into this helper.
pub(crate) fn rotate_lifecycle_push_key<'a>(
    lifecycle: &'a mut HashMap<String, LifecycleContext>,
    context_id: &str,
    new_kid: KeyId,
    now: i64,
) -> Result<&'a mut LifecycleContext> {
    let ctx = lifecycle
        .get_mut(context_id)
        .ok_or_else(|| WscdError::KeyNotFound {
            kid: context_id.to_string(),
        })?;
    ctx.key_ids.push(new_kid);
    ctx.updated_at = now;
    Ok(ctx)
}

/// Shared `register_lifecycle()` tail for the softkey and fido2 plugins,
/// run after each has generated `new_kid` under its own key-generation
/// path (which differs per plugin and stays at the call site).
///
/// Re-registering an already-registered context (Enroll tapped again
/// without an intervening Destroy - confirmed to happen during real
/// testing, e.g. after a stuck busy flag made Destroy unreachable) used to
/// just overwrite `key_ids` with the newest key, silently orphaning
/// whatever key(s) the old context pointed at: they stayed in the
/// plugin's key store forever since `destroy_lifecycle` only ever looks at
/// the CURRENT context's `key_ids`. `purge_stale_keys` is called with the
/// old context's `key_ids` (if any) before they're overwritten, so the
/// caller can remove them from its own key store first and re-registering
/// behaves like an implicit destroy-then-register that never leaks keys.
pub(crate) fn register_lifecycle_context(
    lifecycle: &mut HashMap<String, LifecycleContext>,
    context_id: &str,
    factor_kind: FactorKind,
    new_kid: KeyId,
    now: i64,
    purge_stale_keys: impl FnOnce(&[KeyId]),
) -> RegistrationOutcome {
    if let Some(old_ctx) = lifecycle.get(context_id) {
        purge_stale_keys(&old_ctx.key_ids);
    }
    lifecycle.insert(
        context_id.to_string(),
        LifecycleContext {
            factor_kind,
            state: LifecycleState::Registered,
            updated_at: now,
            key_ids: vec![new_kid],
        },
    );
    RegistrationOutcome {
        context_id: context_id.to_string(),
        state: LifecycleState::Registered,
    }
}

/// Derives a plugin key identifier from the key's public JWK: the RFC 7638
/// JWK thumbprint (SHA-256 over the canonical required members, base64url
/// without padding).
///
/// # Why a fingerprint, and why not a counter or a random id
///
/// Both the FIDO2 and softkey plugins used to mint identifiers from a
/// per-plugin counter (`fido-0`, `sw-1`, ...). A counter is a shared
/// allocator, and the key metadata it numbers is synchronised between every
/// device on an account - so two devices enrolling while unsynchronised both
/// start from the same value and mint the *same identifier for different
/// keys*: an id collision, one key silently unaddressable while still listed.
/// That was first replaced by 128 random bits behind a plugin prefix, which
/// removed the allocator.
///
/// A thumbprint keeps that property (no coordination, no allocator) and adds
/// two more. The identifier is *verifiable*: anyone holding the JWK can
/// recompute it, so a `kid` in a credential's key binding or in the
/// synchronised key metadata can be checked against the key it claims to
/// name instead of trusted. And it is what a JWK `kid` conventionally is
/// (RFC 7638 §3), so consumers that key on public-key fingerprints - the
/// wallet frontend among them - need no mapping. Plugin prefixes are gone:
/// two different keys cannot share a thumbprint, so the id spaces cannot
/// collide across plugins, and nothing parsed the prefix.
///
/// Identifiers minted under the earlier schemes stay valid: every plugin
/// keys its store by the stored string, and the manager's `key_bindings`
/// map does the same, so existing containers load unchanged. Only the
/// R2PS plugin keeps its own identifiers, which the remote service assigns.
pub(crate) fn jwk_thumbprint(jwk: &serde_json::Value) -> crate::error::Result<String> {
    use base64ct::{Base64UrlUnpadded, Encoding};
    use sha2::{Digest, Sha256};

    let kty = jwk
        .get("kty")
        .and_then(|v| v.as_str())
        .ok_or_else(|| crate::error::WscdError::Plugin("JWK has no kty".into()))?;
    // RFC 7638 §3.2: the required members of the key type, in lexicographic
    // order, with no whitespace. Built by hand: serde_json's map may or may
    // not preserve insertion order depending on features pulled in by other
    // crates, and canonical form must not depend on that.
    //
    // The member sets, per key type:
    // - EC: `crv`, `kty`, `x`, `y` (RFC 7518 §6.2).
    // - OKP: `crv`, `kty`, `x` (RFC 8037 §2 — an Ed448 key is `crv`
    //   `Ed448` with the same single `x` member as Ed25519, so one set
    //   covers both curves).
    // - AKP: `alg`, `kty`, `pub` (RFC 9964 §6: all three are REQUIRED
    //   members for an AKP thumbprint, in that lexicographic order —
    //   `alg` is not optional here the way it is for RSA, because an
    //   AKP public key is raw bytes whose meaning only `alg` fixes).
    // - RSA: `e`, `kty`, `n`. oct: `k`, `kty` (RFC 7638 §3.2 examples).
    let members: &[&str] = match kty {
        "EC" => &["crv", "kty", "x", "y"],
        "OKP" => &["crv", "kty", "x"],
        "AKP" => &["alg", "kty", "pub"],
        "RSA" => &["e", "kty", "n"],
        "oct" => &["k", "kty"],
        other => {
            return Err(crate::error::WscdError::Plugin(format!(
                "cannot compute a thumbprint for kty {other}"
            )))
        }
    };
    let mut canonical = String::from("{");
    for (i, name) in members.iter().enumerate() {
        let value = jwk.get(name).and_then(|v| v.as_str()).ok_or_else(|| {
            crate::error::WscdError::Plugin(format!("JWK of kty {kty} is missing {name}"))
        })?;
        if i > 0 {
            canonical.push(',');
        }
        // Member names and values are base64url / curve names / key types:
        // plain JSON strings with nothing to escape. Both serializations
        // are reported as errors rather than unwrapped: this is library
        // code, and a serializer failure (however unreachable for a
        // `&str`) must surface, not panic.
        let (serialized_name, serialized_value) =
            (serde_json::to_string(name), serde_json::to_string(value));
        let (serialized_name, serialized_value) = match (serialized_name, serialized_value) {
            (Ok(n), Ok(v)) => (n, v),
            _ => {
                return Err(crate::error::WscdError::Plugin(format!(
                    "cannot canonically serialize the {name} member of a {kty} JWK"
                )))
            }
        };
        canonical.push_str(&serialized_name);
        canonical.push(':');
        canonical.push_str(&serialized_value);
    }
    canonical.push('}');
    let digest = Sha256::digest(canonical.as_bytes());
    Ok(Base64UrlUnpadded::encode_string(&digest))
}

#[cfg(test)]
mod kid_tests {
    use super::jwk_thumbprint;

    /// RFC 7638 §3.1's worked example, byte for byte.
    #[test]
    fn matches_the_rfc_7638_example() {
        let jwk = serde_json::json!({
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB",
            "alg": "RS256",
            "kid": "2011-04-29"
        });
        assert_eq!(
            jwk_thumbprint(&jwk).unwrap(),
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
        );
    }

    /// Only the required members count: `kid`, `alg`, `use` and ordering of
    /// the input make no difference, so two views of one key agree.
    #[test]
    fn ignores_optional_members_and_input_order() {
        let a = serde_json::json!({"kty": "EC", "crv": "P-256", "x": "AAAA", "y": "BBBB"});
        let b = serde_json::json!({"y": "BBBB", "alg": "ES256", "x": "AAAA", "kid": "old", "crv": "P-256", "kty": "EC", "use": "sig"});
        assert_eq!(jwk_thumbprint(&a).unwrap(), jwk_thumbprint(&b).unwrap());
        // 32 bytes, base64url unpadded.
        assert_eq!(jwk_thumbprint(&a).unwrap().len(), 43);
    }

    #[test]
    fn different_keys_differ_and_broken_jwks_are_errors() {
        let a = serde_json::json!({"kty": "EC", "crv": "P-256", "x": "AAAA", "y": "BBBB"});
        let b = serde_json::json!({"kty": "EC", "crv": "P-256", "x": "AAAA", "y": "BBBC"});
        assert_ne!(jwk_thumbprint(&a).unwrap(), jwk_thumbprint(&b).unwrap());
        let okp = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "AAAA"});
        assert_eq!(jwk_thumbprint(&okp).unwrap().len(), 43);
        assert!(
            jwk_thumbprint(&serde_json::json!({"kty": "EC", "crv": "P-256", "x": "AAAA"})).is_err()
        );
        assert!(jwk_thumbprint(&serde_json::json!({"crv": "P-256"})).is_err());
        assert!(jwk_thumbprint(&serde_json::json!({"kty": "PQC"})).is_err());
    }

    /// RFC 9964 §6 / Appendix A.1: the ML-DSA-44 example's `kid` is that
    /// JWK's AKP thumbprint, byte for byte — over exactly the required
    /// members `alg`, `kty`, `pub`, in RFC 7638 §3.3's lexicographic
    /// order (which puts `alg` first, unlike every other key type this
    /// function handles). The `pub` value is the RFC's own all-zeros-seed
    /// ML-DSA-44 public key, so this also pins the 1312-octet → 1750-char
    /// base64url size class.
    #[test]
    fn matches_the_rfc_9964_akp_example() {
        let pub_ = "unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lhuk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls0k5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQzqPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGccSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu675ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQ";
        assert_eq!(pub_.len(), 1750);
        let jwk = serde_json::json!({
            "kty": "AKP",
            "alg": "ML-DSA-44",
            "pub": pub_,
            "use": "sig",
        });
        assert_eq!(
            jwk_thumbprint(&jwk).unwrap(),
            "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o"
        );
    }

    /// AKP thumbprint member behavior, with synthetic `pub` bytes — the
    /// thumbprint needs only the JWK members, not a real ML-DSA key.
    /// `alg` is a REQUIRED member for AKP (RFC 9964 §3), unlike RSA where
    /// it is optional: a missing `alg` or `pub` must be an error, and
    /// neither `kid`/`use` nor input order may matter.
    #[test]
    fn akp_thumbprint_requires_alg_and_pub_and_ignores_optional_members() {
        let a = serde_json::json!({"kty": "AKP", "alg": "ML-DSA-65", "pub": "AAAA"});
        let b = serde_json::json!({
            "pub": "AAAA", "kid": "old", "use": "sig", "alg": "ML-DSA-65", "kty": "AKP"
        });
        assert_eq!(jwk_thumbprint(&a).unwrap(), jwk_thumbprint(&b).unwrap());
        assert_eq!(jwk_thumbprint(&a).unwrap().len(), 43);

        // A different `pub` — or a different `alg` over the same `pub`,
        // which RFC 9964 §7.4 warns about — is a different key.
        let other_pub = serde_json::json!({"kty": "AKP", "alg": "ML-DSA-65", "pub": "AAAB"});
        assert_ne!(
            jwk_thumbprint(&a).unwrap(),
            jwk_thumbprint(&other_pub).unwrap()
        );
        let other_alg = serde_json::json!({"kty": "AKP", "alg": "ML-DSA-87", "pub": "AAAA"});
        assert_ne!(
            jwk_thumbprint(&a).unwrap(),
            jwk_thumbprint(&other_alg).unwrap()
        );

        assert!(jwk_thumbprint(&serde_json::json!({"kty": "AKP", "pub": "AAAA"})).is_err());
        assert!(jwk_thumbprint(&serde_json::json!({"kty": "AKP", "alg": "ML-DSA-65"})).is_err());
    }
}
