//! Shared fail-closed checks used at plugin and transport trust boundaries.

use crate::error::{Result, WscdError};
use crate::types::Algorithm;

/// Require the caller's requested algorithm to agree with the algorithm
/// recorded for the key. `EdDSA` and `Ed25519` are the sole compatibility
/// alias: this crate has always used the former to mean the latter.
pub(crate) fn require_algorithm(stored: Algorithm, requested: Algorithm) -> Result<()> {
    let ed25519_alias = matches!(stored, Algorithm::EdDSA | Algorithm::Ed25519)
        && matches!(requested, Algorithm::EdDSA | Algorithm::Ed25519);
    if stored == requested || ed25519_alias {
        return Ok(());
    }
    Err(WscdError::Unsupported {
        plugin: "key operation".to_string(),
        op: format!(
            "requested algorithm {requested} does not match the key's stored algorithm {stored}"
        ),
    })
}

/// Validate an EC JWK's exact coordinate width and SEC1 curve membership.
pub fn validate_ec_public_jwk(jwk: &serde_json::Value, algorithm: Algorithm) -> Result<()> {
    use base64ct::{Base64UrlUnpadded, Encoding as _};

    let coordinate = |name: &str| -> Result<Vec<u8>> {
        let encoded = jwk
            .get(name)
            .and_then(|v| v.as_str())
            .ok_or_else(|| WscdError::Crypto(format!("EC JWK has no {name}")))?;
        Base64UrlUnpadded::decode_vec(encoded)
            .map_err(|e| WscdError::Crypto(format!("invalid EC JWK {name}: {e}")))
    };
    let x = coordinate("x")?;
    let y = coordinate("y")?;
    let mut sec1 = vec![4];
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);
    match algorithm {
        Algorithm::ES256 => p256::PublicKey::from_sec1_bytes(&sec1)
            .map(|_| ())
            .map_err(|e| WscdError::Crypto(format!("invalid P-256 public key: {e}"))),
        Algorithm::ES384 => p384::PublicKey::from_sec1_bytes(&sec1)
            .map(|_| ())
            .map_err(|e| WscdError::Crypto(format!("invalid P-384 public key: {e}"))),
        other => Err(WscdError::Unsupported {
            plugin: "key state".into(),
            op: format!("validate {other} EC public key"),
        }),
    }
}

fn validate_raw_scalars(raw: &[u8], width: usize) -> Result<()> {
    if raw.len() != width * 2 {
        return Err(WscdError::Crypto(format!(
            "ECDSA signature is {} octets, expected exactly {}",
            raw.len(),
            width * 2
        )));
    }
    if raw[..width].iter().all(|b| *b == 0) || raw[width..].iter().all(|b| *b == 0) {
        return Err(WscdError::Crypto(
            "ECDSA r and s must both be nonzero".to_string(),
        ));
    }
    Ok(())
}

/// Validate and canonicalize a raw `r || s` signature under the key's actual
/// curve. Parsing enforces the scalar upper bound; `normalize_s` enforces the
/// JWS/COSE low-S convention.
pub fn canonicalize_ecdsa_raw(raw: &[u8], algorithm: Algorithm) -> Result<Vec<u8>> {
    match algorithm {
        Algorithm::ES256 => {
            validate_raw_scalars(raw, 32)?;
            let signature = p256::ecdsa::Signature::from_slice(raw)
                .map_err(|e| WscdError::Crypto(format!("invalid P-256 ECDSA signature: {e}")))?;
            Ok(signature.normalize_s().to_bytes().to_vec())
        }
        Algorithm::ES384 => {
            validate_raw_scalars(raw, 48)?;
            let signature = p384::ecdsa::Signature::from_slice(raw)
                .map_err(|e| WscdError::Crypto(format!("invalid P-384 ECDSA signature: {e}")))?;
            Ok(signature.normalize_s().to_bytes().to_vec())
        }
        other => Err(WscdError::Crypto(format!(
            "{other} signatures are not raw ECDSA signatures"
        ))),
    }
}

/// Parse a DER ECDSA signature under the key's actual curve, reject zero or
/// out-of-range scalars, and return canonical low-S raw `r || s` bytes.
pub fn canonicalize_ecdsa_der(der: &[u8], algorithm: Algorithm) -> Result<Vec<u8>> {
    let invalid =
        |e: &dyn std::fmt::Display| WscdError::Crypto(format!("invalid DER ECDSA signature: {e}"));
    let raw = match algorithm {
        Algorithm::ES256 => p256::ecdsa::Signature::from_der(der)
            .map(|signature| signature.to_bytes().to_vec())
            .map_err(|e| invalid(&e))?,
        Algorithm::ES384 => p384::ecdsa::Signature::from_der(der)
            .map(|signature| signature.to_bytes().to_vec())
            .map_err(|e| invalid(&e))?,
        other => {
            return Err(WscdError::Crypto(format!(
                "{other} signatures are not DER-encoded ECDSA"
            )))
        }
    };
    canonicalize_ecdsa_raw(&raw, algorithm)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::hazmat::PrehashSigner;

    #[test]
    fn normalizes_high_s_p256_and_p384() {
        let p256_key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let p256_signature: p256::ecdsa::Signature = p256_key.sign_prehash(&[9u8; 32]).unwrap();
        let p256_high = {
            use p256::elliptic_curve::scalar::FromUintUnchecked;
            // Build the other mathematically-valid ECDSA form as n-s.
            let n = p256::Scalar::from_uint_unchecked(p256::U256::from_be_hex(
                "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
            ));
            p256::ecdsa::Signature::from_scalars(*p256_signature.r(), n - *p256_signature.s())
                .unwrap()
        };
        assert_eq!(
            canonicalize_ecdsa_der(p256_high.to_der().as_bytes(), Algorithm::ES256).unwrap(),
            p256_high.normalize_s().to_bytes().to_vec()
        );

        let p384_key = p384::ecdsa::SigningKey::from_slice(&[7u8; 48]).unwrap();
        let p384_signature: p384::ecdsa::Signature = p384_key.sign_prehash(&[9u8; 48]).unwrap();
        let p384_high = {
            use p384::elliptic_curve::scalar::FromUintUnchecked;
            let n = p384::Scalar::from_uint_unchecked(p384::U384::from_be_hex(
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973",
            ));
            p384::ecdsa::Signature::from_scalars(*p384_signature.r(), n - *p384_signature.s())
                .unwrap()
        };
        assert_eq!(
            canonicalize_ecdsa_der(p384_high.to_der().as_bytes(), Algorithm::ES384).unwrap(),
            p384_high.normalize_s().to_bytes().to_vec()
        );
    }

    #[test]
    fn rejects_zero_and_wrong_length_raw_signatures() {
        assert!(canonicalize_ecdsa_raw(&[0u8; 64], Algorithm::ES256).is_err());
        assert!(canonicalize_ecdsa_raw(&[1u8; 63], Algorithm::ES256).is_err());
        assert!(canonicalize_ecdsa_raw(&[1u8; 64], Algorithm::ES384).is_err());
    }
}
