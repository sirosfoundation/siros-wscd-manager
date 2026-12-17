//! Versioned authenticated encryption for imported hardware-plugin state.
//!
//! The host owns the 256-bit key and its persistence (normally the same
//! privatedata-spec wrapping layer as other wallet state). No default key or
//! unauthenticated legacy import is accepted.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Result, WscdError};

const VERSION: u8 = 1;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    version: u8,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
}

fn cipher(key: &[u8]) -> Result<Aes256Gcm> {
    if key.len() != KEY_LEN {
        return Err(WscdError::Crypto(format!(
            "plugin state key is {} octets, expected exactly {KEY_LEN}",
            key.len()
        )));
    }
    let key = Zeroizing::new(key.to_vec());
    Aes256Gcm::new_from_slice(&key)
        .map_err(|e| WscdError::Crypto(format!("invalid plugin state key: {e}")))
}

pub(crate) fn seal(plugin_id: &str, key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = cipher(key)?;
    let mut nonce = Zeroizing::new([0u8; NONCE_LEN]);
    rand::fill(&mut nonce[..]);
    let nonce_ref: &Nonce<aes_gcm::aead::consts::U12> = nonce[..]
        .try_into()
        .map_err(|_| WscdError::Crypto("invalid generated nonce".into()))?;
    let ciphertext = cipher
        .encrypt(
            nonce_ref,
            Payload {
                msg: plaintext,
                aad: format!("siros-wscd-manager/{plugin_id}/state/v{VERSION}").as_bytes(),
            },
        )
        .map_err(|_| WscdError::Crypto("could not authenticate plugin state".into()))?;
    serde_json::to_vec(&Envelope {
        version: VERSION,
        nonce: nonce.to_vec(),
        ciphertext,
    })
    .map_err(|e| WscdError::Serialization(e.to_string()))
}

pub(crate) fn open(plugin_id: &str, key: &[u8], encoded: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let envelope: Envelope = serde_json::from_slice(encoded)
        .map_err(|e| WscdError::Serialization(format!("invalid sealed plugin state: {e}")))?;
    if envelope.version != VERSION {
        return Err(WscdError::Serialization(format!(
            "unsupported plugin state envelope version {}",
            envelope.version
        )));
    }
    if envelope.nonce.len() != NONCE_LEN {
        return Err(WscdError::Crypto(format!(
            "plugin state nonce is {} octets, expected {NONCE_LEN}",
            envelope.nonce.len()
        )));
    }
    let nonce: &Nonce<aes_gcm::aead::consts::U12> = envelope
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| WscdError::Crypto("invalid plugin state nonce".into()))?;
    cipher(key)?
        .decrypt(
            nonce,
            Payload {
                msg: &envelope.ciphertext,
                aad: format!("siros-wscd-manager/{plugin_id}/state/v{VERSION}").as_bytes(),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| {
            WscdError::Crypto(
                "plugin state authentication failed (wrong key or modified state)".into(),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modified_ciphertext_and_wrong_keys_fail_closed() {
        let key = [7u8; KEY_LEN];
        let sealed = seal("fido2", &key, b"state").unwrap();
        assert_eq!(&*open("fido2", &key, &sealed).unwrap(), b"state");
        assert!(open("fido2", &[8u8; KEY_LEN], &sealed).is_err());
        assert!(open("apple-se", &key, &sealed).is_err());

        let mut modified: Envelope = serde_json::from_slice(&sealed).unwrap();
        modified.ciphertext[0] ^= 1;
        assert!(open("fido2", &key, &serde_json::to_vec(&modified).unwrap()).is_err());
        assert!(open("fido2", &key, b"not-json").is_err());
        assert!(seal("fido2", &[0u8; 31], b"state").is_err());
    }
}
