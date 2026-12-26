use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;

use crate::config::secrets::SigningKeyRing;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SealedTokenError {
    #[error("no active signing key configured")]
    NoActiveKey,
    #[error("malformed sealed file token")]
    Malformed,
    #[error("unknown signing key id `{0}`")]
    UnknownKid(String),
    #[error("invalid sealed token signature")]
    InvalidSignature,
    #[error("sealed token expired")]
    Expired,
    #[error("sealed token route mismatch")]
    RouteMismatch,
}

/// Tamper-proof capability reference sealed into a URL path segment:
/// `/pypi/<route>/files/<sealed_token>/<filename>`
///
/// Using a path segment (no query parameters) preserves pip 26.0.1's PEP 658/714
/// `.metadata` sidecar suffixing after fragment stripping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedPypiFileRef {
    pub route_id: String,
    pub upstream_url: String,
    pub filename: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_sha256: Option<String>,
    pub exp: i64,
}

pub fn seal_pypi_file_ref(
    keyring: &SigningKeyRing,
    payload: &SealedPypiFileRef,
) -> Result<String, SealedTokenError> {
    let (kid, key_bytes) = keyring.active_key().ok_or(SealedTokenError::NoActiveKey)?;
    let json = serde_json::to_vec(payload).expect("SealedPypiFileRef serialization infallible");
    let b64_payload = URL_SAFE_NO_PAD.encode(json);
    let signing_input = format!("{kid}.{b64_payload}");

    let mut mac = HmacSha256::new_from_slice(key_bytes).expect("HMAC accepts any key length");
    mac.update(signing_input.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{signing_input}.{sig}"))
}

pub fn verify_pypi_file_ref(
    keyring: &SigningKeyRing,
    token: &str,
    expected_route_id: &str,
    now_secs: i64,
) -> Result<SealedPypiFileRef, SealedTokenError> {
    let mut parts = token.split('.');
    let kid = parts.next().ok_or(SealedTokenError::Malformed)?;
    let b64_payload = parts.next().ok_or(SealedTokenError::Malformed)?;
    let b64_sig = parts.next().ok_or(SealedTokenError::Malformed)?;
    if parts.next().is_some() || kid.is_empty() || b64_payload.is_empty() || b64_sig.is_empty() {
        return Err(SealedTokenError::Malformed);
    }

    let key_bytes = keyring
        .verify_key(kid)
        .ok_or_else(|| SealedTokenError::UnknownKid(kid.to_owned()))?;
    let expected_sig = URL_SAFE_NO_PAD
        .decode(b64_sig)
        .map_err(|_| SealedTokenError::Malformed)?;

    let signing_input = format!("{kid}.{b64_payload}");
    let mut mac = HmacSha256::new_from_slice(key_bytes).expect("HMAC accepts any key length");
    mac.update(signing_input.as_bytes());
    mac.verify_slice(&expected_sig)
        .map_err(|_| SealedTokenError::InvalidSignature)?;

    let json = URL_SAFE_NO_PAD
        .decode(b64_payload)
        .map_err(|_| SealedTokenError::Malformed)?;
    let payload: SealedPypiFileRef =
        serde_json::from_slice(&json).map_err(|_| SealedTokenError::Malformed)?;

    if payload.route_id != expected_route_id {
        return Err(SealedTokenError::RouteMismatch);
    }
    if now_secs >= payload.exp {
        return Err(SealedTokenError::Expired);
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn test_ring() -> SigningKeyRing {
        let mut keys = BTreeMap::new();
        keys.insert("k1".into(), b"secret-key-generation-1".to_vec());
        keys.insert("k2".into(), b"secret-key-generation-2".to_vec());
        SigningKeyRing {
            active_kid: "k2".into(),
            keys,
        }
    }

    #[test]
    fn seals_verifies_rotates_and_rejects_tamper_expiry_or_wrong_route() {
        let mut ring_old = test_ring();
        ring_old.active_kid = "k1".into();
        let ring_new = test_ring();

        let payload = SealedPypiFileRef {
            route_id: "default".into(),
            upstream_url: "https://files.pythonhosted.org/packages/demo-1.0-py3-none-any.whl"
                .into(),
            filename: "demo-1.0-py3-none-any.whl".into(),
            file_sha256: Some("a".repeat(64)),
            metadata_sha256: Some("b".repeat(64)),
            exp: 2_000,
        };

        // Signed with k1 on Replica A, verified on Replica B after rotating active_kid to k2!
        let token = seal_pypi_file_ref(&ring_old, &payload).unwrap();
        assert!(!token.contains('/'));
        assert!(!token.contains('?'));

        let decoded = verify_pypi_file_ref(&ring_new, &token, "default", 1_500).unwrap();
        assert_eq!(decoded, payload);

        // Wrong route rejected
        assert_eq!(
            verify_pypi_file_ref(&ring_new, &token, "other", 1_500),
            Err(SealedTokenError::RouteMismatch)
        );
        // Expired token rejected
        assert_eq!(
            verify_pypi_file_ref(&ring_new, &token, "default", 2_000),
            Err(SealedTokenError::Expired)
        );
        // Tampered token rejected
        let mut tampered = token.clone();
        tampered.push('x');
        assert!(verify_pypi_file_ref(&ring_new, &tampered, "default", 1_500).is_err());
    }
}
