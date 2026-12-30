use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::OmniCacheProxyError;
use crate::config::secrets::SigningKeyRing;

type HmacSha256 = Hmac<Sha256>;
static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Encrypted + HMAC-authenticated Git LFS download action callback bound to
/// `(route_id, repo_scope, oid, size, exp)`.
///
/// Encrypting the payload ensures upstream pre-signed CDN URLs and private LFS
/// action headers are opaque in callback URLs and never leak into logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedLfsAction {
    pub route_id: String,
    pub repo_scope: String,
    pub oid: String,
    pub size: u64,
    pub download_href: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub download_headers: BTreeMap<String, String>,
    pub is_anonymous: bool,
    pub exp: i64,
}

fn xor_keystream(key_bytes: &[u8], nonce: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut counter: u32 = 0;
    for chunk in data.chunks(32) {
        let mut hasher = Sha256::new();
        hasher.update(b"ocp-lfs-enc-v1");
        hasher.update(key_bytes);
        hasher.update(nonce);
        hasher.update(counter.to_be_bytes());
        let block = hasher.finalize();
        for (b, k) in chunk.iter().zip(block.iter()) {
            out.push(b ^ k);
        }
        counter = counter.wrapping_add(1);
    }
    out
}

pub fn seal_lfs_action(
    keyring: &SigningKeyRing,
    payload: &SealedLfsAction,
) -> Result<String, OmniCacheProxyError> {
    let (kid, key_bytes) = keyring
        .active_key()
        .ok_or(OmniCacheProxyError::NoActiveKey)?;
    let json = serde_json::to_vec(payload).expect("SealedLfsAction serialization infallible");

    let seq = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut nonce_hasher = Sha256::new();
    nonce_hasher.update(b"ocp-lfs-nonce-v1");
    nonce_hasher.update(key_bytes);
    nonce_hasher.update(seq.to_be_bytes());
    nonce_hasher.update(&json);
    let nonce_full = nonce_hasher.finalize();
    let nonce = &nonce_full[..16];

    let ciphertext = xor_keystream(key_bytes, nonce, &json);
    let b64_nonce = URL_SAFE_NO_PAD.encode(nonce);
    let b64_ct = URL_SAFE_NO_PAD.encode(ciphertext);
    let signing_input = format!("lfs1.{kid}.{b64_nonce}.{b64_ct}");

    let mut mac = HmacSha256::new_from_slice(key_bytes).expect("HMAC accepts any key length");
    mac.update(signing_input.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{kid}.{b64_nonce}.{b64_ct}.{sig}"))
}

pub fn verify_lfs_action(
    keyring: &SigningKeyRing,
    token: &str,
    expected_route_id: &str,
    now_secs: i64,
) -> Result<SealedLfsAction, OmniCacheProxyError> {
    let mut parts = token.split('.');
    let kid = parts.next().ok_or(OmniCacheProxyError::MalformedToken)?;
    let b64_nonce = parts.next().ok_or(OmniCacheProxyError::MalformedToken)?;
    let b64_ct = parts.next().ok_or(OmniCacheProxyError::MalformedToken)?;
    let b64_sig = parts.next().ok_or(OmniCacheProxyError::MalformedToken)?;
    if parts.next().is_some()
        || kid.is_empty()
        || b64_nonce.is_empty()
        || b64_ct.is_empty()
        || b64_sig.is_empty()
    {
        return Err(OmniCacheProxyError::MalformedToken);
    }

    let key_bytes = keyring
        .verify_key(kid)
        .ok_or(OmniCacheProxyError::UnknownKid)?;
    let expected_sig = URL_SAFE_NO_PAD
        .decode(b64_sig)
        .map_err(|_| OmniCacheProxyError::MalformedToken)?;

    let signing_input = format!("lfs1.{kid}.{b64_nonce}.{b64_ct}");
    let mut mac = HmacSha256::new_from_slice(key_bytes).expect("HMAC accepts any key length");
    mac.update(signing_input.as_bytes());
    mac.verify_slice(&expected_sig)
        .map_err(|_| OmniCacheProxyError::InvalidSignature)?;

    let nonce = URL_SAFE_NO_PAD
        .decode(b64_nonce)
        .map_err(|_| OmniCacheProxyError::MalformedToken)?;
    if nonce.len() != 16 {
        return Err(OmniCacheProxyError::MalformedToken);
    }
    let ciphertext = URL_SAFE_NO_PAD
        .decode(b64_ct)
        .map_err(|_| OmniCacheProxyError::MalformedToken)?;
    let plaintext = xor_keystream(key_bytes, &nonce, &ciphertext);
    let payload: SealedLfsAction =
        serde_json::from_slice(&plaintext).map_err(|_| OmniCacheProxyError::MalformedToken)?;

    if payload.route_id != expected_route_id {
        return Err(OmniCacheProxyError::RouteMismatch);
    }
    if now_secs >= payload.exp {
        return Err(OmniCacheProxyError::TokenExpired);
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ring() -> SigningKeyRing {
        let mut keys = BTreeMap::new();
        keys.insert("k1".into(), b"lfs-signing-key-gen-1".to_vec());
        keys.insert("k2".into(), b"lfs-signing-key-gen-2".to_vec());
        SigningKeyRing {
            active_kid: "k2".into(),
            keys,
        }
    }

    #[test]
    fn encrypts_seals_rotates_and_rejects_tamper_expiry_or_wrong_route() {
        let mut old_ring = test_ring();
        old_ring.active_kid = "k1".into();
        let new_ring = test_ring();

        let mut hdrs = BTreeMap::new();
        hdrs.insert("Authorization".into(), "Bearer super-secret-lfs-tok".into());
        let action = SealedLfsAction {
            route_id: "default".into(),
            repo_scope: "org/private-repo".into(),
            oid: "a".repeat(64),
            size: 1234,
            download_href: "https://objects.githubusercontent.com/signed?X-Amz-Signature=deadbeef"
                .into(),
            download_headers: hdrs,
            is_anonymous: false,
            exp: 2_000,
        };

        let token = seal_lfs_action(&old_ring, &action).unwrap();
        // Plaintext secret and signed URL must NOT appear anywhere in the token!
        assert!(!token.contains("super-secret-lfs-tok"));
        assert!(!token.contains("deadbeef"));

        // Rotated key ring (active=k2, fallback=k1) verifies cleanly.
        let decoded = verify_lfs_action(&new_ring, &token, "default", 1_500).unwrap();
        assert_eq!(decoded, action);

        // Wrong route fails closed.
        assert_eq!(
            verify_lfs_action(&new_ring, &token, "other", 1_500),
            Err(OmniCacheProxyError::RouteMismatch)
        );
        // Expired fails closed.
        assert_eq!(
            verify_lfs_action(&new_ring, &token, "default", 2_000),
            Err(OmniCacheProxyError::TokenExpired)
        );
        // Tampered ciphertext/signature fails closed.
        let mut tampered = token.clone();
        tampered.pop();
        tampered.push(if token.ends_with('A') { 'B' } else { 'A' });
        assert!(verify_lfs_action(&new_ring, &tampered, "default", 1_500).is_err());
    }
}
