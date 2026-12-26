pub mod backend;
pub mod clock;
pub mod engine;
pub mod label;
pub mod ledger;
pub mod s3_sigv4;
pub mod spool;

use serde::{Deserialize, Serialize};

/// Typed cache key produced exclusively by upstream protocol adapters.
///
/// Never embeds credentials, temporary signed URLs, or user identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CacheKey {
    pub contract_version: u32,
    pub ecosystem: String,
    pub route_id: String,
    pub surface: String,
    pub share_scope: String,
    pub resource_id: String,
    pub representation: String,
}

impl CacheKey {
    /// Deterministic SHA-256 hex key used for shard routing and compact ledger storage.
    pub fn ledger_hash(&self) -> String {
        use sha2::{Digest, Sha256};
        let encoded = serde_json::to_vec(self).expect("CacheKey serialization is infallible");
        hex::encode(Sha256::digest(encoded))
    }

    /// Maps this key to a fixed shard index in `0..shard_count`.
    pub fn shard_index(&self, shard_count: u32) -> u32 {
        assert!(shard_count > 0, "shard_count must be >= 1");
        use sha2::{Digest, Sha256};
        let encoded = serde_json::to_vec(self).expect("CacheKey serialization is infallible");
        let digest = Sha256::digest(encoded);
        let prefix = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
        prefix % shard_count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shard_mapping_is_deterministic_and_bounded() {
        let key = CacheKey {
            contract_version: 1,
            ecosystem: "crates_io".into(),
            route_id: "default".into(),
            surface: "crate_archive".into(),
            share_scope: "public".into(),
            resource_id: "serde/1.0.228/sha256:abc".into(),
            representation: "raw".into(),
        };
        let s1 = key.shard_index(16);
        let s2 = key.shard_index(16);
        assert_eq!(s1, s2);
        assert!(s1 < 16);
    }
}
