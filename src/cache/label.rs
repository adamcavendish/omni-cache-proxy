//! The display metadata persisted beside the opaque key hash. Only public
//! protocol identifiers can be retained, independently of the admin API.
use super::CacheKey;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Label {
    pub ecosystem: String,
    pub route_id: String,
    pub surface: String,
    pub resource: String,
}

impl Label {
    pub(super) fn from_key(key: &CacheKey) -> Option<Self> {
        if key.share_scope != "public"
            || key.route_id.len() > 96
            || key.surface.len() > 64
            || key.ecosystem.len() > 32
        {
            return None;
        }
        // Never retain request queries, signed redirects, opaque LFS actions,
        // representation headers or the integrity tag as part of a display name.
        let path = key
            .resource_id
            .split(['?', '#', '|'])
            .next()
            .unwrap_or_default();
        let path = path.split_once("/sha256:").map_or(path, |(name, _)| name);
        let public_name = key.ecosystem != "github"
            && path.len() <= 256
            && !path.contains("://")
            && path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~/:@+!=,".contains(&b));
        Some(Self {
            ecosystem: key.ecosystem.clone(),
            route_id: key.route_id.clone(),
            surface: key.surface.clone(),
            resource: if public_name {
                path.into()
            } else {
                String::new()
            },
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn display_names_exclude_credentials_and_opaque_github_resources() {
        let mut key = CacheKey {
            contract_version: 1,
            ecosystem: "npm".into(),
            route_id: "default".into(),
            surface: "tarball".into(),
            share_scope: "public".into(),
            resource_id: "@org/name/-/name-1.0.tgz?signature=secret".into(),
            representation: "secret".into(),
        };
        assert_eq!(
            Label::from_key(&key).unwrap().resource,
            "@org/name/-/name-1.0.tgz"
        );
        key.ecosystem = "github".into();
        assert!(Label::from_key(&key).unwrap().resource.is_empty());
        key.share_scope = "private".into();
        assert!(Label::from_key(&key).is_none());
    }
}
