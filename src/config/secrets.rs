use std::collections::BTreeMap;
use std::fmt;

use crate::OmniCacheProxyError;

/// Wrapper for secret values that prevents accidental plaintext formatting in logs/errors.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Separate credentials injected out-of-band (never stored in cache keys, UI, or logs).
#[derive(Clone, Debug)]
pub struct StorageCredentials {
    pub access_key_id: SecretString,
    pub secret_access_key: SecretString,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminScope {
    ReadOnly,
    RefreshRoutes(Vec<String>),
}

#[derive(Clone, Debug)]
pub struct AdminTokenEntry {
    pub token_id: String,
    pub secret: SecretString,
    pub scope: AdminScope,
}

/// Rotating signing keys (`kid` -> key bytes) for PyPI/LFS sealed tokens across replicas.
#[derive(Clone)]
pub struct SigningKeyRing {
    pub active_kid: String,
    pub keys: BTreeMap<String, Vec<u8>>,
}

impl fmt::Debug for SigningKeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKeyRing")
            .field("active_kid", &self.active_kid)
            .field("kids", &self.keys.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl SigningKeyRing {
    pub fn active_key(&self) -> Option<(&str, &[u8])> {
        self.keys
            .get(&self.active_kid)
            .map(|key| (self.active_kid.as_str(), key.as_slice()))
    }

    pub fn verify_key(&self, kid: &str) -> Option<&[u8]> {
        self.keys.get(kid).map(Vec::as_slice)
    }
}

/// Loads a secret from `<var_name>_FILE` (trimmed UTF-8 file contents, preferred for mounted
/// Kubernetes/Docker secrets) or falls back to the plain `<var_name>` environment variable.
pub fn load_secret_env_or_file(
    var_name: &str,
) -> Result<Option<SecretString>, OmniCacheProxyError> {
    let file_var = format!("{var_name}_FILE");
    if let Ok(path) = std::env::var(&file_var) {
        let trimmed_path = path.trim();
        if !trimmed_path.is_empty() {
            let content = std::fs::read_to_string(trimmed_path)
                .map_err(|e| OmniCacheProxyError::io("read secret file", e))?;
            let val = content.trim();
            if val.is_empty() {
                return Err(OmniCacheProxyError::EmptySecret);
            }
            return Ok(Some(SecretString::new(val.to_owned())));
        }
    }
    if let Ok(val) = std::env::var(var_name) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Ok(Some(SecretString::new(trimmed.to_owned())));
        }
    }
    Ok(None)
}

/// Parses semicolon-separated scoped admin tokens of the form:
/// `token_id:secret=scope1,scope2;other_id:other_secret=read_only`
///
/// Recognized scope values:
/// - `read_only` -> `AdminScope::ReadOnly`
/// - `*`, `gc:*`, or `<ecosystem>:<route_id>` -> `AdminScope::RefreshRoutes(...)`
pub fn parse_scoped_admin_tokens(raw: &str) -> Result<Vec<AdminTokenEntry>, OmniCacheProxyError> {
    let mut entries = Vec::new();
    for (idx, chunk) in raw.split([';', '\n']).enumerate() {
        let line = chunk.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            return Err(OmniCacheProxyError::InvalidScope {
                entry: idx + 1,
                requirement: "expected `token_id:secret=scopes`",
            });
        };
        let Some((token_id, secret)) = lhs.split_once(':') else {
            return Err(OmniCacheProxyError::InvalidScope {
                entry: idx + 1,
                requirement: "expected `token_id:secret` before `=`",
            });
        };
        let token_id = token_id.trim();
        let secret = secret.trim();
        if token_id.is_empty() || secret.is_empty() {
            return Err(OmniCacheProxyError::InvalidScope {
                entry: idx + 1,
                requirement: "token_id and secret must be non-empty",
            });
        }
        let scopes: Vec<String> = rhs
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        if scopes.is_empty() {
            return Err(OmniCacheProxyError::InvalidScope {
                entry: idx + 1,
                requirement: "at least one scope is required",
            });
        }
        let scope = if scopes.len() == 1 && scopes[0].eq_ignore_ascii_case("read_only") {
            AdminScope::ReadOnly
        } else {
            if scopes.iter().any(|s| s.eq_ignore_ascii_case("read_only")) {
                return Err(OmniCacheProxyError::InvalidScope {
                    entry: idx + 1,
                    requirement: "`read_only` cannot be combined with refresh scopes",
                });
            }
            AdminScope::RefreshRoutes(scopes)
        };
        entries.push(AdminTokenEntry {
            token_id: token_id.to_owned(),
            secret: SecretString::new(secret.to_owned()),
            scope,
        });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_debug_is_redacted() {
        let secret = SecretString::new("ghp_super_secret_token");
        let rendered = format!("{secret:?}");
        assert_eq!(rendered, "[REDACTED]");
        assert!(!rendered.contains("ghp_"));
    }

    #[test]
    fn signing_keyring_debug_exposes_only_kids() {
        let mut keys = BTreeMap::new();
        keys.insert("k1".to_owned(), b"super-secret-bytes".to_vec());
        let ring = SigningKeyRing {
            active_kid: "k1".to_owned(),
            keys,
        };
        let rendered = format!("{ring:?}");
        assert!(rendered.contains("k1"));
        assert!(!rendered.contains("super-secret-bytes"));
    }

    #[test]
    fn parses_scoped_admin_tokens_and_rejects_malformed_entries() {
        let parsed = parse_scoped_admin_tokens(
            "# comment\nci-cargo:tok-1=crates_io:default,pypi:default;ops-gc:tok-2=gc:*\nauditor:tok-3=read_only\n",
        )
        .unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].token_id, "ci-cargo");
        assert_eq!(
            parsed[0].scope,
            AdminScope::RefreshRoutes(vec!["crates_io:default".into(), "pypi:default".into()])
        );
        assert_eq!(
            parsed[1].scope,
            AdminScope::RefreshRoutes(vec!["gc:*".into()])
        );
        assert_eq!(parsed[2].scope, AdminScope::ReadOnly);

        assert!(parse_scoped_admin_tokens("missing-equals").is_err());
        assert!(parse_scoped_admin_tokens("nocolon=read_only").is_err());
        assert!(parse_scoped_admin_tokens("id:sec=").is_err());
        assert!(parse_scoped_admin_tokens("id:sec=read_only,gc:*").is_err());
    }
}
