use std::collections::BTreeMap;

use serde::Deserialize;
use url::{Host, Url};

use super::validate_route_id;
use crate::OmniCacheProxyError;

pub type Proxies = BTreeMap<String, ProxyConfig>;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    pub url: String,
    /// Name of a dedicated environment variable containing user:password, or its _FILE variant.
    pub basic_auth_env: Option<String>,
}

impl std::fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyConfig").finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TransportConfig {
    pub default_proxy: Option<String>,
    pub domains: BTreeMap<String, String>,
}

pub(super) fn validate_choice(
    proxies: &Proxies,
    name: &str,
    field: &str,
) -> Result<(), OmniCacheProxyError> {
    if name == "direct" || proxies.contains_key(name) {
        return Ok(());
    }
    Err(OmniCacheProxyError::config(
        field,
        "references an unknown proxy",
    ))
}

impl ProxyConfig {
    pub(crate) fn endpoint(&self, name: &str) -> Result<Url, OmniCacheProxyError> {
        let invalid = || {
            OmniCacheProxyError::config(
                format!("proxies.{name}.url"),
                "must be an HTTP(S) authority without userinfo, path, query or fragment",
            )
        };
        let (_, authority) = self.url.split_once("://").ok_or_else(invalid)?;
        let authority = authority.strip_suffix('/').unwrap_or(authority);
        if authority.is_empty()
            || authority.contains(['@', '/', '\\', '?', '#', '%'])
            || authority.ends_with(':')
            || self
                .url
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(invalid());
        }
        let url = Url::parse(&self.url).map_err(|_| invalid())?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host().is_none()
            || url.port() == Some(0)
        {
            return Err(invalid());
        }
        Ok(url)
    }
}

#[derive(Default)]
pub(crate) struct ProxyRules {
    exact: BTreeMap<String, String>,
    suffixes: BTreeMap<String, String>,
    default: String,
}

impl TransportConfig {
    pub(crate) fn rules(&self, proxies: &Proxies) -> Result<ProxyRules, OmniCacheProxyError> {
        for (name, proxy) in proxies {
            validate_route_id(name, "proxy")?;
            if name == "direct" {
                return Err(OmniCacheProxyError::config(
                    "proxy name",
                    "direct is reserved",
                ));
            }
            proxy.endpoint(name)?;
            if let Some(env) = &proxy.basic_auth_env
                && !env.strip_prefix("OCP_PROXY_").is_some_and(|id| {
                    !id.is_empty()
                        && !env.ends_with("_FILE")
                        && id
                            .bytes()
                            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
                })
            {
                return Err(OmniCacheProxyError::config(
                    format!("proxies.{name}.basic_auth_env"),
                    "must name an OCP_PROXY_ variable without the _FILE suffix",
                ));
            }
        }
        let default = self.default_proxy.as_deref().unwrap_or("direct");
        validate_choice(proxies, default, "transport.default_proxy")?;
        let mut rules = ProxyRules {
            default: default.to_owned(),
            ..Default::default()
        };
        for (pattern, choice) in &self.domains {
            validate_choice(proxies, choice, "transport.domains")?;
            let (raw, table) = match pattern.strip_prefix("*.") {
                Some(suffix) => (suffix, &mut rules.suffixes),
                None => (pattern.as_str(), &mut rules.exact),
            };
            let invalid =
                || OmniCacheProxyError::config("transport.domains", "contains an invalid pattern");
            let Ok(Host::Domain(host)) = Host::parse(raw) else {
                return Err(invalid());
            };
            let host = host.strip_suffix('.').unwrap_or(&host);
            if raw.contains('%')
                || host.len() > 253
                || host.split('.').any(|label| {
                    label.is_empty()
                        || label.len() > 63
                        || label.starts_with('-')
                        || label.ends_with('-')
                        || !label
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                })
            {
                return Err(invalid());
            }
            if table.insert(host.to_owned(), choice.clone()).is_some() {
                return Err(OmniCacheProxyError::config(
                    "transport.domains",
                    "contains a duplicate pattern",
                ));
            }
        }
        Ok(rules)
    }
}

impl ProxyRules {
    /// URL parsing has already normalized case and IDNA. Check only whole DNS labels.
    pub(crate) fn select<'a>(&'a self, route: Option<&'a str>, url: &Url) -> &'a str {
        if let Some(choice) = route {
            return choice;
        }
        if let Some(Host::Domain(host)) = url.host() {
            let mut host = host.strip_suffix('.').unwrap_or(host);
            if let Some(choice) = self.exact.get(host) {
                return choice;
            }
            while let Some((_, suffix)) = host.split_once('.') {
                if let Some(choice) = self.suffixes.get(suffix) {
                    return choice;
                }
                host = suffix;
            }
        }
        &self.default
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    const EXAMPLE: &str = include_str!("../../config.example.toml");

    #[test]
    fn precedence_is_route_then_exact_then_longest_label_suffix_then_default() {
        let cfg = Config::from_toml_str(&format!(
            r#"{EXAMPLE}
[proxies.corp]
url = "http://internal:3128"
[proxies.cdn]
url = "https://cdn.internal"
basic_auth_env = "OCP_PROXY_CDN"
[transport]
default_proxy = "cdn"
[transport.domains]
"*.EXAMPLE.org" = "corp"
"*.files.example.org" = "direct"
"static.files.example.org." = "cdn"
"#
        ))
        .unwrap();
        let rules = cfg.transport.rules(&cfg.proxies).unwrap();
        for (host, expected) in [
            ("example.org", "cdn"),
            ("notexample.org", "cdn"),
            ("EXAMPLE.org.bad", "cdn"),
            ("files.example.org", "corp"),
            ("a.b.files.example.org", "direct"),
            ("STATIC.files.example.org", "cdn"),
            ("a.b.example.org.", "corp"),
            ("127.0.0.1", "cdn"),
        ] {
            let url = Url::parse(&format!("https://{host}:8443/path")).unwrap();
            assert_eq!(rules.select(None, &url), expected, "{host}");
            for choice in ["direct", "corp"] {
                assert_eq!(rules.select(Some(choice), &url), choice);
            }
        }
        assert_eq!(
            TransportConfig::default()
                .rules(&Proxies::default())
                .unwrap()
                .select(None, &Url::parse("https://github.com").unwrap()),
            "direct"
        );
    }

    #[test]
    fn all_route_types_accept_direct_and_require_known_names() {
        let mut ecosystems = std::collections::BTreeSet::new();
        for line in EXAMPLE.lines().filter(|l| l.starts_with("[routes.")) {
            let kind = line.split('.').nth(1).unwrap();
            if !ecosystems.insert(kind) {
                continue;
            }
            let make = |name| EXAMPLE.replacen(line, &format!("{line}\nproxy = \"{name}\""), 1);
            Config::from_toml_str(&make("direct")).unwrap();
            let bad = make("corp");
            assert!(
                Config::from_toml_str(&bad)
                    .unwrap_err()
                    .to_string()
                    .contains("unknown proxy"),
                "{kind}"
            );
            Config::from_toml_str(&format!(
                "{bad}\n[proxies.corp]\nurl='http://internal:3128'"
            ))
            .unwrap();
        }
        assert_eq!(ecosystems.len(), 20);
    }

    #[test]
    fn rejects_malformed_endpoints_and_ambiguous_rules_without_echoing_credentials() {
        for url in [
            "socks5://proxy",
            "http://",
            "http://proxy:0",
            "http://proxy:65536",
            "https://proxy/path",
            "http://proxy/..",
            "http://proxy?token",
            "http://proxy#x",
            "http://user:do-not-echo@proxy",
            "http://proxy:",
            "https://proxy//",
        ] {
            let error = Config::from_toml_str(&format!("{EXAMPLE}\n[proxies.corp]\nurl='{url}'"))
                .unwrap_err();
            assert!(!format!("{error:?}").contains("do-not-echo"));
        }
        for invalid in [
            "[proxies.direct]\nurl='http://proxy'",
            "[proxies.a]\nurl='http://proxy'\nbasic_auth_env='OCP_S3_SECRET_KEY'",
            "[proxies.a]\nurl='http://proxy'\nbasic_auth_env='OCP_PROXY_CORP_FILE'",
            "[transport]\ndefault_proxy='unknown'",
            "[transport.domains]\n'github.com'='unknown'",
            "[transport.domains]\n'EXAMPLE.com'='direct'\n'example.com.'='direct'",
            "[transport.domains]\n'exa*mple.net'='direct'",
            "[transport.domains]\n'*.127.0.0.1'='direct'",
            "[transport.domains]\n'..example.org'='direct'",
            "[transport.domains]\n'example.net:443'='direct'",
        ] {
            assert!(
                Config::from_toml_str(&format!("{EXAMPLE}\n{invalid}")).is_err(),
                "{invalid}"
            );
        }
    }
}
