pub mod mtls;
pub mod tunnel;

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RouteError {
    #[error("route not found")]
    NotFound,
    #[error("invalid route path: {0}")]
    InvalidPath(String),
    #[error("shortcut host `{0}` is not allowed")]
    HostNotAllowed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitHubSurface {
    Git { remainder: String },
    Api { remainder: String },
    Raw { remainder: String },
    Web { remainder: String },
    LfsObject { token: String },
    UrlShortcut { host: String, path: String },
    ArchivePrefix { path: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReverseRoute {
    CratesIo {
        route_id: String,
        remainder: String,
    },
    Pypi {
        route_id: String,
        remainder: String,
    },
    Apt {
        route_id: String,
        remainder: String,
    },
    GitHub {
        route_id: String,
        surface: GitHubSurface,
    },
    GoProxy {
        route_id: String,
        remainder: String,
    },
    Npm {
        route_id: String,
        remainder: String,
    },
    Apk {
        route_id: String,
        remainder: String,
    },
    Rpm {
        route_id: String,
        remainder: String,
    },
    Pacman {
        route_id: String,
        remainder: String,
    },
    Git {
        route_id: String,
        remainder: String,
    },
    Releases {
        route_id: String,
        remainder: String,
    },
    Conda {
        route_id: String,
        remainder: String,
    },
    Maven {
        route_id: String,
        remainder: String,
    },
    OciPing,
    Oci {
        route_id: String,
        remainder: String,
    },
    RubyGems {
        route_id: String,
        remainder: String,
    },
    Nix {
        route_id: String,
        remainder: String,
    },
    Pub {
        route_id: String,
        remainder: String,
    },
    Cran {
        route_id: String,
        remainder: String,
    },
    NuGet {
        route_id: String,
        remainder: String,
    },
    Helm {
        route_id: String,
        remainder: String,
    },
}

/// Classifies an origin-form data-plane path into a typed ecosystem route.
///
/// Explicitly rejects path-segment access tokens (none supported) and forbids `//` schemes
/// inside `/github/<route>/url/<host>/<path>`.
pub fn classify_reverse_path(path: &str) -> Result<ReverseRoute, RouteError> {
    let trimmed = path.strip_prefix('/').ok_or(RouteError::NotFound)?;
    if trimmed == "v2" || trimmed == "v2/" {
        return Ok(ReverseRoute::OciPing);
    }
    let (eco, rest) = trimmed.split_once('/').ok_or(RouteError::NotFound)?;
    let (route_id, remainder) = match rest.split_once('/') {
        Some((id, rem)) => (id, rem),
        None => (rest, ""),
    };
    if route_id.is_empty() {
        return Err(RouteError::NotFound);
    }

    match eco {
        "cargo" => Ok(ReverseRoute::CratesIo {
            route_id: route_id.to_owned(),
            remainder: remainder.to_owned(),
        }),
        "pypi" => Ok(ReverseRoute::Pypi {
            route_id: route_id.to_owned(),
            remainder: remainder.to_owned(),
        }),
        "apt" => Ok(ReverseRoute::Apt {
            route_id: route_id.to_owned(),
            remainder: remainder.to_owned(),
        }),
        "github" => {
            let surface = classify_github_surface(remainder)?;
            Ok(ReverseRoute::GitHub {
                route_id: route_id.to_owned(),
                surface,
            })
        }
        "go" => Ok(ReverseRoute::GoProxy {
            route_id: route_id.to_owned(),
            remainder: remainder.to_owned(),
        }),
        "npm" => Ok(ReverseRoute::Npm {
            route_id: route_id.to_owned(),
            remainder: remainder.to_owned(),
        }),
        "apk" => Ok(ReverseRoute::Apk {
            route_id: route_id.to_owned(),
            remainder: remainder.to_owned(),
        }),
        "rpm" => Ok(ReverseRoute::Rpm {
            route_id: route_id.to_owned(),
            remainder: remainder.to_owned(),
        }),
        "pacman" => Ok(ReverseRoute::Pacman {
            route_id: route_id.to_owned(),
            remainder: remainder.to_owned(),
        }),
        "git" => Ok(ReverseRoute::Git {
            route_id: route_id.to_owned(),
            remainder: remainder.to_owned(),
        }),
        "releases" => Ok(ReverseRoute::Releases {
            route_id: route_id.to_owned(),
            remainder: remainder.to_owned(),
        }),
        "conda" => Ok(ReverseRoute::Conda {
            route_id: route_id.to_owned(),
            remainder: remainder.to_owned(),
        }),
        "maven" => Ok(ReverseRoute::Maven {
            route_id: route_id.to_owned(),
            remainder: remainder.to_owned(),
        }),
        "v2" => Ok(ReverseRoute::Oci {
            route_id: route_id.to_owned(),
            remainder: remainder.to_owned(),
        }),
        "oci" => {
            let oci_rem = if remainder == "v2" || remainder == "v2/" {
                ""
            } else if let Some(after_v2) = remainder.strip_prefix("v2/") {
                after_v2
            } else {
                return Err(RouteError::NotFound);
            };
            Ok(ReverseRoute::Oci {
                route_id: route_id.to_owned(),
                remainder: oci_rem.to_owned(),
            })
        }
        "rubygems" => Ok(ReverseRoute::RubyGems {
            route_id: route_id.to_owned(),
            remainder: remainder.to_owned(),
        }),
        "nix" => Ok(ReverseRoute::Nix {
            route_id: route_id.to_owned(),
            remainder: remainder.to_owned(),
        }),
        "pub" => Ok(ReverseRoute::Pub {
            route_id: route_id.to_owned(),
            remainder: remainder.to_owned(),
        }),
        "cran" => Ok(ReverseRoute::Cran {
            route_id: route_id.to_owned(),
            remainder: remainder.to_owned(),
        }),
        "nuget" => Ok(ReverseRoute::NuGet {
            route_id: route_id.to_owned(),
            remainder: remainder.to_owned(),
        }),
        "helm" => Ok(ReverseRoute::Helm {
            route_id: route_id.to_owned(),
            remainder: remainder.to_owned(),
        }),
        _ => Err(RouteError::NotFound),
    }
}

fn classify_github_surface(remainder: &str) -> Result<GitHubSurface, RouteError> {
    let (prefix, rest) = remainder.split_once('/').ok_or(RouteError::NotFound)?;
    match prefix {
        "git" => Ok(GitHubSurface::Git {
            remainder: rest.to_owned(),
        }),
        "api" => Ok(GitHubSurface::Api {
            remainder: rest.to_owned(),
        }),
        "raw" => Ok(GitHubSurface::Raw {
            remainder: rest.to_owned(),
        }),
        "web" => Ok(GitHubSurface::Web {
            remainder: rest.to_owned(),
        }),
        "lfs-obj" => {
            if rest.is_empty() || rest.contains('/') {
                return Err(RouteError::InvalidPath(
                    "invalid Git LFS sealed object callback path".into(),
                ));
            }
            Ok(GitHubSurface::LfsObject {
                token: rest.to_owned(),
            })
        }
        "prefix" => {
            // Validate the raw path before any URL normalization. Only the literal
            // HTTPS separator can contain a double slash, never the archive path.
            let path = rest
                .strip_prefix("https://github.com/")
                .ok_or(RouteError::NotFound)?;
            let mut parts = path.splitn(4, '/');
            let (Some(owner), Some(repo), Some("archive"), Some(file)) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Err(RouteError::NotFound);
            };
            let reference = file
                .strip_suffix(".tar.gz")
                .or_else(|| file.strip_suffix(".zip"))
                .ok_or(RouteError::NotFound)?;
            let valid = |part: &str| {
                !matches!(part, "" | "." | "..")
                    && part.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'+')
                    })
            };
            if !valid(owner) || !valid(repo) || !reference.split('/').all(valid) {
                return Err(RouteError::NotFound);
            }
            Ok(GitHubSurface::ArchivePrefix {
                path: path.to_owned(),
            })
        }
        "url" => {
            if rest.starts_with("http:") || rest.starts_with("https:") || rest.contains("://") {
                return Err(RouteError::InvalidPath(
                    "github /url/ shortcut must use `<host>/<path>` without scheme or `//`".into(),
                ));
            }
            let (host, path) = rest
                .split_once('/')
                .ok_or_else(|| RouteError::InvalidPath("missing path after host".into()))?;
            if host.is_empty() || host.contains('@') {
                return Err(RouteError::InvalidPath("invalid host in shortcut".into()));
            }
            Ok(GitHubSurface::UrlShortcut {
                host: host.to_ascii_lowercase(),
                path: path.to_owned(),
            })
        }
        _ => Err(RouteError::NotFound),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_github_functional_prefixes() {
        assert_eq!(
            classify_reverse_path("/github/default/git/org/repo.git/info/refs"),
            Ok(ReverseRoute::GitHub {
                route_id: "default".into(),
                surface: GitHubSurface::Git {
                    remainder: "org/repo.git/info/refs".into(),
                },
            })
        );
        assert_eq!(
            classify_reverse_path("/github/default/api/repos/org/repo/releases"),
            Ok(ReverseRoute::GitHub {
                route_id: "default".into(),
                surface: GitHubSurface::Api {
                    remainder: "repos/org/repo/releases".into(),
                },
            })
        );
        assert_eq!(
            classify_reverse_path(
                "/github/default/url/github.com/org/repo/releases/download/v1/a.tgz"
            ),
            Ok(ReverseRoute::GitHub {
                route_id: "default".into(),
                surface: GitHubSurface::UrlShortcut {
                    host: "github.com".into(),
                    path: "org/repo/releases/download/v1/a.tgz".into(),
                },
            })
        );
    }

    #[test]
    fn archive_prefix_only_accepts_complete_https_archive_paths() {
        let base = "/github/default/prefix/https://github.com/org/repo/archive/";
        for name in [
            "v1.2.3.zip",
            "refs/heads/main.tar.gz",
            "refs/tags/v1+build.tar.gz",
        ] {
            assert!(classify_reverse_path(&format!("{base}{name}")).is_ok());
        }
        for name in [
            ".zip",
            "a//b.zip",
            "../other.zip",
            "a/%2E%2E/b.zip",
            "refs/main.git",
            "a%2fb.zip",
        ] {
            assert!(classify_reverse_path(&format!("{base}{name}")).is_err());
        }
    }

    #[test]
    fn rejects_scheme_inside_github_url_shortcut() {
        let err = classify_reverse_path("/github/default/url/https://github.com/org/repo")
            .expect_err("scheme inside /url/ must be rejected");
        assert!(matches!(err, RouteError::InvalidPath(_)));
    }

    #[test]
    fn classifies_all_ecosystem_and_oci_routes() {
        assert_eq!(
            classify_reverse_path("/cargo/default/config.json"),
            Ok(ReverseRoute::CratesIo {
                route_id: "default".into(),
                remainder: "config.json".into(),
            })
        );
        assert_eq!(
            classify_reverse_path("/pypi/default/simple/six/"),
            Ok(ReverseRoute::Pypi {
                route_id: "default".into(),
                remainder: "simple/six/".into(),
            })
        );
        assert_eq!(
            classify_reverse_path("/apt/debian/dists/bookworm/InRelease"),
            Ok(ReverseRoute::Apt {
                route_id: "debian".into(),
                remainder: "dists/bookworm/InRelease".into(),
            })
        );
        assert_eq!(
            classify_reverse_path("/go/default/gopkg.in/yaml.v3/@v/list"),
            Ok(ReverseRoute::GoProxy {
                route_id: "default".into(),
                remainder: "gopkg.in/yaml.v3/@v/list".into(),
            })
        );
        assert_eq!(
            classify_reverse_path("/npm/default/is-number"),
            Ok(ReverseRoute::Npm {
                route_id: "default".into(),
                remainder: "is-number".into(),
            })
        );
        assert_eq!(
            classify_reverse_path("/apk/alpine/v3.21/main/aarch64/APKINDEX.tar.gz"),
            Ok(ReverseRoute::Apk {
                route_id: "alpine".into(),
                remainder: "v3.21/main/aarch64/APKINDEX.tar.gz".into(),
            })
        );
        assert_eq!(
            classify_reverse_path("/rpm/elrepo/el9/x86_64/repodata/repomd.xml"),
            Ok(ReverseRoute::Rpm {
                route_id: "elrepo".into(),
                remainder: "el9/x86_64/repodata/repomd.xml".into(),
            })
        );
        assert_eq!(
            classify_reverse_path("/pacman/archlinux/core/os/x86_64/core.db"),
            Ok(ReverseRoute::Pacman {
                route_id: "archlinux".into(),
                remainder: "core/os/x86_64/core.db".into(),
            })
        );
        assert_eq!(
            classify_reverse_path("/git/tuna/ohmyzsh.git/info/refs"),
            Ok(ReverseRoute::Git {
                route_id: "tuna".into(),
                remainder: "ohmyzsh.git/info/refs".into(),
            })
        );
        assert_eq!(
            classify_reverse_path("/releases/nodejs/v22.14.0/SHASUMS256.txt"),
            Ok(ReverseRoute::Releases {
                route_id: "nodejs".into(),
                remainder: "v22.14.0/SHASUMS256.txt".into(),
            })
        );
        assert_eq!(
            classify_reverse_path("/conda/anaconda/pkgs/main/noarch/repodata.json.zst"),
            Ok(ReverseRoute::Conda {
                route_id: "anaconda".into(),
                remainder: "pkgs/main/noarch/repodata.json.zst".into(),
            })
        );
        assert_eq!(
            classify_reverse_path("/maven/central/org/slf4j/slf4j-api/maven-metadata.xml"),
            Ok(ReverseRoute::Maven {
                route_id: "central".into(),
                remainder: "org/slf4j/slf4j-api/maven-metadata.xml".into(),
            })
        );
        assert_eq!(classify_reverse_path("/v2/"), Ok(ReverseRoute::OciPing));
        assert_eq!(classify_reverse_path("/v2"), Ok(ReverseRoute::OciPing));
        assert_eq!(
            classify_reverse_path("/v2/ghcr/homebrew/core/jq/manifests/1.7.1"),
            Ok(ReverseRoute::Oci {
                route_id: "ghcr".into(),
                remainder: "homebrew/core/jq/manifests/1.7.1".into(),
            })
        );
        assert_eq!(
            classify_reverse_path("/oci/ghcr/v2/"),
            Ok(ReverseRoute::Oci {
                route_id: "ghcr".into(),
                remainder: "".into(),
            })
        );
        assert_eq!(
            classify_reverse_path("/oci/ghcr/v2/homebrew/core/jq/blobs/sha256:abcd"),
            Ok(ReverseRoute::Oci {
                route_id: "ghcr".into(),
                remainder: "homebrew/core/jq/blobs/sha256:abcd".into(),
            })
        );
        assert_eq!(
            classify_reverse_path("/rubygems/tuna/info/rack"),
            Ok(ReverseRoute::RubyGems {
                route_id: "tuna".into(),
                remainder: "info/rack".into(),
            })
        );
        assert_eq!(
            classify_reverse_path("/nix/nixos/nix-cache-info"),
            Ok(ReverseRoute::Nix {
                route_id: "nixos".into(),
                remainder: "nix-cache-info".into(),
            })
        );
        assert_eq!(
            classify_reverse_path("/pub/tuna/api/packages/path"),
            Ok(ReverseRoute::Pub {
                route_id: "tuna".into(),
                remainder: "api/packages/path".into(),
            })
        );
        assert_eq!(
            classify_reverse_path("/cran/tuna/src/contrib/PACKAGES.gz"),
            Ok(ReverseRoute::Cran {
                route_id: "tuna".into(),
                remainder: "src/contrib/PACKAGES.gz".into(),
            })
        );
        assert_eq!(
            classify_reverse_path("/nuget/default/v3/index.json"),
            Ok(ReverseRoute::NuGet {
                route_id: "default".into(),
                remainder: "v3/index.json".into(),
            })
        );
        assert_eq!(
            classify_reverse_path("/helm/jetstack/index.yaml"),
            Ok(ReverseRoute::Helm {
                route_id: "jetstack".into(),
                remainder: "index.yaml".into(),
            })
        );
        assert_eq!(
            classify_reverse_path("/oci/ghcr/not-v2/foo"),
            Err(RouteError::NotFound)
        );
        assert_eq!(
            classify_reverse_path("/unknown/route/x"),
            Err(RouteError::NotFound)
        );
        assert_eq!(classify_reverse_path("/cargo/"), Err(RouteError::NotFound));
    }
}
