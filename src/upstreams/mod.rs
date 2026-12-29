//! Ecosystem-specific upstream protocol adapters (`crates.io`, `PyPI`, `APT`, `GitHub`).
//!
//! Each surface defines its own cacheability, key dimensions, revalidation window,
//! integrity checks, and client acceptance tests; shared transport and storage modules
//! never make implicit cacheability decisions.

pub mod apk;
pub mod apt;
pub mod apt_verify;
pub mod common;
pub mod conda;
pub mod cran;
pub mod crates_io;
pub mod git;
mod git_mirror;
pub mod github;
pub mod github_token;
pub mod go_proxy;
pub mod helm;
pub mod http_cache;
pub mod maven;
pub mod md5_util;
pub mod nix;
pub mod npm;
pub mod nuget;
pub mod oci;
pub mod pacman;
pub mod pub_dart;
pub mod pypi;
pub mod pypi_token;
pub mod releases;
pub mod rpm;
pub mod rubygems;
pub mod sha1_util;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ecosystem {
    CratesIo,
    Pypi,
    Apt,
    GitHub,
    GoProxy,
    Npm,
    Apk,
    Rpm,
    Pacman,
    Git,
    Releases,
    Conda,
    Maven,
    Oci,
    RubyGems,
    Nix,
    Pub,
    Cran,
    NuGet,
    Helm,
}

impl Ecosystem {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CratesIo => "crates_io",
            Self::Pypi => "pypi",
            Self::Apt => "apt",
            Self::GitHub => "github",
            Self::GoProxy => "go_proxy",
            Self::Npm => "npm",
            Self::Apk => "apk",
            Self::Rpm => "rpm",
            Self::Pacman => "pacman",
            Self::Git => "git",
            Self::Releases => "releases",
            Self::Conda => "conda",
            Self::Maven => "maven",
            Self::Oci => "oci",
            Self::RubyGems => "rubygems",
            Self::Nix => "nix",
            Self::Pub => "pub",
            Self::Cran => "cran",
            Self::NuGet => "nuget",
            Self::Helm => "helm",
        }
    }
}
