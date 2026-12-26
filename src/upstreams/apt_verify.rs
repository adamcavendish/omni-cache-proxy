use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, BufRead, BufReader, Cursor, Read};
use std::path::Path;

use flate2::read::GzDecoder;
use pgp::composed::{CleartextSignedMessage, Deserializable, DetachedSignature, SignedPublicKey};
use thiserror::Error;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc2822;
use xz2::read::XzDecoder;

#[derive(Debug, Error)]
pub enum AptVerifyError {
    #[error("failed to load APT OpenPGP keyring `{path}`: {detail}")]
    KeyringLoad { path: String, detail: String },
    #[error("InRelease is not valid UTF-8")]
    InvalidUtf8,
    #[error("failed to parse OpenPGP cleartext signature: {0}")]
    InvalidCleartext(String),
    #[error("InRelease signature did not verify against any trusted key in route keyring")]
    UntrustedSignature,
    #[error("InRelease Date header missing or invalid: {0}")]
    InvalidDate(String),
    #[error("InRelease Date is too far in the future")]
    FutureDate,
    #[error("InRelease Valid-Until has expired (valid_until={valid_until}, now={now})")]
    ExpiredValidUntil { valid_until: i64, now: i64 },
    #[error("Packages index exceeded decompressed size limit ({limit} bytes)")]
    DecompressionBomb { limit: u64 },
    #[error("Packages index exceeded maximum entry limit ({limit})")]
    EntryLimitExceeded { limit: u64 },
    #[error("Packages decompression/read error: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone)]
pub struct AptKeyring {
    keys: Vec<SignedPublicKey>,
}

impl AptKeyring {
    /// Loads all OpenPGP public keys from a binary `.gpg` or ASCII-armored `.asc` keyring file.
    pub fn from_file(path: &Path) -> Result<Self, AptVerifyError> {
        let raw = fs::read(path).map_err(|e| AptVerifyError::KeyringLoad {
            path: path.display().to_string(),
            detail: e.to_string(),
        })?;
        Self::from_bytes(&raw, &path.display().to_string())
    }

    pub fn from_bytes(raw: &[u8], label: &str) -> Result<Self, AptVerifyError> {
        let mut keys = Vec::new();
        let trimmed = raw
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .map(|i| &raw[i..])
            .unwrap_or(raw);

        if trimmed.starts_with(b"-----BEGIN PGP") {
            let text = std::str::from_utf8(trimmed).map_err(|e| AptVerifyError::KeyringLoad {
                path: label.to_owned(),
                detail: e.to_string(),
            })?;
            let (iter, _) = SignedPublicKey::from_string_many(text).map_err(|e| {
                AptVerifyError::KeyringLoad {
                    path: label.to_owned(),
                    detail: e.to_string(),
                }
            })?;
            for key in iter.flatten() {
                keys.push(key);
            }
        } else {
            let iter = SignedPublicKey::from_bytes_many(Cursor::new(raw)).map_err(|e| {
                AptVerifyError::KeyringLoad {
                    path: label.to_owned(),
                    detail: e.to_string(),
                }
            })?;
            for key in iter.flatten() {
                keys.push(key);
            }
        }

        if keys.is_empty() {
            return Err(AptVerifyError::KeyringLoad {
                path: label.to_owned(),
                detail: "keyring contains no valid OpenPGP public keys".into(),
            });
        }
        Ok(Self { keys })
    }

    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    pub fn verify_cleartext(&self, msg: &CleartextSignedMessage) -> bool {
        for key in &self.keys {
            if msg.verify(key).is_ok() {
                return true;
            }
            for subkey in &key.public_subkeys {
                if msg.verify(subkey).is_ok() {
                    return true;
                }
            }
        }
        false
    }

    /// Verifies a detached OpenPGP signature (ASCII-armored `.asc` or binary `.sig`) over `data`.
    pub fn verify_detached(&self, data: &[u8], sig_bytes: &[u8]) -> bool {
        let trimmed = sig_bytes
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .map(|i| &sig_bytes[i..])
            .unwrap_or(sig_bytes);
        let sig = if trimmed.starts_with(b"-----BEGIN PGP") {
            let Ok(text) = std::str::from_utf8(trimmed) else {
                return false;
            };
            let Ok((sig, _)) = DetachedSignature::from_string(text) else {
                return false;
            };
            sig
        } else {
            let Ok(sig) = DetachedSignature::from_bytes(Cursor::new(sig_bytes)) else {
                return false;
            };
            sig
        };

        for key in &self.keys {
            if sig.verify(key, data).is_ok() {
                return true;
            }
            for subkey in &key.public_subkeys {
                if sig.verify(subkey, data).is_ok() {
                    return true;
                }
            }
        }
        false
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseIndexEntry {
    pub sha256_hex: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRelease {
    pub date_secs: i64,
    pub valid_until_secs: Option<i64>,
    pub acquire_by_hash: bool,
    /// Relative index paths under `dists/<suite>/` -> (SHA-256, size).
    pub sha256_files: BTreeMap<String, ReleaseIndexEntry>,
}

/// Verifies an inline-signed APT `InRelease` document against the route's trusted OpenPGP keyring
/// and parses its `Date`, `Valid-Until`, `Acquire-By-Hash`, and `SHA256` file inventory.
pub fn verify_inrelease(
    keyring: &AptKeyring,
    raw_bytes: &[u8],
    now_secs: i64,
) -> Result<VerifiedRelease, AptVerifyError> {
    let text = std::str::from_utf8(raw_bytes).map_err(|_| AptVerifyError::InvalidUtf8)?;
    let (msg, _) = CleartextSignedMessage::from_string(text)
        .map_err(|e| AptVerifyError::InvalidCleartext(e.to_string()))?;

    if !keyring.verify_cleartext(&msg) {
        return Err(AptVerifyError::UntrustedSignature);
    }

    let signed_body = msg.text();
    let mut date_secs: Option<i64> = None;
    let mut valid_until_secs: Option<i64> = None;
    let mut acquire_by_hash = false;
    let mut sha256_files = BTreeMap::new();
    let mut in_sha256_section = false;

    for line in signed_body.lines() {
        let trimmed_end = line.trim_end_matches('\r');
        if trimmed_end.starts_with(' ') || trimmed_end.starts_with('\t') {
            if in_sha256_section {
                let parts: Vec<&str> = trimmed_end.split_whitespace().collect();
                if parts.len() >= 3
                    && parts[0].len() == 64
                    && parts[0].bytes().all(|b| b.is_ascii_hexdigit())
                    && let Ok(size) = parts[1].parse::<u64>()
                {
                    let rel_path = parts[2].to_owned();
                    sha256_files.insert(
                        rel_path,
                        ReleaseIndexEntry {
                            sha256_hex: parts[0].to_ascii_lowercase(),
                            size,
                        },
                    );
                }
            }
            continue;
        }

        in_sha256_section = false;
        let Some((key, value)) = trimmed_end.split_once(':') else {
            continue;
        };
        let key_lower = key.trim().to_ascii_lowercase();
        let val = value.trim();
        match key_lower.as_str() {
            "date" => {
                date_secs = Some(parse_apt_date(val)?);
            }
            "valid-until" => {
                valid_until_secs = Some(parse_apt_date(val)?);
            }
            "acquire-by-hash" => {
                acquire_by_hash = val.eq_ignore_ascii_case("yes");
            }
            "sha256" => {
                in_sha256_section = true;
            }
            _ => {}
        }
    }

    let date_secs = date_secs.ok_or_else(|| AptVerifyError::InvalidDate("missing Date".into()))?;
    // Reject signatures stamped >5 minutes in the future.
    if date_secs > now_secs.saturating_add(300) {
        return Err(AptVerifyError::FutureDate);
    }
    if let Some(vu) = valid_until_secs
        && now_secs >= vu
    {
        return Err(AptVerifyError::ExpiredValidUntil {
            valid_until: vu,
            now: now_secs,
        });
    }

    Ok(VerifiedRelease {
        date_secs,
        valid_until_secs,
        acquire_by_hash,
        sha256_files,
    })
}

fn parse_apt_date(raw: &str) -> Result<i64, AptVerifyError> {
    // Debian/Ubuntu Release files use RFC 2822 dates with `UTC` or `GMT` timezone suffix.
    let normalized = raw.replace(" UTC", " +0000").replace(" GMT", " +0000");
    OffsetDateTime::parse(&normalized, &Rfc2822)
        .map(|dt| dt.unix_timestamp())
        .map_err(|e| AptVerifyError::InvalidDate(format!("`{raw}`: {e}")))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackagesCompression {
    Plain,
    Gzip,
    Xz,
    Zstd,
}

impl PackagesCompression {
    pub fn from_path(path: &str) -> Option<Self> {
        let filename = path.rsplit('/').next()?;
        if filename == "Packages" {
            Some(Self::Plain)
        } else if filename == "Packages.gz" {
            Some(Self::Gzip)
        } else if filename == "Packages.xz" {
            Some(Self::Xz)
        } else if filename == "Packages.zst" {
            Some(Self::Zstd)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageDigest {
    pub sha256_hex: String,
    pub size: u64,
}

/// Reader wrapper that fails closed once more than `limit` bytes are read (anti-decompression-bomb).
struct BoundedReader<R> {
    inner: R,
    read_so_far: u64,
    limit: u64,
    exceeded: bool,
}

impl<R> BoundedReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            read_so_far: 0,
            limit,
            exceeded: false,
        }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.exceeded {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompression limit exceeded",
            ));
        }
        let n = self.inner.read(buf)?;
        self.read_so_far = self.read_so_far.saturating_add(n as u64);
        if self.read_so_far > self.limit {
            self.exceeded = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompression limit exceeded",
            ));
        }
        Ok(n)
    }
}

/// Streaming bounded parser for APT `Packages` indices (Plain / `.gz` / `.xz` / `.zst`).
///
/// Enforces both `max_decompressed_bytes` (defeating compression bombs) and `max_entries`,
/// extracting `Filename -> (SHA-256, Size)` with constant memory overhead per line.
pub fn parse_packages_bounded(
    raw_bytes: &[u8],
    compression: PackagesCompression,
    max_decompressed_bytes: u64,
    max_entries: u64,
) -> Result<HashMap<String, PackageDigest>, AptVerifyError> {
    match compression {
        PackagesCompression::Plain => {
            parse_packages_reader(Cursor::new(raw_bytes), max_decompressed_bytes, max_entries)
        }
        PackagesCompression::Gzip => parse_packages_reader(
            GzDecoder::new(raw_bytes),
            max_decompressed_bytes,
            max_entries,
        ),
        PackagesCompression::Xz => parse_packages_reader(
            XzDecoder::new(raw_bytes),
            max_decompressed_bytes,
            max_entries,
        ),
        PackagesCompression::Zstd => {
            let decoder = zstd::stream::read::Decoder::new(raw_bytes)?;
            parse_packages_reader(decoder, max_decompressed_bytes, max_entries)
        }
    }
}

fn parse_packages_reader<R: Read>(
    reader: R,
    max_decompressed_bytes: u64,
    max_entries: u64,
) -> Result<HashMap<String, PackageDigest>, AptVerifyError> {
    let mut bounded = BoundedReader::new(reader, max_decompressed_bytes);
    let mut buf_reader = BufReader::new(&mut bounded);
    let mut line = String::new();

    let mut map = HashMap::new();
    let mut cur_filename: Option<String> = None;
    let mut cur_sha256: Option<String> = None;
    let mut cur_size: Option<u64> = None;

    let flush_stanza = |map: &mut HashMap<String, PackageDigest>,
                        filename: &mut Option<String>,
                        sha256: &mut Option<String>,
                        size: &mut Option<u64>|
     -> Result<(), AptVerifyError> {
        if let (Some(f), Some(sha), Some(sz)) = (filename.take(), sha256.take(), size.take()) {
            if map.len() as u64 >= max_entries {
                return Err(AptVerifyError::EntryLimitExceeded { limit: max_entries });
            }
            map.insert(
                f,
                PackageDigest {
                    sha256_hex: sha,
                    size: sz,
                },
            );
        } else {
            *filename = None;
            *sha256 = None;
            *size = None;
        }
        Ok(())
    };

    loop {
        line.clear();
        match buf_reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    flush_stanza(&mut map, &mut cur_filename, &mut cur_sha256, &mut cur_size)?;
                    continue;
                }
                if trimmed.starts_with(' ') || trimmed.starts_with('\t') {
                    continue;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    let val = v.trim();
                    if k.eq_ignore_ascii_case("Filename") {
                        cur_filename = Some(val.trim_start_matches('/').to_owned());
                    } else if k.eq_ignore_ascii_case("SHA256")
                        && val.len() == 64
                        && val.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        cur_sha256 = Some(val.to_ascii_lowercase());
                    } else if k.eq_ignore_ascii_case("Size")
                        && let Ok(sz) = val.parse::<u64>()
                    {
                        cur_size = Some(sz);
                    }
                }
            }
            Err(e) => {
                drop(buf_reader);
                if bounded.exceeded {
                    return Err(AptVerifyError::DecompressionBomb {
                        limit: max_decompressed_bytes,
                    });
                }
                return Err(AptVerifyError::Io(e));
            }
        }
    }

    flush_stanza(&mut map, &mut cur_filename, &mut cur_sha256, &mut cur_size)?;
    Ok(map)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    #[test]
    fn parses_gzip_packages_and_rejects_decompression_bomb() {
        let sha = "a".repeat(64);
        let sample = format!(
            "Package: hello\nVersion: 2.10-3\nFilename: pool/main/h/hello/hello_2.10-3_amd64.deb\nSize: 54321\nSHA256: {sha}\n\n"
        );
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(sample.as_bytes()).unwrap();
        let compressed = gz.finish().unwrap();

        let map = parse_packages_bounded(&compressed, PackagesCompression::Gzip, 1024 * 1024, 100)
            .expect("valid Packages.gz must parse");
        assert_eq!(
            map.get("pool/main/h/hello/hello_2.10-3_amd64.deb"),
            Some(&PackageDigest {
                sha256_hex: sha,
                size: 54321,
            })
        );

        // Bomb: 256 KiB of zeros compressed into tiny gzip exceeds 4 KiB cap!
        let mut bomb_gz = GzEncoder::new(Vec::new(), Compression::best());
        bomb_gz.write_all(&vec![b' '; 256 * 1024]).unwrap();
        let bomb = bomb_gz.finish().unwrap();
        assert!(bomb.len() < 1024);
        assert!(matches!(
            parse_packages_bounded(&bomb, PackagesCompression::Gzip, 4096, 100),
            Err(AptVerifyError::DecompressionBomb { limit: 4096 })
        ));
    }

    #[test]
    fn parses_apt_utc_dates() {
        let ts = parse_apt_date("Fri, 18 Dec 2026 12:00:00 UTC").unwrap();
        assert!(ts > 1_797_000_000);
    }

    #[test]
    fn verifies_clearsigned_inrelease_and_rejects_tamper_or_expiry() {
        use pgp::composed::{ArmorOptions, KeyType, SecretKeyParamsBuilder};
        use pgp::types::Password;
        use rand::SeedableRng;
        use rand::rngs::StdRng;

        let mut rng = StdRng::seed_from_u64(42);
        let mut params = SecretKeyParamsBuilder::default();
        params
            .key_type(KeyType::Ed25519Legacy)
            .can_certify(true)
            .can_sign(true)
            .primary_user_id("Test APT <apt@example.test>".into());
        let sk = params.build().unwrap().generate(&mut rng).unwrap();
        let pub_armored = sk
            .to_public_key()
            .to_armored_string(ArmorOptions::default())
            .unwrap();
        let ring = AptKeyring::from_bytes(pub_armored.as_bytes(), "test.asc").unwrap();
        assert_eq!(ring.key_count(), 1);

        let sha = "a".repeat(64);
        let release_body = format!(
            "Origin: Debian\nDate: Fri, 18 Dec 2026 12:00:00 UTC\nValid-Until: Fri, 25 Dec 2026 12:00:00 UTC\nAcquire-By-Hash: yes\nSHA256:\n {sha} 123 main/binary-amd64/Packages.gz\n"
        );
        let signed = CleartextSignedMessage::sign(
            &mut rng,
            &release_body,
            &sk.primary_key,
            &Password::empty(),
        )
        .unwrap()
        .to_armored_string(ArmorOptions::default())
        .unwrap();

        let verified = verify_inrelease(&ring, signed.as_bytes(), 1_797_600_000)
            .expect("valid InRelease must verify");
        assert!(verified.acquire_by_hash);
        assert_eq!(
            verified.sha256_files.get("main/binary-amd64/Packages.gz"),
            Some(&ReleaseIndexEntry {
                sha256_hex: sha,
                size: 123,
            })
        );

        // Expired clock must fail closed.
        assert!(matches!(
            verify_inrelease(&ring, signed.as_bytes(), 1_800_000_000),
            Err(AptVerifyError::ExpiredValidUntil { .. })
        ));

        // Tampered body must fail OpenPGP verification.
        let tampered = signed.replace("123", "124");
        assert!(matches!(
            verify_inrelease(&ring, tampered.as_bytes(), 1_797_600_000),
            Err(AptVerifyError::UntrustedSignature)
        ));
    }
}
