use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::OmniCacheProxyError;

use sha2::{Digest, Sha256};

const REPO_PREFIX: &str = ".ocp-git-";
const SPOOL_FILE_PREFIX: &str = ".ocp-spool-";

/// Manages stateless in-flight write staging files inside the configured `cache-dir`.
///
/// Files live only for the duration of a single upstream-to-S3 fill and are deleted
/// immediately on completion, abort, or startup recovery. Never used as an L1 read cache.
#[derive(Debug)]
pub struct SpoolManager {
    cache_dir: PathBuf,
    max_single_object_bytes: u64,
    max_concurrent_fill_bytes: u64,
    in_flight_bytes: Arc<AtomicU64>,
    next_seq: AtomicU64,
}

impl SpoolManager {
    pub fn new(
        cache_dir: PathBuf,
        max_single_object_bytes: u64,
        max_concurrent_fill_bytes: u64,
    ) -> Result<Self, OmniCacheProxyError> {
        fs::create_dir_all(&cache_dir)
            .map_err(|e| OmniCacheProxyError::io("create cache directory", e))?;
        cleanup_stale_spool_files(&cache_dir)?;
        Ok(Self {
            cache_dir,
            max_single_object_bytes,
            max_concurrent_fill_bytes,
            in_flight_bytes: Arc::new(AtomicU64::new(0)),
            next_seq: AtomicU64::new(1),
        })
    }

    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    pub fn in_flight_bytes(&self) -> u64 {
        self.in_flight_bytes.load(Ordering::Acquire)
    }

    pub(crate) fn git_snapshot_limit(&self) -> u64 {
        self.max_single_object_bytes
            .min(self.max_concurrent_fill_bytes / 2)
    }

    /// Charge native Git's scratch files to the same budget as HTTP staging.
    pub(crate) fn git_workspace(&self, bytes: u64) -> Result<GitWorkspace, OmniCacheProxyError> {
        let dir = tempfile::Builder::new()
            .prefix(REPO_PREFIX)
            .tempdir_in(&self.cache_dir)
            .map_err(|e| OmniCacheProxyError::io("create Git workspace", e))?;
        reserve(&self.in_flight_bytes, self.max_concurrent_fill_bytes, bytes)?;
        Ok(GitWorkspace {
            dir,
            _budget: Budget {
                counter: self.in_flight_bytes.clone(),
                bytes,
            },
        })
    }

    /// Starts a new staging file. If `expected_len` is already known to exceed the single-object
    /// cap, fails immediately without creating a file on disk.
    pub fn begin(&self, expected_len: Option<u64>) -> Result<SpoolWriter, OmniCacheProxyError> {
        self.prepare(expected_len)()
    }

    // Compute the path once on the caller. A blocking worker needs only the
    // file being opened and its budget, even if it outlives the caller.
    pub(crate) fn prepare(
        &self,
        expected_len: Option<u64>,
    ) -> impl FnOnce() -> Result<SpoolWriter, OmniCacheProxyError> + use<> {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = self
            .cache_dir
            .join(format!("{SPOOL_FILE_PREFIX}{pid}-{seq}.tmp"));
        let max_single_object_bytes = self.max_single_object_bytes;
        let max_concurrent_fill_bytes = self.max_concurrent_fill_bytes;
        let in_flight_bytes = self.in_flight_bytes.clone();
        move || {
            if let Some(len) = expected_len
                && len > max_single_object_bytes
            {
                return Err(OmniCacheProxyError::ObjectTooLarge {
                    limit: max_single_object_bytes,
                });
            }

            let file =
                File::create(&path).map_err(|e| OmniCacheProxyError::io("create spool file", e))?;

            Ok(SpoolWriter {
                file,
                spool: Arc::new(SpoolFile {
                    path,
                    in_flight_bytes,
                    written: AtomicU64::new(0),
                }),
                hasher: Sha256::new(),
                max_single_object_bytes,
                max_concurrent_fill_bytes,
            })
        }
    }
}

fn reserve(counter: &AtomicU64, limit: u64, len: u64) -> Result<(), OmniCacheProxyError> {
    // Reserve process-wide concurrent fill budget atomically.
    let mut current = counter.load(Ordering::Acquire);
    loop {
        if len > limit.saturating_sub(current) {
            return Err(OmniCacheProxyError::ConcurrentBudgetExhausted { limit });
        }
        match counter.compare_exchange_weak(
            current,
            current + len,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break,
            Err(actual) => current = actual,
        }
    }

    Ok(())
}

pub(crate) struct GitWorkspace {
    pub dir: tempfile::TempDir,
    // Drop the directory before releasing capacity.
    _budget: Budget,
}

struct Budget {
    counter: Arc<AtomicU64>,
    bytes: u64,
}

impl Drop for Budget {
    fn drop(&mut self) {
        self.counter.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

// A late reader of an active download may outlive its writer or the PUT.
// Charge the bytes until the last reader also releases the temporary file.
pub(crate) struct SpoolFile {
    path: PathBuf,
    in_flight_bytes: Arc<AtomicU64>,
    written: AtomicU64,
}

impl SpoolFile {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SpoolFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        self.in_flight_bytes
            .fetch_sub(*self.written.get_mut(), Ordering::AcqRel);
    }
}

pub struct SpoolWriter {
    file: File,
    spool: Arc<SpoolFile>,
    hasher: Sha256,
    max_single_object_bytes: u64,
    max_concurrent_fill_bytes: u64,
}

impl SpoolWriter {
    #[cfg(test)]
    pub(crate) fn fail_writes(&mut self) {
        self.file = File::open(self.spool.path()).unwrap();
    }

    pub(crate) fn reader(&self) -> Arc<SpoolFile> {
        self.spool.clone()
    }

    pub fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), OmniCacheProxyError> {
        let len = chunk.len() as u64;
        let next = self
            .spool
            .written
            .load(Ordering::Relaxed)
            .saturating_add(len);
        if next > self.max_single_object_bytes {
            return Err(OmniCacheProxyError::ObjectTooLarge {
                limit: self.max_single_object_bytes,
            });
        }
        reserve(
            &self.spool.in_flight_bytes,
            self.max_concurrent_fill_bytes,
            len,
        )?;
        if let Err(err) = self.file.write_all(chunk) {
            self.spool.in_flight_bytes.fetch_sub(len, Ordering::AcqRel);
            return Err(OmniCacheProxyError::io("write spool file", err));
        }
        self.hasher.update(chunk);
        self.spool.written.store(next, Ordering::Relaxed);
        Ok(())
    }

    pub fn finish(mut self) -> Result<StagedObject, OmniCacheProxyError> {
        self.file
            .flush()
            .map_err(|e| OmniCacheProxyError::io("flush spool file", e))?;
        Ok(StagedObject {
            spool: self.spool,
            sha256_hex: hex::encode(self.hasher.finalize()),
        })
    }
}

/// Completed in-flight spool file with exact byte size and SHA-256 digest.
pub struct StagedObject {
    spool: Arc<SpoolFile>,
    sha256_hex: String,
}

impl StagedObject {
    pub fn path(&self) -> &Path {
        self.spool.path()
    }

    pub fn size(&self) -> u64 {
        self.spool.written.load(Ordering::Relaxed)
    }

    pub fn sha256_hex(&self) -> &str {
        &self.sha256_hex
    }
}

fn cleanup_stale_spool_files(dir: &Path) -> Result<(), OmniCacheProxyError> {
    for entry in
        fs::read_dir(dir).map_err(|e| OmniCacheProxyError::io("scan spool directory", e))?
    {
        let entry = entry.map_err(|e| OmniCacheProxyError::io("read spool entry", e))?;
        if let Some(name) = entry.file_name().to_str()
            && name.starts_with(SPOOL_FILE_PREFIX)
        {
            fs::remove_file(entry.path())
                .map_err(|e| OmniCacheProxyError::io("remove stale spool", e))?;
        } else if entry.file_name().to_string_lossy().starts_with(REPO_PREFIX)
            && entry
                .file_type()
                .map_err(|e| OmniCacheProxyError::io("inspect spool entry", e))?
                .is_dir()
        {
            fs::remove_dir_all(entry.path())
                .map_err(|e| OmniCacheProxyError::io("remove Git workspace", e))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_git_and_staging_share_capacity_and_cleanup() {
        let tmp = tempfile::tempdir().unwrap();
        let stale = tmp.path().join(".ocp-git-stale");
        fs::create_dir(&stale).unwrap();
        fs::write(stale.join("HEAD"), "stale").unwrap();
        let manager = SpoolManager::new(tmp.path().to_path_buf(), 10, 12).unwrap();
        assert!(!stale.exists());
        assert_eq!(manager.git_snapshot_limit(), 6);
        let mut writer = manager.begin(None).unwrap();
        writer.write_chunk(b"1234").unwrap();
        let repo = manager.git_workspace(8).unwrap();
        assert!(manager.git_workspace(1).is_err());
        assert!(writer.write_chunk(b"a").is_err());
        let dir = repo.dir.path().to_owned();
        drop(repo);
        assert!(!dir.exists());
        writer.write_chunk(b"a").unwrap();
        assert_eq!(manager.in_flight_bytes(), 5);
    }

    #[test]
    fn spool_writes_verifies_sha256_and_cleans_up_on_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let manager = SpoolManager::new(tmp.path().to_path_buf(), 1024, 2048).unwrap();

        let staged_path = {
            let mut writer = manager.begin(Some(11)).unwrap();
            writer.write_chunk(b"hello ").unwrap();
            writer.write_chunk(b"world").unwrap();
            assert_eq!(manager.in_flight_bytes(), 11);

            let staged = writer.finish().unwrap();
            assert_eq!(staged.size(), 11);
            assert_eq!(
                staged.sha256_hex(),
                "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
            );
            assert!(staged.path().exists());
            staged.path().to_path_buf()
        };

        assert!(!staged_path.exists(), "spool file must be removed on drop");
        assert_eq!(manager.in_flight_bytes(), 0);
    }

    #[test]
    fn spool_enforces_single_object_and_concurrent_limits_and_cleans_up_stale_files() {
        let tmp = tempfile::tempdir().unwrap();
        let stale = tmp.path().join(".ocp-spool-999-1.tmp");
        fs::write(&stale, b"stale").unwrap();

        let manager = SpoolManager::new(tmp.path().to_path_buf(), 10, 12).unwrap();
        assert!(!stale.exists(), "startup must clean stale spool files");

        assert!(matches!(
            manager.begin(Some(11)),
            Err(OmniCacheProxyError::ObjectTooLarge { limit: 10 })
        ));

        let mut w1 = manager.begin(None).unwrap();
        w1.write_chunk(b"12345678").unwrap();
        let mut w2 = manager.begin(None).unwrap();
        assert!(matches!(
            w2.write_chunk(b"12345"),
            Err(OmniCacheProxyError::ConcurrentBudgetExhausted { limit: 12 })
        ));

        drop(w2);
        drop(w1);
        assert_eq!(manager.in_flight_bytes(), 0);
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);
    }
}
