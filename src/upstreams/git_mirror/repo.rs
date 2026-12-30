//! Disposable bare repository. A snapshot contains length-prefixed, self-contained
//! packfiles only. No config, paths, hooks, refs or client negotiation state.
use std::{
    io,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use gix::{create, hash::Kind::Sha1, progress::Discard};
use gix_pack::{Bundle, bundle, data, index};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::OmniCacheProxyError;
use crate::cache::spool::{GitWorkspace, SpoolManager};

const MAX_PACKS: usize = 64;
const TIMEOUT: Duration = Duration::from_secs(30);

pub struct Repository {
    workspace: GitWorkspace,
    remaining: u64,
    alloc_limit: usize,
    packs: usize,
}

// Keep CPU work and filesystem I/O off the async runtime. The worker owns
// its workspace and reservation until gitoxide observes cancellation.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce(&AtomicBool) -> Result<T, OmniCacheProxyError> + Send + 'static,
) -> Result<T, OmniCacheProxyError> {
    struct Cancel(Arc<AtomicBool>);
    impl Drop for Cancel {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    let cancel = Cancel(Arc::default());
    let interrupt = cancel.0.clone();
    let task = tokio::task::spawn_blocking(move || work(&interrupt));
    tokio::time::timeout(TIMEOUT, task)
        .await
        .map_err(|_| OmniCacheProxyError::TaskTimeout("Git indexing"))?
        .map_err(|_| OmniCacheProxyError::WorkerStopped("Git indexing"))?
}

impl Repository {
    pub async fn restore(
        spool: &SpoolManager,
        limit: u64,
        snapshot: Bytes,
    ) -> Result<Self, OmniCacheProxyError> {
        // One limit for packs, another for indexes and bare repository files.
        let mut repo = Self {
            remaining: limit
                .checked_sub(16 * 1024)
                .ok_or(OmniCacheProxyError::GitWorkspaceLimit)?,
            alloc_limit: usize::try_from(limit)
                .map_err(|_| OmniCacheProxyError::GitWorkspaceLimit)?,
            workspace: spool.git_workspace(
                limit
                    .checked_mul(2)
                    .ok_or(OmniCacheProxyError::GitWorkspaceLimit)?,
            )?,
            packs: 0,
        };
        blocking(move |interrupt| {
            // Create only from gitoxide's built-in templates, without loading
            // user configuration or opening a transport.
            create::into(
                repo.workspace.dir.path(),
                create::Kind::Bare,
                create::Options {
                    object_hash: Some(Sha1),
                    ..Default::default()
                },
            )
            .map_err(|_| OmniCacheProxyError::GitRepositoryInit)?;
            let mut rest = snapshot.as_ref();
            while !rest.is_empty() {
                let (len, tail) = rest
                    .split_first_chunk::<8>()
                    .ok_or(OmniCacheProxyError::Truncated("Git snapshot"))?;
                let size = usize::try_from(u64::from_be_bytes(*len))
                    .map_err(|_| OmniCacheProxyError::GitWorkspaceLimit)?;
                let (pack, next) = tail
                    .split_at_checked(size)
                    .ok_or(OmniCacheProxyError::Truncated("Git snapshot"))?;
                repo.index(pack, interrupt)?;
                rest = next;
            }
            Ok(repo)
        })
        .await
    }

    /// Only publish bytes that can also be restored in an empty repository.
    pub async fn verify(mut self, pack: Vec<u8>) -> Result<Vec<u8>, OmniCacheProxyError> {
        blocking(move |interrupt| {
            self.index(&pack, interrupt)?;
            Ok(pack)
        })
        .await
    }

    fn index(&mut self, pack: &[u8], interrupt: &AtomicBool) -> Result<(), OmniCacheProxyError> {
        if self.packs >= MAX_PACKS {
            return Err(OmniCacheProxyError::EntryLimit {
                resource: "Git packs",
                limit: MAX_PACKS as u64,
            });
        }
        if pack.len() < 32 {
            return Err(OmniCacheProxyError::Truncated("Git pack"));
        }
        if !pack.starts_with(b"PACK") {
            return Err(OmniCacheProxyError::Integrity("Git pack"));
        }
        let objects = u32::from_be_bytes(
            pack[8..12]
                .try_into()
                .map_err(|_| OmniCacheProxyError::Truncated("Git pack"))?,
        );
        // Bound the index before gitoxide allocates from the declared count.
        let cost = (pack.len() as u64).max(40 * u64::from(objects) + 4096);
        self.remaining = self
            .remaining
            .checked_sub(cost)
            .ok_or(OmniCacheProxyError::GitWorkspaceLimit)?;
        let directory = self.workspace.dir.path().join("objects/pack");
        let outcome = Bundle::write_to_directory(
            &mut &pack[..],
            Some(&directory),
            &mut Discard,
            interrupt,
            None::<gix::objs::find::Never>,
            Sha1,
            bundle::write::Options {
                thread_limit: Some(1),
                iteration_mode: data::input::Mode::Verify,
                alloc_limit_bytes: Some(self.alloc_limit),
                ..Default::default()
            },
        )
        .map_err(|_| OmniCacheProxyError::Integrity("Git pack"))?;
        // The streaming reader stops at the trailer. Require an exact frame,
        // including for empty packs, which gitoxide does not persist.
        if outcome.index.num_objects != objects
            || outcome.index.data_hash.as_slice() != &pack[pack.len() - 20..]
        {
            return Err(OmniCacheProxyError::Integrity("Git pack"));
        }
        self.packs += 1;
        if objects == 0 {
            return (pack.len() == 32)
                .then_some(())
                .ok_or(OmniCacheProxyError::Integrity("Git pack"));
        }
        let mut bundle = outcome
            .to_bundle()
            .ok_or(OmniCacheProxyError::MissingEntry("Git index"))?
            .map_err(|_| OmniCacheProxyError::InvalidMetadata("Git index"))?;
        if bundle.pack.data_len() != pack.len()
            || !bundle.index.iter().is_sorted_by(|a, b| a.oid < b.oid)
        {
            return Err(OmniCacheProxyError::Integrity("Git pack"));
        }
        // Check the index, CRCs, object IDs and object syntax. Partial clones
        // can legitimately omit linked blobs, trees and parents.
        bundle.pack.alloc_limit_bytes = Some(self.alloc_limit);
        bundle
            .verify_integrity(
                &mut Discard,
                interrupt,
                index::verify::integrity::Options {
                    thread_limit: Some(1),
                    verify_mode: index::verify::Mode::HashCrc32Decode,
                    ..Default::default()
                },
            )
            .map_err(|_| OmniCacheProxyError::Integrity("Git pack"))?;
        Ok(())
    }

    pub async fn negotiate(
        &self,
        request: &[u8],
        limit: u64,
    ) -> Result<Option<Vec<u8>>, OmniCacheProxyError> {
        if self.packs == 0 {
            return Ok(None);
        }
        tokio::time::timeout(TIMEOUT, async {
            let mut child = Command::new("git")
                .env_clear()
                .env("PATH", std::env::var_os("PATH").unwrap_or_default())
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_ALLOW_PROTOCOL", "")
                .env("GIT_NO_LAZY_FETCH", "1")
                .env("GIT_PROTOCOL", "version=2")
                .current_dir(self.workspace.dir.path())
                .args(["-c", "pack.threads=1", "-c", "core.hooksPath=/dev/null"])
                .args([
                    "-c",
                    "uploadpack.allowFilter=true",
                    "upload-pack",
                    "--stateless-rpc",
                    ".",
                ])
                .kill_on_drop(true)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| OmniCacheProxyError::io("start Git upload-pack", e))?;
            let mut stdin = child
                .stdin
                .take()
                .ok_or(OmniCacheProxyError::WorkerStopped("Git upload-pack"))?;
            let mut stdout = child
                .stdout
                .take()
                .ok_or(OmniCacheProxyError::WorkerStopped("Git upload-pack"))?
                .take(limit.saturating_add(1));
            let mut output = Vec::new();
            let write = async move {
                stdin.write_all(request).await?;
                stdin.shutdown().await
            };
            match tokio::try_join!(write, stdout.read_to_end(&mut output)) {
                Ok(_) => {}
                // upload-pack may exit at the first missing want.
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(None),
                Err(e) => return Err(OmniCacheProxyError::io("Git upload-pack", e)),
            }
            if output.len() as u64 > limit {
                return Err(OmniCacheProxyError::ByteLimit {
                    resource: "Git upload-pack",
                    limit,
                });
            }
            if !child
                .wait()
                .await
                .map_err(|e| OmniCacheProxyError::io("wait for Git upload-pack", e))?
                .success()
            {
                return Ok(None);
            }
            Ok(Some(output))
        })
        .await
        .map_err(|_| OmniCacheProxyError::TaskTimeout("Git upload-pack"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::ZlibEncoder};
    use gix_pack::data::entry::Header;
    use std::io::Write;

    const LIMIT: u64 = 65536;

    fn pack(entries: &[(Header, &[u8])]) -> Vec<u8> {
        let mut pack = data::header::encode(data::Version::V2, entries.len() as u32).to_vec();
        for (header, body) in entries {
            header.write_to(body.len() as u64, &mut pack).unwrap();
            let mut encoder = ZlibEncoder::new(&mut pack, Compression::fast());
            encoder.write_all(body).unwrap();
            encoder.finish().unwrap();
        }
        let mut hash = gix::hash::hasher(Sha1);
        hash.update(&pack);
        pack.extend_from_slice(hash.try_finalize().unwrap().as_slice());
        pack
    }

    fn snapshot(pack: &[u8]) -> Bytes {
        let mut snapshot = (pack.len() as u64).to_be_bytes().to_vec();
        snapshot.extend_from_slice(pack);
        snapshot.into()
    }

    #[tokio::test]
    async fn restores_partial_tree_and_later_blob_without_git() {
        let dir = tempfile::tempdir().unwrap();
        let spool = SpoolManager::new(dir.path().into(), LIMIT, LIMIT * 2).unwrap();
        let mut tree = b"100644 .gitmodules\0".to_vec();
        tree.extend_from_slice(gix::ObjectId::empty_blob(Sha1).as_slice());
        let first = pack(&[(Header::Tree, &tree)]);
        let second = pack(&[(Header::Blob, b"")]);
        let repo = Repository::restore(&spool, LIMIT, snapshot(&first))
            .await
            .unwrap();
        assert_eq!(repo.verify(second.clone()).await.unwrap(), second);
        let both = [snapshot(&first), snapshot(&second)].concat();
        let repo = Repository::restore(&spool, LIMIT, both.into())
            .await
            .unwrap();
        assert_eq!(repo.packs, 2);
        let path = repo.workspace.dir.path();
        assert!(path.join("HEAD").is_file());
        assert!(!path.join(".git").exists());
        let indexes = std::fs::read_dir(path.join("objects/pack"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|file| file.path().extension().is_some_and(|ext| ext == "idx"))
            .count();
        assert_eq!(indexes, 2);
        drop(repo);
        assert_eq!(spool.in_flight_bytes(), 0);
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
    }

    #[tokio::test]
    async fn rejects_invalid_snapshots_and_corrupt_pack_trailers() {
        let dir = tempfile::tempdir().unwrap();
        let spool = SpoolManager::new(dir.path().into(), LIMIT, LIMIT * 2).unwrap();
        let mut corrupt = pack(&[(Header::Blob, b"blob")]);
        let mut trailing = corrupt.clone();
        trailing.extend_from_within(trailing.len() - 20..);
        *corrupt.last_mut().unwrap() ^= 1;
        let mut oversized = pack(&[]);
        oversized[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        for bytes in [
            Bytes::from_static(&[0xff; 8]),
            snapshot(&[0; 31]),
            snapshot(&corrupt),
            snapshot(&trailing),
            snapshot(&oversized),
            snapshot(&[b"PACK\0\0\0\x02\0\0\0\0".as_slice(), &[0; 20]].concat()),
        ] {
            assert!(Repository::restore(&spool, LIMIT, bytes).await.is_err());
            assert_eq!(spool.in_flight_bytes(), 0);
        }
    }

    #[tokio::test]
    async fn rejects_invalid_objects_even_with_a_valid_pack_checksum() {
        let dir = tempfile::tempdir().unwrap();
        let spool = SpoolManager::new(dir.path().into(), LIMIT, LIMIT * 2).unwrap();
        let missing = Header::RefDelta {
            base_id: gix::ObjectId::empty_blob(Sha1),
        };
        for invalid in [
            pack(&[(Header::Commit, b"bad commit")]),
            pack(&[(Header::Tree, b"bad tree")]),
            pack(&[(Header::Blob, b"same"), (Header::Blob, b"same")]),
            pack(&[(missing, b"\0\x01\x01a")]),
            pack(&[(Header::Blob, &vec![0; LIMIT as usize + 1])]),
        ] {
            let repo = Repository::restore(&spool, LIMIT, Bytes::new())
                .await
                .unwrap();
            assert!(repo.verify(invalid).await.is_err());
            assert_eq!(spool.in_flight_bytes(), 0);
        }
    }
}
