//! Per-user cache for pinned remote inputs. Cache and task files never share an inode.
use super::{ensure_private_dir, env_truthy, validate_fetch_hop, WorkerError};
use crate::models::sha256_hex;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub(super) struct Cache {
    root: PathBuf,
    budget: u64,
    scope: String,
}

#[cfg(test)]
mod tests {
    use super::super::{fetch_inputs, UnitInput};
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    #[tokio::test]
    async fn five_workers_fetch_once_and_repair_corruption() {
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = requests.clone();
        let app = axum::Router::new().route(
            "/data",
            axum::routing::get(move || {
                let counter = counter.clone();
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    "evidence"
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/data", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let root = tempfile::tempdir().unwrap();
        let digest = sha256_hex(b"evidence");
        let make_cache = || Cache {
            root: root.path().join("cache"),
            scope: "test".into(),
            budget: 8,
        };
        let input = UnitInput {
            name: "data".into(),
            url: Some(url.clone()),
            sha256: Some(digest.clone()),
            inline_text: None,
        };
        let run = |worker: usize| {
            let dir = root.path().join(worker.to_string());
            let input = input.clone();
            let cache = make_cache();
            async move {
                fetch_inputs(&[input], &dir, true, 100, Some(cache))
                    .await
                    .unwrap()
            }
        };
        futures_util::future::join_all((0..5).map(run)).await;
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        fs::write(root.path().join("0/data"), b"edited").unwrap();
        assert_eq!(fs::read(root.path().join("1/data")).unwrap(), b"evidence");
        let cache = make_cache();
        let entry = cache.entry(&url, &digest, true).await.unwrap();
        fs::write(&entry.path, b"tampered").unwrap();
        drop(entry);
        assert_eq!(run(5).await.1[0]["via"], "download");
        assert_eq!(requests.load(Ordering::SeqCst), 2);
        assert_eq!(run(6).await.1[0]["via"], "cache");
        // Force the cache staging write to fail after a verified download.
        let entry = cache.entry(&url, &digest, true).await.unwrap();
        fs::remove_file(&entry.path).unwrap();
        drop(entry);
        fs::create_dir(cache.root.join("admission.partial")).unwrap();
        assert_eq!(run(7).await.1[0]["via"], "download");
        assert_eq!(fs::read(root.path().join("7/data")).unwrap(), b"evidence");
        assert!(cache
            .entry(&format!("{url}?token=example"), &digest, true)
            .await
            .is_none());
        assert!(cache.entry(&url, &digest, false).await.is_none());
        server.abort();
    }

    #[tokio::test]
    async fn admission_recovers_staging_and_evicts_within_budget() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache {
            root: dir.path().join("cache"),
            scope: "test".into(),
            budget: 4,
        };
        let source = dir.path().join("source");
        fs::write(&source, b"data").unwrap();
        let digest = sha256_hex(b"data");
        let first = cache
            .entry("https://example.org/one", &digest, false)
            .await
            .unwrap();
        first.store(&source, 4).await.unwrap();
        let old = first.path.clone();
        drop(first);
        let second = cache
            .entry("https://example.org/two", &digest, false)
            .await
            .unwrap();
        fs::write(cache.root.join("admission.partial"), b"unfinished").unwrap();
        second.store(&source, 4).await.unwrap();
        assert!(!old.exists());
        assert_eq!(fs::read(&second.path).unwrap(), b"data");
        assert!(!cache.root.join("admission.partial").exists());
        let third = cache.entry("https://example.org/three", &digest, false);
        drop(second);
        let third = third.await.unwrap();
        third.store(&source, 5).await.unwrap();
        assert!(!third.path.exists());
    }
}

fn worker_error(err: io::Error) -> WorkerError {
    WorkerError::Other(format!("Verified input cache: {err}"))
}

fn lock_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
}

async fn lock(path: &Path) -> io::Result<File> {
    let file = lock_file(path)?;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) => {
                tokio::time::sleep(Duration::from_millis(30)).await
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(e),
        }
    }
}

impl Cache {
    pub(super) fn configured(client: &super::Client) -> Option<Self> {
        if env_truthy("CSC_BYPASS_INPUT_CACHE") {
            return None;
        }
        let root = std::env::var_os("CSC_INPUT_CACHE_DIR")
            .map(PathBuf::from)
            .or_else(|| {
                dirs::cache_dir().map(|p| p.join("crowdsourcecompute").join("inputs-v1"))
            })?;
        let budget = std::env::var("CSC_INPUT_CACHE_BYTES")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(512 * 1024 * 1024);
        let scope = sha256_hex(
            format!(
                "{}\0{}",
                client.hub_url,
                client.token.as_deref().unwrap_or("")
            )
            .as_bytes(),
        );
        (root.is_absolute() && budget > 0).then_some(Self {
            root,
            budget,
            scope,
        })
    }

    pub(super) async fn entry(&self, url: &str, digest: &str, loopback: bool) -> Option<Entry<'_>> {
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let (parsed, _) = validate_fetch_hop(url, loopback).ok()?;
        // Signed/query URLs may expire. Never use prior access to satisfy a fresh authorization.
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return None;
        }
        ensure_private_dir(&self.root).ok()?;
        let key = sha256_hex(format!("{}\0{url}\0{digest}", self.scope).as_bytes());
        // Fixed lock stripes bound metadata growth and survive process termination.
        let guard = lock(&self.root.join(format!("{}.lock", &key[..2])))
            .await
            .ok()?;
        Some(Entry {
            cache: self,
            path: self.root.join(format!("{key}.data")),
            _guard: guard,
        })
    }
}

pub(super) struct Entry<'a> {
    cache: &'a Cache,
    path: PathBuf,
    _guard: File,
}

impl Entry<'_> {
    /// Verify the exact bytes copied into the private task staging file.
    pub(super) fn copy_hit(
        &self,
        dest: &mut File,
        digest: &str,
        limit: usize,
    ) -> Result<bool, WorkerError> {
        use std::io::Seek;
        let Ok(meta) = fs::symlink_metadata(&self.path) else {
            return Ok(false);
        };
        if !meta.is_file() || meta.len() > limit as u64 {
            return Ok(false);
        }
        let file = File::open(&self.path).map_err(worker_error)?;
        let mut input = file.take(limit as u64 + 1);
        let mut hash = Sha256::new();
        let mut buf = [0; 32768];
        let mut count = 0;
        loop {
            let n = input.read(&mut buf).map_err(worker_error)?;
            if n == 0 {
                break;
            }
            count += n;
            if count > limit {
                break;
            }
            hash.update(&buf[..n]);
            dest.write_all(&buf[..n]).map_err(worker_error)?;
        }
        if count <= limit && count as u64 == meta.len() && hex::encode(hash.finalize()) == digest {
            dest.sync_all().map_err(worker_error)?;
            let _ = input.get_ref().set_modified(SystemTime::now());
            return Ok(true);
        }
        drop(input);
        dest.set_len(0).map_err(worker_error)?;
        dest.rewind().map_err(worker_error)?;
        fs::remove_file(&self.path).map_err(worker_error)?;
        Ok(false)
    }

    /// Serialize admissions, skipping entries in use. Storage failure leaves the verified
    /// task input usable. The single staging filename is recoverable after a process crash.
    pub(super) async fn store(&self, source: &Path, size: u64) -> io::Result<()> {
        if size > self.cache.budget {
            return Ok(());
        }
        let dir = &self.cache.root;
        let _admission = lock(&dir.join("admission.lock")).await?;
        let stage = dir.join("admission.partial");
        if stage.try_exists()? {
            fs::remove_file(&stage)?;
        }
        let mut entries = Vec::new();
        let mut total = 0u64;
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("data") {
                continue;
            }
            let Some(key) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let meta = fs::symlink_metadata(&path)?;
            if !meta.is_file() {
                continue;
            }
            total = total.saturating_add(meta.len());
            entries.push((meta.modified()?, meta.len(), key[..2].to_owned(), path));
        }
        entries.sort_by_key(|e| e.0);
        for (_, len, stripe, path) in entries {
            if total <= self.cache.budget - size {
                break;
            }
            let own_stripe = self
                .path
                .file_stem()
                .unwrap()
                .to_string_lossy()
                .starts_with(&stripe);
            let other_guard = if own_stripe {
                None
            } else {
                let file = lock_file(&dir.join(format!("{stripe}.lock")))?;
                if file.try_lock().is_err() {
                    continue;
                }
                Some(file)
            };
            fs::remove_file(path)?;
            total -= len;
            drop(other_guard);
        }
        if total > self.cache.budget - size {
            return Ok(());
        }
        let result = (|| {
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&stage)?;
            let copied = io::copy(&mut File::open(source)?, &mut output)?;
            if copied != size {
                return Err(io::Error::other("input size changed"));
            }
            output.sync_all()?;
            drop(output);
            fs::rename(&stage, &self.path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(stage);
        }
        result
    }
}
