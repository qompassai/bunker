//! Garbage collection: time-based object expiry per cache, orphan
//! NAR/chunk reaping, and expired artifact-upload reaping.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;

use crate::config::Config;
use crate::db::{now_secs, Db};
use crate::storage::{artifact_upload_key, RemoteFile, Storage};

const ARTIFACT_UPLOAD_REAP_BATCH: i64 = 500;
const CHUNK_REAP_BATCH: i64 = 500;

pub async fn run_once(config: &Config, db: &Db, storage: &Storage) -> Result<()> {
    // Time-based expiry.
    let now = now_secs();
    for cache in db.all_caches()? {
        let retention_secs = cache
            .retention_period
            .map(|s| s as u64)
            .unwrap_or_else(|| config.garbage_collection.default_retention_period.as_secs());
        if retention_secs == 0 {
            continue;
        }
        let cutoff = now - retention_secs as i64 * 1000;
        let n = db.delete_expired_objects(cache.id, cutoff)?;
        if n > 0 {
            eprintln!("GC: expired {n} objects from cache {:?}", cache.name);
        }
    }

    // Orphan NARs.
    let n = db.reap_orphan_nars()?;
    if n > 0 {
        eprintln!("GC: reaped {n} orphan NARs");
    }

    // Orphan chunks: delete their files, then their rows.
    loop {
        let chunks = db.reap_orphan_chunks(CHUNK_REAP_BATCH)?;
        if chunks.is_empty() {
            break;
        }
        let count = chunks.len();
        for chunk in &chunks {
            if let Ok(remote) = serde_json::from_str::<RemoteFile>(&chunk.remote_file) {
                if let Err(e) = storage.delete(&remote).await {
                    eprintln!("GC: failed to delete chunk file {}: {e}", remote.id());
                }
            }
            db.delete_chunk_row(chunk.id)?;
        }
        eprintln!("GC: reaped {count} orphan chunks");
        if count < CHUNK_REAP_BATCH as usize {
            break;
        }
    }

    // Expired artifact uploads.
    loop {
        let uploads = db.expired_artifact_uploads(ARTIFACT_UPLOAD_REAP_BATCH)?;
        if uploads.is_empty() {
            break;
        }
        let count = uploads.len();
        for upload in &uploads {
            let remote = match storage {
                Storage::Local(_) => RemoteFile::Local {
                    name: artifact_upload_key(upload.id),
                },
                Storage::S3(_) => storage.artifact_upload_file(upload.id),
            };
            if let Err(e) = storage.delete_if_present(&remote).await {
                eprintln!("GC: failed to delete artifact upload {}: {e}", upload.id);
            }
            db.delete_artifact_upload(upload.id)?;
        }
        if count < ARTIFACT_UPLOAD_REAP_BATCH as usize {
            break;
        }
    }

    // Artifact retention (follow-ons A3) runs as the last step of
    // GC: the same pass `bunkeradm artifact-retention --apply`
    // runs on demand. Per-cache failures are logged inside the
    // pass and do not fail GC.
    let report = crate::retention::run_artifact_retention_gc(db, storage, &config.artifacts).await;
    for (cache_name, labels) in &report.pruned {
        eprintln!(
            "GC: artifact retention pruned {} artifact(s) from cache {cache_name:?}: {}",
            labels.len(),
            labels.join(", ")
        );
    }
    Ok(())
}

/// Deletes the storage objects owned by a cache's artifacts (final
/// objects per distinct digest, plus upload temp objects).
/// Best-effort: failures are logged, not fatal.
pub async fn reap_cache_artifact_objects(db: &Db, storage: &Storage, cache_id: i64) {
    if let Ok(digests) = db.cache_digests(cache_id) {
        for digest in digests {
            let remote = storage.artifact_file(cache_id, &hex::encode(&digest));
            if let Err(e) = storage.delete_if_present(&remote).await {
                eprintln!("Failed to reap artifact object {}: {e}", remote.id());
            }
        }
    }
    if let Ok(ids) = db.cache_upload_ids(cache_id) {
        for id in ids {
            let remote = storage.artifact_upload_file(id);
            if let Err(e) = storage.delete_if_present(&remote).await {
                eprintln!("Failed to reap artifact upload object {}: {e}", remote.id());
            }
        }
    }
}

pub async fn run_loop(config: Arc<Config>, db: Arc<Db>, storage: Arc<Storage>) {
    if config.garbage_collection.interval == Duration::ZERO {
        eprintln!("Garbage collection is disabled (interval is zero)");
        return;
    }
    eprintln!(
        "Running garbage collection every {:?}",
        config.garbage_collection.interval
    );
    loop {
        if let Err(e) = run_once(&config, &db, &storage).await {
            eprintln!("Garbage collection failed: {e}");
        }
        tokio::time::sleep(config.garbage_collection.interval).await;
    }
}
