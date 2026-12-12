//! Key custody: per-cache classical private keys live in 0600
//! files under a keys directory, never in the database (programme
//! item 3, following the signing tranche's custody design). The
//! database row keeps the derived public key and an emptied
//! `keypair` column as the legacy marker (non-empty = DB custody).
//!
//! The move is per cache and fail-closed: parse first (an
//! unparseable keypair aborts before that cache is touched), write
//! the file atomically, re-read and byte-compare, and only then
//! empty the row. Keys are moved, never regenerated — a cache's
//! public key must not change.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use bunker_common::NixKeypair;

use crate::db::Db;

pub fn cache_key_path(dir: &Path, cache_name: &str) -> PathBuf {
    dir.join(format!("{cache_name}.key"))
}

/// Writes `contents` to `<dir>/<cache_name>.key` with the directory
/// at 0700 and the file at 0600, via a temporary file + rename.
pub fn write_cache_keypair_file(dir: &Path, cache_name: &str, keypair: &NixKeypair) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    let path = cache_key_path(dir, cache_name);
    let tmp = dir.join(format!(".{cache_name}.key.tmp-{}", std::process::id()));
    std::fs::write(&tmp, keypair.export_keypair())?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    std::fs::rename(&tmp, &path)?;
    Ok(path)
}

pub fn read_cache_keypair_file(path: &Path) -> Result<NixKeypair> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read cache key file: {}", path.display()))?;
    NixKeypair::from_str(text.trim())
        .map_err(|e| anyhow!("Invalid cache keypair in {}: {e}", path.display()))
}

#[derive(Debug, Default)]
pub struct CustodyReport {
    pub moved: Vec<String>,
    pub already_migrated: Vec<String>,
}

/// Moves every database-held cache keypair in `db` to a custody
/// file in `keys_dir`. Idempotent: file-custody caches are skipped.
pub fn migrate_cache_keys(db: &Db, keys_dir: &Path) -> Result<CustodyReport> {
    let mut report = CustodyReport::default();
    for cache in db.list_caches_all()? {
        if cache.keypair.trim().is_empty() {
            report.already_migrated.push(cache.name.clone());
            continue;
        }
        // Parse first: an unparseable keypair aborts the run before
        // this cache's row or file is touched.
        let keypair = NixKeypair::from_str(&cache.keypair)
            .map_err(|e| anyhow!("Cache {:?} holds an unparseable keypair; refusing to migrate: {e}", cache.name))?;
        let public_key = keypair.export_public_key();
        let exported = keypair.export_keypair();
        let path = write_cache_keypair_file(keys_dir, &cache.name, &keypair)?;
        let reread = read_cache_keypair_file(&path)?;
        if reread.export_keypair() != exported || reread.export_public_key() != public_key {
            return Err(anyhow!("Custody verification failed for cache {:?}: the file on disk is not the key that was in the database", cache.name));
        }
        db.set_cache_file_custody(cache.id, &public_key)?;
        report.moved.push(cache.name);
    }
    Ok(report)
}
