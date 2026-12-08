//! Cache key custody migration (census S-3).
//!
//! Moves per-cache classical private keypairs out of the `cache`
//! table into files under a keys directory — the same custody
//! pattern the hybrid key already uses. The database retains the
//! public key and metadata only.
//!
//! The move is per cache and fail-closed:
//!
//! 1. The stored keypair is parsed and its public key derived.
//! 2. The keypair is written to `<dir>/<cache name>.key`.
//! 3. The file is re-read and compared byte for byte against the
//!    stored keypair, and its derived public key against the one
//!    from step 1: the key that lands on disk must be the key
//!    that was in the database. Keys are moved, never regenerated
//!    — a cache's public key must not change, or every client's
//!    `trusted-public-keys` breaks.
//! 4. Only then is the row updated: `public_key` set to the
//!    derived public key, `keypair` emptied.
//!
//! A cache whose stored keypair does not parse aborts the whole
//! run before any row is touched by that cache's step; caches
//! already in file custody (empty keypair column) are skipped.
//! Re-running the tool is therefore idempotent.

use std::path::Path;

use sea_orm::ActiveValue::Set;
use sea_orm::{ActiveModelTrait, DatabaseConnection, EntityTrait};

use super::entity::cache::{
    self, read_cache_keypair_file, write_cache_keypair_file, Entity as Cache,
};
use crate::error::ServerResult;

/// The outcome of a custody migration run.
#[derive(Debug, Default)]
pub struct CacheKeyMigrationReport {
    /// Names of caches whose keypair was moved to file custody.
    pub moved: Vec<String>,
    /// Names of caches already in file custody (nothing to do).
    pub already_migrated: Vec<String>,
}

/// Moves every database-held cache keypair in `database` to a
/// custody file in `keys_dir`.
pub async fn migrate_cache_keys(
    database: &DatabaseConnection,
    keys_dir: &Path,
) -> ServerResult<CacheKeyMigrationReport> {
    let mut report = CacheKeyMigrationReport::default();

    let caches = Cache::find()
        .all(database)
        .await
        .map_err(crate::error::ServerError::database_error)?;

    for cache in caches {
        if cache.keypair.trim().is_empty() {
            report.already_migrated.push(cache.name.clone());
            continue;
        }

        // Parse first: an unparseable keypair aborts the run
        // before this cache is touched. Regenerating is never an
        // option (the public key must not change).
        let keypair = cache.keypair()?;
        let public_key = keypair.export_public_key();
        let exported = keypair.export_keypair();

        let path = write_cache_keypair_file(keys_dir, &cache.name, &keypair)?;

        // Verify what landed: re-read the file and require the
        // exact keypair text and the same derived public key.
        let reread = read_cache_keypair_file(&path)?;
        if reread.export_keypair() != exported || reread.export_public_key() != public_key {
            return Err(crate::error::ErrorKind::InternalServerError.into());
        }

        let mut update: cache::ActiveModel = cache.clone().into();
        update.public_key = Set(Some(public_key));
        update.keypair = Set(String::new());
        update
            .update(database)
            .await
            .map_err(crate::error::ServerError::database_error)?;

        report.moved.push(cache.name);
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    use chrono::Utc;
    use sea_orm::Database;

    use crate::database::entity::Json as DbJson;
    use crate::database::migration::{Migrator, MigratorTrait};
    use bunker::signing::NixKeypair;

    struct Rig {
        db: DatabaseConnection,
        root: PathBuf,
        keys_dir: PathBuf,
    }

    async fn rig(test: &str) -> Rig {
        static COUNTER: AtomicU32 = AtomicU32::new(0);

        let root = std::env::temp_dir().join(format!(
            "bunker-cache-key-migration-test-{}-{}-{}",
            test,
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        tokio::fs::create_dir_all(&root).await.unwrap();

        let url = format!("sqlite://{}/test.db?mode=rwc", root.display());
        let db = Database::connect(&url).await.unwrap();
        Migrator::up(&db, None).await.unwrap();

        Rig {
            db,
            keys_dir: root.join("keys"),
            root,
        }
    }

    async fn insert_cache(rig: &Rig, name: &str, keypair: &str) {
        cache::ActiveModel {
            name: Set(name.to_owned()),
            keypair: Set(keypair.to_owned()),
            is_public: Set(false),
            store_dir: Set("/nix/store".to_owned()),
            priority: Set(40),
            upstream_cache_key_names: Set(DbJson(Vec::new())),
            created_at: Set(Utc::now()),
            deleted_at: Set(None),
            retention_period: Set(None),
            ..Default::default()
        }
        .insert(&rig.db)
        .await
        .unwrap();
    }

    async fn cache_row(rig: &Rig, name: &str) -> cache::Model {
        use sea_orm::{ColumnTrait, QueryFilter};

        Cache::find()
            .filter(cache::Column::Name.eq(name))
            .one(&rig.db)
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn migration_moves_key_and_preserves_public_key() {
        // Validation: after migration the row holds no private
        // key material, the recorded public key is byte-identical
        // to the one derived from the original keypair, and the
        // custody file resolves back to the same keypair.
        let rig = rig("moves-key").await;
        let keypair = NixKeypair::generate("mig-cache").unwrap();
        let public_before = keypair.export_public_key();
        insert_cache(&rig, "mig-cache", &keypair.export_keypair()).await;

        let report = migrate_cache_keys(&rig.db, &rig.keys_dir).await.unwrap();
        assert_eq!(report.moved, vec!["mig-cache".to_string()]);
        assert!(report.already_migrated.is_empty());

        let row = cache_row(&rig, "mig-cache").await;
        assert!(row.keypair.is_empty(), "private key must leave the row");
        assert_eq!(row.public_key.as_deref(), Some(public_before.as_str()));

        let resolved = row.keypair_from(Some(rig.keys_dir.as_path())).unwrap();
        assert_eq!(resolved.export_keypair(), keypair.export_keypair());
        assert_eq!(resolved.export_public_key(), public_before);

        // Idempotent: a second run moves nothing.
        let report = migrate_cache_keys(&rig.db, &rig.keys_dir).await.unwrap();
        assert!(report.moved.is_empty());
        assert_eq!(report.already_migrated, vec!["mig-cache".to_string()]);

        tokio::fs::remove_dir_all(&rig.root).await.ok();
    }

    #[tokio::test]
    async fn migration_refuses_unparseable_keypair_without_touching_row() {
        // Adversarial: a cache row whose keypair column is not a
        // parseable keypair aborts the migration; the row is left
        // exactly as it was (no regeneration, no partial move).
        let rig = rig("unparseable").await;
        insert_cache(&rig, "bad-cache", "not-a-keypair").await;

        let result = migrate_cache_keys(&rig.db, &rig.keys_dir).await;
        assert!(result.is_err());

        let row = cache_row(&rig, "bad-cache").await;
        assert_eq!(row.keypair, "not-a-keypair");
        assert!(row.public_key.is_none());
        assert!(!rig.keys_dir.join("bad-cache.key").exists());

        tokio::fs::remove_dir_all(&rig.root).await.ok();
    }
}
