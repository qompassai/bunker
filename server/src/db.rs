//! Persistence. Two backends behind one synchronous surface:
//! SQLite (rusqlite, one locked connection) and PostgreSQL (sync
//! `postgres` crate over an r2d2 pool, `db::pg`). The schema is an
//! internal detail (only behavior is observable), so the backends
//! must agree method for method.

use std::collections::HashSet;
use std::sync::Mutex;

use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};

mod pg;

/// Current time in milliseconds since the epoch. All stored
/// timestamps use this unit.
pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

#[derive(Clone, Debug)]
pub struct CacheRow {
    pub id: i64,
    pub name: String,
    pub keypair: String,
    pub is_public: bool,
    pub store_dir: String,
    pub priority: i32,
    pub upstream_cache_key_names: Vec<String>,
    pub created_at: i64,
    pub deleted_at: Option<i64>,
    pub retention_period: Option<i64>,
    /// The cache's classical public key, recorded when the private
    /// keypair moves to file custody (the `keypair` column is then
    /// emptied and kept as the legacy-custody marker).
    pub public_key: Option<String>,
    /// Per-cache artifact retention keep-last (follow-ons A3):
    /// NULL inherits the server `[artifacts]` default, 0 disables
    /// the dimension for this cache.
    pub artifact_retention_keep_last: Option<i64>,
    /// Per-cache artifact retention max age, in seconds (A3):
    /// NULL inherits the server default, 0 disables the dimension.
    pub artifact_retention_max_age_seconds: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct NarRow {
    pub id: i64,
    pub state: String,
    pub nar_hash: String,
    pub nar_size: i64,
    pub compression: String,
    pub num_chunks: i64,
    pub completeness_hint: bool,
    pub holders_count: i64,
    pub created_at: i64,
}

#[derive(Clone, Debug)]
pub struct ChunkRow {
    pub id: i64,
    pub state: String,
    pub chunk_hash: String,
    pub chunk_size: i64,
    pub file_hash: Option<String>,
    pub file_size: Option<i64>,
    pub compression: String,
    pub remote_file: String,
    pub remote_file_id: String,
    pub holders_count: i64,
    pub created_at: i64,
}

#[derive(Clone, Debug)]
pub struct ChunkRefRow {
    pub seq: i64,
    pub chunk_id: Option<i64>,
    pub chunk_hash: String,
    pub compression: String,
    pub chunk: Option<ChunkRow>,
}

#[derive(Clone, Debug)]
pub struct ObjectRow {
    pub id: i64,
    pub cache_id: i64,
    pub nar_id: i64,
    pub store_path_hash: String,
    pub store_path: String,
    pub references: Vec<String>,
    pub system: Option<String>,
    pub deriver: Option<String>,
    pub sigs: Vec<String>,
    pub ca: Option<String>,
    pub created_at: i64,
    pub last_accessed_at: Option<i64>,
    pub created_by: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ArtifactRow {
    pub id: i64,
    pub cache_id: i64,
    pub name: String,
    pub version: String,
    pub filename: String,
    pub size: i64,
    pub sha256: Vec<u8>,
    pub content_type: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub signature: Option<String>,
    pub sphincs_signature: Option<String>,
    pub drv_path: Option<String>,
    pub store_path: Option<String>,
    pub system: Option<String>,
    /// Whether the artifact is pinned against retention pruning
    /// (follow-ons A3).
    pub pinned: bool,
}

#[derive(Clone, Debug)]
pub struct ArtifactUploadRow {
    pub id: i64,
    pub cache_id: i64,
    pub name: String,
    pub version: String,
    pub filename: String,
    pub expected_sha256: Option<Vec<u8>>,
    pub expected_size: Option<i64>,
    pub state: String,
    pub created_at: i64,
    pub expires_at: i64,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS cache (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  keypair TEXT NOT NULL,
  is_public INTEGER NOT NULL,
  store_dir TEXT NOT NULL,
  priority INTEGER NOT NULL,
  upstream_cache_key_names TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  deleted_at INTEGER,
  retention_period INTEGER,
  public_key TEXT,
  artifact_retention_keep_last INTEGER,
  artifact_retention_max_age_seconds INTEGER
);
CREATE TABLE IF NOT EXISTS nar (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  state TEXT NOT NULL,
  nar_hash TEXT NOT NULL UNIQUE,
  nar_size INTEGER NOT NULL,
  compression TEXT NOT NULL,
  num_chunks INTEGER NOT NULL DEFAULT 0,
  completeness_hint INTEGER NOT NULL DEFAULT 0,
  holders_count INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS chunk (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  state TEXT NOT NULL,
  chunk_hash TEXT NOT NULL,
  chunk_size INTEGER NOT NULL,
  file_hash TEXT,
  file_size INTEGER,
  compression TEXT NOT NULL,
  remote_file TEXT NOT NULL DEFAULT '',
  remote_file_id TEXT NOT NULL DEFAULT '',
  holders_count INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS chunk_hash_idx ON chunk (chunk_hash, compression);
CREATE TABLE IF NOT EXISTS chunkref (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  nar_id INTEGER NOT NULL,
  seq INTEGER NOT NULL,
  chunk_id INTEGER,
  chunk_hash TEXT NOT NULL,
  compression TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS chunkref_nar_idx ON chunkref (nar_id, seq);
CREATE TABLE IF NOT EXISTS object (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cache_id INTEGER NOT NULL,
  nar_id INTEGER NOT NULL,
  store_path_hash TEXT NOT NULL,
  store_path TEXT NOT NULL,
  refs TEXT NOT NULL,
  system TEXT,
  deriver TEXT,
  sigs TEXT NOT NULL,
  ca TEXT,
  created_at INTEGER NOT NULL,
  last_accessed_at INTEGER,
  created_by TEXT,
  UNIQUE (cache_id, store_path_hash)
);
CREATE TABLE IF NOT EXISTS artifact (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cache_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  filename TEXT NOT NULL,
  size INTEGER NOT NULL,
  sha256 BLOB NOT NULL,
  content_type TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  signature TEXT,
  sphincs_signature TEXT,
  drv_path TEXT,
  store_path TEXT,
  system TEXT,
  pinned INTEGER NOT NULL DEFAULT 0,
  UNIQUE (cache_id, name, version, filename)
);
CREATE TABLE IF NOT EXISTS artifact_latest (
  cache_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  latest_artifact_id INTEGER NOT NULL,
  PRIMARY KEY (cache_id, name)
);
CREATE TABLE IF NOT EXISTS artifact_upload (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cache_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  filename TEXT NOT NULL,
  expected_sha256 BLOB,
  expected_size INTEGER,
  state TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
";

pub struct Db {
    backend: Backend,
}

enum Backend {
    Sqlite(Mutex<Connection>),
    Pg(pg::PgPool),
}

impl Db {
    /// The locked SQLite connection. Only called on the SQLite
    /// arm; every public method dispatches to the PG backend
    /// before reaching its SQLite body.
    fn sqlite_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        match &self.backend {
            Backend::Sqlite(conn) => conn.lock().unwrap(),
            Backend::Pg(_) => unreachable!("PG dispatch precedes every SQLite body"),
        }
    }
}

fn cache_from_row(r: &rusqlite::Row) -> rusqlite::Result<CacheRow> {
    let upstream: String = r.get(7)?;
    Ok(CacheRow {
        id: r.get(0)?,
        name: r.get(1)?,
        keypair: r.get(2)?,
        is_public: r.get::<_, i64>(3)? != 0,
        store_dir: r.get(4)?,
        priority: r.get(5)?,
        upstream_cache_key_names: serde_json::from_str(&upstream).unwrap_or_default(),
        created_at: r.get(6)?,
        deleted_at: r.get(8)?,
        retention_period: r.get(9)?,
        public_key: r.get(10)?,
        artifact_retention_keep_last: r.get(11)?,
        artifact_retention_max_age_seconds: r.get(12)?,
    })
}

const CACHE_COLS: &str =
    "id, name, keypair, is_public, store_dir, priority, created_at, upstream_cache_key_names, deleted_at, retention_period, public_key, artifact_retention_keep_last, artifact_retention_max_age_seconds";

fn nar_from_row(r: &rusqlite::Row) -> rusqlite::Result<NarRow> {
    Ok(NarRow {
        id: r.get(0)?,
        state: r.get(1)?,
        nar_hash: r.get(2)?,
        nar_size: r.get(3)?,
        compression: r.get(4)?,
        num_chunks: r.get(5)?,
        completeness_hint: r.get::<_, i64>(6)? != 0,
        holders_count: r.get(7)?,
        created_at: r.get(8)?,
    })
}

const NAR_COLS: &str =
    "id, state, nar_hash, nar_size, compression, num_chunks, completeness_hint, holders_count, created_at";

fn chunk_from_row(r: &rusqlite::Row) -> rusqlite::Result<ChunkRow> {
    Ok(ChunkRow {
        id: r.get(0)?,
        state: r.get(1)?,
        chunk_hash: r.get(2)?,
        chunk_size: r.get(3)?,
        file_hash: r.get(4)?,
        file_size: r.get(5)?,
        compression: r.get(6)?,
        remote_file: r.get(7)?,
        remote_file_id: r.get(8)?,
        holders_count: r.get(9)?,
        created_at: r.get(10)?,
    })
}

const CHUNK_COLS: &str =
    "id, state, chunk_hash, chunk_size, file_hash, file_size, compression, remote_file, remote_file_id, holders_count, created_at";

fn artifact_from_row(r: &rusqlite::Row) -> rusqlite::Result<ArtifactRow> {
    Ok(ArtifactRow {
        id: r.get(0)?,
        cache_id: r.get(1)?,
        name: r.get(2)?,
        version: r.get(3)?,
        filename: r.get(4)?,
        size: r.get(5)?,
        sha256: r.get(6)?,
        content_type: r.get(7)?,
        created_at: r.get(8)?,
        updated_at: r.get(9)?,
        signature: r.get(10)?,
        sphincs_signature: r.get(11)?,
        drv_path: r.get(12)?,
        store_path: r.get(13)?,
        system: r.get(14)?,
        pinned: r.get::<_, i64>(15)? != 0,
    })
}

const ARTIFACT_COLS: &str =
    "id, cache_id, name, version, filename, size, sha256, content_type, created_at, updated_at, signature, sphincs_signature, drv_path, store_path, system, pinned";

impl Db {
    pub fn open(url: &str) -> Result<Self> {
        if url.starts_with("postgres://") || url.starts_with("postgresql://") {
            return Ok(Self {
                backend: Backend::Pg(pg::open_pool(url)?),
            });
        }
        let path = url
            .strip_prefix("sqlite://")
            .or_else(|| url.strip_prefix("sqlite:"))
            .unwrap_or(url);
        let path = path.split('?').next().unwrap_or(path);
        let conn = if path.is_empty() || path == ":memory:" {
            Connection::open_in_memory()?
        } else {
            Connection::open(path)?
        };
        for pragma in [
            "PRAGMA journal_mode = WAL",
            "PRAGMA synchronous = NORMAL",
            "PRAGMA temp_store = MEMORY",
            "PRAGMA mmap_size = 30000000000",
        ] {
            let _: rusqlite::Result<String> = conn
                .query_row(pragma, [], |r| r.get(0))
                .or_else(|_| conn.execute_batch(pragma).map(|_| String::new()));
        }
        Ok(Self {
            backend: Backend::Sqlite(Mutex::new(conn)),
        })
    }

    pub fn migrate(&self) -> Result<()> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::migrate(pool);
        }
        let conn = self.sqlite_conn();
        conn.execute_batch(SCHEMA)?;
        apply_column_adds(&conn)?;
        Ok(())
    }

    /// Every cache row, including soft-deleted ones (custody
    /// migration must not lose a key because its cache is deleted).
    pub fn list_caches_all(&self) -> Result<Vec<CacheRow>> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::list_caches_all(pool);
        }
        let conn = self.sqlite_conn();
        let mut stmt = conn.prepare(&format!("SELECT {CACHE_COLS} FROM cache"))?;
        let rows = stmt.query_map([], cache_from_row)?.collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Records file custody for a cache: empties the keypair column
    /// (kept as the legacy marker) and records the derived public key.
    pub fn set_cache_file_custody(&self, id: i64, public_key: &str) -> Result<()> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::set_cache_file_custody(pool, id, public_key);
        }
        let conn = self.sqlite_conn();
        conn.execute(
            "UPDATE cache SET keypair = '', public_key = ?1 WHERE id = ?2",
            params![public_key, id],
        )?;
        Ok(())
    }

    /// Records (or refreshes) an artifact's signatures and provenance.
    pub fn update_artifact_signing(
        &self,
        id: i64,
        signature: Option<&str>,
        sphincs_signature: Option<&str>,
        provenance: Option<&bunker_common::api::ArtifactProvenance>,
    ) -> Result<()> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::update_artifact_signing(pool, id, signature, sphincs_signature, provenance);
        }
        let conn = self.sqlite_conn();
        conn.execute(
            "UPDATE artifact SET signature = ?1, sphincs_signature = ?2, drv_path = ?3, store_path = ?4, system = ?5, updated_at = ?6 WHERE id = ?7",
            params![
                signature,
                sphincs_signature,
                provenance.and_then(|p| p.drv_path.as_deref()),
                provenance.and_then(|p| p.store_path.as_deref()),
                provenance.and_then(|p| p.system.as_deref()),
                now_secs(),
                id
            ],
        )?;
        Ok(())
    }

    pub fn heartbeat(&self) -> Result<()> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::heartbeat(pool);
        }
        let conn = self.sqlite_conn();
        conn.query_row("SELECT 'heartbeat'", [], |_| Ok(()))?;
        Ok(())
    }

    // ---- caches ------------------------------------------------------

    pub fn find_cache(&self, name: &str) -> Result<Option<CacheRow>> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::find_cache(pool, name);
        }
        let conn = self.sqlite_conn();
        let row = conn
            .query_row(
                &format!("SELECT {CACHE_COLS} FROM cache WHERE name = ?1 AND deleted_at IS NULL"),
                params![name],
                cache_from_row,
            )
            .optional()?;
        Ok(row)
    }

    pub fn insert_cache(
        &self,
        name: &str,
        keypair: &str,
        is_public: bool,
        store_dir: &str,
        priority: i32,
        upstream: &[String],
        public_key: Option<&str>,
    ) -> Result<bool> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::insert_cache(pool, name, keypair, is_public, store_dir, priority, upstream, public_key);
        }
        let conn = self.sqlite_conn();
        let n = conn.execute(
            "INSERT INTO cache (name, keypair, is_public, store_dir, priority, upstream_cache_key_names, created_at, public_key)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT(name) DO NOTHING",
            params![
                name,
                keypair,
                is_public as i64,
                store_dir,
                priority,
                serde_json::to_string(upstream)?,
                now_secs(),
                public_key
            ],
        )?;
        Ok(n > 0)
    }

    pub fn update_cache_config(
        &self,
        id: i64,
        keypair: Option<&str>,
        is_public: Option<bool>,
        store_dir: Option<&str>,
        priority: Option<i32>,
        upstream: Option<&[String]>,
        retention: Option<Option<i64>>,
        artifact_retention: Option<(Option<Option<i64>>, Option<Option<i64>>)>,
    ) -> Result<()> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::update_cache_config(pool, id, keypair, is_public, store_dir, priority, upstream, retention, artifact_retention);
        }
        let conn = self.sqlite_conn();
        if let Some(v) = keypair {
            // A re-key through the config API is a DB-custody write;
            // any recorded file-custody public key no longer matches.
            conn.execute(
                "UPDATE cache SET keypair = ?1, public_key = NULL WHERE id = ?2",
                params![v, id],
            )?;
        }
        if let Some(v) = is_public {
            conn.execute(
                "UPDATE cache SET is_public = ?1 WHERE id = ?2",
                params![v as i64, id],
            )?;
        }
        if let Some(v) = store_dir {
            conn.execute(
                "UPDATE cache SET store_dir = ?1 WHERE id = ?2",
                params![v, id],
            )?;
        }
        if let Some(v) = priority {
            conn.execute(
                "UPDATE cache SET priority = ?1 WHERE id = ?2",
                params![v, id],
            )?;
        }
        if let Some(v) = upstream {
            conn.execute(
                "UPDATE cache SET upstream_cache_key_names = ?1 WHERE id = ?2",
                params![serde_json::to_string(v)?, id],
            )?;
        }
        if let Some(v) = retention {
            conn.execute(
                "UPDATE cache SET retention_period = ?1 WHERE id = ?2",
                params![v, id],
            )?;
        }
        if let Some((keep_last, max_age_seconds)) = artifact_retention {
            if let Some(v) = keep_last {
                conn.execute(
                    "UPDATE cache SET artifact_retention_keep_last = ?1 WHERE id = ?2",
                    params![v, id],
                )?;
            }
            if let Some(v) = max_age_seconds {
                conn.execute(
                    "UPDATE cache SET artifact_retention_max_age_seconds = ?1 WHERE id = ?2",
                    params![v, id],
                )?;
            }
        }
        Ok(())
    }

    pub fn soft_delete_cache(&self, name: &str) -> Result<usize> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::soft_delete_cache(pool, name);
        }
        let conn = self.sqlite_conn();
        let n = conn.execute(
            "UPDATE cache SET deleted_at = ?1 WHERE name = ?2 AND deleted_at IS NULL",
            params![now_secs(), name],
        )?;
        Ok(n)
    }

    /// Deletes the cache row and everything owned by it; returns the
    /// number of cache rows deleted. Storage objects of artifacts
    /// are reaped by the caller beforehand.
    pub fn hard_delete_cache(&self, name: &str) -> Result<usize> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::hard_delete_cache(pool, name);
        }
        let mut conn = self.sqlite_conn();
        let tx = conn.transaction()?;
        let cache_id: Option<i64> = tx
            .query_row(
                "SELECT id FROM cache WHERE name = ?1 AND deleted_at IS NULL",
                params![name],
                |r| r.get(0),
            )
            .optional()?;
        let Some(cache_id) = cache_id else {
            return Ok(0);
        };
        // Objects of this cache release their NARs.
        tx.execute(
            "UPDATE nar SET holders_count = holders_count - 1 WHERE id IN (SELECT nar_id FROM object WHERE cache_id = ?1)",
            params![cache_id],
        )?;
        tx.execute("DELETE FROM object WHERE cache_id = ?1", params![cache_id])?;
        tx.execute(
            "DELETE FROM artifact WHERE cache_id = ?1",
            params![cache_id],
        )?;
        tx.execute(
            "DELETE FROM artifact_latest WHERE cache_id = ?1",
            params![cache_id],
        )?;
        tx.execute(
            "DELETE FROM artifact_upload WHERE cache_id = ?1",
            params![cache_id],
        )?;
        let n = tx.execute(
            "DELETE FROM cache WHERE id = ?1 AND deleted_at IS NULL",
            params![cache_id],
        )?;
        tx.commit()?;
        Ok(n)
    }

    pub fn all_caches(&self) -> Result<Vec<CacheRow>> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::all_caches(pool);
        }
        let conn = self.sqlite_conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {CACHE_COLS} FROM cache WHERE deleted_at IS NULL"
        ))?;
        let rows = stmt
            .query_map([], cache_from_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    // ---- nars & chunks -------------------------------------------------

    pub fn find_and_lock_nar(&self, nar_hash: &str) -> Result<Option<NarRow>> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::find_and_lock_nar(pool, nar_hash);
        }
        let mut conn = self.sqlite_conn();
        let tx = conn.transaction()?;
        let row = tx
            .query_row(
                &format!("SELECT {NAR_COLS} FROM nar WHERE nar_hash = ?1 AND state = 'V'"),
                params![nar_hash],
                nar_from_row,
            )
            .optional()?;
        if let Some(mut row) = row {
            tx.execute(
                "UPDATE nar SET holders_count = holders_count + 1 WHERE id = ?1",
                params![row.id],
            )?;
            row.holders_count += 1;
            tx.commit()?;
            Ok(Some(row))
        } else {
            Ok(None)
        }
    }

    pub fn unlock_nar(&self, id: i64) -> Result<()> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::unlock_nar(pool, id);
        }
        let conn = self.sqlite_conn();
        conn.execute(
            "UPDATE nar SET holders_count = holders_count - 1 WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    pub fn create_nar(
        &self,
        nar_hash: &str,
        nar_size: i64,
        compression: &str,
        state: &str,
    ) -> Result<i64> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::create_nar(pool, nar_hash, nar_size, compression, state);
        }
        let conn = self.sqlite_conn();
        conn.execute(
            "INSERT INTO nar (state, nar_hash, nar_size, compression, num_chunks, completeness_hint, holders_count, created_at)
             VALUES (?1, ?2, ?3, ?4, 0, 0, 1, ?5)",
            params![state, nar_hash, nar_size, compression, now_secs()],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn set_nar_valid(&self, id: i64, num_chunks: i64) -> Result<()> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::set_nar_valid(pool, id, num_chunks);
        }
        let conn = self.sqlite_conn();
        conn.execute(
            "UPDATE nar SET state = 'V', num_chunks = ?1, completeness_hint = 1 WHERE id = ?2",
            params![num_chunks, id],
        )?;
        Ok(())
    }

    pub fn set_nar_completeness_hint(&self, id: i64, hint: bool) -> Result<()> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::set_nar_completeness_hint(pool, id, hint);
        }
        let conn = self.sqlite_conn();
        conn.execute(
            "UPDATE nar SET completeness_hint = ?1 WHERE id = ?2",
            params![hint as i64, id],
        )?;
        Ok(())
    }

    pub fn insert_chunkref(
        &self,
        nar_id: i64,
        seq: i64,
        chunk_id: Option<i64>,
        chunk_hash: &str,
        compression: &str,
    ) -> Result<()> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::insert_chunkref(pool, nar_id, seq, chunk_id, chunk_hash, compression);
        }
        let conn = self.sqlite_conn();
        conn.execute(
            "INSERT INTO chunkref (nar_id, seq, chunk_id, chunk_hash, compression) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![nar_id, seq, chunk_id, chunk_hash, compression],
        )?;
        Ok(())
    }

    pub fn chunkrefs_missing_chunk(&self, nar_id: i64) -> Result<bool> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::chunkrefs_missing_chunk(pool, nar_id);
        }
        let conn = self.sqlite_conn();
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM chunkref WHERE nar_id = ?1 AND chunk_id IS NULL",
            params![nar_id],
            |r| r.get(0),
        )?;
        Ok(n > 0)
    }

    pub fn find_and_lock_chunk(
        &self,
        chunk_hash: &str,
        compression: &str,
    ) -> Result<Option<ChunkRow>> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::find_and_lock_chunk(pool, chunk_hash, compression);
        }
        let mut conn = self.sqlite_conn();
        let tx = conn.transaction()?;
        let row = tx
            .query_row(
                &format!("SELECT {CHUNK_COLS} FROM chunk WHERE chunk_hash = ?1 AND compression = ?2 AND state = 'V'"),
                params![chunk_hash, compression],
                chunk_from_row,
            )
            .optional()?;
        if let Some(mut row) = row {
            tx.execute(
                "UPDATE chunk SET holders_count = holders_count + 1 WHERE id = ?1",
                params![row.id],
            )?;
            row.holders_count += 1;
            tx.commit()?;
            Ok(Some(row))
        } else {
            Ok(None)
        }
    }

    pub fn create_chunk_pending(
        &self,
        chunk_hash: &str,
        chunk_size: i64,
        compression: &str,
        remote_file: &str,
        remote_file_id: &str,
    ) -> Result<i64> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::create_chunk_pending(pool, chunk_hash, chunk_size, compression, remote_file, remote_file_id);
        }
        let conn = self.sqlite_conn();
        conn.execute(
            "INSERT INTO chunk (state, chunk_hash, chunk_size, compression, remote_file, remote_file_id, holders_count, created_at)
             VALUES ('P', ?1, ?2, ?3, ?4, ?5, 1, ?6)",
            params![chunk_hash, chunk_size, compression, remote_file, remote_file_id, now_secs()],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn set_chunk_valid(&self, id: i64, file_hash: &str, file_size: i64) -> Result<()> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::set_chunk_valid(pool, id, file_hash, file_size);
        }
        let conn = self.sqlite_conn();
        conn.execute(
            "UPDATE chunk SET state = 'V', file_hash = ?1, file_size = ?2 WHERE id = ?3",
            params![file_hash, file_size, id],
        )?;
        // Repair chunk references that were waiting for this chunk.
        let (hash, compression): (String, String) = conn.query_row(
            "SELECT chunk_hash, compression FROM chunk WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        conn.execute(
            "UPDATE chunkref SET chunk_id = ?1 WHERE chunk_id IS NULL AND chunk_hash = ?2 AND compression = ?3",
            params![id, hash, compression],
        )?;
        Ok(())
    }

    pub fn delete_chunk_row(&self, id: i64) -> Result<()> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::delete_chunk_row(pool, id);
        }
        let conn = self.sqlite_conn();
        conn.execute("DELETE FROM chunk WHERE id = ?1", params![id])?;
        Ok(())
    }

    // ---- objects -------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_object(
        &self,
        cache_id: i64,
        nar_id: i64,
        store_path_hash: &str,
        store_path: &str,
        references: &[String],
        system: Option<&str>,
        deriver: Option<&str>,
        sigs: &[String],
        ca: Option<&str>,
        created_by: Option<&str>,
    ) -> Result<()> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::upsert_object(pool, cache_id, nar_id, store_path_hash, store_path, references, system, deriver, sigs, ca, created_by);
        }
        let conn = self.sqlite_conn();
        conn.execute(
            "INSERT INTO object (cache_id, nar_id, store_path_hash, store_path, refs, system, deriver, sigs, ca, created_at, created_by)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(cache_id, store_path_hash) DO UPDATE SET
               nar_id = excluded.nar_id, store_path = excluded.store_path, refs = excluded.refs,
               system = excluded.system, deriver = excluded.deriver, sigs = excluded.sigs,
               ca = excluded.ca, created_by = excluded.created_by",
            params![
                cache_id,
                nar_id,
                store_path_hash,
                store_path,
                serde_json::to_string(references)?,
                system,
                deriver,
                serde_json::to_string(sigs)?,
                ca,
                now_secs(),
                created_by
            ],
        )?;
        Ok(())
    }

    pub fn find_object(
        &self,
        cache_name: &str,
        store_path_hash: &str,
        include_chunks: bool,
    ) -> Result<Option<(CacheRow, NarRow, ObjectRow, Vec<ChunkRefRow>)>> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::find_object(pool, cache_name, store_path_hash, include_chunks);
        }
        let conn = self.sqlite_conn();
        let found = conn
            .query_row(
                "SELECT o.id, o.cache_id, o.nar_id, o.store_path_hash, o.store_path, o.refs, o.system, o.deriver, o.sigs, o.ca, o.created_at, o.last_accessed_at, o.created_by
                 FROM object o JOIN cache c ON c.id = o.cache_id JOIN nar n ON n.id = o.nar_id
                 WHERE c.name = ?1 AND c.deleted_at IS NULL AND n.state = 'V' AND o.store_path_hash = ?2",
                params![cache_name, store_path_hash],
                |r| {
                    let refs: String = r.get(5)?;
                    let sigs: String = r.get(8)?;
                    Ok(ObjectRow {
                        id: r.get(0)?,
                        cache_id: r.get(1)?,
                        nar_id: r.get(2)?,
                        store_path_hash: r.get(3)?,
                        store_path: r.get(4)?,
                        references: serde_json::from_str(&refs).unwrap_or_default(),
                        system: r.get(6)?,
                        deriver: r.get(7)?,
                        sigs: serde_json::from_str(&sigs).unwrap_or_default(),
                        ca: r.get(9)?,
                        created_at: r.get(10)?,
                        last_accessed_at: r.get(11)?,
                        created_by: r.get(12)?,
                    })
                },
            )
            .optional()?;
        let Some(object) = found else { return Ok(None) };
        let cache = conn.query_row(
            &format!("SELECT {CACHE_COLS} FROM cache WHERE id = ?1"),
            params![object.cache_id],
            cache_from_row,
        )?;
        let nar = conn.query_row(
            &format!("SELECT {NAR_COLS} FROM nar WHERE id = ?1"),
            params![object.nar_id],
            nar_from_row,
        )?;
        let mut refs = Vec::new();
        if include_chunks {
            let mut stmt = conn.prepare(
                "SELECT cr.seq, cr.chunk_id, cr.chunk_hash, cr.compression FROM chunkref cr WHERE cr.nar_id = ?1 ORDER BY cr.seq",
            )?;
            let seqs = stmt
                .query_map(params![object.nar_id], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Option<i64>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            drop(stmt);
            for (seq, chunk_id, chunk_hash, compression) in seqs {
                let chunk = match chunk_id {
                    Some(cid) => conn
                        .query_row(
                            &format!("SELECT {CHUNK_COLS} FROM chunk WHERE id = ?1"),
                            params![cid],
                            chunk_from_row,
                        )
                        .optional()?,
                    None => None,
                };
                refs.push(ChunkRefRow {
                    seq,
                    chunk_id,
                    chunk_hash,
                    compression,
                    chunk,
                });
            }
        }
        Ok(Some((cache, nar, object, refs)))
    }

    pub fn bump_object_last_accessed(&self, object_id: i64) -> Result<()> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::bump_object_last_accessed(pool, object_id);
        }
        let conn = self.sqlite_conn();
        conn.execute(
            "UPDATE object SET last_accessed_at = ?1 WHERE id = ?2",
            params![now_secs(), object_id],
        )?;
        Ok(())
    }

    pub fn complete_object_hashes(
        &self,
        cache_name: &str,
        hashes: &[String],
    ) -> Result<HashSet<String>> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::complete_object_hashes(pool, cache_name, hashes);
        }
        let conn = self.sqlite_conn();
        let mut found = HashSet::new();
        let mut stmt = conn.prepare(
            "SELECT o.store_path_hash FROM object o JOIN cache c ON c.id = o.cache_id JOIN nar n ON n.id = o.nar_id
             WHERE c.name = ?1 AND n.completeness_hint = 1 AND o.store_path_hash = ?2",
        )?;
        for hash in hashes {
            if stmt
                .query_row(params![cache_name, hash], |_| Ok(()))
                .optional()?
                .is_some()
            {
                found.insert(hash.clone());
            }
        }
        Ok(found)
    }

    // ---- artifacts ------------------------------------------------------

    pub fn insert_artifact_upload(
        &self,
        cache_id: i64,
        name: &str,
        version: &str,
        filename: &str,
        expected_sha256: Option<&[u8]>,
        expected_size: Option<i64>,
    ) -> Result<i64> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::insert_artifact_upload(pool, cache_id, name, version, filename, expected_sha256, expected_size);
        }
        let conn = self.sqlite_conn();
        let now = now_secs();
        conn.execute(
            "INSERT INTO artifact_upload (cache_id, name, version, filename, expected_sha256, expected_size, state, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'receiving', ?7, ?8)",
            params![cache_id, name, version, filename, expected_sha256, expected_size, now, now + 86_400_000],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn set_artifact_upload_state(&self, id: i64, state: &str) -> Result<()> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::set_artifact_upload_state(pool, id, state);
        }
        let conn = self.sqlite_conn();
        conn.execute(
            "UPDATE artifact_upload SET state = ?1 WHERE id = ?2",
            params![state, id],
        )?;
        Ok(())
    }

    pub fn find_artifact(
        &self,
        cache_id: i64,
        name: &str,
        version: &str,
        filename: &str,
    ) -> Result<Option<ArtifactRow>> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::find_artifact(pool, cache_id, name, version, filename);
        }
        let conn = self.sqlite_conn();
        let row = conn
            .query_row(
                &format!("SELECT {ARTIFACT_COLS} FROM artifact WHERE cache_id = ?1 AND name = ?2 AND version = ?3 AND filename = ?4"),
                params![cache_id, name, version, filename],
                artifact_from_row,
            )
            .optional()?;
        Ok(row)
    }

    pub fn find_artifact_by_digest(
        &self,
        cache_id: i64,
        sha256: &[u8],
    ) -> Result<Option<ArtifactRow>> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::find_artifact_by_digest(pool, cache_id, sha256);
        }
        let conn = self.sqlite_conn();
        let row = conn
            .query_row(
                &format!("SELECT {ARTIFACT_COLS} FROM artifact WHERE cache_id = ?1 AND sha256 = ?2 LIMIT 1"),
                params![cache_id, sha256],
                artifact_from_row,
            )
            .optional()?;
        Ok(row)
    }

    pub fn insert_artifact_and_latest(
        &self,
        cache_id: i64,
        name: &str,
        version: &str,
        filename: &str,
        size: i64,
        sha256: &[u8],
        content_type: &str,
        signature: Option<&str>,
        sphincs_signature: Option<&str>,
        provenance: Option<&bunker_common::api::ArtifactProvenance>,
    ) -> Result<i64> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::insert_artifact_and_latest(pool, cache_id, name, version, filename, size, sha256, content_type, signature, sphincs_signature, provenance);
        }
        let mut conn = self.sqlite_conn();
        let tx = conn.transaction()?;
        let now = now_secs();
        tx.execute(
            "INSERT INTO artifact (cache_id, name, version, filename, size, sha256, content_type, created_at, updated_at, signature, sphincs_signature, drv_path, store_path, system)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![cache_id, name, version, filename, size, sha256, content_type, now, signature, sphincs_signature,
                provenance.and_then(|p| p.drv_path.as_deref()),
                provenance.and_then(|p| p.store_path.as_deref()),
                provenance.and_then(|p| p.system.as_deref())],
        )?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO artifact_latest (cache_id, name, latest_artifact_id) VALUES (?1, ?2, ?3)
             ON CONFLICT(cache_id, name) DO UPDATE SET latest_artifact_id = excluded.latest_artifact_id",
            params![cache_id, name, id],
        )?;
        tx.commit()?;
        Ok(id)
    }

    pub fn get_latest_artifact(&self, cache_id: i64, name: &str) -> Result<Option<ArtifactRow>> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::get_latest_artifact(pool, cache_id, name);
        }
        let conn = self.sqlite_conn();
        let row = conn
            .query_row(
                "SELECT a.id, a.cache_id, a.name, a.version, a.filename, a.size, a.sha256, a.content_type, a.created_at, a.updated_at, a.signature, a.sphincs_signature, a.drv_path, a.store_path, a.system, a.pinned
                 FROM artifact a JOIN artifact_latest l ON l.latest_artifact_id = a.id WHERE l.cache_id = ?1 AND l.name = ?2",
                params![cache_id, name],
                artifact_from_row,
            )
            .optional()?;
        Ok(row)
    }

    pub fn latest_pointer(&self, cache_id: i64, name: &str) -> Result<Option<i64>> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::latest_pointer(pool, cache_id, name);
        }
        let conn = self.sqlite_conn();
        let id = conn
            .query_row(
                "SELECT latest_artifact_id FROM artifact_latest WHERE cache_id = ?1 AND name = ?2",
                params![cache_id, name],
                |r| r.get(0),
            )
            .optional()?;
        Ok(id)
    }

    /// Sets an artifact's retention pin (follow-ons A3).
    pub fn set_artifact_pinned(&self, id: i64, pinned: bool) -> Result<()> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::set_artifact_pinned(pool, id, pinned);
        }
        let conn = self.sqlite_conn();
        conn.execute(
            "UPDATE artifact SET pinned = ?1 WHERE id = ?2",
            params![pinned as i64, id],
        )?;
        Ok(())
    }

    /// One page of a name's artifacts, newest recorded first, with
    /// the total count of the name's artifacts in the cache
    /// (follow-ons A2 listing).
    pub fn list_artifacts_page(
        &self,
        cache_id: i64,
        name: &str,
        limit: u64,
        offset: u64,
    ) -> Result<(Vec<ArtifactRow>, u64)> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::list_artifacts_page(pool, cache_id, name, limit, offset);
        }
        let conn = self.sqlite_conn();
        let total: i64 = conn.query_row(
            "SELECT COUNT(*) FROM artifact WHERE cache_id = ?1 AND name = ?2",
            params![cache_id, name],
            |r| r.get(0),
        )?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {ARTIFACT_COLS} FROM artifact WHERE cache_id = ?1 AND name = ?2 ORDER BY id DESC LIMIT ?3 OFFSET ?4"
        ))?;
        let rows = stmt
            .query_map(params![cache_id, name, limit as i64, offset as i64], artifact_from_row)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok((rows, total as u64))
    }

    /// Every artifact row of a cache (retention planning reads the
    /// whole set; ranking is per name over recording order).
    pub fn all_artifacts_of_cache(&self, cache_id: i64) -> Result<Vec<ArtifactRow>> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::all_artifacts_of_cache(pool, cache_id);
        }
        let conn = self.sqlite_conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {ARTIFACT_COLS} FROM artifact WHERE cache_id = ?1 ORDER BY id"
        ))?;
        let rows = stmt
            .query_map(params![cache_id], artifact_from_row)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// The artifact ids the cache's `latest` pointers name, per name.
    pub fn latest_artifact_ids(&self, cache_id: i64) -> Result<Vec<(String, i64)>> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::latest_artifact_ids(pool, cache_id);
        }
        let conn = self.sqlite_conn();
        let mut stmt = conn.prepare(
            "SELECT name, latest_artifact_id FROM artifact_latest WHERE cache_id = ?1",
        )?;
        let rows = stmt
            .query_map(params![cache_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// The cache-level artifact index (follow-ons A2): one summary
    /// per distinct artifact name, in name order — (name, distinct
    /// versions, artifact count, total size, latest version).
    pub fn artifact_name_summaries(
        &self,
        cache_id: i64,
    ) -> Result<Vec<(String, u64, u64, u64, Option<String>)>> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::artifact_name_summaries(pool, cache_id);
        }
        let conn = self.sqlite_conn();
        let mut stmt = conn.prepare(
            "SELECT a.name,
                    COUNT(DISTINCT a.version),
                    COUNT(*),
                    COALESCE(SUM(a.size), 0),
                    (SELECT a2.version FROM artifact a2
                      JOIN artifact_latest l ON l.latest_artifact_id = a2.id
                      WHERE l.cache_id = a.cache_id AND l.name = a.name)
             FROM artifact a WHERE a.cache_id = ?1
             GROUP BY a.name ORDER BY a.name",
        )?;
        let rows = stmt
            .query_map(params![cache_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)? as u64,
                    r.get::<_, i64>(2)? as u64,
                    r.get::<_, i64>(3)? as u64,
                    r.get::<_, Option<String>>(4)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Deletes an artifact row and settles the latest pointer in one
    /// transaction. Returns the number of remaining artifacts in the
    /// cache with the same digest (excluding the deleted row).
    pub fn delete_artifact_settle_latest(&self, artifact: &ArtifactRow) -> Result<i64> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::delete_artifact_settle_latest(pool, artifact);
        }
        let mut conn = self.sqlite_conn();
        let tx = conn.transaction()?;
        if let Some(pointer) = tx
            .query_row(
                "SELECT latest_artifact_id FROM artifact_latest WHERE cache_id = ?1 AND name = ?2",
                params![artifact.cache_id, artifact.name],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
        {
            if pointer == artifact.id {
                let replacement: Option<i64> = tx
                    .query_row(
                        "SELECT id FROM artifact WHERE cache_id = ?1 AND name = ?2 AND id != ?3 ORDER BY id DESC LIMIT 1",
                        params![artifact.cache_id, artifact.name, artifact.id],
                        |r| r.get(0),
                    )
                    .optional()?;
                match replacement {
                    Some(id) => {
                        tx.execute(
                            "UPDATE artifact_latest SET latest_artifact_id = ?1 WHERE cache_id = ?2 AND name = ?3",
                            params![id, artifact.cache_id, artifact.name],
                        )?;
                    }
                    None => {
                        tx.execute(
                            "DELETE FROM artifact_latest WHERE cache_id = ?1 AND name = ?2",
                            params![artifact.cache_id, artifact.name],
                        )?;
                    }
                }
            }
        }
        let remaining: i64 = tx.query_row(
            "SELECT COUNT(*) FROM artifact WHERE cache_id = ?1 AND sha256 = ?2 AND id != ?3",
            params![artifact.cache_id, artifact.sha256, artifact.id],
            |r| r.get(0),
        )?;
        tx.execute("DELETE FROM artifact WHERE id = ?1", params![artifact.id])?;
        tx.commit()?;
        Ok(remaining)
    }

    pub fn cache_digests(&self, cache_id: i64) -> Result<Vec<Vec<u8>>> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::cache_digests(pool, cache_id);
        }
        let conn = self.sqlite_conn();
        let mut stmt = conn.prepare("SELECT DISTINCT sha256 FROM artifact WHERE cache_id = ?1")?;
        let rows = stmt
            .query_map(params![cache_id], |r| r.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn cache_upload_ids(&self, cache_id: i64) -> Result<Vec<i64>> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::cache_upload_ids(pool, cache_id);
        }
        let conn = self.sqlite_conn();
        let mut stmt = conn.prepare("SELECT id FROM artifact_upload WHERE cache_id = ?1")?;
        let rows = stmt
            .query_map(params![cache_id], |r| r.get::<_, i64>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    // ---- GC --------------------------------------------------------------

    /// Deletes expired objects of a cache; returns how many were
    /// deleted. Their NARs lose a holder.
    pub fn delete_expired_objects(&self, cache_id: i64, cutoff: i64) -> Result<usize> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::delete_expired_objects(pool, cache_id, cutoff);
        }
        let mut conn = self.sqlite_conn();
        let tx = conn.transaction()?;
        let mut stmt = tx.prepare(
            "SELECT id, nar_id FROM object WHERE cache_id = ?1 AND created_at < ?2 AND (last_accessed_at IS NULL OR last_accessed_at < ?2)",
        )?;
        let victims = stmt
            .query_map(params![cache_id, cutoff], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        for (object_id, nar_id) in &victims {
            tx.execute("DELETE FROM object WHERE id = ?1", params![object_id])?;
            tx.execute(
                "UPDATE nar SET holders_count = holders_count - 1 WHERE id = ?1",
                params![nar_id],
            )?;
        }
        let n = victims.len();
        tx.commit()?;
        Ok(n)
    }

    /// Deletes valid NARs with no holders and no referencing object;
    /// their chunk references release their chunks.
    pub fn reap_orphan_nars(&self) -> Result<usize> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::reap_orphan_nars(pool);
        }
        let mut conn = self.sqlite_conn();
        let tx = conn.transaction()?;
        let mut stmt = tx.prepare(
            "SELECT id FROM nar WHERE state = 'V' AND holders_count <= 0 AND id NOT IN (SELECT nar_id FROM object)",
        )?;
        let ids = stmt
            .query_map([], |r| r.get::<_, i64>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        for id in &ids {
            tx.execute(
                "UPDATE chunk SET holders_count = holders_count - 1 WHERE id IN (SELECT chunk_id FROM chunkref WHERE nar_id = ?1 AND chunk_id IS NOT NULL)",
                params![id],
            )?;
            tx.execute("DELETE FROM chunkref WHERE nar_id = ?1", params![id])?;
            tx.execute("DELETE FROM nar WHERE id = ?1", params![id])?;
        }
        let n = ids.len();
        tx.commit()?;
        Ok(n)
    }

    pub fn reap_orphan_chunks(&self, limit: i64) -> Result<Vec<ChunkRow>> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::reap_orphan_chunks(pool, limit);
        }
        let conn = self.sqlite_conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {CHUNK_COLS} FROM chunk WHERE state = 'V' AND holders_count <= 0
             AND id NOT IN (SELECT chunk_id FROM chunkref WHERE chunk_id IS NOT NULL) LIMIT ?1"
        ))?;
        let rows = stmt
            .query_map(params![limit], chunk_from_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn expired_artifact_uploads(&self, limit: i64) -> Result<Vec<ArtifactUploadRow>> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::expired_artifact_uploads(pool, limit);
        }
        let conn = self.sqlite_conn();
        let mut stmt = conn.prepare(
            "SELECT id, cache_id, name, version, filename, expected_sha256, expected_size, state, created_at, expires_at
             FROM artifact_upload WHERE expires_at < ?1 LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![now_secs(), limit], |r| {
                Ok(ArtifactUploadRow {
                    id: r.get(0)?,
                    cache_id: r.get(1)?,
                    name: r.get(2)?,
                    version: r.get(3)?,
                    filename: r.get(4)?,
                    expected_sha256: r.get(5)?,
                    expected_size: r.get(6)?,
                    state: r.get(7)?,
                    created_at: r.get(8)?,
                    expires_at: r.get(9)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn delete_artifact_upload(&self, id: i64) -> Result<()> {
        if let Backend::Pg(pool) = &self.backend {
            return pg::delete_artifact_upload(pool, id);
        }
        let conn = self.sqlite_conn();
        conn.execute("DELETE FROM artifact_upload WHERE id = ?1", params![id])?;
        Ok(())
    }
}

/// Idempotent column-add migrations: (table, column, DDL type).
/// `migrate()` applies the fresh schema first, then adds any column
/// an older database is missing. Shared by every schema change in
/// this programme (custody, artifact signing, provenance).
const COLUMN_ADDS: &[(&str, &str, &str)] = &[
    ("cache", "public_key", "TEXT"),
    ("artifact", "signature", "TEXT"),
    ("artifact", "sphincs_signature", "TEXT"),
    ("artifact", "drv_path", "TEXT"),
    ("artifact", "store_path", "TEXT"),
    ("artifact", "system", "TEXT"),
    // Lane E (follow-ons A3): retention pin + per-cache policy.
    ("artifact", "pinned", "INTEGER NOT NULL DEFAULT 0"),
    ("cache", "artifact_retention_keep_last", "INTEGER"),
    ("cache", "artifact_retention_max_age_seconds", "INTEGER"),
];

fn apply_column_adds(conn: &Connection) -> Result<()> {
    for (table, column, ddl) in COLUMN_ADDS {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let existing: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        drop(stmt);
        if !existing.iter().any(|c| c == column) {
            conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {ddl}"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Item 4's property, as a round-trip check: a pre-port database
    /// (old shape, no new columns) migrates in place — old rows are
    /// intact, the new columns are present, and a second migrate is
    /// a no-op.
    #[test]
    fn column_add_migration_round_trip_preserves_old_rows() {
        let conn = Connection::open_in_memory().unwrap();
        // Pre-port shape: the SCHEMA as it stood before this programme.
        conn.execute_batch(
            "CREATE TABLE cache (
               id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
               keypair TEXT NOT NULL, is_public INTEGER NOT NULL, store_dir TEXT NOT NULL,
               priority INTEGER NOT NULL, upstream_cache_key_names TEXT NOT NULL,
               created_at INTEGER NOT NULL, deleted_at INTEGER, retention_period INTEGER);
             CREATE TABLE artifact (
               id INTEGER PRIMARY KEY AUTOINCREMENT, cache_id INTEGER NOT NULL,
               name TEXT NOT NULL, version TEXT NOT NULL, filename TEXT NOT NULL,
               size INTEGER NOT NULL, sha256 BLOB NOT NULL, content_type TEXT NOT NULL,
               created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
               UNIQUE (cache_id, name, version, filename));
             INSERT INTO cache (name, keypair, is_public, store_dir, priority, upstream_cache_key_names, created_at)
               VALUES ('oldcache', 'oldcache:AAAA', 1, '/nix/store', 40, '[]', 1);
             INSERT INTO artifact (cache_id, name, version, filename, size, sha256, content_type, created_at, updated_at)
               VALUES (1, 'app', '1.0.0', 'app.tar', 3, X'010203', 'application/x-tar', 1, 1);",
        )
        .unwrap();
        let db = Db { backend: Backend::Sqlite(Mutex::new(conn)) };
        db.migrate().unwrap();
        db.migrate().unwrap(); // idempotent
        let cache = db.find_cache("oldcache").unwrap().expect("old cache row intact");
        assert_eq!(cache.keypair, "oldcache:AAAA");
        assert_eq!(cache.public_key, None);
        let artifact = db.find_artifact(1, "app", "1.0.0", "app.tar").unwrap().expect("old artifact row intact");
        assert_eq!(artifact.signature, None);
        assert_eq!(artifact.size, 3);
        // Lane E's column-adds land on the old shape too: the pin
        // defaults to unpinned and the retention policy to inherit.
        assert!(!artifact.pinned);
        assert_eq!(cache.artifact_retention_keep_last, None);
        assert_eq!(cache.artifact_retention_max_age_seconds, None);
        db.heartbeat().unwrap();
    }

    // ---- PostgreSQL arm -------------------------------------------------
    // These run only when BUNKER_PG_TEST_URL names a scratch
    // database (the Lane D gate script creates one); otherwise
    // they pass trivially so the sqlite suite stays hermetic.
    // PG_LOCK serializes them against the shared scratch DB.

    static PG_LOCK: Mutex<()> = Mutex::new(());

    fn pg_url() -> Option<String> {
        std::env::var("BUNKER_PG_TEST_URL").ok().filter(|u| !u.is_empty())
    }

    fn pg_reset(url: &str) {
        let pool = pg::open_pool(url).unwrap();
        let mut client = pool.get().unwrap();
        client
            .batch_execute(
                "DROP TABLE IF EXISTS cache, nar, chunk, chunkref, object, artifact, artifact_latest, artifact_upload CASCADE",
            )
            .unwrap();
    }

    /// Item 4's property, PG arm: a pre-port database (old shape,
    /// no new columns) migrates in place — old rows intact, new
    /// columns present, second migrate a no-op.
    #[test]
    fn pg_column_add_migration_round_trip_preserves_old_rows() {
        let Some(url) = pg_url() else { return };
        let _guard = PG_LOCK.lock().unwrap();
        pg_reset(&url);
        let pool = pg::open_pool(&url).unwrap();
        let mut client = pool.get().unwrap();
        client
            .batch_execute(
                "CREATE TABLE cache (
                   id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, name TEXT NOT NULL UNIQUE,
                   keypair TEXT NOT NULL, is_public BOOLEAN NOT NULL, store_dir TEXT NOT NULL,
                   priority INTEGER NOT NULL, upstream_cache_key_names TEXT NOT NULL,
                   created_at BIGINT NOT NULL, deleted_at BIGINT, retention_period BIGINT);
                 CREATE TABLE artifact (
                   id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, cache_id BIGINT NOT NULL,
                   name TEXT NOT NULL, version TEXT NOT NULL, filename TEXT NOT NULL,
                   size BIGINT NOT NULL, sha256 BYTEA NOT NULL, content_type TEXT NOT NULL,
                   created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL,
                   UNIQUE (cache_id, name, version, filename));
                 INSERT INTO cache (name, keypair, is_public, store_dir, priority, upstream_cache_key_names, created_at)
                   VALUES ('oldcache', 'oldcache:AAAA', TRUE, '/nix/store', 40, '[]', 1);
                 INSERT INTO artifact (cache_id, name, version, filename, size, sha256, content_type, created_at, updated_at)
                   VALUES (1, 'app', '1.0.0', 'app.tar', 3, '\\x010203', 'application/x-tar', 1, 1);",
            )
            .unwrap();
        drop(client);
        let db = Db::open(&url).unwrap();
        db.migrate().unwrap();
        db.migrate().unwrap(); // idempotent
        let cache = db.find_cache("oldcache").unwrap().expect("old cache row intact");
        assert_eq!(cache.keypair, "oldcache:AAAA");
        assert_eq!(cache.public_key, None);
        let artifact = db.find_artifact(1, "app", "1.0.0", "app.tar").unwrap().expect("old artifact row intact");
        assert_eq!(artifact.signature, None);
        assert_eq!(artifact.size, 3);
        assert_eq!(artifact.sha256, vec![1, 2, 3]);
        db.heartbeat().unwrap();
    }

    /// Full-surface round trip against PG: cache, nar/chunk
    /// lifecycle, object upsert/find, artifacts, custody, GC arms.
    #[test]
    fn pg_surface_round_trip() {
        let Some(url) = pg_url() else { return };
        let _guard = PG_LOCK.lock().unwrap();
        pg_reset(&url);
        let db = Db::open(&url).unwrap();
        db.migrate().unwrap();
        assert!(db.insert_cache("c1", "c1:AAAA", true, "/nix/store", 40, &[], None).unwrap());
        assert!(!db.insert_cache("c1", "c1:AAAA", true, "/nix/store", 40, &[], None).unwrap());
        let cache = db.find_cache("c1").unwrap().unwrap();
        let nar_id = db.create_nar("hash1", 100, "zstd", "P").unwrap();
        let chunk_id = db.create_chunk_pending("chash1", 50, "zstd", "", "").unwrap();
        db.insert_chunkref(nar_id, 0, None, "chash1", "zstd").unwrap();
        assert!(db.chunkrefs_missing_chunk(nar_id).unwrap());
        db.set_chunk_valid(chunk_id, "fhash", 50).unwrap();
        assert!(!db.chunkrefs_missing_chunk(nar_id).unwrap());
        db.set_nar_valid(nar_id, 1).unwrap();
        let locked = db.find_and_lock_nar("hash1").unwrap().unwrap();
        assert_eq!(locked.holders_count, 2);
        db.unlock_nar(nar_id).unwrap();
        let locked_chunk = db.find_and_lock_chunk("chash1", "zstd").unwrap().unwrap();
        assert_eq!(locked_chunk.holders_count, 2);
        db.upsert_object(cache.id, nar_id, "sph1", "/nix/store/abc-pkg", &["r1".to_string()], Some("x86_64-linux"), None, &["sig".to_string()], None, Some("tester")).unwrap();
        db.upsert_object(cache.id, nar_id, "sph1", "/nix/store/abc-pkg", &["r1".to_string()], Some("x86_64-linux"), None, &["sig".to_string()], None, Some("tester")).unwrap();
        let (c, n, o, refs) = db.find_object("c1", "sph1", true).unwrap().unwrap();
        assert_eq!(c.name, "c1");
        assert_eq!(n.id, nar_id);
        assert_eq!(o.store_path, "/nix/store/abc-pkg");
        assert_eq!(refs.len(), 1);
        assert!(refs[0].chunk.is_some());
        let complete = db.complete_object_hashes("c1", &["sph1".to_string(), "nope".to_string()]).unwrap();
        assert!(complete.contains("sph1") && !complete.contains("nope"));
        let up = db.insert_artifact_upload(cache.id, "app", "1.0.0", "app.tar", Some(&[9u8; 32]), Some(3)).unwrap();
        db.set_artifact_upload_state(up, "done").unwrap();
        let art = db.insert_artifact_and_latest(cache.id, "app", "1.0.0", "app.tar", 3, &[1, 2, 3], "application/x-tar", Some("sig"), None, None).unwrap();
        let got = db.get_latest_artifact(cache.id, "app").unwrap().unwrap();
        assert_eq!(got.id, art);
        assert_eq!(got.sha256, vec![1, 2, 3]);
        assert_eq!(db.latest_pointer(cache.id, "app").unwrap(), Some(art));
        assert_eq!(db.find_artifact_by_digest(cache.id, &[1, 2, 3]).unwrap().unwrap().id, art);
        assert_eq!(db.cache_digests(cache.id).unwrap(), vec![vec![1u8, 2, 3]]);
        assert_eq!(db.cache_upload_ids(cache.id).unwrap(), vec![up]);
        let remaining = db.delete_artifact_settle_latest(&got).unwrap();
        assert_eq!(remaining, 0);
        assert!(db.get_latest_artifact(cache.id, "app").unwrap().is_none());
        db.set_cache_file_custody(cache.id, "c1:BBBB").unwrap();
        let cache2 = db.find_cache("c1").unwrap().unwrap();
        assert_eq!(cache2.keypair, "");
        assert_eq!(cache2.public_key.as_deref(), Some("c1:BBBB"));
        assert_eq!(db.delete_expired_objects(cache.id, i64::MAX).unwrap(), 1);
        assert_eq!(db.reap_orphan_nars().unwrap(), 1);
        // The chunk still holds the find_and_lock reference, so it
        // is not an orphan yet.
        assert!(db.reap_orphan_chunks(10).unwrap().is_empty());
        db.delete_chunk_row(chunk_id).unwrap();
        assert_eq!(db.soft_delete_cache("c1").unwrap(), 1);
        assert!(db.find_cache("c1").unwrap().is_none());
        assert_eq!(db.list_caches_all().unwrap().len(), 1);
        assert_eq!(db.hard_delete_cache("c1").unwrap(), 0); // soft-deleted: not visible
    }

    /// Lane E's five Db methods, PG arm (merge remainder): pin,
    /// listing page, whole-cache read, latest ids, name summaries
    /// -- plus the `pinned` read on the latest-artifact path and
    /// the artifact-retention arm of `update_cache_config`.
    #[test]
    fn pg_lane_e_methods_round_trip() {
        let Some(url) = pg_url() else { return };
        let _guard = PG_LOCK.lock().unwrap();
        pg_reset(&url);
        let db = Db::open(&url).unwrap();
        db.migrate().unwrap();
        assert!(db.insert_cache("ce", "ce:AAAA", true, "/nix/store", 40, &[], None).unwrap());
        let cache = db.find_cache("ce").unwrap().unwrap();
        db.update_cache_config(cache.id, None, None, None, None, None, None, Some((Some(Some(5)), Some(Some(3600))))).unwrap();
        let cache = db.find_cache("ce").unwrap().unwrap();
        assert_eq!(cache.artifact_retention_keep_last, Some(5));
        assert_eq!(cache.artifact_retention_max_age_seconds, Some(3600));
        let a1 = db.insert_artifact_and_latest(cache.id, "app", "1.0.0", "app.tar", 3, &[1, 2, 3], "application/x-tar", Some("sig"), None, None).unwrap();
        let a2 = db.insert_artifact_and_latest(cache.id, "app", "2.0.0", "app.tar", 5, &[4, 5, 6], "application/x-tar", Some("sig"), None, None).unwrap();
        let b1 = db.insert_artifact_and_latest(cache.id, "tool", "0.1.0", "tool.tar", 7, &[7, 8, 9], "application/x-tar", None, None, None).unwrap();
        db.set_artifact_pinned(a2, true).unwrap();
        let latest = db.get_latest_artifact(cache.id, "app").unwrap().unwrap();
        assert_eq!(latest.id, a2);
        assert!(latest.pinned);
        let (page, total) = db.list_artifacts_page(cache.id, "app", 1, 0).unwrap();
        assert_eq!(total, 2);
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].id, a2);
        assert!(page[0].pinned);
        let (page2, _) = db.list_artifacts_page(cache.id, "app", 1, 1).unwrap();
        assert_eq!(page2.len(), 1);
        assert_eq!(page2[0].id, a1);
        assert!(!page2[0].pinned);
        db.set_artifact_pinned(a2, false).unwrap();
        assert!(!db.get_latest_artifact(cache.id, "app").unwrap().unwrap().pinned);
        let all = db.all_artifacts_of_cache(cache.id).unwrap();
        assert_eq!(all.iter().map(|a| a.id).collect::<Vec<_>>(), vec![a1, a2, b1]);
        let mut latest_ids = db.latest_artifact_ids(cache.id).unwrap();
        latest_ids.sort();
        assert_eq!(latest_ids, vec![("app".to_string(), a2), ("tool".to_string(), b1)]);
        let summaries = db.artifact_name_summaries(cache.id).unwrap();
        assert_eq!(summaries, vec![
            ("app".to_string(), 2u64, 2u64, 8u64, Some("2.0.0".to_string())),
            ("tool".to_string(), 1u64, 1u64, 7u64, Some("0.1.0".to_string())),
        ]);
    }

    /// The find_and_lock_* concurrency proof: 16 threads race to
    /// lock the same valid NAR through the pool. With the
    /// SELECT … FOR UPDATE transaction each locker must observe
    /// a distinct serialized holders_count (2..=17 on top of the
    /// creator's 1); a non-locking implementation returns
    /// duplicates or errors.
    #[test]
    fn pg_find_and_lock_nar_concurrent() {
        let Some(url) = pg_url() else { return };
        let _guard = PG_LOCK.lock().unwrap();
        pg_reset(&url);
        let db = std::sync::Arc::new(Db::open(&url).unwrap());
        db.migrate().unwrap();
        let nar_id = db.create_nar("conc", 10, "zstd", "P").unwrap();
        db.set_nar_valid(nar_id, 0).unwrap();
        let mut handles = Vec::new();
        for _ in 0..16 {
            let db = db.clone();
            handles.push(std::thread::spawn(move || {
                db.find_and_lock_nar("conc").unwrap().map(|r| r.holders_count)
            }));
        }
        let mut counts: Vec<i64> = handles
            .into_iter()
            .map(|h| h.join().unwrap().expect("nar lockable"))
            .collect();
        counts.sort_unstable();
        assert_eq!(counts, (2..=17).collect::<Vec<_>>());
        let row = db.find_and_lock_nar("conc").unwrap().unwrap();
        assert_eq!(row.holders_count, 18);
    }
}
