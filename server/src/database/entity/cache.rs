//! A binary cache.

use sea_orm::entity::prelude::*;

use super::Json;
use bunker::error::BunkerResult;
use bunker::signing::NixKeypair;

pub type CacheModel = Model;

/// A binary cache.
#[derive(Debug, Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "cache")]
pub struct Model {
    /// Unique numeric ID of the cache.
    #[sea_orm(primary_key)]
    pub id: i64,

    /// Unique name of the cache.
    #[sea_orm(column_type = "String(Some(50))", unique, indexed)]
    pub name: String,

    /// Signing keypair for the cache.
    ///
    /// Legacy custody: the full keypair (`{name}:{base64}`) held in
    /// the database. After the key-custody migration (census S-3)
    /// this column is empty and the keypair lives in a file under
    /// the configured cache-keys directory; `public_key` then holds
    /// the public half. Resolution goes through
    /// [`Model::keypair_from`] / [`Model::public_key_from`], never
    /// through this column directly.
    pub keypair: String,

    /// The cache's classical Ed25519 public key, in the stock Nix
    /// `name:base64` format.
    ///
    /// Set when the cache's private keypair is held in file
    /// custody; `None` while the keypair still lives in the
    /// database (the public key is then derived from it).
    pub public_key: Option<String>,

    /// Whether the cache is public or not.
    ///
    /// Anonymous clients are implicitly granted the "pull"
    /// permission to public caches.
    pub is_public: bool,

    /// The Nix store path this binary cache uses.
    pub store_dir: String,

    /// The priority of the binary cache.
    ///
    /// A lower number denotes a higher priority.
    /// <https://cache.nixos.org> has a priority of 40.
    pub priority: i32,

    /// A list of signing key names for upstream caches.
    pub upstream_cache_key_names: Json<Vec<String>>,

    /// Timestamp when the binary cache is created.
    pub created_at: ChronoDateTimeUtc,

    /// Timestamp when the binary cache is deleted.
    pub deleted_at: Option<ChronoDateTimeUtc>,

    /// The retention period of the cache, in seconds.
    pub retention_period: Option<i32>,

    /// The artifact retention policy of the cache (audit A3):
    /// keep this many newest versions of each artifact name.
    ///
    /// `None` inherits the server-wide default from the
    /// `[artifacts]` configuration; `Some(0)` disables the
    /// keep-last dimension for this cache.
    pub artifact_retention_keep_last: Option<i32>,

    /// The artifact retention policy of the cache (audit A3):
    /// prune artifacts recorded more than this many seconds
    /// ago.
    ///
    /// `None` inherits the server-wide default from the
    /// `[artifacts]` configuration; `Some(0)` disables the
    /// max-age dimension for this cache.
    pub artifact_retention_max_age_seconds: Option<i32>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(has_many = "super::object::Entity")]
    Object,
}

impl Model {
    pub fn keypair(&self) -> BunkerResult<NixKeypair> {
        NixKeypair::from_str(&self.keypair)
    }

    /// Resolves the cache's signing keypair under the custody
    /// rules (census S-3):
    ///
    /// - a non-empty database `keypair` column is the legacy
    ///   custody and is parsed directly (`keys_dir` is ignored);
    /// - an empty column means file custody: the keypair is read
    ///   from `<keys_dir>/<cache name>.key`, and `keys_dir` must
    ///   be configured — an empty column with no directory
    ///   configured is a hard error, never a silent fall-back.
    ///
    /// The file form is verified against the cache name: a key
    /// file naming a different cache is refused.
    pub fn keypair_from(&self, keys_dir: Option<&std::path::Path>) -> BunkerResult<NixKeypair> {
        if !self.keypair.trim().is_empty() {
            return self.keypair();
        }

        let dir = keys_dir.ok_or_else(|| {
            bunker::error::BunkerError::IoError {
                error: std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!(
                        "cache {:?} holds its signing key in file custody, \
                         but no cache-keys directory is configured",
                        self.name
                    ),
                ),
            }
        })?;

        let keypair = read_cache_keypair_file(&dir.join(format!("{}.key", self.name)))?;

        let exported_name = keypair
            .export_public_key()
            .split(':')
            .next()
            .unwrap_or_default()
            .to_owned();
        if exported_name != self.name {
            return Err(bunker::error::BunkerError::IoError {
                error: std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "cache key file for {:?} contains a key named {:?}; refusing to use it",
                        self.name, exported_name
                    ),
                ),
            });
        }

        Ok(keypair)
    }

    /// Resolves the cache's public key under the custody rules:
    /// derived from the database keypair while it lives there,
    /// otherwise the recorded `public_key` column, otherwise
    /// derived from the file-custody keypair.
    pub fn public_key_from(
        &self,
        keys_dir: Option<&std::path::Path>,
    ) -> BunkerResult<String> {
        if !self.keypair.trim().is_empty() {
            return Ok(self.keypair()?.export_public_key());
        }
        if let Some(public_key) = &self.public_key {
            return Ok(public_key.clone());
        }
        Ok(self.keypair_from(keys_dir)?.export_public_key())
    }
}

/// Maximum size of a per-cache secret key file, in bytes.
///
/// The canonical representation is the key name plus 88 base64
/// characters for the 64-byte keypair payload; this bound is
/// generous while keeping the read bounded.
pub const CACHE_SECRET_KEY_FILE_BYTES_MAX: u64 = 1024;

/// Reads a per-cache secret key file and parses it in canonical
/// format.
///
/// Fail-closed, mirroring the hybrid key file reader: the read
/// is bounded and the contents must parse strictly as a
/// [`NixKeypair`]. A trailing newline, as written by shell
/// redirection, is accepted.
pub fn read_cache_keypair_file(path: &std::path::Path) -> BunkerResult<NixKeypair> {
    use std::io::Read as _;

    let file = std::fs::File::open(path).map_err(|error| bunker::error::BunkerError::IoError {
        error,
    })?;

    let mut contents = Vec::new();
    file.take(CACHE_SECRET_KEY_FILE_BYTES_MAX + 1)
        .read_to_end(&mut contents)
        .map_err(|error| bunker::error::BunkerError::IoError { error })?;

    if contents.len() as u64 > CACHE_SECRET_KEY_FILE_BYTES_MAX {
        return Err(bunker::error::BunkerError::IoError {
            error: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "cache secret key file {} is too large (maximum {} bytes)",
                    path.display(),
                    CACHE_SECRET_KEY_FILE_BYTES_MAX
                ),
            ),
        });
    }

    let text = String::from_utf8(contents).map_err(|_| bunker::error::BunkerError::IoError {
        error: std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("cache secret key file {} is not valid UTF-8", path.display()),
        ),
    })?;

    NixKeypair::from_str(text.trim())
}

/// Writes a cache keypair to its custody file in `dir`, returning
/// the file path.
///
/// The directory is created with mode 0700 when missing and the
/// file is written with mode 0600 through a temporary sibling and
/// an atomic rename, so a concurrent reader never sees a partial
/// key. The keypair's canonical text is the file's exact content.
pub fn write_cache_keypair_file(
    dir: &std::path::Path,
    cache_name: &str,
    keypair: &NixKeypair,
) -> BunkerResult<std::path::PathBuf> {
    use std::io::Write as _;

    let io_err = |error: std::io::Error| bunker::error::BunkerError::IoError { error };

    std::fs::create_dir_all(dir).map_err(io_err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(io_err)?;
    }

    let path = dir.join(format!("{cache_name}.key"));
    let temp_path = dir.join(format!(".{cache_name}.key.tmp-{}", std::process::id()));

    let write = |temp_path: &std::path::Path| -> BunkerResult<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(temp_path).map_err(io_err)?;
        file.write_all(keypair.export_keypair().as_bytes())
            .map_err(io_err)?;
        file.sync_all().map_err(io_err)?;
        Ok(())
    };

    if let Err(e) = write(&temp_path) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(e);
    }
    if let Err(error) = std::fs::rename(&temp_path, &path) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(io_err(error));
    }

    Ok(path)
}

impl Related<super::object::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Object.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
