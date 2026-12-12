//! Server configuration (TOML), including the JWT signing key
//! resolution (config first, then environment) and the hybrid
//! signing key loading with its fail-closed self-check.

use std::collections::HashSet;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use bunker_common::token::{
    decode_token_ed25519_pubkey_base64, decode_token_ed25519_secret_base64, SignatureType,
};
use bunker_common::{HybridKeypair, SlhDsaKeypair};
use serde::Deserialize;
use xdg::BaseDirectories;

pub const XDG_PREFIX: &str = "bunker";
const ENV_CONFIG_BASE64: &str = "BUNKER_SERVER_CONFIG_BASE64";
const ENV_TOKEN_SECRET: &str = "BUNKER_SERVER_TOKEN_ED25519_SECRET_BASE64";
const ENV_TOKEN_PUBKEY: &str = "BUNKER_SERVER_TOKEN_ED25519_PUBKEY_BASE64";
const ENV_DATABASE_URL: &str = "BUNKER_SERVER_DATABASE_URL";
pub const DEFAULT_MAX_ARTIFACT_SIZE: u64 = 1 << 30;
pub const HYBRID_SECRET_KEY_FILE_BYTES_MAX: u64 = 4096;
const HYBRID_KEY_PROBE_MESSAGE: &[u8] = b"bunker hybrid signing key self-check";

#[derive(Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub allowed_hosts: Vec<String>,
    pub api_endpoint: Option<String>,
    pub substituter_endpoint: Option<String>,
    pub soft_delete_caches: bool,
    pub require_proof_of_possession: bool,
    pub database: DatabaseConfig,
    pub storage: StorageConfig,
    pub chunking: ChunkingConfig,
    pub compression: CompressionConfig,
    pub garbage_collection: GarbageCollectionConfig,
    pub artifacts: ArtifactsConfig,
    pub jwt: JwtConfig,
    pub signing: SigningConfig,
    pub hybrid_keypair: Option<Arc<HybridKeypair>>,
    pub sphincs_keypair: Option<Arc<SlhDsaKeypair>>,
}

#[derive(Clone, Debug)]
pub struct DatabaseConfig {
    pub url: String,
    pub heartbeat: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type")]
pub enum StorageConfig {
    #[serde(rename = "local")]
    Local(LocalStorageConfig),
    #[serde(rename = "s3")]
    S3(S3StorageConfig),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalStorageConfig {
    pub path: PathBuf,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3StorageConfig {
    pub region: String,
    pub bucket: String,
    pub endpoint: Option<String>,
    pub credentials: Option<S3Credentials>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkingConfig {
    #[serde(rename = "nar-size-threshold")]
    pub nar_size_threshold: usize,
    #[serde(rename = "min-size")]
    pub min_size: usize,
    #[serde(rename = "avg-size")]
    pub avg_size: usize,
    #[serde(rename = "max-size")]
    pub max_size: usize,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompressionConfig {
    pub r#type: CompressionType,
    pub level: Option<i32>,
}

impl Default for CompressionConfig {
    fn default() -> Self {
        Self {
            r#type: CompressionType::Zstd,
            level: None,
        }
    }
}

impl CompressionConfig {
    /// The compression level: the configured one, or the per-type
    /// default (zstd 8, brotli 5, xz 2).
    pub fn level(&self) -> i32 {
        if let Some(level) = self.level {
            return level;
        }
        match self.r#type {
            CompressionType::Brotli => 5,
            CompressionType::Zstd => 8,
            CompressionType::Xz => 2,
            CompressionType::None => 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub enum CompressionType {
    #[serde(rename = "none")]
    None,
    #[serde(rename = "brotli")]
    Brotli,
    #[serde(rename = "zstd")]
    Zstd,
    #[serde(rename = "xz")]
    Xz,
}

impl CompressionType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Brotli => "br",
            Self::Zstd => "zstd",
            Self::Xz => "xz",
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GarbageCollectionConfig {
    #[serde(with = "humantime_serde", default = "default_gc_interval")]
    pub interval: Duration,
    #[serde(rename = "default-retention-period", with = "humantime_serde", default)]
    pub default_retention_period: Duration,
}

impl Default for GarbageCollectionConfig {
    fn default() -> Self {
        Self {
            interval: default_gc_interval(),
            default_retention_period: Duration::ZERO,
        }
    }
}

fn default_gc_interval() -> Duration {
    Duration::from_secs(43200)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactsConfig {
    #[serde(rename = "max-size", default = "default_max_artifact_size")]
    pub max_size: u64,
    /// Default artifact retention: keep this many newest versions
    /// of each artifact name (follow-ons A3). Applies to caches
    /// whose own keep-last column is unset. Zero (the default)
    /// disables the keep-last dimension unless a cache sets it.
    #[serde(rename = "default-keep-last", default)]
    pub default_keep_last: u32,
    /// Default artifact retention: prune artifacts recorded longer
    /// ago than this (A3). Applies to caches whose own max-age
    /// column is unset. Zero (the default) disables the max-age
    /// dimension unless a cache sets it.
    #[serde(rename = "default-max-age", with = "humantime_serde", default = "default_artifact_max_age")]
    pub default_max_age: Duration,
}

impl Default for ArtifactsConfig {
    fn default() -> Self {
        Self {
            max_size: DEFAULT_MAX_ARTIFACT_SIZE,
            default_keep_last: 0,
            default_max_age: Duration::ZERO,
        }
    }
}

fn default_max_artifact_size() -> u64 {
    DEFAULT_MAX_ARTIFACT_SIZE
}

fn default_artifact_max_age() -> Duration {
    Duration::ZERO
}

#[derive(Clone)]
pub struct JwtConfig {
    pub token_bound_issuer: Option<String>,
    pub token_bound_audiences: Option<HashSet<String>>,
    pub signing: SignatureType,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningConfig {
    #[serde(rename = "hybrid-key-name", default)]
    pub hybrid_key_name: Option<String>,
    #[serde(rename = "hybrid-secret-key-file", default)]
    pub hybrid_secret_key_file: Option<PathBuf>,
    #[serde(rename = "sphincs-key-name", default)]
    pub sphincs_key_name: Option<String>,
    #[serde(rename = "sphincs-secret-key-file", default)]
    pub sphincs_secret_key_file: Option<PathBuf>,
    /// Directory holding per-cache classical key files (0600).
    /// When set, new caches are written straight to file custody
    /// and `bunkeradm migrate-cache-keys` moves existing ones.
    #[serde(rename = "cache-keys-dir", default)]
    pub cache_keys_dir: Option<PathBuf>,
}

// ---- Raw TOML shapes -------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default = "default_listen")]
    listen: SocketAddr,
    #[serde(rename = "allowed-hosts", default)]
    allowed_hosts: Vec<String>,
    #[serde(rename = "api-endpoint", default)]
    api_endpoint: Option<String>,
    #[serde(rename = "substituter-endpoint", default)]
    substituter_endpoint: Option<String>,
    #[serde(rename = "soft-delete-caches", default)]
    soft_delete_caches: bool,
    #[serde(rename = "require-proof-of-possession", default = "default_true")]
    require_proof_of_possession: bool,
    database: RawDatabase,
    storage: StorageConfig,
    chunking: ChunkingConfig,
    #[serde(default)]
    compression: CompressionConfig,
    #[serde(rename = "garbage-collection", default)]
    garbage_collection: GarbageCollectionConfig,
    #[serde(default)]
    artifacts: ArtifactsConfig,
    #[serde(default)]
    jwt: RawJwt,
    #[serde(default)]
    signing: SigningConfig,
    #[serde(rename = "token-hs256-secret-base64", default)]
    deprecated_hs256: Option<toml::Value>,
}

fn default_listen() -> SocketAddr {
    "[::]:8080".parse().unwrap()
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDatabase {
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    heartbeat: bool,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawJwt {
    #[serde(rename = "token-bound-issuer", default)]
    token_bound_issuer: Option<String>,
    #[serde(rename = "token-bound-audiences", default)]
    token_bound_audiences: Option<HashSet<String>>,
    #[serde(rename = "signing", default)]
    signing: RawJwtSigning,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawJwtSigning {
    #[serde(rename = "token-ed25519-secret-base64", default)]
    secret_base64: Option<String>,
    #[serde(rename = "token-ed25519-pubkey-base64", default)]
    pubkey_base64: Option<String>,
}

fn read_non_empty_var(key: &str) -> Result<Option<String>> {
    match std::env::var(key) {
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(e) => Err(e.into()),
        Ok(v) => Ok(if v.is_empty() { None } else { Some(v) }),
    }
}

fn resolve_jwt_signing(raw: &RawJwtSigning) -> Result<SignatureType> {
    if raw.secret_base64.is_some() && raw.pubkey_base64.is_some() {
        anyhow::bail!(
            "Only one of token-ed25519-secret-base64 and token-ed25519-pubkey-base64 may be set"
        );
    }
    if let Some(secret) = &raw.secret_base64 {
        return Ok(SignatureType::EdDSA(Box::new(
            decode_token_ed25519_secret_base64(secret).map_err(|e| anyhow!("{e}"))?,
        )));
    }
    if let Some(pubkey) = &raw.pubkey_base64 {
        return Ok(SignatureType::EdDSAPubkeyOnly(
            decode_token_ed25519_pubkey_base64(pubkey).map_err(|e| anyhow!("{e}"))?,
        ));
    }
    if let Some(pubkey) = read_non_empty_var(ENV_TOKEN_PUBKEY)? {
        return Ok(SignatureType::EdDSAPubkeyOnly(
            decode_token_ed25519_pubkey_base64(&pubkey).map_err(|e| anyhow!("{e}"))?,
        ));
    }
    if let Some(secret) = read_non_empty_var(ENV_TOKEN_SECRET)? {
        return Ok(SignatureType::EdDSA(Box::new(
            decode_token_ed25519_secret_base64(&secret).map_err(|e| anyhow!("{e}"))?,
        )));
    }
    anyhow::bail!(
        "You must configure JWT signing and verification inside your TOML configuration by setting one of \
         token-ed25519-pubkey-base64 / token-ed25519-secret-base64 in the [jwt.signing] block, or by setting \
         one of the environment variables {ENV_TOKEN_PUBKEY} / {ENV_TOKEN_SECRET}."
    )
}

impl RawConfig {
    fn into_config(self) -> Result<Config> {
        if self.deprecated_hs256.is_some() {
            anyhow::bail!("The token-hs256-secret-base64 field has been moved to [jwt.signing].");
        }
        let database_url = match self.database.url {
            Some(url) => url,
            None => std::env::var(ENV_DATABASE_URL).map_err(|_| {
                anyhow!("Database URL must be specified in either database.url or the {ENV_DATABASE_URL} environment.")
            })?,
        };
        Ok(Config {
            listen: self.listen,
            allowed_hosts: self.allowed_hosts,
            api_endpoint: self.api_endpoint,
            substituter_endpoint: self.substituter_endpoint,
            soft_delete_caches: self.soft_delete_caches,
            require_proof_of_possession: self.require_proof_of_possession,
            database: DatabaseConfig {
                url: database_url,
                heartbeat: self.database.heartbeat,
            },
            storage: self.storage,
            chunking: self.chunking,
            compression: self.compression,
            garbage_collection: self.garbage_collection,
            artifacts: self.artifacts,
            jwt: JwtConfig {
                token_bound_issuer: self.jwt.token_bound_issuer,
                token_bound_audiences: self.jwt.token_bound_audiences,
                signing: resolve_jwt_signing(&self.jwt.signing)?,
            },
            signing: self.signing,
            hybrid_keypair: None,
            sphincs_keypair: None,
        })
    }
}

/// Reads a hybrid secret key file (bounded, strict canonical parse).
pub fn read_hybrid_keypair_file(path: &Path) -> Result<HybridKeypair> {
    let file = std::fs::File::open(path)
        .with_context(|| format!("Failed to open hybrid secret key file: {}", path.display()))?;
    let mut contents = Vec::new();
    file.take(HYBRID_SECRET_KEY_FILE_BYTES_MAX + 1)
        .read_to_end(&mut contents)
        .with_context(|| format!("Failed to read hybrid secret key file: {}", path.display()))?;
    if contents.len() as u64 > HYBRID_SECRET_KEY_FILE_BYTES_MAX {
        return Err(anyhow!(
            "Hybrid secret key file {} is too large: {} bytes (maximum {})",
            path.display(),
            contents.len(),
            HYBRID_SECRET_KEY_FILE_BYTES_MAX
        ));
    }
    let text = String::from_utf8(contents).map_err(|_| {
        anyhow!(
            "Hybrid secret key file {} is not valid UTF-8",
            path.display()
        )
    })?;
    HybridKeypair::from_str(text.trim())
        .map_err(|e| anyhow!("Invalid hybrid secret key in {}: {e}", path.display()))
}

/// Loads a hybrid keypair and validates it against the configured
/// name, including a sign/verify probe self-check.
pub fn load_hybrid_keypair(expected_name: &str, path: &Path) -> Result<HybridKeypair> {
    let keypair = read_hybrid_keypair_file(path)?;
    if keypair.name() != expected_name {
        return Err(anyhow!(
            "Hybrid key name mismatch: the configuration expects {expected_name:?} but the key file {} contains {:?}.",
            path.display(),
            keypair.name()
        ));
    }
    let probe = keypair.sign(HYBRID_KEY_PROBE_MESSAGE);
    keypair
        .to_public_key()
        .verify(HYBRID_KEY_PROBE_MESSAGE, &probe)
        .map_err(|e| {
            anyhow!(
                "Hybrid key in {} failed its load-time self-check: a probe signature does not verify against the derived public key ({e}).",
                path.display()
            )
        })?;
    Ok(keypair)
}

impl Config {
    fn load_configured_hybrid_keypair(&mut self) -> Result<()> {
        match (
            &self.signing.hybrid_key_name,
            &self.signing.hybrid_secret_key_file,
        ) {
            (None, None) => Ok(()),
            (Some(name), Some(path)) => {
                let keypair = load_hybrid_keypair(name, path)?;
                eprintln!("Loaded hybrid signing key {name:?} from {}", path.display());
                self.hybrid_keypair = Some(Arc::new(keypair));
                Ok(())
            }
            (Some(_), None) => Err(anyhow!(
                "signing.hybrid-key-name is set but signing.hybrid-secret-key-file is missing; configure both or neither"
            )),
            (None, Some(_)) => Err(anyhow!(
                "signing.hybrid-secret-key-file is set but signing.hybrid-key-name is missing; configure both or neither"
            )),
        }
    }

    pub fn hybrid_keypair(&self) -> Option<&HybridKeypair> {
        self.hybrid_keypair.as_deref()
    }

    pub fn sphincs_keypair(&self) -> Option<&SlhDsaKeypair> {
        self.sphincs_keypair.as_deref()
    }

    fn load_configured_sphincs_keypair(&mut self) -> Result<()> {
        match (
            &self.signing.sphincs_key_name,
            &self.signing.sphincs_secret_key_file,
        ) {
            (None, None) => Ok(()),
            (Some(name), Some(path)) => {
                let keypair = load_sphincs_keypair(name, path)?;
                eprintln!("Loaded SPHINCS+ signing key {name:?} from {}", path.display());
                self.sphincs_keypair = Some(Arc::new(keypair));
                Ok(())
            }
            (Some(_), None) => Err(anyhow!(
                "signing.sphincs-key-name is set but signing.sphincs-secret-key-file is missing; configure both or neither"
            )),
            (None, Some(_)) => Err(anyhow!(
                "signing.sphincs-secret-key-file is set but signing.sphincs-key-name is missing; configure both or neither"
            )),
        }
    }
}

/// Reads an SLH-DSA secret key file (bounded, strict canonical parse).
pub fn read_sphincs_keypair_file(path: &Path) -> Result<SlhDsaKeypair> {
    let file = std::fs::File::open(path)
        .with_context(|| format!("Failed to open SPHINCS+ secret key file: {}", path.display()))?;
    let mut contents = Vec::new();
    file.take(HYBRID_SECRET_KEY_FILE_BYTES_MAX + 1)
        .read_to_end(&mut contents)
        .with_context(|| format!("Failed to read SPHINCS+ secret key file: {}", path.display()))?;
    if contents.len() as u64 > HYBRID_SECRET_KEY_FILE_BYTES_MAX {
        return Err(anyhow!(
            "SPHINCS+ secret key file {} is too large: {} bytes (maximum {})",
            path.display(),
            contents.len(),
            HYBRID_SECRET_KEY_FILE_BYTES_MAX
        ));
    }
    let text = String::from_utf8(contents).map_err(|_| {
        anyhow!("SPHINCS+ secret key file {} is not valid UTF-8", path.display())
    })?;
    SlhDsaKeypair::from_str(text.trim())
        .map_err(|e| anyhow!("Invalid SPHINCS+ secret key in {}: {e}", path.display()))
}

/// Loads an SLH-DSA keypair, checks its name, and probes sign/verify.
pub fn load_sphincs_keypair(expected_name: &str, path: &Path) -> Result<SlhDsaKeypair> {
    let keypair = read_sphincs_keypair_file(path)?;
    if keypair.name() != expected_name {
        return Err(anyhow!(
            "SPHINCS+ key name mismatch: the configuration expects {expected_name:?} but the key file {} contains {:?}.",
            path.display(),
            keypair.name()
        ));
    }
    let probe = keypair.sign(HYBRID_KEY_PROBE_MESSAGE);
    keypair
        .to_public_key()
        .verify(HYBRID_KEY_PROBE_MESSAGE, &probe)
        .map_err(|e| {
            anyhow!(
                "SPHINCS+ key in {} failed its load-time self-check: a probe signature does not verify against the derived public key ({e}).",
                path.display()
            )
        })?;
    Ok(keypair)
}

fn load_config_from_str(s: &str) -> Result<Config> {
    let raw: RawConfig = toml::from_str(s)?;
    raw.into_config()
}

/// Loads the configuration in the standard order: explicit path,
/// then the `BUNKER_SERVER_CONFIG_BASE64` environment variable, then
/// the XDG config file (running the out-of-box experience first when
/// allowed and no config exists yet).
pub fn load_config(config_path: Option<&Path>, allow_oobe: bool) -> Result<Config> {
    let mut config = if let Some(path) = config_path {
        eprintln!("Using configurations: {path:?}");
        let text = std::fs::read_to_string(path)?;
        load_config_from_str(&text)?
    } else if let Ok(encoded) = std::env::var(ENV_CONFIG_BASE64) {
        let decoded = String::from_utf8(BASE64.decode(encoded.as_bytes())?)?;
        load_config_from_str(&decoded)?
    } else {
        let path = get_xdg_config_path()?;
        if allow_oobe {
            crate::oobe::run_oobe()?;
        }
        let text = std::fs::read_to_string(&path)?;
        load_config_from_str(&text)?
    };
    config.load_configured_hybrid_keypair()?;
    config.load_configured_sphincs_keypair()?;
    Ok(config)
}

pub fn get_xdg_config_path() -> Result<PathBuf> {
    let dirs = BaseDirectories::with_prefix(XDG_PREFIX)?;
    Ok(dirs.place_config_file("server.toml")?)
}

pub fn get_xdg_data_path() -> Result<PathBuf> {
    let dirs = BaseDirectories::with_prefix(XDG_PREFIX)?;
    Ok(dirs.create_data_directory("")?)
}
