use crate::signing::NixKeypair;
use serde::{Deserialize, Serialize};
#[derive(Debug, Serialize, Deserialize)]
pub struct CreateCacheRequest {
    pub keypair: KeypairConfig,
    pub is_public: bool,
    pub store_dir: String,
    pub priority: i32,

    pub upstream_cache_key_names: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CacheConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keypair: Option<KeypairConfig>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub substituter_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_endpoint: Option<String>,
    /// The cache's classical Ed25519 public key, in the stock Nix
    /// `name:base64` format. This is the key a stock Nix client puts in
    /// `trusted-public-keys`; it is served unconditionally (F-1).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// The server's hybrid (Ed25519 + ML-DSA-65) public key, when a
    /// hybrid keypair is configured. Served additionally for
    /// bunker-aware clients verifying the hybrid narinfo attestation;
    /// never a substitute for `public_key`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hybrid_public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_public: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store_dir: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_cache_key_names: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retention_period: Option<RetentionPeriodConfig>,
    /// The cache's artifact retention policy (audit A3).
    ///
    /// Served only when at least one dimension is set on the
    /// cache itself; an absent field means the cache inherits
    /// both dimensions from the server-wide `[artifacts]`
    /// defaults.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_retention: Option<ArtifactRetentionConfig>,
}
#[derive(Debug, Serialize, Deserialize)]
pub enum KeypairConfig {
    Generate,
    Keypair(NixKeypair),
}
#[derive(Debug, Serialize, Deserialize)]
pub enum RetentionPeriodConfig {
    Global,
    Period(u32),
}

/// The artifact retention policy of a cache (audit A3), in the
/// same Global-or-explicit shape as [`RetentionPeriodConfig`].
///
/// Each dimension is independent: `Global` inherits the
/// server-wide `[artifacts]` default, an explicit value sets
/// the dimension for this cache, and an explicit zero disables
/// the dimension for this cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRetentionConfig {
    /// Keep this many newest versions of each artifact name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keep_last: Option<KeepLastConfig>,

    /// Prune artifacts recorded more than this many seconds
    /// ago.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_age: Option<MaxAgeConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeepLastConfig {
    Global,
    Count(u32),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MaxAgeConfig {
    Global,
    Seconds(u64),
}
impl CacheConfig {
    pub fn blank() -> Self {
        Self {
            keypair: None,
            substituter_endpoint: None,
            api_endpoint: None,
            public_key: None,
            hybrid_public_key: None,
            is_public: None,
            store_dir: None,
            priority: None,
            upstream_cache_key_names: None,
            retention_period: None,
            artifact_retention: None,
        }
    }
}
