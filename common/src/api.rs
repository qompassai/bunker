//! Wire types of the Bunker v1 API.

use serde::{Deserialize, Serialize};
use serde_with::{serde_as, DefaultOnError};

use crate::hash::Hash;
use crate::names::{CacheName, StorePathHash};
use crate::signing::NixKeypair;

pub const BUNKER_NAR_INFO: &str = "X-Bunker-Nar-Info";
pub const BUNKER_NAR_INFO_PREAMBLE_SIZE: &str = "X-Bunker-Nar-Info-Preamble-Size";
pub const BUNKER_ARTIFACT_INFO: &str = "X-Bunker-Artifact-Info";
pub const BUNKER_ARTIFACT_SHA256: &str = "X-Bunker-Artifact-Sha256";
pub const BUNKER_ARTIFACT_SIZE: &str = "X-Bunker-Artifact-Size";
pub const BUNKER_CACHE_VISIBILITY: &str = "X-Bunker-Cache-Visibility";
pub const BUNKER_ARTIFACT_VERSION: &str = "X-Bunker-Artifact-Version";

/// Metadata of one store path upload; the NAR bytes are the body.
#[derive(Debug, Serialize, Deserialize)]
pub struct UploadPathNarInfo {
    pub cache: CacheName,
    pub store_path_hash: StorePathHash,
    pub store_path: String,
    pub references: Vec<String>,
    pub system: Option<String>,
    pub deriver: Option<String>,
    #[serde(default)]
    pub sigs: Vec<String>,
    pub ca: Option<String>,
    pub nar_hash: Hash,
    pub nar_size: usize,
}

#[serde_as]
#[derive(Debug, Serialize, Deserialize)]
pub struct UploadPathResult {
    #[serde_as(deserialize_as = "DefaultOnError")]
    pub kind: UploadPathResultKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_size: Option<usize>,
    pub frac_deduplicated: Option<f64>,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum UploadPathResultKind {
    #[default]
    Uploaded,
    Deduplicated,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GetMissingPathsRequest {
    pub cache: CacheName,
    pub store_path_hashes: Vec<StorePathHash>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GetMissingPathsResponse {
    pub missing_paths: Vec<StorePathHash>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CreateCacheRequest {
    pub keypair: KeypairConfig,
    pub is_public: bool,
    pub store_dir: String,
    pub priority: i32,
    pub upstream_cache_key_names: Vec<String>,
}

/// The public cache configuration document. All fields are optional
/// in the document; the server fills the ones it serves and never
/// serves private key material (`keypair` is always null).
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct CacheConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keypair: Option<KeypairConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub substituter_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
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
}

impl CacheConfig {
    pub fn blank() -> Self {
        Self::default()
    }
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

/// Metadata of an artifact upload; the artifact bytes are the body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactUploadRequest {
    pub cache: CacheName,
    pub name: String,
    pub version: String,
    pub filename: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactUploadResponse {
    pub cache: CacheName,
    pub name: String,
    pub version: String,
    pub filename: String,
    pub sha256: String,
    pub size: u64,
}
