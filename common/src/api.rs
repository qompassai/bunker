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
pub const BUNKER_ARTIFACT_SIGNATURE: &str = "X-Bunker-Artifact-Signature";
pub const BUNKER_ARTIFACT_SPHINCS_SIGNATURE: &str = "X-Bunker-Artifact-Sphincs-Signature";
pub const BUNKER_ARTIFACT_PROVENANCE: &str = "X-Bunker-Artifact-Provenance";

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
    /// The cache's classical Ed25519 key, served additively in
    /// hybrid mode (where `public_key` is the hybrid key) so stock
    /// Nix consumers can trust it. Absent in classical-only mode,
    /// where the document stays byte-identical to the pre-port shape.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub classical_public_key: Option<String>,
    /// The server-wide SLH-DSA (SPHINCS+) public key, served
    /// additively when SPHINCS+ signing is configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sphincs_public_key: Option<String>,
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

/// The provenance of an artifact (follow-ons A4): the derivation
/// that produced it, the store path it was built to, and its system.
/// Each field is independently optional; all-absent is no provenance.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactProvenance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drv_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<String>,
}

impl ArtifactProvenance {
    pub fn is_empty(&self) -> bool {
        self.drv_path.is_none() && self.store_path.is_none() && self.system.is_none()
    }
}

/// The canonical `bunker-artifact/1` message (identity + SHA-256 + size).
pub fn artifact_signature_message(name: &str, version: &str, filename: &str, sha256_hex: &str, size: u64) -> Vec<u8> {
    format!("bunker-artifact/1\n{name}\n{version}\n{filename}\n{sha256_hex}\n{size}").into_bytes()
}

/// The canonical `bunker-artifact/2` message: the v1 field sequence
/// plus the three provenance lines (empty when absent). The verifier
/// selects v1 vs v2 by provenance-header presence and fails closed
/// in both directions.
pub fn artifact_signature_message_v2(name: &str, version: &str, filename: &str, sha256_hex: &str, size: u64, provenance: &ArtifactProvenance) -> Vec<u8> {
    format!("bunker-artifact/2\n{name}\n{version}\n{filename}\n{sha256_hex}\n{size}\n{}\n{}\n{}",
        provenance.drv_path.as_deref().unwrap_or_default(),
        provenance.store_path.as_deref().unwrap_or_default(),
        provenance.system.as_deref().unwrap_or_default()).into_bytes()
}

/// The canonical `bunker-artifact/3` message, covered by the
/// SPHINCS+ (SLH-DSA) arm: the v2 field sequence under the v3 tag.
/// The verifier selects it by sphincs-signature-header presence and
/// fails closed in both directions, exactly as v2 follows v1.
pub fn artifact_signature_message_v3(name: &str, version: &str, filename: &str, sha256_hex: &str, size: u64, provenance: Option<&ArtifactProvenance>) -> Vec<u8> {
    let empty = ArtifactProvenance::default();
    let provenance = provenance.unwrap_or(&empty);
    format!("bunker-artifact/3\n{name}\n{version}\n{filename}\n{sha256_hex}\n{size}\n{}\n{}\n{}",
        provenance.drv_path.as_deref().unwrap_or_default(),
        provenance.store_path.as_deref().unwrap_or_default(),
        provenance.system.as_deref().unwrap_or_default()).into_bytes()
}

/// Metadata of an artifact upload; the artifact bytes are the body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactUploadRequest {
    pub cache: CacheName,
    pub name: String,
    pub version: String,
    pub filename: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<ArtifactProvenance>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactUploadResponse {
    pub cache: CacheName,
    pub name: String,
    pub version: String,
    pub filename: String,
    pub sha256: String,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sphincs_signature: Option<String>,
}
