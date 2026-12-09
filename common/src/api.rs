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
    /// The cache's artifact retention policy (follow-ons A3).
    /// Served only when at least one dimension is set on the cache
    /// itself; an absent field means the cache inherits both
    /// dimensions from the server-wide `[artifacts]` defaults.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_retention: Option<ArtifactRetentionConfig>,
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

/// The artifact retention policy of a cache (follow-ons A3), in the
/// same Global-or-explicit shape as [`RetentionPeriodConfig`]. Each
/// dimension is independent: `Global` inherits the server-wide
/// `[artifacts]` default, an explicit value sets the dimension for
/// this cache, and an explicit zero disables the dimension for this
/// cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRetentionConfig {
    /// Keep this many newest versions of each artifact name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keep_last: Option<KeepLastConfig>,
    /// Prune artifacts recorded more than this many seconds ago.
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
    /// The provenance recorded for the artifact (follow-ons A4), as
    /// declared by the upload. Absent when the artifact carries no
    /// provenance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<ArtifactProvenance>,
}

/// One artifact in a listing response (follow-ons A2): its identity,
/// digest and size, its signature, its provenance, and its retention
/// posture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactListEntry {
    pub name: String,
    pub version: String,
    pub filename: String,
    /// Hex-encoded SHA-256 digest of the artifact's contents.
    pub sha256: String,
    pub size: u64,
    pub content_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Whether the artifact is pinned against retention pruning (A3).
    pub pinned: bool,
    /// Whether the `latest` pointer for the artifact's name currently
    /// names this artifact.
    pub is_latest: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<ArtifactProvenance>,
    /// When the artifact was recorded, as an RFC 3339 UTC timestamp.
    pub created_at: String,
}

/// The listing of one artifact name's recorded artifacts (A2).
/// Pagination is explicit: `total` counts every artifact of the name
/// in the cache, and `next_offset` is present exactly when more
/// remain past this page — never a silent truncation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactListResponse {
    pub cache: CacheName,
    pub name: String,
    /// This page of artifacts, newest recorded first.
    pub artifacts: Vec<ArtifactListEntry>,
    pub total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<u64>,
}

/// One artifact name in a cache-level listing (A2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactNameSummary {
    pub name: String,
    /// How many distinct versions of the name are recorded.
    pub versions: u64,
    /// How many artifacts (files) of the name are recorded.
    pub artifacts: u64,
    /// The total size of the name's artifacts, in bytes.
    pub total_size: u64,
    /// The version the `latest` pointer for the name currently
    /// resolves to, when a pointer exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_version: Option<String>,
}

/// The cache-level artifact index (A2): every artifact name in the
/// cache with its shape. Pagination is explicit, as in
/// [`ArtifactListResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactIndexResponse {
    pub cache: CacheName,
    /// This page of artifact names, in name order.
    pub names: Vec<ArtifactNameSummary>,
    pub total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<u64>,
}

/// A request to set an artifact's retention pin (A3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactPinRequest {
    /// Whether the artifact is pinned against retention pruning.
    pub pinned: bool,
}

/// A request to run artifact retention for one cache (the prune
/// endpoint). `dry_run` is tri-state on the wire: an absent field
/// and an explicit `true` are both a dry run — nothing is deleted;
/// only an explicit `false` executes the prune. The default is
/// the safe direction by construction, and every consumer of this
/// type resolves it through [`ArtifactPruneRequest::dry_run`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactPruneRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dry_run: Option<bool>,
}

impl ArtifactPruneRequest {
    /// Whether this request is a dry run. Absence of the field
    /// means dry-run; execution requires an explicit `false`.
    pub fn dry_run(&self) -> bool {
        self.dry_run.unwrap_or(true)
    }
}

/// One artifact a cache's retention policy makes eligible for
/// pruning, with the reasons the policy condemned it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactPruneCandidate {
    pub name: String,
    pub version: String,
    pub filename: String,
    /// Hex-encoded SHA-256 digest of the artifact's contents.
    pub sha256: String,
    pub size: u64,
    /// When the artifact was recorded, as an RFC 3339 UTC timestamp.
    pub created_at: String,
    /// One reason per configured policy dimension that says prune
    /// (eligibility is conjunctive, so an eligible artifact
    /// carries every configured dimension's reason).
    pub reasons: Vec<String>,
}

/// The report of one retention run over one cache: the policy in
/// force, the mode, exactly the artifacts the policy selected,
/// and — in an executed run — how many were pruned. This is the
/// shape `bunkeradm artifact-retention` prints as text and the
/// prune endpoint serves as JSON; both come from the one
/// retention plan in the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactPruneResponse {
    pub cache: CacheName,
    /// True when the run deleted nothing by design.
    pub dry_run: bool,
    /// The keep-last dimension in force, when configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_last: Option<u32>,
    /// The max-age dimension in force (seconds), when configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age_seconds: Option<u64>,
    /// Exactly the artifacts the policy selected, in ascending
    /// recording order.
    pub candidates: Vec<ArtifactPruneCandidate>,
    /// Artifacts pruned by this run (always 0 in a dry run).
    pub pruned: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prune_request_defaults_to_dry_run() {
        // Adversarial: a body with no dry_run field at all must
        // resolve to dry-run — execution requires naming `false`.
        let absent: ArtifactPruneRequest = serde_json::from_str("{}").unwrap();
        assert!(absent.dry_run());
        let explicit_true: ArtifactPruneRequest =
            serde_json::from_str("{\"dry_run\":true}").unwrap();
        assert!(explicit_true.dry_run());
        let explicit_false: ArtifactPruneRequest =
            serde_json::from_str("{\"dry_run\":false}").unwrap();
        assert!(!explicit_false.dry_run());
    }
}
