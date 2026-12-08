//! Artifact upload API.
//!
//! Artifacts are opaque release binaries (tarballs, installers,
//! disk images) stored next to the Nix binary cache, addressed by
//! the SHA-256 digest of their contents. They share the cache's
//! JWT authorization model but none of the Nix protocol machinery.

use serde::{Deserialize, Serialize};

use crate::cache::CacheName;

/// Header carrying the JSON-encoded [`ArtifactUploadRequest`].
///
/// This mirrors the `X-Bunker-Nar-Info` header of the NAR upload
/// endpoint: metadata travels in a header so the request body can
/// be the raw artifact bytes, streamed end to end.
pub const BUNKER_ARTIFACT_INFO: &str = "X-Bunker-Artifact-Info";

/// Header carrying the hex-encoded SHA-256 digest the client
/// computed for the artifact it is uploading.
///
/// Optional. When present, the server verifies the digest of the
/// bytes it actually received against this value and rejects the
/// upload on mismatch.
pub const BUNKER_ARTIFACT_SHA256: &str = "X-Bunker-Artifact-Sha256";

/// Header carrying the size, in bytes, of the artifact the client
/// is uploading.
///
/// Optional. When present, the server verifies the number of bytes
/// it actually received against this value and rejects the upload
/// on mismatch.
pub const BUNKER_ARTIFACT_SIZE: &str = "X-Bunker-Artifact-Size";

/// Header carrying the artifact's signature on download responses:
/// the cache's classical Ed25519 signature, in the stock Nix
/// `name:base64` format, over [`artifact_signature_message`].
///
/// The digest alone does not authenticate an artifact — it is
/// served by the same server that serves the bytes. The signature
/// lets a client verify, against the cache's public key obtained
/// out-of-band (the cache config), that the digest and identity it
/// received are the ones the cache's key holder signed (audit A1 /
/// census S-1).
pub const BUNKER_ARTIFACT_SIGNATURE: &str = "X-Bunker-Artifact-Signature";

/// Header carrying the artifact's provenance on download
/// responses, as a JSON-encoded [`ArtifactProvenance`].
///
/// Present only when the artifact was published with provenance
/// (audit A4). The provenance is covered by the artifact's
/// signature (the `bunker-artifact/2` message), so this header
/// is how a verifying client learns the exact provenance values
/// the signature binds — like the signature itself, it is read
/// from the bunker server's own response, never from a storage
/// host's.
pub const BUNKER_ARTIFACT_PROVENANCE: &str = "X-Bunker-Artifact-Provenance";

/// The canonical message an artifact signature covers.
///
/// The format is versioned (`bunker-artifact/1`) and binds every
/// field a downloader relies on: the artifact's identity within its
/// cache (name, version, filename), the hex-encoded SHA-256 digest
/// of its bytes, and its size. Server (signing) and client
/// (verifying) both build the message through this function so the
/// two sides cannot drift.
pub fn artifact_signature_message(
    name: &str,
    version: &str,
    filename: &str,
    sha256_hex: &str,
    size: u64,
) -> Vec<u8> {
    format!("bunker-artifact/1\n{name}\n{version}\n{filename}\n{sha256_hex}\n{size}")
        .into_bytes()
}

/// Verifies an artifact signature against a cache public key.
///
/// `public_key` is the cache's classical Ed25519 public key in the
/// stock Nix `name:base64` format, as served by the cache config.
pub fn verify_artifact_signature(
    public_key: &str,
    name: &str,
    version: &str,
    filename: &str,
    sha256_hex: &str,
    size: u64,
    signature: &str,
) -> crate::error::BunkerResult<()> {
    let message = artifact_signature_message(name, version, filename, sha256_hex, size);
    let public_key = crate::signing::NixPublicKey::from_str(public_key)?;
    public_key.verify(&message, signature)
}

/// The provenance of an artifact: the link from the recorded
/// artifact back to the build that produced it (audit A4).
///
/// Recorded at publish time, when the publisher knows it: the
/// derivation that was built, the store path it was built to,
/// and the system it was built for. Each field is independently
/// optional — a publisher may know the store path without the
/// derivation — but a provenance with all three absent is no
/// provenance at all and is treated as such everywhere.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactProvenance {
    /// The derivation (`.drv` path) that produced the artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drv_path: Option<String>,

    /// The store path the producing build was built to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_path: Option<String>,

    /// The system the producing build was built for (e.g.
    /// `x86_64-linux`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<String>,
}

impl ArtifactProvenance {
    /// Whether no field is set — the provenance declares
    /// nothing and is treated as absent.
    pub fn is_empty(&self) -> bool {
        self.drv_path.is_none() && self.store_path.is_none() && self.system.is_none()
    }
}

/// The canonical message an artifact signature covers when the
/// artifact carries provenance (audit A4).
///
/// The format is versioned (`bunker-artifact/2`): the
/// `bunker-artifact/1` fields, then the three provenance fields
/// in fixed order, an absent field contributing an empty line.
/// A signature therefore attests not only *what* the artifact
/// is and *what bytes* it holds, but *which build produced it*,
/// under the same cache key.
///
/// The message version is determined by the artifact, not by
/// the verifier: an artifact recorded with provenance is signed
/// over this message and serves its provenance with the
/// download ([`BUNKER_ARTIFACT_PROVENANCE`]); an artifact
/// without provenance is signed over `bunker-artifact/1`.
/// Provenance fields are validated at upload to printable ASCII
/// without line breaks, so the framing cannot be smuggled out
/// of shape by a field containing a newline.
pub fn artifact_signature_message_v2(
    name: &str,
    version: &str,
    filename: &str,
    sha256_hex: &str,
    size: u64,
    provenance: &ArtifactProvenance,
) -> Vec<u8> {
    format!(
        "bunker-artifact/2\n{name}\n{version}\n{filename}\n{sha256_hex}\n{size}\n{}\n{}\n{}",
        provenance.drv_path.as_deref().unwrap_or_default(),
        provenance.store_path.as_deref().unwrap_or_default(),
        provenance.system.as_deref().unwrap_or_default(),
    )
    .into_bytes()
}

/// Verifies an artifact signature over the provenance-binding
/// message ([`artifact_signature_message_v2`]) against a cache
/// public key.
///
/// `public_key` is the cache's classical Ed25519 public key in
/// the stock Nix `name:base64` format, as served by the cache
/// config.
pub fn verify_artifact_signature_v2(
    public_key: &str,
    name: &str,
    version: &str,
    filename: &str,
    sha256_hex: &str,
    size: u64,
    provenance: &ArtifactProvenance,
    signature: &str,
) -> crate::error::BunkerResult<()> {
    let message =
        artifact_signature_message_v2(name, version, filename, sha256_hex, size, provenance);
    let public_key = crate::signing::NixPublicKey::from_str(public_key)?;
    public_key.verify(&message, signature)
}

/// Metadata of an artifact upload.
///
/// The artifact bytes themselves are the request body; everything
/// else the server needs travels in the
/// [`BUNKER_ARTIFACT_INFO`] header as JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactUploadRequest {
    /// The cache the artifact belongs to.
    pub cache: CacheName,

    /// Name of the artifact (e.g. `light-show`).
    ///
    /// Together with `cache`, this is the identity the `latest`
    /// pointer is tracked for.
    pub name: String,

    /// Version of the artifact (e.g. `1.4.2`).
    pub version: String,

    /// Bare file name of the artifact (e.g.
    /// `light-show_1.4.2_linux-x86_64.tar.gz`).
    ///
    /// This is a display and download name only. It never becomes
    /// part of a storage path; objects are stored under a key
    /// derived from their content digest.
    pub filename: String,

    /// The provenance the publisher declares for the artifact
    /// (audit A4): the build that produced it. Recorded on the
    /// artifact row and bound into its signature.
    ///
    /// Absent (or all fields absent) when the publisher declares
    /// no provenance; such artifacts are signed over the
    /// `bunker-artifact/1` message, exactly as before provenance
    /// existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<ArtifactProvenance>,
}

/// The server's record of a completed artifact upload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactUploadResponse {
    /// The cache the artifact was uploaded to.
    pub cache: CacheName,

    /// Name of the artifact.
    pub name: String,

    /// Version of the artifact.
    pub version: String,

    /// Bare file name of the artifact.
    pub filename: String,

    /// Hex-encoded SHA-256 digest of the artifact's contents,
    /// computed by the server from the bytes it received.
    pub sha256: String,

    /// Size of the artifact in bytes, counted by the server from
    /// the bytes it received.
    pub size: u64,

    /// The cache's classical Ed25519 signature over
    /// [`artifact_signature_message`], in the stock Nix
    /// `name:base64` format. Absent only for artifacts recorded
    /// before artifact signing existed that have not been
    /// re-uploaded since.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,

    /// The provenance recorded for the artifact (audit A4), as
    /// declared by the upload. Absent when the artifact carries
    /// no provenance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<ArtifactProvenance>,
}

/// One artifact in a listing response (audit A2).
///
/// Everything a consumer needs to decide whether to download:
/// the artifact's identity, its digest and size, its signature
/// (so the digest can be authenticated against the cache's
/// public key before any bytes move), its provenance, and its
/// retention posture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactListEntry {
    /// Name of the artifact.
    pub name: String,

    /// Version of the artifact.
    pub version: String,

    /// Bare file name of the artifact.
    pub filename: String,

    /// Hex-encoded SHA-256 digest of the artifact's contents.
    pub sha256: String,

    /// Size of the artifact in bytes.
    pub size: u64,

    /// The content type recorded for the artifact at upload.
    pub content_type: String,

    /// The cache's classical Ed25519 signature over the
    /// artifact, in the stock Nix `name:base64` format. Absent
    /// only for artifacts recorded before artifact signing
    /// existed that have not been re-uploaded since.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,

    /// Whether the artifact is pinned against retention
    /// pruning (audit A3).
    pub pinned: bool,

    /// Whether the `latest` pointer for the artifact's name
    /// currently names this artifact.
    pub is_latest: bool,

    /// The provenance recorded for the artifact (audit A4).
    /// Absent when the artifact carries no provenance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<ArtifactProvenance>,

    /// When the artifact was recorded, as an RFC 3339 UTC
    /// timestamp.
    pub created_at: String,
}

/// The listing of one artifact name's recorded artifacts
/// (audit A2).
///
/// Pagination is explicit: `total` counts every artifact of
/// the name in the cache, and `next_offset` is present exactly
/// when more remain past this page — a truncated listing is a
/// typed fact, never a silent short list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactListResponse {
    /// The cache the listing belongs to.
    pub cache: CacheName,

    /// The artifact name the listing covers.
    pub name: String,

    /// This page of artifacts, newest recorded first.
    pub artifacts: Vec<ArtifactListEntry>,

    /// The total number of artifacts of this name in the cache.
    pub total: u64,

    /// The offset of the next page, when one exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<u64>,
}

/// One artifact name in a cache-level listing (audit A2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactNameSummary {
    /// The artifact name.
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

/// The cache-level artifact index (audit A2): every artifact
/// name in the cache with its shape, so a consumer can discover
/// what exists before asking for one name's listing.
///
/// Pagination is explicit, as in [`ArtifactListResponse`]:
/// `total` counts every name in the cache (after the prefix
/// filter, when one is given) and `next_offset` is present
/// exactly when more names remain past this page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactIndexResponse {
    /// The cache the index belongs to.
    pub cache: CacheName,

    /// This page of artifact names, in name order.
    pub names: Vec<ArtifactNameSummary>,

    /// The total number of artifact names in the cache.
    pub total: u64,

    /// The offset of the next page, when one exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<u64>,
}

/// A request to set an artifact's retention pin (audit A3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactPinRequest {
    /// Whether the artifact is pinned against retention
    /// pruning.
    pub pinned: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::NixKeypair;

    const SHA256_HEX: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn provenance() -> ArtifactProvenance {
        ArtifactProvenance {
            drv_path: Some("/nix/store/aaaa-widget-1.0.0.drv".to_owned()),
            store_path: Some("/nix/store/bbbb-widget-1.0.0".to_owned()),
            system: Some("x86_64-linux".to_owned()),
        }
    }

    #[test]
    fn v2_message_binds_provenance_in_fixed_order() {
        let message = artifact_signature_message_v2(
            "widget",
            "1.0.0",
            "widget.tar.gz",
            SHA256_HEX,
            42,
            &provenance(),
        );
        assert_eq!(
            message,
            format!(
                "bunker-artifact/2\nwidget\n1.0.0\nwidget.tar.gz\n{SHA256_HEX}\n42\n\
                 /nix/store/aaaa-widget-1.0.0.drv\n/nix/store/bbbb-widget-1.0.0\nx86_64-linux"
            )
            .into_bytes()
        );
    }

    #[test]
    fn v2_message_with_no_provenance_still_differs_from_v1() {
        // The version line is part of the signed message: an
        // all-empty provenance signed under /2 must not verify
        // as a /1 signature, or the version binding is void.
        let keypair = NixKeypair::generate("testcache").unwrap();
        let public = keypair.export_public_key();
        let empty = ArtifactProvenance::default();

        let v2_signature = keypair.sign(&artifact_signature_message_v2(
            "widget",
            "1.0.0",
            "widget.tar.gz",
            SHA256_HEX,
            42,
            &empty,
        ));
        assert!(verify_artifact_signature_v2(
            &public,
            "widget",
            "1.0.0",
            "widget.tar.gz",
            SHA256_HEX,
            42,
            &empty,
            &v2_signature,
        )
        .is_ok());
        assert!(verify_artifact_signature(
            &public,
            "widget",
            "1.0.0",
            "widget.tar.gz",
            SHA256_HEX,
            42,
            &v2_signature,
        )
        .is_err());
    }

    #[test]
    fn v2_signature_rejects_tampered_provenance() {
        let keypair = NixKeypair::generate("testcache").unwrap();
        let public = keypair.export_public_key();
        let signed = provenance();
        let signature = keypair.sign(&artifact_signature_message_v2(
            "widget",
            "1.0.0",
            "widget.tar.gz",
            SHA256_HEX,
            42,
            &signed,
        ));

        let mut tampered = signed.clone();
        tampered.system = Some("aarch64-linux".to_owned());
        assert!(verify_artifact_signature_v2(
            &public,
            "widget",
            "1.0.0",
            "widget.tar.gz",
            SHA256_HEX,
            42,
            &tampered,
            &signature,
        )
        .is_err());

        // Stripping the provenance is also tampering: the
        // signature was made over the provenance-bearing
        // message.
        assert!(verify_artifact_signature_v2(
            &public,
            "widget",
            "1.0.0",
            "widget.tar.gz",
            SHA256_HEX,
            42,
            &ArtifactProvenance::default(),
            &signature,
        )
        .is_err());
    }

    #[test]
    fn provenance_serde_round_trips_and_omits_absent_fields() {
        let full = provenance();
        let json = serde_json::to_string(&full).unwrap();
        assert_eq!(serde_json::from_str::<ArtifactProvenance>(&json).unwrap(), full);

        let partial = ArtifactProvenance {
            drv_path: None,
            store_path: Some("/nix/store/bbbb-widget-1.0.0".to_owned()),
            system: None,
        };
        let json = serde_json::to_string(&partial).unwrap();
        assert!(!json.contains("drv_path"));
        assert_eq!(
            serde_json::from_str::<ArtifactProvenance>(&json).unwrap(),
            partial
        );
        assert!(!partial.is_empty());
        assert!(ArtifactProvenance::default().is_empty());
    }

    #[test]
    fn upload_request_without_provenance_still_parses() {
        // The pre-provenance wire shape: no `provenance` key at
        // all. Old clients' requests must keep parsing.
        let json = r#"{"cache":"testcache","name":"widget","version":"1.0.0","filename":"widget.tar.gz"}"#;
        let request: ArtifactUploadRequest = serde_json::from_str(json).unwrap();
        assert_eq!(request.provenance, None);
    }
}
