//! Artifact endpoints: upload (v1), download (binary-cache style
//! path), and delete (v1). Artifacts are immutable, deduplicated
//! per cache by SHA-256 digest, and addressed by
//! (name, version, filename) with a mutable `latest` pointer per
//! (cache, name).

use std::sync::Arc;

use anyhow::anyhow;
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::{Extension, Json};
use bytes::Bytes;
use sha2::{Digest, Sha256};

use bunker_common::api::*;
use bunker_common::names::CacheName;

use crate::app::{auth_cache, require, sign_classical_for_cache, AppState, ReqState, Result, ServerError};
use crate::db::ArtifactRow;
use crate::storage::{Download, Storage};

const LATEST: &str = "latest";

fn validate_token(kind: &str, value: &str, max_len: usize) -> Result<()> {
    let valid = !value.is_empty()
        && value.chars().count() <= max_len
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'));
    if !valid {
        return Err(ServerError::request_error(anyhow!(
            "Invalid artifact {kind}: {value:?}"
        )));
    }
    Ok(())
}

fn validate_filename(filename: &str) -> Result<()> {
    validate_token("filename", filename, 128)?;
    if filename.contains("..") || filename == "." {
        return Err(ServerError::request_error(anyhow!(
            "Invalid artifact filename: {filename:?}"
        )));
    }
    Ok(())
}

fn validate_address(name: &str, version: &str, filename: &str, allow_latest: bool) -> Result<()> {
    validate_token("name", name, 50)?;
    validate_token("version", version, 64)?;
    if !allow_latest && version == LATEST {
        return Err(ServerError::request_error(anyhow!(
            "Artifact version \"latest\" is reserved"
        )));
    }
    validate_filename(filename)
}

/// Validates declared provenance (follow-ons A4): printable ASCII,
/// at most 512 chars, no line breaks — the values enter the signed
/// message and an HTTP header, so framing safety is enforced here.
fn validate_provenance(provenance: &ArtifactProvenance) -> Result<()> {
    for (kind, value) in [
        ("drv_path", &provenance.drv_path),
        ("store_path", &provenance.store_path),
        ("system", &provenance.system),
    ] {
        if let Some(value) = value {
            let valid = !value.is_empty()
                && value.chars().count() <= 512
                && value.chars().all(|c| (' '..='~').contains(&c));
            if !valid {
                return Err(ServerError::request_error(anyhow!(
                    "Invalid provenance {kind}: must be non-empty printable ASCII without line breaks, at most 512 characters"
                )));
            }
        }
    }
    Ok(())
}

fn declared_provenance(info: &ArtifactUploadRequest) -> Option<ArtifactProvenance> {
    info.provenance.clone().filter(|p| !p.is_empty())
}

/// Builds the header value for a stored artifact signature.
///
/// Stored signatures are opaque strings produced at signing time,
/// and the production database carries rows whose classical
/// signature contains an embedded newline (a rig restore artefact);
/// `HeaderValue` rejects such bytes, and this serve path used to
/// `unwrap()` the conversion, so one unrepresentable signature
/// panicked the request and killed the download (reproduced
/// against the installed binary: panic at this file's signature
/// insert, connection closed). Whitespace is not part of the
/// base64 alphabet the signature payloads use, so stripping ASCII
/// whitespace restores the exact value the client verifies; a
/// value that still cannot be represented is omitted, and the
/// client then fails closed with its named refusal instead of the
/// server panicking.
fn signature_header_value(signature: &str) -> Option<HeaderValue> {
    let cleaned: String = signature
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    HeaderValue::from_str(&cleaned).ok()
}

fn provenance_of(artifact: &ArtifactRow) -> Option<ArtifactProvenance> {
    let provenance = ArtifactProvenance {
        drv_path: artifact.drv_path.clone(),
        store_path: artifact.store_path.clone(),
        system: artifact.system.clone(),
    };
    if provenance.is_empty() { None } else { Some(provenance) }
}

/// The (classical, SPHINCS+) signatures for an artifact. The
/// classical signature covers `bunker-artifact/2` when the artifact
/// carries provenance and `bunker-artifact/1` when it does not, and
/// is made with the cache's CLASSICAL key explicitly — never the
/// hybrid key. The SPHINCS+ arm, when configured, covers
/// `bunker-artifact/3`.
fn sign_artifact(
    state: &AppState,
    cache: &crate::db::CacheRow,
    name: &str,
    version: &str,
    filename: &str,
    sha256_hex: &str,
    size: u64,
    provenance: Option<&ArtifactProvenance>,
) -> Result<(String, Option<String>)> {
    let message = match provenance {
        Some(provenance) => artifact_signature_message_v2(name, version, filename, sha256_hex, size, provenance),
        None => artifact_signature_message(name, version, filename, sha256_hex, size),
    };
    let classical = sign_classical_for_cache(state, cache, &message)?;
    let sphincs = match state.config.sphincs_keypair() {
        Some(keypair) => Some(keypair.sign(&artifact_signature_message_v3(
            name, version, filename, sha256_hex, size, provenance,
        ))),
        None => None,
    };
    Ok((classical, sphincs))
}

fn content_type_for(filename: &str) -> &'static str {
    if filename.ends_with(".tar.gz") || filename.ends_with(".tgz") {
        "application/gzip"
    } else if filename.ends_with(".tar.zst") {
        "application/zstd"
    } else if filename.ends_with(".tar.xz") {
        "application/x-xz"
    } else if filename.ends_with(".tar") {
        "application/x-tar"
    } else if filename.ends_with(".zip") {
        "application/zip"
    } else if filename.ends_with(".json") {
        "application/json"
    } else if filename.ends_with(".txt") {
        "text/plain"
    } else {
        "application/octet-stream"
    }
}

fn http_date(unix_secs: i64) -> String {
    chrono::DateTime::from_timestamp(unix_secs, 0)
        .map(|t| t.format("%a, %d %b %Y %H:%M:%S GMT").to_string())
        .unwrap_or_default()
}

// ---- Upload --------------------------------------------------------------

pub async fn upload_artifact(
    State(state): State<Arc<AppState>>,
    Extension(req): Extension<Arc<ReqState>>,
    request: Request,
) -> Result<Response> {
    let (parts, body) = request.into_parts();
    let headers = &parts.headers;

    let info: ArtifactUploadRequest = {
        let header = headers.get(BUNKER_ARTIFACT_INFO).ok_or_else(|| {
            ServerError::request_error(anyhow!("`X-Bunker-Artifact-Info` must be set"))
        })?;
        let text = header.to_str().map_err(|_| {
            ServerError::request_error(anyhow!("`X-Bunker-Artifact-Info` has invalid encoding"))
        })?;
        serde_json::from_str(text).map_err(|e| {
            ServerError::request_error(anyhow!("Failed to parse artifact info: {e}"))
        })?
    };
    validate_address(&info.name, &info.version, &info.filename, false)?;
    if let Some(provenance) = &info.provenance {
        validate_provenance(provenance)?;
    }

    let declared_sha: Option<String> = headers
        .get(BUNKER_ARTIFACT_SHA256)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    if let Some(sha) = &declared_sha {
        if hex::decode(sha).map(|b| b.len()) != Ok(32) {
            return Err(ServerError::request_error(anyhow!(
                "Invalid SHA-256 digest in `X-Bunker-Artifact-Sha256`"
            )));
        }
    }
    let declared_size: Option<u64> = match headers.get(BUNKER_ARTIFACT_SIZE) {
        Some(value) => Some(
            value
                .to_str()
                .ok()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| {
                    ServerError::request_error(anyhow!(
                        "`X-Bunker-Artifact-Size` must be a valid unsigned integer"
                    ))
                })?,
        ),
        None => None,
    };
    let max_size = state.config.artifacts.max_size;
    if let Some(size) = declared_size {
        if size > max_size {
            return Err(ServerError::request_error(anyhow!(
                "Declared artifact size {size} exceeds the maximum artifact size of {max_size} bytes"
            )));
        }
    }

    let (cache, perm) = auth_cache(&state, &req, &info.cache)?;
    require(&perm, perm.push)?;

    let expected_sha_bytes = declared_sha
        .as_ref()
        .map(|s| hex::decode(s).unwrap_or_default());
    let upload_id = state.db.insert_artifact_upload(
        cache.id,
        &info.name,
        &info.version,
        &info.filename,
        expected_sha_bytes.as_deref(),
        declared_size.map(|s| s as i64),
    )?;
    let temp_remote = state.storage.artifact_upload_file(upload_id);

    let fail = |state: &AppState, msg: String| -> ServerError {
        let _ = state.db.set_artifact_upload_state(upload_id, "failed");
        ServerError::request_error(anyhow!(msg))
    };

    // Read the body with the size cap enforced while accumulating.
    let mut stream = body.into_data_stream();
    let mut data = Vec::new();
    let mut too_big = false;
    use futures::StreamExt;
    while let Some(frame) = stream.next().await {
        let frame = frame.map_err(|e| ServerError::internal(anyhow!("Body read error: {e}")))?;
        data.extend_from_slice(&frame);
        if data.len() as u64 > max_size {
            too_big = true;
            break;
        }
    }
    if too_big {
        let _ = state.storage.delete_if_present(&temp_remote).await;
        return Err(fail(
            &state,
            format!("Artifact body exceeds the maximum artifact size of {max_size} bytes"),
        ));
    }
    let body = Bytes::from(data);
    state
        .storage
        .upload(&temp_remote, body.clone())
        .await
        .map_err(ServerError::internal)?;

    let computed_sha = Sha256::digest(&body);
    let computed_hex = hex::encode(computed_sha);
    let size = body.len() as u64;

    if let Some(declared) = &declared_sha {
        if !declared.eq_ignore_ascii_case(&computed_hex) {
            let _ = state.storage.delete_if_present(&temp_remote).await;
            return Err(fail(
                &state,
                format!(
                    "SHA-256 mismatch: client declared {declared}, server computed {computed_hex}"
                ),
            ));
        }
    }
    if let Some(declared) = declared_size {
        if declared != size {
            let _ = state.storage.delete_if_present(&temp_remote).await;
            return Err(fail(
                &state,
                format!(
                    "Size mismatch: client declared {declared} bytes, server received {size} bytes"
                ),
            ));
        }
    }

    let final_remote = state.storage.artifact_file(cache.id, &computed_hex);
    let final_exists = state
        .storage
        .download_range(&final_remote, 0, 1)
        .await
        .is_ok();

    if let Some(existing) =
        state
            .db
            .find_artifact(cache.id, &info.name, &info.version, &info.filename)?
    {
        if existing.sha256.as_slice() != computed_sha.as_slice() {
            let _ = state.storage.delete_if_present(&temp_remote).await;
            return Err(fail(
                &state,
                format!(
                    "An artifact named {} {} ({}) already exists with different contents",
                    info.name, info.version, info.filename
                ),
            ));
        }
        // Idempotent re-upload: heal the final object if needed.
        if !final_exists {
            state
                .storage
                .upload(&final_remote, body)
                .await
                .map_err(ServerError::internal)?;
        }
        let _ = state.storage.delete_if_present(&temp_remote).await;
        // Provenance/signature refresh, fail-closed: a request that
        // declares provenance replaces the recorded provenance and
        // is re-signed over it; a provenance-free re-upload never
        // downgrades the recorded provenance or its signature. A
        // legacy unsigned row is signed now.
        let declared = declared_provenance(&info);
        let recorded = provenance_of(&existing);
        let (signature, sphincs_signature, effective) =
            if declared.is_some() && declared != recorded {
                let (sig, sph) = sign_artifact(
                    &state, &cache, &existing.name, &existing.version, &existing.filename,
                    &hex::encode(&existing.sha256), existing.size as u64, declared.as_ref(),
                )?;
                state.db.update_artifact_signing(existing.id, Some(&sig), sph.as_deref(), declared.as_ref())?;
                (Some(sig), sph, declared)
            } else if existing.signature.is_none() {
                let (sig, sph) = sign_artifact(
                    &state, &cache, &existing.name, &existing.version, &existing.filename,
                    &hex::encode(&existing.sha256), existing.size as u64, recorded.as_ref(),
                )?;
                state.db.update_artifact_signing(existing.id, Some(&sig), sph.as_deref(), recorded.as_ref())?;
                (Some(sig), sph, recorded)
            } else {
                (existing.signature.clone(), existing.sphincs_signature.clone(), recorded)
            };
        state.db.set_artifact_upload_state(upload_id, "completed")?;
        return Ok(Json(ArtifactUploadResponse {
            cache: info.cache.clone(),
            name: existing.name.clone(),
            version: existing.version.clone(),
            filename: existing.filename.clone(),
            sha256: hex::encode(&existing.sha256),
            size: existing.size as u64,
            signature,
            sphincs_signature,
            provenance: effective,
        })
        .into_response());
    }

    // Deduplication: another artifact in this cache already carries
    // this digest and its object is present.
    let dedup = state
        .db
        .find_artifact_by_digest(cache.id, &computed_sha)?
        .is_some()
        && final_exists;

    let declared = declared_provenance(&info);
    let (signature, sphincs_signature) = sign_artifact(
        &state, &cache, &info.name, &info.version, &info.filename,
        &computed_hex, size, declared.as_ref(),
    )?;
    state.db.insert_artifact_and_latest(
        cache.id,
        &info.name,
        &info.version,
        &info.filename,
        size as i64,
        &computed_sha,
        content_type_for(&info.filename),
        Some(&signature),
        sphincs_signature.as_deref(),
        declared.as_ref(),
    )?;
    if dedup {
        let _ = state.storage.delete_if_present(&temp_remote).await;
    } else {
        state
            .storage
            .upload(&final_remote, body)
            .await
            .map_err(ServerError::internal)?;
        let _ = state.storage.delete_if_present(&temp_remote).await;
    }
    state.db.set_artifact_upload_state(upload_id, "completed")?;
    Ok(Json(ArtifactUploadResponse {
        cache: info.cache.clone(),
        name: info.name.clone(),
        version: info.version.clone(),
        filename: info.filename.clone(),
        sha256: computed_hex,
        size,
        signature: Some(signature),
        sphincs_signature,
        provenance: declared,
    })
    .into_response())
}

// ---- Download ---------------------------------------------------------------

struct ServeFacts {
    etag: String,
    last_modified: String,
    cache_control: &'static str,
    resolved_version: Option<String>,
}

fn validator_headers(facts: &ServeFacts) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::ETAG, HeaderValue::from_str(&facts.etag).unwrap());
    headers.insert(
        header::LAST_MODIFIED,
        HeaderValue::from_str(&facts.last_modified).unwrap(),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(facts.cache_control),
    );
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Some(version) = &facts.resolved_version {
        headers.insert(
            BUNKER_ARTIFACT_VERSION,
            HeaderValue::from_str(version).unwrap(),
        );
    }
    headers
}

enum RangeOutcome {
    Full,
    Single(u64, u64),
    Unsatisfiable,
}

fn parse_range(value: &str, size: u64) -> RangeOutcome {
    let Some(spec) = value.strip_prefix("bytes=") else {
        return RangeOutcome::Full;
    };
    if spec.contains(',') {
        return RangeOutcome::Full;
    }
    let Some((start_s, end_s)) = spec.split_once('-') else {
        return RangeOutcome::Full;
    };
    if start_s.is_empty() {
        // Suffix range.
        let Ok(n) = end_s.parse::<u64>() else {
            return RangeOutcome::Full;
        };
        if n == 0 || size == 0 {
            return RangeOutcome::Unsatisfiable;
        }
        if n >= size {
            return RangeOutcome::Single(0, size - 1);
        }
        return RangeOutcome::Single(size - n, size - 1);
    }
    let Ok(start) = start_s.parse::<u64>() else {
        return RangeOutcome::Full;
    };
    if start >= size {
        return RangeOutcome::Unsatisfiable;
    }
    if end_s.is_empty() {
        return RangeOutcome::Single(start, size - 1);
    }
    let Ok(end) = end_s.parse::<u64>() else {
        return RangeOutcome::Full;
    };
    let end = end.min(size - 1);
    if end < start {
        return RangeOutcome::Unsatisfiable;
    }
    RangeOutcome::Single(start, end)
}

pub async fn download_artifact(
    State(state): State<Arc<AppState>>,
    Extension(req): Extension<Arc<ReqState>>,
    Path((cache_name, name, version, filename)): Path<(CacheName, String, String, String)>,
    request: Request,
) -> Result<Response> {
    validate_address(&name, &version, &filename, true)?;
    let (cache, perm) = auth_cache(&state, &req, &cache_name)?;
    require(&perm, perm.pull)?;
    if cache.is_public {
        req.set_public_cache();
    }
    let is_latest = version == LATEST;
    let artifact: ArtifactRow = if is_latest {
        let latest = state
            .db
            .get_latest_artifact(cache.id, &name)?
            .ok_or_else(ServerError::not_found)?;
        if latest.filename != filename {
            return Err(ServerError::not_found());
        }
        latest
    } else {
        state
            .db
            .find_artifact(cache.id, &name, &version, &filename)?
            .ok_or_else(ServerError::not_found)?
    };

    let sha_hex = hex::encode(&artifact.sha256);
    let facts = ServeFacts {
        etag: format!("\"{sha_hex}\""),
        last_modified: http_date(artifact.created_at / 1000),
        cache_control: if is_latest {
            "no-cache"
        } else {
            "public, max-age=31536000, immutable"
        },
        resolved_version: if is_latest {
            Some(artifact.version.clone())
        } else {
            None
        },
    };
    let mut validators = validator_headers(&facts);
    if let Some(signature) = &artifact.signature {
        if let Some(value) = signature_header_value(signature) {
            validators.insert(BUNKER_ARTIFACT_SIGNATURE, value);
        }
    }
    if let Some(signature) = &artifact.sphincs_signature {
        if let Some(value) = signature_header_value(signature) {
            validators.insert(BUNKER_ARTIFACT_SPHINCS_SIGNATURE, value);
        }
    }
    if let Some(provenance) = provenance_of(&artifact) {
        validators.insert(
            BUNKER_ARTIFACT_PROVENANCE,
            HeaderValue::from_str(&serde_json::to_string(&provenance).unwrap()).unwrap(),
        );
    }
    let headers = request.headers();

    // If-None-Match is evaluated before Range.
    if let Some(inm) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    {
        let matched = inm.split(',').any(|candidate| {
            let candidate = candidate.trim();
            candidate == facts.etag || candidate == format!("W/{}", facts.etag) || candidate == "*"
        });
        if matched {
            let mut res = StatusCode::NOT_MODIFIED.into_response();
            res.headers_mut().extend(validators.clone());
            return Ok(res);
        }
    }

    let size = artifact.size as u64;
    let remote = state.storage.artifact_file(cache.id, &sha_hex);

    let range_header = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
    let if_range_ok = match headers.get(header::IF_RANGE).and_then(|v| v.to_str().ok()) {
        None => true,
        Some(v) => v == facts.etag,
    };
    let outcome = if if_range_ok {
        range_header
            .map(|r| parse_range(r, size))
            .unwrap_or(RangeOutcome::Full)
    } else {
        RangeOutcome::Full
    };

    let mut body_headers = validators.clone();
    body_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&artifact.content_type).unwrap(),
    );
    body_headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{}\"", artifact.filename)).unwrap(),
    );

    match outcome {
        RangeOutcome::Unsatisfiable => {
            let mut res = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
            res.headers_mut().extend(validators);
            res.headers_mut().insert(
                header::CONTENT_RANGE,
                HeaderValue::from_str(&format!("bytes */{size}")).unwrap(),
            );
            Ok(res)
        }
        RangeOutcome::Single(start, end) => {
            let len = end - start + 1;
            let bytes = state
                .storage
                .download_range(&remote, start, len)
                .await
                .map_err(ServerError::internal)?;
            if bytes.len() as u64 != len {
                return Err(ServerError::internal(anyhow!(
                    "Short read from storage while serving artifact range"
                )));
            }
            let mut res = (StatusCode::PARTIAL_CONTENT, bytes).into_response();
            res.headers_mut().extend(body_headers);
            res.headers_mut().insert(
                header::CONTENT_RANGE,
                HeaderValue::from_str(&format!("bytes {start}-{end}/{size}")).unwrap(),
            );
            res.headers_mut().insert(
                header::CONTENT_LENGTH,
                HeaderValue::from_str(&len.to_string()).unwrap(),
            );
            Ok(res)
        }
        RangeOutcome::Full => {
            // A missing object is a storage error (500), never a 404.
            state
                .storage
                .download_range(&remote, 0, 1)
                .await
                .map_err(ServerError::internal)?;
            match state
                .storage
                .download(&remote, !cache.is_public)
                .await
                .map_err(ServerError::internal)?
            {
                Download::Url(url) => {
                    let mut res = Redirect::temporary(&url).into_response();
                    res.headers_mut().extend(validators);
                    Ok(res)
                }
                Download::Bytes(bytes) => {
                    let mut res = bytes.into_response();
                    res.headers_mut().extend(body_headers);
                    res.headers_mut().insert(
                        header::CONTENT_LENGTH,
                        HeaderValue::from_str(&size.to_string()).unwrap(),
                    );
                    Ok(res)
                }
            }
        }
    }
}

// ---- Delete -------------------------------------------------------------------

/// Deletes one recorded artifact: its row, its claim on the
/// `latest` pointer, and — when no other artifact in the cache
/// shares its digest — its stored object.
///
/// This is the one deletion path for recorded artifacts. The
/// delete endpoint runs it after authorization and lookup;
/// artifact retention ([`crate::retention`]) runs it for the
/// artifacts its policy selects. Both inherit the same contract:
/// the pointer never dangles onto a deleted row, and an object
/// survives while any recorded artifact still references its
/// digest.
pub async fn delete_artifact_record(
    db: &crate::db::Db,
    storage: &Storage,
    artifact: &ArtifactRow,
) -> anyhow::Result<()> {
    let remaining = db.delete_artifact_settle_latest(artifact)?;
    if remaining == 0 {
        let remote = storage.artifact_file(artifact.cache_id, &hex::encode(&artifact.sha256));
        if let Err(e) = storage.delete_if_present(&remote).await {
            eprintln!("Failed to delete artifact object {}: {e}", remote.id());
        }
    }
    Ok(())
}

pub async fn delete_artifact(
    State(state): State<Arc<AppState>>,
    Extension(req): Extension<Arc<ReqState>>,
    Path((cache_name, name, version, filename)): Path<(CacheName, String, String, String)>,
) -> Result<Response> {
    validate_address(&name, &version, &filename, false)?;
    let (cache, perm) = auth_cache(&state, &req, &cache_name)?;
    require(&perm, perm.delete)?;
    let artifact = state
        .db
        .find_artifact(cache.id, &name, &version, &filename)?
        .ok_or_else(ServerError::not_found)?;
    delete_artifact_record(&state.db, &state.storage, &artifact).await?;
    Ok(StatusCode::OK.into_response())
}

// ---- Listing (follow-ons A2) --------------------------------------------------

/// Query parameters of the listing endpoints.
#[derive(Debug, serde::Deserialize)]
pub struct ListQuery {
    /// Maximum entries in this page.
    pub limit: Option<u64>,
    /// Entries to skip before this page.
    pub offset: Option<u64>,
    /// Name prefix filter (cache index only).
    pub prefix: Option<String>,
}

/// The default page size of the listing endpoints.
const DEFAULT_LIST_LIMIT: u64 = 100;

/// The largest page the listing endpoints serve in one response.
/// Pagination is explicit — a caller that wants more follows
/// `next_offset` — so a page cap costs nothing but honesty.
const MAX_LIST_LIMIT: u64 = 1000;

/// Resolves a listing page: the limit, clamped to
/// `1..=MAX_LIST_LIMIT`, and the offset.
fn list_page(query: &ListQuery) -> (u64, u64) {
    let limit = query
        .limit
        .unwrap_or(DEFAULT_LIST_LIMIT)
        .clamp(1, MAX_LIST_LIMIT);
    (limit, query.offset.unwrap_or(0))
}

/// Builds the listing entry for one artifact row. `created_at` is
/// stored in milliseconds; the wire shape is RFC 3339 UTC.
fn list_entry(artifact: &ArtifactRow, latest_artifact_id: Option<i64>) -> ArtifactListEntry {
    ArtifactListEntry {
        name: artifact.name.clone(),
        version: artifact.version.clone(),
        filename: artifact.filename.clone(),
        sha256: hex::encode(&artifact.sha256),
        size: artifact.size as u64,
        content_type: artifact.content_type.clone(),
        signature: artifact.signature.clone(),
        pinned: artifact.pinned,
        is_latest: latest_artifact_id == Some(artifact.id),
        provenance: provenance_of(artifact),
        created_at: chrono::DateTime::from_timestamp_millis(artifact.created_at)
            .map(|t| t.to_rfc3339())
            .unwrap_or_default(),
    }
}

/// Lists one artifact name's recorded artifacts in a cache.
///
/// `GET /_api/v1/artifacts/:cache/:name`
///
/// Authorization is the `pull` permission — the same one a
/// download requires — so a token that can fetch artifacts can
/// enumerate them, and a push-only token learns nothing about
/// what the cache holds. Entries are newest recorded first, and
/// the response carries the total and the next page's offset: a
/// truncated listing is a typed fact, never a silent short list.
pub async fn list_artifacts(
    State(state): State<Arc<AppState>>,
    Extension(req): Extension<Arc<ReqState>>,
    Path((cache_name, name)): Path<(CacheName, String)>,
    Query(query): Query<ListQuery>,
) -> Result<Response> {
    validate_token("name", &name, 50)?;
    let (cache, perm) = auth_cache(&state, &req, &cache_name)?;
    require(&perm, perm.pull)?;
    if cache.is_public {
        req.set_public_cache();
    }
    let (limit, offset) = list_page(&query);
    let (rows, total) = state.db.list_artifacts_page(cache.id, &name, limit, offset)?;
    let latest_artifact_id = state.db.latest_pointer(cache.id, &name)?;
    let artifacts: Vec<ArtifactListEntry> =
        rows.iter().map(|row| list_entry(row, latest_artifact_id)).collect();
    let next = offset + artifacts.len() as u64;
    let next_offset = if next < total { Some(next) } else { None };
    Ok(Json(ArtifactListResponse {
        cache: cache_name,
        name,
        artifacts,
        total,
        next_offset,
    })
    .into_response())
}

/// Indexes a cache's artifact names.
///
/// `GET /_api/v1/artifacts/:cache`
///
/// The discovery surface the per-name listing hangs off: every
/// artifact name in the cache with its version count, artifact
/// count, total size, and the version its `latest` pointer
/// resolves to. `?prefix=` narrows the index to names starting
/// with the prefix. Authorization is the `pull` permission, as
/// for the per-name listing. Pagination is explicit, as in the
/// per-name listing: `total` counts every name the filter admits.
pub async fn list_artifact_names(
    State(state): State<Arc<AppState>>,
    Extension(req): Extension<Arc<ReqState>>,
    Path(cache_name): Path<CacheName>,
    Query(query): Query<ListQuery>,
) -> Result<Response> {
    let prefix = query.prefix.as_deref().unwrap_or_default();
    if !prefix.is_empty() {
        validate_token("name prefix", prefix, 50)?;
    }
    let (cache, perm) = auth_cache(&state, &req, &cache_name)?;
    require(&perm, perm.pull)?;
    if cache.is_public {
        req.set_public_cache();
    }
    let (limit, offset) = list_page(&query);
    let summaries = state.db.artifact_name_summaries(cache.id)?;
    let filtered: Vec<&(String, u64, u64, u64, Option<String>)> = summaries
        .iter()
        .filter(|(name, ..)| prefix.is_empty() || name.starts_with(prefix))
        .collect();
    let total = filtered.len() as u64;
    let page: Vec<ArtifactNameSummary> = filtered
        .into_iter()
        .skip(offset as usize)
        .take(limit as usize)
        .map(|(name, versions, artifacts, total_size, latest_version)| ArtifactNameSummary {
            name: name.clone(),
            versions: *versions,
            artifacts: *artifacts,
            total_size: *total_size,
            latest_version: latest_version.clone(),
        })
        .collect();
    let next = offset + page.len() as u64;
    let next_offset = if next < total { Some(next) } else { None };
    Ok(Json(ArtifactIndexResponse {
        cache: cache_name,
        names: page,
        total,
        next_offset,
    })
    .into_response())
}

// ---- Pin (follow-ons A3) --------------------------------------------------------

/// Sets an artifact's retention pin.
///
/// `PATCH /_api/v1/artifacts/:cache/:name/:version/:file`
///
/// A pinned artifact is exempt from retention pruning however old
/// it is and however many newer versions exist; unpinning returns
/// it to the policy. Pinning is cache administration, so
/// authorization is the `configure_cache` permission — the same
/// one that sets the cache's other configuration. The response is
/// the artifact's listing entry after the change.
pub async fn set_artifact_pinned(
    State(state): State<Arc<AppState>>,
    Extension(req): Extension<Arc<ReqState>>,
    Path((cache_name, name, version, filename)): Path<(CacheName, String, String, String)>,
    Json(payload): Json<ArtifactPinRequest>,
) -> Result<Response> {
    validate_address(&name, &version, &filename, false)?;
    let (cache, perm) = auth_cache(&state, &req, &cache_name)?;
    require(&perm, perm.configure_cache)?;
    let artifact = state
        .db
        .find_artifact(cache.id, &name, &version, &filename)?
        .ok_or_else(ServerError::not_found)?;
    state.db.set_artifact_pinned(artifact.id, payload.pinned)?;
    let artifact = state
        .db
        .find_artifact(cache.id, &name, &version, &filename)?
        .ok_or_else(ServerError::not_found)?;
    let latest_artifact_id = state.db.latest_pointer(cache.id, &name)?;
    Ok(Json(list_entry(&artifact, latest_artifact_id)).into_response())
}

// ---- Retention prune ----------------------------------------------------------

/// Runs artifact retention for one cache.
///
/// `POST /_api/v1/artifacts/:cache/retention/prune`
///
/// The HTTP face of `bunkeradm artifact-retention`: the same
/// plan, the same policy (the cache's own dimensions over the
/// `[artifacts]` defaults), and — in an executed run — the same
/// logged deletion path. Authorization is the `delete`
/// permission: the endpoint's effect is artifact deletion, and a
/// token that can delete artifacts one by one gains no new
/// destructive power here beyond what the policy bounds.
///
/// The mode is fail-safe by construction: the request body's
/// `dry_run` field defaults to a dry run, and only an explicit
/// `false` executes. A dry run deletes nothing and reports
/// exactly the artifacts the policy selects, each with the
/// policy's reasons; an executed run reports the same set and
/// how many were pruned.
pub async fn prune_artifacts(
    State(state): State<Arc<AppState>>,
    Extension(req): Extension<Arc<ReqState>>,
    Path(cache_name): Path<CacheName>,
    Json(payload): Json<ArtifactPruneRequest>,
) -> Result<Response> {
    let (cache, perm) = auth_cache(&state, &req, &cache_name)?;
    require(&perm, perm.delete)?;
    let report = crate::retention::prune_cache(
        &state.db,
        &state.storage,
        &cache,
        &state.config.artifacts,
        payload.dry_run(),
    )
    .await?;
    Ok(Json(report).into_response())
}


#[cfg(test)]
mod tests {
    use super::signature_header_value;

    #[test]
    fn clean_signature_passes_through() {
        let value = signature_header_value("rig:abcDEF123+/=").expect("clean value must convert");
        assert_eq!(value.to_str().unwrap(), "rig:abcDEF123+/=");
    }

    #[test]
    fn newline_bearing_signature_is_normalised() {
        // The production failure shape: an embedded LF inside the
        // stored signature. Stripping whitespace restores the exact
        // base64 payload the client verifies.
        let value = signature_header_value("rigcheck:abc\ndef\r\n").expect("must convert");
        assert_eq!(value.to_str().unwrap(), "rigcheck:abcdef");
    }

    #[test]
    fn unrepresentable_signature_is_omitted_not_panicked() {
        // NUL is outside the header-value grammar even after
        // whitespace stripping; the serve path must omit the
        // header (client fails closed), never panic.
        assert!(signature_header_value("rig:abc\u{0}def").is_none());
    }
}
