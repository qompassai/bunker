//! The HTTP API: routing, auth middleware, error mapping, and the
//! binary-cache + v1 handlers.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::anyhow;
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post, put};
use axum::{Extension, Json, Router};
use bytes::Bytes;
use serde::Serialize;

use bunker_common::api::*;
use bunker_common::hash::Hash;
use bunker_common::names::{CacheName, StorePathHash};
use bunker_common::signing::NixKeypair;
use bunker_common::token::{parse_authorization_header, CachePermission, Token};

use crate::config::Config;
use crate::db::{CacheRow, Db};
use crate::storage::{Download, RemoteFile, Storage};

// ---- Errors ------------------------------------------------------------

#[derive(Debug)]
enum ErrorKind {
    NotFound,
    Unauthorized,
    InternalServerError,
    NoSuchCache,
    CacheAlreadyExists,
    NoSuchObject,
    IncompleteNar,
    AccessDenied { discoverable: bool },
    RequestError(anyhow::Error),
    Other(anyhow::Error),
}

#[derive(Debug)]
pub struct ServerError {
    kind: ErrorKind,
    discovery_permission: bool,
}

impl ServerError {
    fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            discovery_permission: true,
        }
    }

    fn with_discovery(mut self, discovery: bool) -> Self {
        self.discovery_permission = discovery;
        self
    }

    pub fn not_found() -> Self {
        Self::new(ErrorKind::NotFound)
    }
    pub fn unauthorized() -> Self {
        Self::new(ErrorKind::Unauthorized)
    }
    pub fn internal(e: impl Into<anyhow::Error>) -> Self {
        Self::new(ErrorKind::Other(e.into()))
    }
    pub fn no_such_cache() -> Self {
        Self::new(ErrorKind::NoSuchCache)
    }
    pub fn cache_already_exists() -> Self {
        Self::new(ErrorKind::CacheAlreadyExists)
    }
    pub fn no_such_object() -> Self {
        Self::new(ErrorKind::NoSuchObject)
    }
    pub fn incomplete_nar() -> Self {
        Self::new(ErrorKind::IncompleteNar)
    }
    pub fn request_error(e: impl Into<anyhow::Error>) -> Self {
        Self::new(ErrorKind::RequestError(e.into()))
    }

    fn status_name_message(&self) -> (StatusCode, &'static str, String) {
        match &self.kind {
            ErrorKind::NotFound => (
                StatusCode::NOT_FOUND,
                "NotFound",
                "The URL you requested was not found.".into(),
            ),
            ErrorKind::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "Unauthorized",
                "Unauthorized.".into(),
            ),
            ErrorKind::InternalServerError | ErrorKind::Other(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "Internal server error.".into(),
            ),
            ErrorKind::NoSuchCache => (
                StatusCode::NOT_FOUND,
                "NoSuchCache",
                "The requested cache does not exist.".into(),
            ),
            ErrorKind::CacheAlreadyExists => (
                StatusCode::BAD_REQUEST,
                "CacheAlreadyExists",
                "The cache already exists.".into(),
            ),
            ErrorKind::NoSuchObject => (
                StatusCode::NOT_FOUND,
                "NoSuchObject",
                "The requested object does not exist.".into(),
            ),
            ErrorKind::IncompleteNar => (
                StatusCode::SERVICE_UNAVAILABLE,
                "IncompleteNar",
                "The requested NAR has missing chunks and needs to be repaired.".into(),
            ),
            ErrorKind::AccessDenied { discoverable } => {
                if *discoverable {
                    (
                        StatusCode::FORBIDDEN,
                        "AccessError",
                        "User does not have permission to complete this action.".into(),
                    )
                } else {
                    (
                        StatusCode::UNAUTHORIZED,
                        "Unauthorized",
                        "Unauthorized.".into(),
                    )
                }
            }
            ErrorKind::RequestError(e) => (
                StatusCode::BAD_REQUEST,
                "RequestError",
                format!("General request error: {e}"),
            ),
        }
    }
}

impl IntoResponse for ServerError {
    fn into_response(self) -> Response {
        let mut err = self;
        if !err.discovery_permission {
            match err.kind {
                ErrorKind::NoSuchCache
                | ErrorKind::NoSuchObject
                | ErrorKind::AccessDenied { .. } => {
                    err.kind = ErrorKind::Unauthorized;
                }
                _ => {}
            }
        }
        let (status, name, message) = err.status_name_message();
        #[derive(Serialize)]
        struct ErrorResponse {
            code: u16,
            error: String,
            message: String,
        }
        let body = ErrorResponse {
            code: status.as_u16(),
            error: name.to_string(),
            message,
        };
        (status, Json(body)).into_response()
    }
}

impl From<anyhow::Error> for ServerError {
    fn from(e: anyhow::Error) -> Self {
        Self::internal(e)
    }
}

impl From<rusqlite::Error> for ServerError {
    fn from(e: rusqlite::Error) -> Self {
        Self::internal(anyhow!(e))
    }
}

pub type Result<T> = std::result::Result<T, ServerError>;

// ---- State ---------------------------------------------------------------

pub struct AppState {
    pub config: Arc<Config>,
    pub db: Arc<Db>,
    pub storage: Arc<Storage>,
}

pub struct ReqState {
    pub token: Option<Token>,
    pub https: bool,
    pub host: String,
    pub public_cache: AtomicBool,
}

impl ReqState {
    pub fn api_endpoint(&self, config: &Config) -> String {
        if let Some(endpoint) = &config.api_endpoint {
            return endpoint.clone();
        }
        let scheme = if self.https { "https" } else { "http" };
        format!("{scheme}://{}/", self.host)
    }

    pub fn substituter_endpoint(&self, config: &Config, cache: &str) -> String {
        if let Some(endpoint) = &config.substituter_endpoint {
            return format!("{endpoint}{cache}");
        }
        format!("{}{cache}", self.api_endpoint(config))
    }

    pub fn set_public_cache(&self) {
        self.public_cache.store(true, Ordering::Relaxed);
    }
}

// ---- Permission plumbing ---------------------------------------------------

pub(crate) fn token_permission(req: &ReqState, cache: &CacheName) -> CachePermission {
    match &req.token {
        Some(token) => token.get_permission_for_cache(cache),
        None => CachePermission::default(),
    }
}

/// Checks one permission bit; failure is 403 when the effective
/// permission can discover the cache, else 401.
pub(crate) fn require(perm: &CachePermission, granted: bool) -> Result<()> {
    if granted {
        Ok(())
    } else {
        Err(ServerError::new(ErrorKind::AccessDenied {
            discoverable: perm.can_discover(),
        }))
    }
}

/// Resolves a cache and its effective permission (public caches
/// grant pull). A missing cache is NoSuchCache, sanitized by the
/// pre-grant permission's discoverability.
pub(crate) fn auth_cache(
    state: &AppState,
    req: &ReqState,
    cache_name: &CacheName,
) -> Result<(CacheRow, CachePermission)> {
    let mut perm = token_permission(req, cache_name);
    match state.db.find_cache(cache_name.as_str())? {
        Some(cache) => {
            if cache.is_public {
                perm.add_public_permissions();
            }
            Ok((cache, perm))
        }
        None => Err(ServerError::no_such_cache().with_discovery(perm.can_discover())),
    }
}

// ---- Middleware --------------------------------------------------------------

async fn app_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let headers = req.headers().clone();
    if !state.config.allowed_hosts.is_empty() {
        let host = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !state.config.allowed_hosts.iter().any(|h| h == host) {
            return ServerError::request_error(anyhow!("Bad Host")).into_response();
        }
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let https = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        == Some("https");
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_authorization_header)
        .and_then(|jwt| {
            Token::from_jwt(
                &jwt,
                &state.config.jwt.signing,
                &state.config.jwt.token_bound_issuer,
                &state.config.jwt.token_bound_audiences,
            )
            .ok()
        });
    let req_state = Arc::new(ReqState {
        token,
        https,
        host,
        public_cache: AtomicBool::new(false),
    });
    req.extensions_mut().insert(req_state.clone());
    let mut response = next.run(req).await;
    if req_state.public_cache.load(Ordering::Relaxed) {
        response
            .headers_mut()
            .insert(BUNKER_CACHE_VISIBILITY, HeaderValue::from_static("public"));
    }
    response
}

// ---- Handlers: placeholder & binary cache ------------------------------------

async fn placeholder() -> Response {
    let html = "<!DOCTYPE html>\n<html>\n<head><title>Bunker Binary Cache</title></head>\n<body>\n<h1>Bunker Binary Cache</h1>\n<pre>\n$ bunker push\n</pre>\n</body>\n</html>\n";
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], html).into_response()
}

async fn nix_cache_info(
    State(state): State<Arc<AppState>>,
    Extension(req): Extension<Arc<ReqState>>,
    Path(cache_name): Path<CacheName>,
) -> Result<Response> {
    let (cache, perm) = auth_cache(&state, &req, &cache_name)?;
    require(&perm, perm.pull)?;
    if cache.is_public {
        req.set_public_cache();
    }
    let body = format!(
        "WantMassQuery: 1\nStoreDir: {}\nPriority: {}\n",
        cache.store_dir, cache.priority
    );
    Ok(([(header::CONTENT_TYPE, "text/x-nix-cache-info")], body).into_response())
}

/// Resolves a cache's classical keypair under the custody rules:
/// a non-empty `keypair` column is database custody (the legacy
/// marker); an empty one means file custody under
/// `signing.cache-keys-dir`.
pub fn keypair_for_cache(state: &AppState, cache: &CacheRow) -> Result<NixKeypair> {
    if !cache.keypair.trim().is_empty() {
        return NixKeypair::from_str(&cache.keypair)
            .map_err(|e| ServerError::internal(anyhow!("Invalid keypair in database: {e}")));
    }
    let dir = state.config.signing.cache_keys_dir.as_ref().ok_or_else(|| {
        ServerError::internal(anyhow!(
            "Cache {:?} is in file custody but signing.cache-keys-dir is not configured",
            cache.name
        ))
    })?;
    crate::custody::read_cache_keypair_file(&crate::custody::cache_key_path(dir, &cache.name))
        .map_err(ServerError::internal)
}

/// The cache's classical public key: the recorded column when the
/// key is in file custody, otherwise derived from the keypair.
pub fn classical_public_key_for_cache(state: &AppState, cache: &CacheRow) -> Result<String> {
    if let Some(public_key) = &cache.public_key {
        return Ok(public_key.clone());
    }
    Ok(keypair_for_cache(state, cache)?.export_public_key())
}

/// Signs `message` for a cache with its CLASSICAL key explicitly.
/// Artefact signing uses this, never the hybrid-aware path.
pub fn sign_classical_for_cache(state: &AppState, cache: &CacheRow, message: &[u8]) -> Result<String> {
    Ok(keypair_for_cache(state, cache)?.sign(message))
}

/// All narinfo signatures for a cache, in emitted order: classical
/// first (stock-Nix verifiable), hybrid second when configured,
/// SPHINCS+ third when configured. In hybrid mode the hybrid key
/// stays the advertised identity; the classical signature is what
/// stock Nix verifies (see REDERIVATION.md).
fn signs_for_cache(state: &AppState, cache: &CacheRow, message: &[u8]) -> Result<Vec<String>> {
    let mut sigs = vec![sign_classical_for_cache(state, cache, message)?];
    if let Some(hybrid) = state.config.hybrid_keypair() {
        sigs.push(hybrid.sign(message));
    }
    if let Some(sphincs) = state.config.sphincs_keypair() {
        sigs.push(sphincs.sign(message));
    }
    Ok(sigs)
}

fn public_key_for_cache(state: &AppState, cache: &CacheRow) -> Result<String> {
    if let Some(hybrid) = state.config.hybrid_keypair() {
        return Ok(hybrid.export_public_key());
    }
    classical_public_key_for_cache(state, cache)
}

async fn get_narinfo(
    State(state): State<Arc<AppState>>,
    Extension(req): Extension<Arc<ReqState>>,
    Path((cache_name, path)): Path<(CacheName, String)>,
) -> Result<Response> {
    let (hash_part, suffix) = match path.split_once('.') {
        Some(parts) => parts,
        None => return Err(ServerError::not_found()),
    };
    if suffix != "narinfo" {
        return Err(ServerError::not_found());
    }
    let store_path_hash =
        StorePathHash::new(hash_part).map_err(|e| ServerError::internal(anyhow!("{e}")))?;
    let (cache, nar, object, _refs) = state
        .db
        .find_object(cache_name.as_str(), store_path_hash.as_str(), false)?
        .ok_or_else(ServerError::no_such_object)?;
    let perm = {
        let mut p = token_permission(&req, &cache_name);
        if cache.is_public {
            p.add_public_permissions();
            req.set_public_cache();
        }
        p
    };
    require(&perm, perm.pull)?;

    // `object.store_path` and the references may be stored either as
    // basenames or as full store paths (the reference client uploads
    // full paths); normalise both to full paths for the StorePath
    // field and the fingerprint, and to basenames for the References
    // field.
    let full_store_path = |p: &str| -> String {
        if p.starts_with('/') {
            p.to_string()
        } else {
            format!("{}/{p}", cache.store_dir)
        }
    };
    let store_path = full_store_path(&object.store_path);
    let references_full: Vec<String> =
        object.references.iter().map(|r| full_store_path(r)).collect();
    let references_base: Vec<&str> = object
        .references
        .iter()
        .map(|r| r.rsplit('/').next().unwrap_or(r.as_str()))
        .collect();
    let nar_hash =
        Hash::from_typed(&nar.nar_hash).map_err(|e| ServerError::internal(anyhow!("{e}")))?;
    let fingerprint = format!(
        "1;{store_path};{};{};{}",
        nar_hash.to_typed_base32(),
        nar.nar_size,
        references_full.join(",")
    );
    let signatures = signs_for_cache(&state, &cache, fingerprint.as_bytes())?;

    let mut out = String::new();
    out.push_str(&format!("StorePath: {store_path}\n"));
    out.push_str(&format!("URL: nar/{}.nar\n", object.store_path_hash));
    out.push_str(&format!("Compression: {}\n", nar.compression));
    out.push_str(&format!("NarHash: {}\n", nar.nar_hash));
    out.push_str(&format!("NarSize: {}\n", nar.nar_size));
    out.push_str(&format!("References: {}\n", references_base.join(" ")));
    if let Some(system) = &object.system {
        out.push_str(&format!("System: {system}\n"));
    }
    if let Some(deriver) = &object.deriver {
        if deriver != "unknown-deriver" {
            out.push_str(&format!("Deriver: {deriver}\n"));
        }
    }
    for signature in &signatures {
        out.push_str(&format!("Sig: {signature}\n"));
    }
    if let Some(ca) = &object.ca {
        out.push_str(&format!("CA: {ca}\n"));
    }
    Ok(([(header::CONTENT_TYPE, "text/x-nix-narinfo")], out).into_response())
}

async fn get_nar(
    State(state): State<Arc<AppState>>,
    Extension(req): Extension<Arc<ReqState>>,
    Path((cache_name, path)): Path<(CacheName, String)>,
) -> Result<Response> {
    let (hash_part, suffix) = match path.split_once('.') {
        Some(parts) => parts,
        None => return Err(ServerError::not_found()),
    };
    if suffix != "nar" {
        return Err(ServerError::not_found());
    }
    let store_path_hash =
        StorePathHash::new(hash_part).map_err(|e| ServerError::internal(anyhow!("{e}")))?;
    let (cache, _nar, object, refs) = state
        .db
        .find_object(cache_name.as_str(), store_path_hash.as_str(), true)?
        .ok_or_else(ServerError::no_such_object)?;
    state.db.bump_object_last_accessed(object.id)?;
    let perm = {
        let mut p = token_permission(&req, &cache_name);
        if cache.is_public {
            p.add_public_permissions();
            req.set_public_cache();
        }
        p
    };
    require(&perm, perm.pull)?;

    let mut chunk_files: Vec<RemoteFile> = Vec::new();
    for chunkref in &refs {
        match &chunkref.chunk {
            Some(chunk) => {
                let remote: RemoteFile = serde_json::from_str(&chunk.remote_file)
                    .map_err(|e| ServerError::internal(anyhow!("Bad remote file: {e}")))?;
                chunk_files.push(remote);
            }
            None => return Err(ServerError::incomplete_nar()),
        }
    }

    if chunk_files.len() == 1 {
        match state.storage.download(&chunk_files[0], !cache.is_public).await? {
            Download::Url(url) => {
                let mut res = Redirect::temporary(&url).into_response();
                res.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/x-nix-nar"),
                );
                return Ok(res);
            }
            Download::Bytes(bytes) => {
                return Ok(
                    ([(header::CONTENT_TYPE, "application/x-nix-nar")], bytes).into_response()
                );
            }
        }
    }

    let mut merged = Vec::new();
    for remote in &chunk_files {
        match state.storage.download(remote, true).await? {
            Download::Bytes(bytes) => merged.extend_from_slice(&bytes),
            Download::Url(_) => {
                return Err(ServerError::internal(anyhow!(
                    "Storage backend returned a URL for a streamed download"
                )))
            }
        }
    }
    Ok((
        [(header::CONTENT_TYPE, "application/x-nix-nar")],
        Bytes::from(merged),
    )
        .into_response())
}

// ---- Handlers: cache config ---------------------------------------------------

fn cache_config_document(
    state: &AppState,
    req: &ReqState,
    cache: &CacheRow,
) -> Result<CacheConfig> {
    Ok(CacheConfig {
        keypair: None,
        substituter_endpoint: Some(req.substituter_endpoint(&state.config, &cache.name)),
        api_endpoint: Some(req.api_endpoint(&state.config)),
        public_key: Some(public_key_for_cache(state, cache)?),
        classical_public_key: if state.config.hybrid_keypair().is_some() {
            Some(classical_public_key_for_cache(state, cache)?)
        } else {
            None
        },
        sphincs_public_key: state
            .config
            .sphincs_keypair()
            .map(|k| k.export_public_key()),
        is_public: Some(cache.is_public),
        store_dir: Some(cache.store_dir.clone()),
        priority: Some(cache.priority),
        upstream_cache_key_names: Some(cache.upstream_cache_key_names.clone()),
        retention_period: Some(match cache.retention_period {
            Some(secs) => RetentionPeriodConfig::Period(secs as u32),
            None => RetentionPeriodConfig::Global,
        }),
        // The artifact retention policy (follow-ons A3) is served
        // only when the cache carries one of its own: a cache
        // without a per-cache policy serves exactly the shape it
        // served before the policy existed, and a consumer reads
        // the absent field as "inherits the server defaults".
        artifact_retention: if cache.artifact_retention_keep_last.is_some()
            || cache.artifact_retention_max_age_seconds.is_some()
        {
            Some(ArtifactRetentionConfig {
                keep_last: Some(match cache.artifact_retention_keep_last {
                    Some(keep_last) => KeepLastConfig::Count(keep_last as u32),
                    None => KeepLastConfig::Global,
                }),
                max_age: Some(match cache.artifact_retention_max_age_seconds {
                    Some(max_age) => MaxAgeConfig::Seconds(max_age as u64),
                    None => MaxAgeConfig::Global,
                }),
            })
        } else {
            None
        },
    })
}

async fn get_cache_config(
    State(state): State<Arc<AppState>>,
    Extension(req): Extension<Arc<ReqState>>,
    Path(cache_name): Path<CacheName>,
) -> Result<Response> {
    let (cache, perm) = auth_cache(&state, &req, &cache_name)?;
    require(&perm, perm.pull)?;
    Ok(Json(cache_config_document(&state, &req, &cache)?).into_response())
}

async fn create_cache_config(
    State(state): State<Arc<AppState>>,
    Extension(req): Extension<Arc<ReqState>>,
    Path(cache_name): Path<CacheName>,
    Json(create): Json<CreateCacheRequest>,
) -> Result<Response> {
    let perm = token_permission(&req, &cache_name);
    require(&perm, perm.create_cache)?;
    let keypair = match &create.keypair {
        KeypairConfig::Generate => NixKeypair::generate(cache_name.as_str())?,
        KeypairConfig::Keypair(kp) => kp.clone(),
    };
    // File custody from birth when a keys directory is configured:
    // the keypair goes to its 0600 file and the row records only
    // the public key with the keypair column emptied.
    let (stored_keypair, public_key) = match &state.config.signing.cache_keys_dir {
        Some(dir) => {
            crate::custody::write_cache_keypair_file(dir, cache_name.as_str(), &keypair)
                .map_err(ServerError::internal)?;
            (String::new(), Some(keypair.export_public_key()))
        }
        None => (keypair.export_keypair(), None),
    };
    let inserted = state.db.insert_cache(
        cache_name.as_str(),
        &stored_keypair,
        create.is_public,
        &create.store_dir,
        create.priority,
        &create.upstream_cache_key_names,
        public_key.as_deref(),
    )?;
    if !inserted {
        return Err(ServerError::cache_already_exists());
    }
    let cache = state
        .db
        .find_cache(cache_name.as_str())?
        .ok_or_else(ServerError::no_such_cache)?;
    Ok(Json(cache_config_document(&state, &req, &cache)?).into_response())
}

async fn configure_cache_config(
    State(state): State<Arc<AppState>>,
    Extension(req): Extension<Arc<ReqState>>,
    Path(cache_name): Path<CacheName>,
    Json(patch): Json<CacheConfig>,
) -> Result<Response> {
    let (cache, perm) = auth_cache(&state, &req, &cache_name)?;
    require(&perm, perm.configure_cache)?;
    if patch.retention_period.is_some() {
        require(&perm, perm.configure_cache_retention)?;
    }
    if patch.artifact_retention.is_some() {
        // The artifact retention policy is retention
        // configuration, so it takes the retention permission —
        // the same split the retention period uses: holding
        // `configure_cache` alone does not entitle a token to
        // decide what the cache keeps (follow-ons A3).
        require(&perm, perm.configure_cache_retention)?;
    }
    if patch.keypair.is_none()
        && patch.is_public.is_none()
        && patch.store_dir.is_none()
        && patch.priority.is_none()
        && patch.upstream_cache_key_names.is_none()
        && patch.retention_period.is_none()
        && patch.artifact_retention.is_none()
    {
        return Err(ServerError::request_error(anyhow!(
            "No modifiable fields were set."
        )));
    }
    let keypair = match &patch.keypair {
        Some(KeypairConfig::Generate) => {
            Some(NixKeypair::generate(cache_name.as_str())?.export_keypair())
        }
        Some(KeypairConfig::Keypair(kp)) => Some(kp.export_keypair()),
        None => None,
    };
    let retention = patch.retention_period.as_ref().map(|r| match r {
        RetentionPeriodConfig::Period(secs) => Some(*secs as i64),
        RetentionPeriodConfig::Global => None,
    });
    let artifact_retention = patch.artifact_retention.as_ref().map(|ar| {
        let keep_last = ar.keep_last.as_ref().map(|k| match k {
            KeepLastConfig::Count(count) => Some(*count as i64),
            KeepLastConfig::Global => None,
        });
        let max_age = ar.max_age.as_ref().map(|m| match m {
            MaxAgeConfig::Seconds(seconds) => Some(*seconds as i64),
            MaxAgeConfig::Global => None,
        });
        (keep_last, max_age)
    });
    state.db.update_cache_config(
        cache.id,
        keypair.as_deref(),
        patch.is_public,
        patch.store_dir.as_deref(),
        patch.priority,
        patch.upstream_cache_key_names.as_deref(),
        retention,
        artifact_retention,
    )?;
    let cache = state
        .db
        .find_cache(cache_name.as_str())?
        .ok_or_else(ServerError::no_such_cache)?;
    Ok(Json(cache_config_document(&state, &req, &cache)?).into_response())
}

async fn destroy_cache_config(
    State(state): State<Arc<AppState>>,
    Extension(req): Extension<Arc<ReqState>>,
    Path(cache_name): Path<CacheName>,
) -> Result<Response> {
    let (cache, perm) = auth_cache(&state, &req, &cache_name)?;
    require(&perm, perm.destroy_cache)?;
    if state.config.soft_delete_caches {
        let n = state.db.soft_delete_cache(cache_name.as_str())?;
        if n == 0 {
            return Err(ServerError::no_such_cache().with_discovery(perm.can_discover()));
        }
    } else {
        if cache.deleted_at.is_none() {
            crate::gc::reap_cache_artifact_objects(&state.db, &state.storage, cache.id).await;
        }
        let n = state.db.hard_delete_cache(cache_name.as_str())?;
        if n == 0 {
            return Err(ServerError::no_such_cache().with_discovery(perm.can_discover()));
        }
    }
    Ok(StatusCode::OK.into_response())
}

// ---- Handlers: get-missing-paths ------------------------------------------------

async fn get_missing_paths(
    State(state): State<Arc<AppState>>,
    Extension(req): Extension<Arc<ReqState>>,
    Json(request): Json<GetMissingPathsRequest>,
) -> Result<Response> {
    let (_cache, perm) = auth_cache(&state, &req, &request.cache)?;
    require(&perm, perm.push)?;
    let requested: Vec<String> = request
        .store_path_hashes
        .iter()
        .map(|h| h.as_str().to_string())
        .collect();
    let found = state
        .db
        .complete_object_hashes(request.cache.as_str(), &requested)?;
    let mut missing = Vec::new();
    for hash in &request.store_path_hashes {
        if !found.contains(hash.as_str()) {
            missing.push(
                StorePathHash::new(hash.as_str())
                    .map_err(|e| ServerError::request_error(anyhow!("{e}")))?,
            );
        }
    }
    Ok(Json(GetMissingPathsResponse {
        missing_paths: missing,
    })
    .into_response())
}

// ---- Handlers: upload-path ---------------------------------------------------------

const MAX_NAR_INFO_SIZE: usize = 1024 * 1024;

fn compress_chunk(
    data: &[u8],
    compression: &str,
    level: i32,
) -> std::result::Result<Bytes, anyhow::Error> {
    match compression {
        "none" => Ok(Bytes::copy_from_slice(data)),
        "zstd" => Ok(Bytes::from(zstd::encode_all(data, level)?)),
        "br" => {
            let mut out = Vec::new();
            {
                let mut writer = brotli::CompressorWriter::new(&mut out, 4096, level as u32, 22);
                std::io::Write::write_all(&mut writer, data)?;
                std::io::Write::flush(&mut writer)?;
            }
            Ok(Bytes::from(out))
        }
        "xz" => {
            let mut out = Vec::new();
            {
                let mut encoder = xz2::write::XzEncoder::new(&mut out, level as u32);
                std::io::Write::write_all(&mut encoder, data)?;
                encoder.finish()?;
            }
            Ok(Bytes::from(out))
        }
        other => Err(anyhow!("Unknown compression type: {other}")),
    }
}

/// Stores one chunk (or reuses the existing identical chunk).
/// Returns (chunk id, stored file size, was deduplicated).
async fn upload_chunk(
    state: &AppState,
    chunk_hash_typed: &str,
    data: &[u8],
    compression: &str,
    trusted_hash: bool,
) -> Result<(i64, i64, bool)> {
    if let Some(chunk) = state
        .db
        .find_and_lock_chunk(chunk_hash_typed, compression)?
    {
        if state.config.require_proof_of_possession && !trusted_hash {
            let computed = Hash::sha256_from_bytes(data).to_typed_base16();
            if computed != chunk_hash_typed || data.len() as i64 != chunk.chunk_size {
                return Err(ServerError::request_error(anyhow!(
                    "Bad chunk hash or size"
                )));
            }
        }
        return Ok((chunk.id, chunk.file_size.unwrap_or(0), true));
    }
    let compressed = compress_chunk(data, compression, state.config.compression.level())?;
    let file_size = compressed.len() as i64;
    let file_hash = Hash::sha256_from_bytes(&compressed).to_typed_base16();
    let remote = state.storage.new_chunk_file();
    let chunk_id = state.db.create_chunk_pending(
        chunk_hash_typed,
        data.len() as i64,
        compression,
        &serde_json::to_string(&remote).map_err(ServerError::internal)?,
        &remote.id(),
    )?;
    if let Err(e) = state.storage.upload(&remote, compressed).await {
        let _ = state.db.delete_chunk_row(chunk_id);
        return Err(ServerError::internal(e));
    }
    state.db.set_chunk_valid(chunk_id, &file_hash, file_size)?;
    Ok((chunk_id, file_size, false))
}

async fn upload_path(
    State(state): State<Arc<AppState>>,
    Extension(req): Extension<Arc<ReqState>>,
    request: Request,
) -> Result<Response> {
    let (parts, body) = request.into_parts();
    let headers = &parts.headers;

    let preamble_size = match headers.get(BUNKER_NAR_INFO_PREAMBLE_SIZE) {
        Some(value) => {
            let text = value.to_str().map_err(|_| {
                ServerError::request_error(anyhow!(
                    "`X-Bunker-Nar-Info-Preamble-Size` has invalid encoding"
                ))
            })?;
            let size: usize = text.parse().map_err(|_| {
                ServerError::request_error(anyhow!(
                    "`X-Bunker-Nar-Info-Preamble-Size` must be a valid unsigned integer"
                ))
            })?;
            if size > MAX_NAR_INFO_SIZE {
                return Err(ServerError::request_error(anyhow!(
                    "Upload info is too large"
                )));
            }
            Some(size)
        }
        None => None,
    };

    let mut body_bytes: Bytes = axum::body::to_bytes(body, usize::MAX)
        .await
        .map_err(|e| ServerError::internal(anyhow!("Failed to read request body: {e}")))?;

    let info: UploadPathNarInfo = if let Some(size) = preamble_size {
        if body_bytes.len() < size {
            return Err(ServerError::request_error(anyhow!(
                "Upload info doesn't match specified size"
            )));
        }
        let preamble = body_bytes.split_to(size);
        serde_json::from_slice(&preamble)
            .map_err(|e| ServerError::request_error(anyhow!("Failed to parse upload info: {e}")))?
    } else {
        let header = headers.get(BUNKER_NAR_INFO).ok_or_else(|| {
            ServerError::request_error(anyhow!("`X-Bunker-Nar-Info` must be set"))
        })?;
        let text = header.to_str().map_err(|_| {
            ServerError::request_error(anyhow!("`X-Bunker-Nar-Info` has invalid encoding"))
        })?;
        serde_json::from_str(text)
            .map_err(|e| ServerError::request_error(anyhow!("Failed to parse upload info: {e}")))?
    };

    let (cache, perm) = auth_cache(&state, &req, &info.cache)?;
    require(&perm, perm.push)?;

    let nar_hash_typed = info.nar_hash.to_typed_base16();
    // The received NAR bytes must match the declared hash and size,
    // regardless of deduplication or chunking.
    if body_bytes.len() != info.nar_size
        || Hash::sha256_from_bytes(&body_bytes).to_typed_base16() != nar_hash_typed
    {
        return Err(ServerError::request_error(anyhow!("Bad NAR Hash or Size")));
    }
    let compression = state.config.compression.r#type.as_str().to_string();

    let mut existing_nar = None;
    if let Some(nar) = state.db.find_and_lock_nar(&nar_hash_typed)? {
        if !state.db.chunkrefs_missing_chunk(nar.id)? {
            // Fully deduplicated.
            if state.config.require_proof_of_possession {
                let computed = Hash::sha256_from_bytes(&body_bytes).to_typed_base16();
                if computed != nar_hash_typed
                    || body_bytes.len() != info.nar_size
                    || info.nar_size as i64 != nar.nar_size
                {
                    let _ = state.db.unlock_nar(nar.id);
                    return Err(ServerError::request_error(anyhow!("Bad NAR Hash or Size")));
                }
            }
            state.db.upsert_object(
                cache.id,
                nar.id,
                info.store_path_hash.as_str(),
                &info.store_path,
                &info.references,
                info.system.as_deref(),
                info.deriver.as_deref(),
                &info.sigs,
                info.ca.as_deref(),
                req.token.as_ref().and_then(|t| t.sub()),
            )?;
            state.db.set_nar_completeness_hint(nar.id, true)?;
            state.db.unlock_nar(nar.id)?;
            return Ok(Json(UploadPathResult {
                kind: UploadPathResultKind::Deduplicated,
                file_size: None,
                frac_deduplicated: None,
            })
            .into_response());
        }
        existing_nar = Some(nar);
    }

    // Chunk the NAR (or store it whole).
    let threshold = state.config.chunking.nar_size_threshold;
    let unchunked = threshold == 0 || info.nar_size < threshold;
    let nar_id = match &existing_nar {
        Some(nar) => nar.id,
        None => state
            .db
            .create_nar(&nar_hash_typed, info.nar_size as i64, &compression, "P")?,
    };

    let result = if unchunked {
        let (chunk_id, file_size, _dedup) =
            upload_chunk(&state, &nar_hash_typed, &body_bytes, &compression, true).await?;
        state
            .db
            .insert_chunkref(nar_id, 0, Some(chunk_id), &nar_hash_typed, &compression)?;
        state.db.set_nar_valid(nar_id, 1)?;
        UploadPathResult {
            kind: UploadPathResultKind::Uploaded,
            file_size: Some(file_size as usize),
            frac_deduplicated: None,
        }
    } else {
        let cfg = &state.config.chunking;
        let mut total_file_size: i64 = 0;
        let mut deduplicated_bytes: usize = 0;
        let mut seq: i64 = 0;
        {
            let chunks: Vec<&[u8]> = fastcdc::ronomon::FastCDC::new(
                &body_bytes,
                cfg.min_size,
                cfg.avg_size,
                cfg.max_size,
            )
            .map(|chunk| &body_bytes[chunk.offset..chunk.offset + chunk.length])
            .collect();
            for chunk_data in chunks {
                let chunk_hash = Hash::sha256_from_bytes(chunk_data).to_typed_base16();
                let (chunk_id, file_size, dedup) =
                    upload_chunk(&state, &chunk_hash, chunk_data, &compression, false).await?;
                state
                    .db
                    .insert_chunkref(nar_id, seq, Some(chunk_id), &chunk_hash, &compression)?;
                total_file_size += file_size;
                if dedup {
                    deduplicated_bytes += chunk_data.len();
                }
                seq += 1;
            }
        }
        let computed = Hash::sha256_from_bytes(&body_bytes).to_typed_base16();
        if computed != nar_hash_typed || body_bytes.len() != info.nar_size {
            return Err(ServerError::request_error(anyhow!("Bad NAR Hash or Size")));
        }
        state.db.set_nar_valid(nar_id, seq)?;
        UploadPathResult {
            kind: UploadPathResultKind::Uploaded,
            file_size: Some(total_file_size as usize),
            frac_deduplicated: Some(deduplicated_bytes as f64 / info.nar_size as f64),
        }
    };

    state.db.upsert_object(
        cache.id,
        nar_id,
        info.store_path_hash.as_str(),
        &info.store_path,
        &info.references,
        info.system.as_deref(),
        info.deriver.as_deref(),
        &info.sigs,
        info.ca.as_deref(),
        req.token.as_ref().and_then(|t| t.sub()),
    )?;
    if let Some(nar) = &existing_nar {
        state.db.unlock_nar(nar.id)?;
    }
    Ok(Json(result).into_response())
}

// ---- Router ------------------------------------------------------------------------

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(placeholder))
        .route(
            "/:cache/artifacts/:name/:version/:file",
            get(crate::artifacts::download_artifact),
        )
        .route("/:cache/nix-cache-info", get(nix_cache_info))
        .route("/:cache/bunker-cache-info", get(get_cache_config))
        .route("/:cache/nar/:path", get(get_nar))
        .route("/:cache/:path", get(get_narinfo))
        .route("/_api/v1/artifacts", put(crate::artifacts::upload_artifact))
        .route(
            "/_api/v1/artifacts/:cache",
            get(crate::artifacts::list_artifact_names),
        )
        .route(
            "/_api/v1/artifacts/:cache/:name",
            get(crate::artifacts::list_artifacts),
        )
        .route(
            "/_api/v1/artifacts/:cache/:name/:version/:file",
            delete(crate::artifacts::delete_artifact)
                .patch(crate::artifacts::set_artifact_pinned),
        )
        .route(
            "/_api/v1/artifacts/:cache/retention/prune",
            post(crate::artifacts::prune_artifacts),
        )
        .route("/_api/v1/get-missing-paths", post(get_missing_paths))
        .route("/_api/v1/upload-path", put(upload_path))
        .route(
            "/_api/v1/cache-config/:cache",
            get(get_cache_config)
                .post(create_cache_config)
                .patch(configure_cache_config)
                .delete(destroy_cache_config),
        )
        .fallback(|| async { ServerError::not_found() })
        .layer(middleware::from_fn_with_state(
            state.clone(),
            app_middleware,
        ))
        .with_state(state)
}
