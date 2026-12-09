//! The Bunker client CLI. Store operations are driven through the
//! `nix`/`nix-store` command-line tools.

use std::collections::{HashMap, HashSet};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Command as ProcCommand;
use std::str::FromStr;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use bunker_common::api::*;
use bunker_common::hash::Hash;
use bunker_common::names::{validate_store_base_name, CacheName, StorePathHash};

// ---------------------------------------------------------------------------
// Configuration file

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ServerConfig {
    endpoint: String,
    #[serde(flatten)]
    token: Option<ServerTokenConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum ServerTokenConfig {
    Token {
        token: String,
    },
    TokenFile {
        #[serde(rename = "token-file")]
        token_file: String,
    },
}

impl ServerConfig {
    fn token(&self) -> Result<Option<String>> {
        match &self.token {
            None => Ok(None),
            Some(ServerTokenConfig::Token { token }) => Ok(Some(token.clone())),
            Some(ServerTokenConfig::TokenFile { token_file }) => {
                let contents = std::fs::read_to_string(token_file)?;
                Ok(Some(contents.trim().to_string()))
            }
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct ConfigData {
    #[serde(rename = "default-server", skip_serializing_if = "Option::is_none")]
    default_server: Option<String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    servers: HashMap<String, ServerConfig>,
}

struct ClientConfig {
    path: PathBuf,
    data: ConfigData,
}

fn config_home() -> PathBuf {
    if let Ok(x) = std::env::var("XDG_CONFIG_HOME") {
        if !x.is_empty() {
            return PathBuf::from(x);
        }
    }
    PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".config")
}

impl ClientConfig {
    fn load() -> Result<Self> {
        let path = config_home().join("bunker").join("config.toml");
        let data = if path.exists() {
            toml::from_str(&std::fs::read_to_string(&path)?)?
        } else {
            ConfigData::default()
        };
        Ok(Self { path, data })
    }

    fn save(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&self.path, toml::to_string(&self.data)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    fn default_server(&self) -> Result<(String, ServerConfig)> {
        if let Some(name) = &self.data.default_server {
            if let Some(server) = self.data.servers.get(name) {
                return Ok((name.clone(), server.clone()));
            }
        }
        if let Some((name, server)) = self.data.servers.iter().next() {
            return Ok((name.clone(), server.clone()));
        }
        bail!("No servers are available.")
    }
}

#[derive(Debug, Clone)]
struct CacheRef {
    server: Option<String>,
    cache: String,
}

impl FromStr for CacheRef {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.split_once(':') {
            Some((server, cache)) => {
                CacheName::new(server)?;
                CacheName::new(cache)?;
                Ok(Self {
                    server: Some(server.to_string()),
                    cache: cache.to_string(),
                })
            }
            None => {
                CacheName::new(s)?;
                Ok(Self {
                    server: None,
                    cache: s.to_string(),
                })
            }
        }
    }
}

fn resolve_cache_ref(
    config: &ClientConfig,
    cache_ref: &CacheRef,
) -> Result<(String, ServerConfig, CacheName)> {
    let cache = CacheName::new(&cache_ref.cache)?;
    match &cache_ref.server {
        Some(name) => {
            CacheName::new(name)?;
            let server = config
                .data
                .servers
                .get(name)
                .ok_or_else(|| anyhow!("Server {name:?} is not configured."))?
                .clone();
            Ok((name.clone(), server, cache))
        }
        None => {
            let (name, server) = config.default_server()?;
            Ok((name, server, cache))
        }
    }
}

// ---------------------------------------------------------------------------
// API client

struct ApiClient {
    base: reqwest::Url,
    http: reqwest::Client,
    raw_http: reqwest::Client,
}

#[derive(Debug, Deserialize)]
struct StructuredApiError {
    #[allow(dead_code)]
    code: u16,
    #[allow(dead_code)]
    error: String,
    message: String,
}

async fn error_for_status(res: reqwest::Response) -> Result<reqwest::Response> {
    if res.status().is_success() {
        return Ok(res);
    }
    let status = res.status();
    let body = res.text().await.unwrap_or_default();
    if let Ok(structured) = serde_json::from_str::<StructuredApiError>(&body) {
        bail!("{}", structured.message)
    }
    bail!("HTTP {status}: {body}")
}

impl ApiClient {
    fn new(server: &ServerConfig) -> Result<Self> {
        let mut headers = reqwest::header::HeaderMap::new();
        if let Some(token) = server.token()? {
            headers.insert(
                reqwest::header::AUTHORIZATION,
                reqwest::header::HeaderValue::from_str(&format!("bearer {token}"))?,
            );
        }
        let distributor =
            std::env::var("BUNKER_DISTRIBUTOR").unwrap_or_else(|_| "unknown".to_string());
        let ua = format!("Bunker/{} ({})", env!("CARGO_PKG_NAME"), distributor);
        let http = reqwest::Client::builder()
            .user_agent(ua.clone())
            .default_headers(headers.clone())
            .build()?;
        let raw_http = reqwest::Client::builder()
            .user_agent(ua)
            .default_headers(headers)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            base: reqwest::Url::parse(&server.endpoint)?,
            http,
            raw_http,
        })
    }

    fn set_endpoint(&mut self, endpoint: &str) -> Result<()> {
        self.base = reqwest::Url::parse(endpoint)?;
        Ok(())
    }

    fn url(&self, path: &str) -> Result<reqwest::Url> {
        Ok(self.base.join(path)?)
    }

    async fn get_cache_config(&self, cache: &CacheName) -> Result<CacheConfig> {
        let url = self.url(&format!("_api/v1/cache-config/{}", cache.as_str()))?;
        let res = error_for_status(self.http.get(url).send().await?).await?;
        Ok(res.json().await?)
    }

    async fn create_cache(
        &self,
        cache: &CacheName,
        request: &CreateCacheRequest,
    ) -> Result<CacheConfig> {
        let url = self.url(&format!("_api/v1/cache-config/{}", cache.as_str()))?;
        let res = error_for_status(self.http.post(url).json(request).send().await?).await?;
        Ok(res.json().await?)
    }

    async fn configure_cache(&self, cache: &CacheName, patch: &CacheConfig) -> Result<CacheConfig> {
        let url = self.url(&format!("_api/v1/cache-config/{}", cache.as_str()))?;
        let res = error_for_status(self.http.patch(url).json(patch).send().await?).await?;
        Ok(res.json().await?)
    }

    async fn destroy_cache(&self, cache: &CacheName) -> Result<()> {
        let url = self.url(&format!("_api/v1/cache-config/{}", cache.as_str()))?;
        error_for_status(self.http.delete(url).send().await?).await?;
        Ok(())
    }

    async fn get_missing_paths(
        &self,
        cache: &CacheName,
        hashes: Vec<StorePathHash>,
    ) -> Result<Vec<StorePathHash>> {
        let url = self.url("_api/v1/get-missing-paths")?;
        let request = GetMissingPathsRequest {
            cache: cache.clone(),
            store_path_hashes: hashes,
        };
        let res = error_for_status(self.http.post(url).json(&request).send().await?).await?;
        let response: GetMissingPathsResponse = res.json().await?;
        Ok(response.missing_paths)
    }

    async fn upload_path(
        &self,
        info: &UploadPathNarInfo,
        nar: Vec<u8>,
        force_preamble: bool,
    ) -> Result<Option<UploadPathResult>> {
        let url = self.url("_api/v1/upload-path")?;
        let info_json = serde_json::to_string(info)?;
        let mut request = self.http.put(url);
        let body = if force_preamble || info_json.len() >= 4096 {
            request = request.header(BUNKER_NAR_INFO_PREAMBLE_SIZE, info_json.len().to_string());
            let mut body = info_json.into_bytes();
            body.extend_from_slice(&nar);
            body
        } else {
            request = request.header(BUNKER_NAR_INFO, info_json);
            nar
        };
        let res = error_for_status(request.body(body).send().await?).await?;
        let text = res.text().await?;
        Ok(serde_json::from_str(&text).ok())
    }

    async fn upload_artifact(
        &self,
        info: &ArtifactUploadRequest,
        sha256_hex: &str,
        size: u64,
        file_path: &Path,
    ) -> Result<ArtifactUploadResponse> {
        let url = self.url("_api/v1/artifacts")?;
        let file = tokio::fs::File::open(file_path).await?;
        let stream = futures::TryStreamExt::map_err(
            tokio_util::io::ReaderStream::new(file),
            |e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) },
        );
        let res = error_for_status(
            self.http
                .put(url)
                .header(BUNKER_ARTIFACT_INFO, serde_json::to_string(info)?)
                .header(BUNKER_ARTIFACT_SHA256, sha256_hex)
                .header(BUNKER_ARTIFACT_SIZE, size.to_string())
                .body(reqwest::Body::wrap_stream(stream))
                .send()
                .await?,
        )
        .await?;
        Ok(res.json().await?)
    }

    async fn list_artifacts(
        &self,
        cache: &CacheName,
        name: &str,
        limit: Option<u64>,
        offset: Option<u64>,
    ) -> Result<ArtifactListResponse> {
        let mut url = self.url(&format!(
            "_api/v1/artifacts/{}/{}",
            cache.as_str(),
            name
        ))?;
        {
            let mut query = url.query_pairs_mut();
            if let Some(limit) = limit {
                query.append_pair("limit", &limit.to_string());
            }
            if let Some(offset) = offset {
                query.append_pair("offset", &offset.to_string());
            }
        }
        let res = error_for_status(self.http.get(url).send().await?).await?;
        Ok(res.json().await?)
    }

    async fn list_artifact_names(
        &self,
        cache: &CacheName,
        prefix: Option<&str>,
        limit: Option<u64>,
        offset: Option<u64>,
    ) -> Result<ArtifactIndexResponse> {
        let mut url = self.url(&format!("_api/v1/artifacts/{}", cache.as_str()))?;
        {
            let mut query = url.query_pairs_mut();
            if let Some(prefix) = prefix {
                query.append_pair("prefix", prefix);
            }
            if let Some(limit) = limit {
                query.append_pair("limit", &limit.to_string());
            }
            if let Some(offset) = offset {
                query.append_pair("offset", &offset.to_string());
            }
        }
        let res = error_for_status(self.http.get(url).send().await?).await?;
        Ok(res.json().await?)
    }

    async fn set_artifact_pinned(
        &self,
        cache: &CacheName,
        name: &str,
        version: &str,
        file: &str,
        pinned: bool,
    ) -> Result<ArtifactListEntry> {
        let url = self.url(&format!(
            "_api/v1/artifacts/{}/{}/{}/{}",
            cache.as_str(),
            name,
            version,
            file
        ))?;
        let res = error_for_status(
            self.http
                .patch(url)
                .json(&ArtifactPinRequest { pinned })
                .send()
                .await?,
        )
        .await?;
        Ok(res.json().await?)
    }

    async fn delete_artifact(
        &self,
        cache: &CacheName,
        name: &str,
        version: &str,
        file: &str,
    ) -> Result<()> {
        let url = self.url(&format!(
            "_api/v1/artifacts/{}/{}/{}/{}",
            cache.as_str(),
            name,
            version,
            file
        ))?;
        error_for_status(self.http.delete(url).send().await?).await?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Nix store access via the CLI

fn run_stdout(program: &str, args: &[&str]) -> Result<String> {
    let output = ProcCommand::new(program).args(args).output()?;
    if !output.status.success() {
        bail!(
            "{program} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(String::from_utf8(output.stdout)?)
}

fn store_dir() -> String {
    run_stdout("nix", &["eval", "--raw", "--expr", "builtins.storeDir"])
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "/nix/store".to_string())
}

/// Resolves a path (possibly a symlink outside the store) to its
/// store path base name, e.g. `xxxx-name`.
fn follow_store_path(path: &Path) -> Result<String> {
    let dir = store_dir();
    let candidate = if path.starts_with(&dir) {
        path.to_path_buf()
    } else {
        std::fs::canonicalize(path)
            .with_context(|| format!("Failed to resolve path {}", path.display()))?
    };
    let base = candidate
        .file_name()
        .ok_or_else(|| anyhow!("Path {} has no file name", candidate.display()))?
        .to_string_lossy()
        .into_owned();
    validate_store_base_name(&base)?;
    Ok(base)
}

#[derive(Debug, Clone)]
struct PathInfo {
    base_name: String,
    nar_hash: Hash,
    nar_size: u64,
    references: Vec<String>,
    sigs: Vec<String>,
    ca: Option<String>,
}

fn path_info(full_path: &str) -> Result<PathInfo> {
    let json = run_stdout("nix", &["path-info", "--json", full_path])?;
    let parsed: serde_json::Value = serde_json::from_str(&json)?;
    let value = match &parsed {
        serde_json::Value::Array(values) => values
            .first()
            .cloned()
            .ok_or_else(|| anyhow!("nix path-info returned no info for {full_path}"))?,
        serde_json::Value::Object(map) => map
            .get(full_path)
            .or_else(|| map.values().next())
            .cloned()
            .ok_or_else(|| anyhow!("nix path-info returned no info for {full_path}"))?,
        _ => bail!("Unexpected nix path-info output for {full_path}"),
    };
    let base_name = full_path
        .rsplit('/')
        .next()
        .ok_or_else(|| anyhow!("Invalid store path {full_path}"))?
        .to_string();
    let references = value["references"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|r| {
                    r.as_str()
                        .map(|s| s.rsplit('/').next().unwrap_or(s).to_string())
                })
                .collect()
        })
        .unwrap_or_default();
    let sigs = value["signatures"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|s| s.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    Ok(PathInfo {
        base_name,
        nar_hash: parse_nar_hash(value["narHash"].as_str().unwrap_or(""))?,
        nar_size: value["narSize"].as_u64().unwrap_or(0),
        references,
        sigs,
        ca: value["ca"].as_str().map(|s| s.to_string()),
    })
}

/// Parses a narHash as reported by `nix path-info --json`: either
/// the typed form (`sha256:<base32|hex>`) or the SRI form
/// (`sha256-<base64>`).
fn parse_nar_hash(s: &str) -> Result<Hash> {
    if let Some(sri) = s.strip_prefix("sha256-") {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD.decode(sri)?;
        let bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow!("Invalid SRI nar hash length"))?;
        return Ok(Hash::Sha256(bytes));
    }
    Ok(Hash::from_typed(s)?)
}

fn fs_closure(full_path: &str, include_outputs: bool) -> Result<Vec<String>> {
    let mut args = vec!["--query", "--requisites"];
    if include_outputs {
        args.push("--include-outputs");
    }
    args.push(full_path);
    let out = run_stdout("nix-store", &args)?;
    Ok(out
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

fn dump_nar(full_path: &str) -> Result<Vec<u8>> {
    let output = ProcCommand::new("nix-store")
        .args(["--dump", full_path])
        .output()?;
    if !output.status.success() {
        bail!(
            "nix-store --dump failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(output.stdout)
}

// ---------------------------------------------------------------------------
// Push planning

struct PushContext {
    server_name: String,
    cache: CacheName,
    client: ApiClient,
    upstream_key_names: Vec<String>,
}

async fn push_paths(
    ctx: &PushContext,
    roots: &[String],
    no_closure: bool,
    ignore_upstream_filter: bool,
    force_preamble: bool,
) -> Result<(usize, usize, usize)> {
    // Returns (uploaded, already cached, in upstream).
    let dir = store_dir();
    let mut full_paths: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for root in roots {
        let base = follow_store_path(Path::new(root))?;
        let full = format!("{dir}/{base}");
        let paths = if no_closure {
            vec![full]
        } else {
            fs_closure(&full, false)?
        };
        for path in paths {
            if seen.insert(path.clone()) {
                full_paths.push(path);
            }
        }
    }
    let total = full_paths.len();
    let mut infos = Vec::new();
    for path in &full_paths {
        infos.push(path_info(path)?);
    }
    let mut in_upstream = 0usize;
    let mut candidates: Vec<PathInfo> = Vec::new();
    for info in infos {
        let upstream = !ignore_upstream_filter
            && info.sigs.iter().any(|sig| {
                let name = sig.split(':').next().unwrap_or("");
                ctx.upstream_key_names.iter().any(|k| k == name)
            });
        if upstream {
            in_upstream += 1;
        } else {
            candidates.push(info);
        }
    }
    let hashes: Vec<StorePathHash> = candidates
        .iter()
        .map(|info| StorePathHash::new(&info.base_name[..32]).unwrap())
        .collect();
    let missing = ctx.client.get_missing_paths(&ctx.cache, hashes).await?;
    let missing_set: HashSet<String> = missing.iter().map(|h| h.as_str().to_string()).collect();
    let already_cached = candidates.len() - missing_set.len();
    let mut uploaded = 0usize;
    for info in &candidates {
        let hash = &info.base_name[..32];
        if !missing_set.contains(hash) {
            continue;
        }
        let full = format!("{dir}/{}", info.base_name);
        let nar = dump_nar(&full)?;
        let upload_info = UploadPathNarInfo {
            cache: ctx.cache.clone(),
            store_path_hash: StorePathHash::new(hash)?,
            store_path: info.base_name.clone(),
            references: info.references.clone(),
            system: None,
            deriver: None,
            sigs: info.sigs.clone(),
            ca: info.ca.clone(),
            nar_hash: info.nar_hash.clone(),
            nar_size: info.nar_size as usize,
        };
        ctx.client
            .upload_path(&upload_info, nar, force_preamble)
            .await?;
        uploaded += 1;
    }
    let _ = total;
    Ok((uploaded, already_cached, in_upstream))
}

async fn make_push_context(config: &ClientConfig, cache_ref: &CacheRef) -> Result<PushContext> {
    let (server_name, server, cache) = resolve_cache_ref(config, cache_ref)?;
    let mut client = ApiClient::new(&server)?;
    let cache_config = client.get_cache_config(&cache).await?;
    if let Some(endpoint) = &cache_config.api_endpoint {
        if *endpoint != server.endpoint {
            let _ = client.set_endpoint(endpoint);
        }
    }
    Ok(PushContext {
        server_name,
        cache,
        client,
        upstream_key_names: cache_config.upstream_cache_key_names.unwrap_or_default(),
    })
}

// ---------------------------------------------------------------------------
// nix.conf and netrc editing

#[derive(Debug, Clone)]
enum NixLine {
    Raw(String),
    Kv {
        lead: String,
        key: String,
        ws_before: String,
        ws_after: String,
        value: String,
        comment: Option<String>,
    },
}

fn parse_nix_line(line: &str) -> Result<NixLine> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(NixLine::Raw(line.to_string()));
    }
    let eq = line
        .find('=')
        .ok_or_else(|| anyhow!("Line \"{line}\" isn't valid"))?;
    let before = &line[..eq];
    let after = &line[eq + 1..];
    let lead_len = before.len() - before.trim_start().len();
    let lead = &before[..lead_len];
    let key_part = before[lead_len..].trim_end();
    if key_part.is_empty() || key_part.contains(char::is_whitespace) {
        bail!("Line \"{line}\" isn't valid");
    }
    let ws_before = &before[lead_len + key_part.len()..];
    if ws_before.is_empty() {
        bail!("Line \"{line}\" isn't valid");
    }
    let ws_after_len = after.len() - after.trim_start().len();
    if ws_after_len == 0 {
        bail!("Line \"{line}\" isn't valid");
    }
    let ws_after = &after[..ws_after_len];
    let rest = &after[ws_after_len..];
    let (value, comment) = match rest.find('#') {
        Some(idx) => (
            rest[..idx].trim_end().to_string(),
            Some(rest[idx..].to_string()),
        ),
        None => (rest.trim_end().to_string(), None),
    };
    Ok(NixLine::Kv {
        lead: lead.to_string(),
        key: key_part.to_string(),
        ws_before: ws_before.to_string(),
        ws_after: ws_after.to_string(),
        value,
        comment,
    })
}

struct NixConfig {
    path: PathBuf,
    lines: Vec<NixLine>,
}

impl NixConfig {
    fn load() -> Result<Self> {
        let path = config_home().join("nix").join("nix.conf");
        let mut lines = Vec::new();
        if path.exists() {
            for line in std::fs::read_to_string(&path)?.lines() {
                lines.push(parse_nix_line(line)?);
            }
        }
        Ok(Self { path, lines })
    }

    fn save(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let rendered: Vec<String> = self
            .lines
            .iter()
            .map(|line| match line {
                NixLine::Raw(s) => s.clone(),
                NixLine::Kv {
                    lead,
                    key,
                    ws_before,
                    ws_after,
                    value,
                    comment,
                } => {
                    let mut s = format!("{lead}{key}{ws_before}={ws_after}{value}");
                    if let Some(comment) = comment {
                        s.push(' ');
                        s.push_str(comment);
                    }
                    s
                }
            })
            .collect();
        std::fs::write(&self.path, rendered.join("\n"))?;
        Ok(())
    }

    fn add_list_value(&mut self, key: &str, value: &str, default_tail: &str) {
        for line in &mut self.lines {
            if let NixLine::Kv {
                key: k, value: v, ..
            } = line
            {
                if k == key {
                    let mut tokens: Vec<String> =
                        v.split_whitespace().map(|s| s.to_string()).collect();
                    if !tokens.iter().any(|t| t == value) {
                        tokens.insert(0, value.to_string());
                        *v = tokens.join(" ");
                    }
                    return;
                }
            }
        }
        self.lines.push(NixLine::Kv {
            lead: String::new(),
            key: key.to_string(),
            ws_before: " ".to_string(),
            ws_after: " ".to_string(),
            value: format!("{value} {default_tail}"),
            comment: None,
        });
    }

    fn set_value(&mut self, key: &str, value: &str) {
        for line in &mut self.lines {
            if let NixLine::Kv {
                key: k, value: v, ..
            } = line
            {
                if k == key {
                    *v = value.to_string();
                    return;
                }
            }
        }
        self.lines.push(NixLine::Kv {
            lead: String::new(),
            key: key.to_string(),
            ws_before: " ".to_string(),
            ws_after: " ".to_string(),
            value: value.to_string(),
            comment: None,
        });
    }
}

#[derive(Debug, Default)]
struct NetrcMachine {
    name: String,
    password: Option<String>,
    others: Vec<(String, String)>,
}

struct Netrc {
    path: PathBuf,
    machines: Vec<NetrcMachine>,
}

impl Netrc {
    fn load() -> Result<Self> {
        let path = config_home().join("nix").join("netrc");
        let mut machines: Vec<NetrcMachine> = Vec::new();
        if path.exists() {
            let text = std::fs::read_to_string(&path)?;
            let tokens: Vec<&str> = text.split_whitespace().collect();
            let mut i = 0;
            while i < tokens.len() {
                match tokens[i] {
                    "machine" => {
                        let name = tokens.get(i + 1).copied().unwrap_or("").to_string();
                        machines.push(NetrcMachine {
                            name,
                            ..Default::default()
                        });
                        i += 2;
                    }
                    "default" => {
                        machines.push(NetrcMachine::default());
                        i += 1;
                    }
                    key => {
                        let value = tokens.get(i + 1).copied().unwrap_or("").to_string();
                        if let Some(machine) = machines.last_mut() {
                            if key == "password" {
                                machine.password = Some(value);
                            } else {
                                machine.others.push((key.to_string(), value));
                            }
                        }
                        i += 2;
                    }
                }
            }
        }
        Ok(Self { path, machines })
    }

    fn add_token(&mut self, host: &str, token: &str) {
        for machine in &mut self.machines {
            if machine.name == host {
                machine.password = Some(token.to_string());
                return;
            }
        }
        self.machines.push(NetrcMachine {
            name: host.to_string(),
            password: Some(token.to_string()),
            others: Vec::new(),
        });
    }

    fn save(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut out = String::new();
        for machine in &self.machines {
            if machine.name.is_empty() {
                out.push_str("default\n");
            } else {
                out.push_str(&format!("machine {}\n", machine.name));
            }
            if let Some(password) = &machine.password {
                out.push_str(&format!("password {password}\n"));
            }
            for (key, value) in &machine.others {
                out.push_str(&format!("{key} {value}\n"));
            }
        }
        std::fs::write(&self.path, out)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// CLI

#[derive(Debug, Parser)]
#[command(name = "bunker", version, about = "Bunker client")]
struct Opts {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Manage artifacts in a cache.
    Artifact {
        #[command(subcommand)]
        command: ArtifactCommand,
    },
    /// Log into a server.
    Login(LoginArgs),
    /// Configure Nix to use a cache.
    Use {
        /// The cache (`cache` or `server:cache`).
        cache: CacheRef,
    },
    /// Push store paths to a cache.
    Push(PushArgs),
    /// Manage caches on a server.
    Cache {
        #[command(subcommand)]
        command: CacheCommand,
    },
    /// Watch the store and push new paths as they appear.
    WatchStore(WatchStoreArgs),
    /// Print the closure of a store path (hidden).
    #[command(hide = true)]
    GetClosure {
        store_path: PathBuf,
        #[arg(long)]
        include_outputs: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ArtifactCommand {
    /// Upload an artifact.
    #[command(name = "push", disable_version_flag = true)]
    Push {
        cache: CacheRef,
        #[arg(long)]
        name: String,
        #[arg(long)]
        version: String,
        file: PathBuf,
        /// Record provenance for the artifact from this derivation
        /// (follow-ons A4): the derivation path is recorded, and
        /// the output store path and system are read from the
        /// derivation through the local Nix store. Explicit
        /// `--provenance-*` values win over the resolved ones.
        /// Resolution is client-side only — the server never
        /// resolves derivations (invariant I-7).
        #[arg(long)]
        from_derivation: Option<PathBuf>,
        /// Provenance: the derivation that produced the artifact.
        #[arg(long)]
        provenance_drv: Option<String>,
        /// Provenance: the store path the artifact was built to.
        #[arg(long)]
        provenance_store_path: Option<String>,
        /// Provenance: the system the artifact was built for.
        #[arg(long)]
        provenance_system: Option<String>,
    },
    /// List the artifacts recorded in a cache.
    #[command(name = "ls", disable_version_flag = true)]
    Ls {
        cache: CacheRef,
        /// List this artifact name's artifacts instead of the
        /// cache index.
        #[arg(long)]
        name: Option<String>,
        /// Only list names starting with this prefix (index only).
        #[arg(long)]
        prefix: Option<String>,
    },
    /// Pin an artifact against retention pruning.
    #[command(name = "pin", disable_version_flag = true)]
    Pin {
        cache: CacheRef,
        #[arg(long)]
        name: String,
        #[arg(long)]
        version: String,
        #[arg(long)]
        file: String,
    },
    /// Return a pinned artifact to the retention policy.
    #[command(name = "unpin", disable_version_flag = true)]
    Unpin {
        cache: CacheRef,
        #[arg(long)]
        name: String,
        #[arg(long)]
        version: String,
        #[arg(long)]
        file: String,
    },
    /// Download an artifact.
    #[command(name = "pull", disable_version_flag = true)]
    Pull {
        cache: CacheRef,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "latest")]
        version: String,
        #[arg(long)]
        file: String,
        output: Option<PathBuf>,
    },
    /// Delete an artifact.
    #[command(name = "rm", disable_version_flag = true)]
    Rm {
        cache: CacheRef,
        #[arg(long)]
        name: String,
        #[arg(long)]
        version: String,
        #[arg(long)]
        file: String,
    },
}

#[derive(Debug, Args)]
struct LoginArgs {
    /// Name of the server.
    name: String,
    /// Endpoint of the server.
    endpoint: String,
    /// Access token.
    token: Option<String>,
    /// Set this server as the default.
    #[arg(long)]
    set_default: bool,
}

#[derive(Debug, Args)]
struct PushArgs {
    cache: CacheRef,
    paths: Vec<PathBuf>,
    /// Read store paths from standard input.
    #[arg(long)]
    stdin: bool,
    /// Only push the listed paths, not their closures.
    #[arg(long)]
    no_closure: bool,
    /// Push paths even if they are already in an upstream cache.
    #[arg(long)]
    ignore_upstream_cache_filter: bool,
    /// Number of concurrent uploads.
    #[arg(short, long, default_value_t = 5)]
    jobs: usize,
    #[arg(long, hide = true)]
    force_preamble: bool,
}

#[derive(Debug, Args)]
struct WatchStoreArgs {
    cache: CacheRef,
    #[arg(long, hide = true)]
    no_closure: bool,
    #[arg(long)]
    ignore_upstream_cache_filter: bool,
    #[arg(short, long, default_value_t = 5)]
    jobs: usize,
    #[arg(long, hide = true)]
    force_preamble: bool,
}

#[derive(Debug, Subcommand)]
enum CacheCommand {
    /// Create a cache.
    Create {
        cache: CacheRef,
        #[arg(long)]
        public: bool,
        #[arg(long, hide = true, default_value = "/nix/store")]
        store_dir: String,
        #[arg(long, default_value_t = 41)]
        priority: i32,
        #[arg(long = "upstream-cache-key-name", default_value = "cache.nixos.org-1")]
        upstream_cache_key_names: Vec<String>,
    },
    /// Configure a cache.
    Configure {
        cache: CacheRef,
        #[arg(long)]
        regenerate_keypair: bool,
        #[arg(long)]
        public: bool,
        #[arg(long)]
        private: bool,
        #[arg(long)]
        store_dir: Option<String>,
        #[arg(long)]
        priority: Option<i32>,
        #[arg(long = "upstream-cache-key-name")]
        upstream_cache_key_names: Vec<String>,
        #[arg(long)]
        retention_period: Option<humantime::Duration>,
        #[arg(long)]
        reset_retention_period: bool,
    },
    /// Destroy a cache.
    Destroy {
        cache: CacheRef,
        #[arg(long)]
        no_confirm: bool,
    },
    /// Show information about a cache.
    Info { cache: CacheRef },
}

// ---------------------------------------------------------------------------
// Command implementations

async fn cmd_login(args: LoginArgs) -> Result<()> {
    CacheName::new(&args.name)?;
    let mut config = ClientConfig::load()?;
    let exists = config.data.servers.contains_key(&args.name);
    if exists {
        eprintln!("✍️ Overwriting server {:?}", args.name);
    } else {
        eprintln!("✍️ Configuring server {:?}", args.name);
    }
    let token = args.token.map(|t| ServerTokenConfig::Token { token: t });
    config.data.servers.insert(
        args.name.clone(),
        ServerConfig {
            endpoint: args.endpoint,
            token,
        },
    );
    if args.set_default || config.data.servers.len() == 1 {
        config.data.default_server = Some(args.name.clone());
    }
    config.save()?;
    Ok(())
}

async fn cmd_push(args: PushArgs) -> Result<()> {
    if args.jobs == 0 {
        bail!("The number of jobs cannot be 0");
    }
    if args.stdin && !args.paths.is_empty() {
        bail!("No paths can be specified on the command line with --stdin");
    }
    let mut roots: Vec<String> = args.paths.iter().map(|p| p.display().to_string()).collect();
    if args.stdin {
        let mut text = String::new();
        std::io::stdin().read_to_string(&mut text)?;
        roots = text
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
    }
    if roots.is_empty() {
        eprintln!("🤷 Nothing specified.");
        if !args.stdin && !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            eprintln!("Hint: Pass --stdin to read the list of store paths from standard input.");
        }
        return Ok(());
    }
    let config = ClientConfig::load()?;
    let ctx = make_push_context(&config, &args.cache).await?;
    let (uploaded, cached, upstream) = push_paths(
        &ctx,
        &roots,
        args.no_closure,
        args.ignore_upstream_cache_filter,
        args.force_preamble,
    )
    .await?;
    let total = uploaded + cached + upstream;
    if uploaded == 0 {
        if total == 0 {
            eprintln!("🤷 Nothing selected.");
        } else {
            eprintln!("✅ All done! ({cached} already cached, {upstream} in upstream)");
        }
    } else {
        eprintln!(
            "⚙️ Pushing {uploaded} paths to {:?} on {:?} ({cached} already cached, {upstream} in upstream)...",
            ctx.cache.as_str(),
            ctx.server_name
        );
        eprintln!("✅ All done! ({cached} already cached, {upstream} in upstream)");
    }
    Ok(())
}

async fn cmd_watch_store(args: WatchStoreArgs) -> Result<()> {
    if args.jobs == 0 {
        bail!("The number of jobs cannot be 0");
    }
    let config = ClientConfig::load()?;
    let ctx = make_push_context(&config, &args.cache).await?;
    eprintln!(
        "👀 Pushing new store paths to {:?} on {:?}",
        ctx.cache.as_str(),
        ctx.server_name
    );
    let dir = store_dir();
    let mut known: HashSet<String> = std::fs::read_dir(&dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let current: Vec<String> = std::fs::read_dir(&dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        for name in &current {
            if known.contains(name) {
                continue;
            }
            if name.ends_with(".drv") || name.ends_with("-source") || name.ends_with(".lock") {
                continue;
            }
            if validate_store_base_name(name).is_ok() {
                let full = format!("{dir}/{name}");
                if let Err(e) = push_paths(
                    &ctx,
                    &[full],
                    args.no_closure,
                    args.ignore_upstream_cache_filter,
                    args.force_preamble,
                )
                .await
                {
                    eprintln!("Failed to push {name}: {e}");
                }
            }
        }
        known = current.into_iter().collect();
    }
}

async fn cmd_use(cache_ref: CacheRef) -> Result<()> {
    let config = ClientConfig::load()?;
    let (server_name, server, cache) = resolve_cache_ref(&config, &cache_ref)?;
    let client = ApiClient::new(&server)?;
    let cache_config = client.get_cache_config(&cache).await?;
    let substituter = cache_config
        .substituter_endpoint
        .ok_or_else(|| anyhow!("The server did not tell us where the binary cache endpoint is."))?;
    // Stock Nix trusts ONLY the classical key: in hybrid mode the
    // advertised `public_key` is the hybrid key, which Nix rejects
    // as a whole-set poison (REDERIVATION.md). `bunker use` writes
    // `classical_public_key` when the server serves it, and never
    // writes the hybrid key into nix.conf.
    let public_key = cache_config
        .classical_public_key
        .clone()
        .or_else(|| cache_config.public_key.clone())
        .ok_or_else(|| {
            anyhow!("The server did not tell us which public key it uses. Is signing managed by the client?")
        })?;
    eprintln!(
        "Configuring Nix to use {:?} on {:?}:",
        cache.as_str(),
        server_name
    );
    eprintln!("+ Substituter: {substituter}");
    eprintln!("+ Trusted Public Key: {public_key}");

    let mut nix_config = NixConfig::load()?;
    nix_config.add_list_value("substituters", &substituter, "https://cache.nixos.org");
    nix_config.add_list_value(
        "trusted-public-keys",
        &public_key,
        "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=",
    );

    if let Some(token) = server.token()? {
        eprintln!("+ Access Token");
        let mut netrc = Netrc::load()?;
        let url = reqwest::Url::parse(&substituter)?;
        let host = url
            .host_str()
            .ok_or_else(|| anyhow!("Substituter URL has no host"))?;
        netrc.add_token(host, &token);
        netrc.save()?;
        nix_config.set_value("netrc-file", &netrc.path.display().to_string());
    }
    nix_config.save()?;
    Ok(())
}

fn hash_file(path: &Path) -> Result<([u8; 32], u64)> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    Ok((hasher.finalize().into(), size))
}

fn validate_artifact_address(name: &str, version: &str, file: &str) -> Result<()> {
    fn check(kind: &str, value: &str, max: usize) -> Result<()> {
        let ok = !value.is_empty()
            && value.chars().count() <= max
            && value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'));
        if !ok {
            bail!("Invalid artifact {kind}: {value:?}");
        }
        Ok(())
    }
    check("name", name, 50)?;
    check("version", version, 64)?;
    check("filename", file, 128)?;
    if file.contains("..") || file == "." {
        bail!("Invalid artifact filename: {file:?}");
    }
    Ok(())
}

/// Resolves the provenance a push declares (follow-ons A4): the
/// explicit `--provenance-*` values win; `--from-derivation`
/// fills the rest in from the local Nix store. No flags at all
/// declares no provenance, exactly as before provenance existed.
fn resolve_push_provenance(
    from_derivation: Option<&Path>,
    provenance_drv: Option<String>,
    provenance_store_path: Option<String>,
    provenance_system: Option<String>,
) -> Result<Option<ArtifactProvenance>> {
    let mut provenance = ArtifactProvenance {
        drv_path: provenance_drv,
        store_path: provenance_store_path,
        system: provenance_system,
    };
    if let Some(drv) = from_derivation {
        let resolved = derivation_provenance(drv)?;
        if provenance.drv_path.is_none() {
            provenance.drv_path = Some(drv.display().to_string());
        }
        if provenance.store_path.is_none() {
            provenance.store_path = resolved.store_path;
        }
        if provenance.system.is_none() {
            provenance.system = resolved.system;
        }
    }
    if provenance.is_empty() {
        Ok(None)
    } else {
        Ok(Some(provenance))
    }
}

/// Reads a derivation's provenance through the local Nix store:
/// the store path of its first output (`nix-store --query
/// --outputs`) and its system (`nix derivation show`).
///
/// This is a client-side read of the publisher's own store — the
/// bunker server never runs it (invariant I-7: the cache is a
/// rendezvous, not a computer).
fn derivation_provenance(drv: &Path) -> Result<ArtifactProvenance> {
    let drv_arg = drv.display().to_string();
    let outputs = run_stdout("nix-store", &["--query", "--outputs", &drv_arg])?;
    let store_path = outputs
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_owned);
    let show = run_stdout("nix", &["derivation", "show", &drv_arg])?;
    let system = parse_derivation_system(&show)?;
    Ok(ArtifactProvenance {
        drv_path: Some(drv_arg),
        store_path,
        system,
    })
}

/// Extracts the `system` field from `nix derivation show` output:
/// a JSON object keyed by derivation path.
fn parse_derivation_system(show_json: &str) -> Result<Option<String>> {
    let parsed: serde_json::Value = serde_json::from_str(show_json)?;
    let derivations = parsed
        .as_object()
        .ok_or_else(|| anyhow!("nix derivation show did not return a JSON object"))?;
    let Some(derivation) = derivations.values().next() else {
        return Ok(None);
    };
    Ok(derivation
        .get("system")
        .and_then(|system| system.as_str())
        .map(str::to_owned))
}

/// Prints recorded provenance in `key: value` lines.
fn print_provenance(provenance: &ArtifactProvenance) {
    if let Some(drv_path) = &provenance.drv_path {
        println!("provenance drv: {drv_path}");
    }
    if let Some(store_path) = &provenance.store_path {
        println!("provenance store path: {store_path}");
    }
    if let Some(system) = &provenance.system {
        println!("provenance system: {system}");
    }
}

/// Pin an artifact against retention pruning (`pin`), or return
/// it to the retention policy (`unpin`) (follow-ons A3). You need
/// the `configure_cache` permission on the cache.
async fn pin_artifact_cmd(
    config: &ClientConfig,
    cache_ref: CacheRef,
    name: String,
    version: String,
    file: String,
    pinned: bool,
) -> Result<()> {
    validate_artifact_address(&name, &version, &file)?;
    let (_server_name, server, cache) = resolve_cache_ref(config, &cache_ref)?;
    let mut client = ApiClient::new(&server)?;
    let cache_config = client.get_cache_config(&cache).await?;
    if let Some(endpoint) = &cache_config.api_endpoint {
        if *endpoint != server.endpoint {
            let _ = client.set_endpoint(endpoint);
        }
    }
    let entry = client
        .set_artifact_pinned(&cache, &name, &version, &file, pinned)
        .await?;
    println!(
        "{} {} ({}) pinned={}",
        entry.name, entry.version, entry.filename, entry.pinned
    );
    Ok(())
}

async fn cmd_artifact(command: ArtifactCommand) -> Result<()> {
    let config = ClientConfig::load()?;
    match command {
        ArtifactCommand::Push {
            cache: cache_ref,
            name,
            version,
            file,
            from_derivation,
            provenance_drv,
            provenance_store_path,
            provenance_system,
        } => {
            let filename = file
                .file_name()
                .ok_or_else(|| anyhow!("File path has no file name"))?
                .to_string_lossy()
                .into_owned();
            validate_artifact_address(&name, &version, &filename)?;
            let (sha, size) = hash_file(&file)?;
            let sha_hex = hex::encode(sha);
            let (_server_name, server, cache) = resolve_cache_ref(&config, &cache_ref)?;
            let mut client = ApiClient::new(&server)?;
            let cache_config = client.get_cache_config(&cache).await?;
            if let Some(endpoint) = &cache_config.api_endpoint {
                if *endpoint != server.endpoint {
                    let _ = client.set_endpoint(endpoint);
                }
            }
            let provenance = resolve_push_provenance(
                from_derivation.as_deref(),
                provenance_drv,
                provenance_store_path,
                provenance_system,
            )?;
            let info = ArtifactUploadRequest {
                cache: cache.clone(),
                name: name.clone(),
                version: version.clone(),
                filename: filename.clone(),
                provenance,
            };
            let response = client.upload_artifact(&info, &sha_hex, size, &file).await?;
            println!("Uploaded {name} {version} ({filename})");
            println!("sha256: {sha_hex}");
            println!("size: {size} bytes");
            if let Some(signature) = &response.signature {
                println!("signature: {signature}");
            }
            if let Some(signature) = &response.sphincs_signature {
                println!("sphincs-signature: {signature}");
            }
            if let Some(provenance) = &response.provenance {
                print_provenance(provenance);
            }
            Ok(())
        }
        ArtifactCommand::Ls {
            cache: cache_ref,
            name,
            prefix,
        } => {
            let (_server_name, server, cache) = resolve_cache_ref(&config, &cache_ref)?;
            let mut client = ApiClient::new(&server)?;
            let cache_config = client.get_cache_config(&cache).await?;
            if let Some(endpoint) = &cache_config.api_endpoint {
                if *endpoint != server.endpoint {
                    let _ = client.set_endpoint(endpoint);
                }
            }
            // Pages are followed automatically: the listing is
            // complete or the command fails — never silently
            // truncated.
            const PAGE: u64 = 200;
            if let Some(name) = &name {
                let mut offset = None;
                loop {
                    let page = client
                        .list_artifacts(&cache, name, Some(PAGE), offset)
                        .await?;
                    for entry in &page.artifacts {
                        let mut flags = String::new();
                        if entry.is_latest {
                            flags.push_str(" latest");
                        }
                        if entry.pinned {
                            flags.push_str(" pinned");
                        }
                        println!(
                            "{} {} ({}) sha256={} size={}{}",
                            entry.name, entry.version, entry.filename, entry.sha256, entry.size, flags
                        );
                        if let Some(provenance) = &entry.provenance {
                            if let Some(drv_path) = &provenance.drv_path {
                                println!("    drv: {drv_path}");
                            }
                            if let Some(store_path) = &provenance.store_path {
                                println!("    store: {store_path}");
                            }
                            if let Some(system) = &provenance.system {
                                println!("    system: {system}");
                            }
                        }
                    }
                    match page.next_offset {
                        Some(next) => offset = Some(next),
                        None => break,
                    }
                }
            } else {
                let mut offset = None;
                loop {
                    let page = client
                        .list_artifact_names(&cache, prefix.as_deref(), Some(PAGE), offset)
                        .await?;
                    for summary in &page.names {
                        println!(
                            "{} versions={} artifacts={} size={} latest={}",
                            summary.name,
                            summary.versions,
                            summary.artifacts,
                            summary.total_size,
                            summary.latest_version.as_deref().unwrap_or("-")
                        );
                    }
                    match page.next_offset {
                        Some(next) => offset = Some(next),
                        None => break,
                    }
                }
            }
            Ok(())
        }
        ArtifactCommand::Pin {
            cache: cache_ref,
            name,
            version,
            file,
        } => pin_artifact_cmd(&config, cache_ref, name, version, file, true).await,
        ArtifactCommand::Unpin {
            cache: cache_ref,
            name,
            version,
            file,
        } => pin_artifact_cmd(&config, cache_ref, name, version, file, false).await,
        ArtifactCommand::Pull {
            cache: cache_ref,
            name,
            version,
            file,
            output,
        } => {
            validate_artifact_address(&name, &version, &file)?;
            let (_server_name, server, cache) = resolve_cache_ref(&config, &cache_ref)?;
            let client = ApiClient::new(&server)?;
            let url = client.url(&format!(
                "{}/artifacts/{}/{}/{}",
                cache.as_str(),
                name,
                version,
                file
            ))?;
            let dest = output.unwrap_or_else(|| PathBuf::from(&file));
            let mut sig_headers: Vec<(String, String)> = Vec::new();
            let (resolved_version, etag, bytes) = {
                let res = client.raw_http.get(url.clone()).send().await?;
                for name in [BUNKER_ARTIFACT_SIGNATURE, BUNKER_ARTIFACT_SPHINCS_SIGNATURE, BUNKER_ARTIFACT_PROVENANCE] {
                    if let Some(v) = res.headers().get(name).and_then(|v| v.to_str().ok()) {
                        sig_headers.push((name.to_string(), v.to_string()));
                    }
                }
                let resolved = res
                    .headers()
                    .get(BUNKER_ARTIFACT_VERSION)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                let etag = res
                    .headers()
                    .get(reqwest::header::ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                if res.status().is_redirection() {
                    let location = res
                        .headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .ok_or_else(|| anyhow!("Redirect without Location"))?
                        .to_string();
                    let bare = reqwest::Client::new();
                    let res2 = bare.get(&location).send().await?;
                    if res2.status().is_redirection() {
                        bail!("Artifact download redirected more than once; refusing to follow");
                    }
                    let res2 = error_for_status(res2).await?;
                    let etag2 = res2
                        .headers()
                        .get(reqwest::header::ETAG)
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.to_string());
                    let bytes = res2.bytes().await?;
                    (resolved, etag.or(etag2), bytes)
                } else {
                    let res = error_for_status(res).await?;
                    let bytes = res.bytes().await?;
                    (resolved, etag, bytes)
                }
            };
            let etag = etag.ok_or_else(|| {
                anyhow!("Artifact response carries no ETag; cannot verify the download")
            })?;
            let declared = parse_etag_digest(&etag)
                .ok_or_else(|| anyhow!("Artifact response has an unparseable ETag"))?;
            let part_path = dest.with_extension("part");
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            let computed = hex::encode(hasher.finalize());
            if computed != declared {
                bail!(
                    "Artifact digest mismatch: the server declared sha256 {} but the downloaded bytes hash to {}. The download was discarded; nothing was written to {}.",
                    declared,
                    computed,
                    dest.display()
                );
            }
            // Signature verification (programme item 2): when the
            // cache's classical key is known (from cache-config's
            // `classical_public_key`, falling back to `public_key`
            // in classical-only mode), a signature is REQUIRED and
            // must verify; the SPHINCS+ arm is required whenever
            // the server advertises a SPHINCS+ key. Verification
            // selects the message version by header presence and
            // fails closed in both directions.
            {
                let header = |n: &str| sig_headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
                match client.get_cache_config(&cache).await {
                    Ok(cfg) => {
                        let classical_key = cfg.classical_public_key.clone().or_else(|| cfg.public_key.clone());
                        let provenance: Option<ArtifactProvenance> = header(BUNKER_ARTIFACT_PROVENANCE)
                            .map(|s| serde_json::from_str(&s))
                            .transpose()
                            .map_err(|e| anyhow!("Unparseable artifact provenance header: {e}"))?;
                        if let Some(key) = &classical_key {
                            let signature = header(BUNKER_ARTIFACT_SIGNATURE).ok_or_else(|| {
                                anyhow!("Artifact signature verification failed: the server served no signature for a cache whose key is known. The download was discarded; nothing was written to {}.", dest.display())
                            })?;
                            let public = bunker_common::NixPublicKey::from_str(key)
                                .map_err(|e| anyhow!("Invalid cache public key from cache-config: {e}"))?;
                            let message = match &provenance {
                                Some(prov) => artifact_signature_message_v2(&name, &shown_version_for_sig(&version, &resolved_version), &file, &computed, bytes.len() as u64, prov),
                                None => artifact_signature_message(&name, &shown_version_for_sig(&version, &resolved_version), &file, &computed, bytes.len() as u64),
                            };
                            public.verify(&message, &signature).map_err(|e| {
                                anyhow!("Artifact signature verification failed: {e}. The download was discarded; nothing was written to {}.", dest.display())
                            })?;
                        }
                        if let Some(sphincs_key) = &cfg.sphincs_public_key {
                            let signature = header(BUNKER_ARTIFACT_SPHINCS_SIGNATURE).ok_or_else(|| {
                                anyhow!("Artifact SPHINCS+ verification failed: the server advertises a SPHINCS+ key but served no SPHINCS+ signature. The download was discarded; nothing was written to {}.", dest.display())
                            })?;
                            let public = bunker_common::SlhDsaPublicKey::from_str(sphincs_key)
                                .map_err(|e| anyhow!("Invalid SPHINCS+ public key from cache-config: {e}"))?;
                            let message = artifact_signature_message_v3(&name, &shown_version_for_sig(&version, &resolved_version), &file, &computed, bytes.len() as u64, provenance.as_ref());
                            public.verify(&message, &signature).map_err(|e| {
                                anyhow!("Artifact SPHINCS+ verification failed: {e}. The download was discarded; nothing was written to {}.", dest.display())
                            })?;
                        } else if header(BUNKER_ARTIFACT_SPHINCS_SIGNATURE).is_some() {
                            bail!("Artifact carries a SPHINCS+ signature but the cache-config advertises no SPHINCS+ key; refusing the download.");
                        }
                    }
                    Err(e) => {
                        if header(BUNKER_ARTIFACT_SIGNATURE).is_some() || header(BUNKER_ARTIFACT_SPHINCS_SIGNATURE).is_some() {
                            bail!("Artifact is signed but its cache-config could not be fetched to verify it ({e}); refusing the download.");
                        }
                        eprintln!("warning: could not fetch cache-config ({e}); verifying the artifact digest only");
                    }
                }
            }
            tokio::fs::write(&part_path, &bytes).await?;
            tokio::fs::rename(&part_path, &dest).await?;
            let shown_version = resolved_version.unwrap_or(version);
            println!("Downloaded {name} {shown_version} ({file})");
            println!("sha256: {computed}");
            println!("size: {} bytes", bytes.len());
            println!("saved to: {}", dest.display());
            Ok(())
        }
        ArtifactCommand::Rm {
            cache: cache_ref,
            name,
            version,
            file,
        } => {
            validate_artifact_address(&name, &version, &file)?;
            let (_server_name, server, cache) = resolve_cache_ref(&config, &cache_ref)?;
            let client = ApiClient::new(&server)?;
            client
                .delete_artifact(&cache, &name, &version, &file)
                .await?;
            println!("Deleted {name} {version} ({file})");
            Ok(())
        }
    }
}

/// The version an artifact signature covers: the resolved version
/// for a `latest` pull, else the requested one.
fn shown_version_for_sig(requested: &str, resolved: &Option<String>) -> String {
    resolved.clone().unwrap_or_else(|| requested.to_string())
}

fn parse_etag_digest(etag: &str) -> Option<String> {
    let mut s = etag.trim();
    if let Some(rest) = s.strip_prefix("W/") {
        s = rest;
    }
    let s = s.trim_matches('"');
    if s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(s.to_lowercase())
    } else {
        None
    }
}

async fn cmd_cache(command: CacheCommand) -> Result<()> {
    let config = ClientConfig::load()?;
    match command {
        CacheCommand::Create {
            cache: cache_ref,
            public,
            store_dir,
            priority,
            upstream_cache_key_names,
        } => {
            let (server_name, server, cache) = resolve_cache_ref(&config, &cache_ref)?;
            let client = ApiClient::new(&server)?;
            let request = CreateCacheRequest {
                keypair: KeypairConfig::Generate,
                is_public: public,
                store_dir,
                priority,
                upstream_cache_key_names,
            };
            client.create_cache(&cache, &request).await?;
            eprintln!("✨ Created cache {:?} on {:?}", cache.as_str(), server_name);
            Ok(())
        }
        CacheCommand::Configure {
            cache: cache_ref,
            regenerate_keypair,
            public,
            private,
            store_dir,
            priority,
            upstream_cache_key_names,
            retention_period,
            reset_retention_period,
        } => {
            if public && private {
                bail!("--public and --private cannot be used together");
            }
            if retention_period.is_some() && reset_retention_period {
                bail!("--retention-period and --reset-retention-period cannot be used together");
            }
            let (server_name, server, cache) = resolve_cache_ref(&config, &cache_ref)?;
            let client = ApiClient::new(&server)?;
            let mut patch = CacheConfig::blank();
            if regenerate_keypair {
                patch.keypair = Some(KeypairConfig::Generate);
            }
            if public {
                patch.is_public = Some(true);
            } else if private {
                patch.is_public = Some(false);
            }
            patch.store_dir = store_dir;
            patch.priority = priority;
            if !upstream_cache_key_names.is_empty() {
                patch.upstream_cache_key_names = Some(upstream_cache_key_names);
            }
            patch.retention_period = Some(match retention_period {
                Some(period) => RetentionPeriodConfig::Period((*period).as_secs() as u32),
                None => RetentionPeriodConfig::Global,
            });
            client.configure_cache(&cache, &patch).await?;
            eprintln!("✅ Configured {:?} on {:?}", cache.as_str(), server_name);
            Ok(())
        }
        CacheCommand::Destroy {
            cache: cache_ref,
            no_confirm,
        } => {
            let (server_name, server, cache) = resolve_cache_ref(&config, &cache_ref)?;
            if !no_confirm {
                eprintln!("⚠️ When you destory a cache:");
                eprintln!("- All of its store paths will be removed.");
                eprintln!("- All of its artifacts will be removed.");
                eprint!(
                    "⚠️ Type the cache name to confirm destroying {:?} on {:?}: ",
                    cache.as_str(),
                    server_name
                );
                use std::io::Write as _;
                std::io::stderr().flush()?;
                let mut answer = String::new();
                std::io::stdin().read_line(&mut answer)?;
                if answer.trim() != cache.as_str() {
                    bail!("Incorrect answer. Aborting...");
                }
            }
            let client = ApiClient::new(&server)?;
            client.destroy_cache(&cache).await?;
            eprintln!("🗑️ The cache was destroyed.");
            Ok(())
        }
        CacheCommand::Info { cache: cache_ref } => {
            let (_server_name, server, cache) = resolve_cache_ref(&config, &cache_ref)?;
            let client = ApiClient::new(&server)?;
            let info = client.get_cache_config(&cache).await?;
            eprintln!(" Public: {}", info.is_public.unwrap_or(false));
            eprintln!(
                " Public Key: {}",
                info.public_key.as_deref().unwrap_or_default()
            );
            eprintln!(
                "Binary Cache Endpoint: {}",
                info.substituter_endpoint.as_deref().unwrap_or_default()
            );
            eprintln!(
                " API Endpoint: {}",
                info.api_endpoint.as_deref().unwrap_or_default()
            );
            eprintln!(
                " Store Directory: {}",
                info.store_dir.as_deref().unwrap_or_default()
            );
            eprintln!(" Priority: {}", info.priority.unwrap_or_default());
            eprintln!(
                " Upstream Cache Keys: {:?}",
                info.upstream_cache_key_names.unwrap_or_default()
            );
            match &info.retention_period {
                Some(RetentionPeriodConfig::Period(secs)) => {
                    eprintln!(
                        " Retention Period: {:?}",
                        std::time::Duration::from_secs(*secs as u64)
                    );
                }
                _ => {
                    eprintln!(" Retention Period: Global Default");
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_system_from_derivation_show_output() {
        let json = r#"{"/nix/store/aaaa-widget-1.0.0.drv":{"system":"x86_64-linux"}}"#;
        assert_eq!(
            parse_derivation_system(json).unwrap().as_deref(),
            Some("x86_64-linux")
        );
        assert_eq!(parse_derivation_system("{}").unwrap(), None);
        assert!(parse_derivation_system("not json").is_err());
        assert!(parse_derivation_system("[]").is_err());
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(|s| s.as_str()) == Some("gen-completions") {
        let shell_arg = args.get(2).expect("Must specify a shell.").clone();
        let shell = clap_complete::Shell::from_str(&shell_arg)
            .unwrap_or_else(|_| panic!("Invalid shell: {shell_arg}"));
        let mut cmd = <Opts as clap::CommandFactory>::command();
        clap_complete::generate(shell, &mut cmd, "bunker", &mut std::io::stdout());
        return Ok(());
    }
    let opts = Opts::parse();
    match opts.command {
        Command::Artifact { command } => cmd_artifact(command).await,
        Command::Login(args) => cmd_login(args).await,
        Command::Use { cache } => cmd_use(cache).await,
        Command::Push(args) => cmd_push(args).await,
        Command::Cache { command } => cmd_cache(command).await,
        Command::WatchStore(args) => cmd_watch_store(args).await,
        Command::GetClosure {
            store_path,
            include_outputs,
        } => {
            let base = follow_store_path(&store_path)?;
            let dir = store_dir();
            for path in fs_closure(&format!("{dir}/{base}"), include_outputs)? {
                println!("{path}");
            }
            Ok(())
        }
    }
}
