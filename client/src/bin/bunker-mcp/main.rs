//! bunker-mcp — the Bunker MCP server (stdio). A thin face over
//! the `bunker_client` library: every tool calls the same code
//! paths as the `bunker` CLI (the hand surface); there is no
//! parallel implementation of any operation here.
//!
//! Modern protocol era only (fleet standard D-113): the handler
//! pins `supported_protocol_versions` to 2026-07-28, and the
//! fleet era guard (the `guard` module, ported from mesmer) is
//! the stdio front door: it answers every `initialize` with the
//! designed -32022 refusal — so a legacy probe never fails the
//! serve — and forwards only modern frames (`server/discover`,
//! `tools/list`, `tools/call`), which the SDK serves per-request
//! from their `_meta` protocol fields. A modern-era `ping` is
//! answered by the guard itself with an empty result (the SDK
//! has no ping handler); a non-modern `ping` forwards and meets
//! the SDK's era refusals.
//!
//! Servers and tokens come from the same client configuration
//! file the CLI uses (`bunker login` writes it); every tool
//! takes the CLI's cache reference (`cache` or `server:cache`).
//!
//! Maintenance verb: `bunker-mcp tools-list` prints the
//! tools/list payload as JSON and exits.

mod guard;
mod tasks;

use std::borrow::Cow;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, CancelTaskParams, ContentBlock,
    CreateTaskResult, ExtensionCapabilities, GetTaskParams, GetTaskResult, Implementation,
    InitializeResult, ListToolsResult, PaginatedRequestParams, ProtocolVersion, ServerCapabilities,
    Tool, ToolAnnotations, UpdateTaskParams,
};
use rmcp::service::RequestContext;
use rmcp::task_manager::{TaskFuture, TaskManager};
use rmcp::transport::async_rw::AsyncRwTransport;
use rmcp::{ErrorData, RoleServer, ServerHandler, ServiceExt};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Mutex;

use bunker_client::{
    hash_file, make_artifact_client, make_push_context, pull_artifact, push_paths,
    resolve_cache_ref, resolve_push_provenance, validate_artifact_address, ApiClient, CacheRef,
    ClientConfig,
};
use bunker_common::api::ArtifactUploadRequest;

/// One tool's static contract: (name, description, schema,
/// (readOnly, destructive, idempotent)).
type Spec = (&'static str, &'static str, Value, (bool, bool, bool));

const READ: (bool, bool, bool) = (true, false, true);

fn cache_prop() -> Value {
    json!({"type": "string", "description": "The cache reference: `cache` or `server:cache`, as in the CLI."})
}

fn artifact_address_props() -> Value {
    json!({
        "name": {"type": "string"},
        "version": {"type": "string"},
        "file": {"type": "string", "description": "The artifact's filename."}
    })
}

/// The production surface: one tool per real client operation.
pub fn tool_specs() -> Vec<Spec> {
    let mut verify_props = artifact_address_props();
    verify_props["version"] = json!({"type": "string", "default": "latest"});
    vec![
        (
            "cache_info",
            "Show a cache's served configuration: endpoints, public keys (advertised, classical, SPHINCS+), visibility, store directory, priority, upstream key names, and the retention policies (path retention period and the A3 artifact retention policy). Read-only.",
            json!({"type": "object", "properties": {"cache": cache_prop()}, "required": ["cache"]}),
            READ,
        ),
        (
            "artifact_push",
            "Publish a file from this host as an artifact in a cache (the CLI's `artifact push`). The filename is the file's base name. Optional provenance (A4) is recorded with the artifact; explicit provenance fields win over `--from-derivation` resolution, which reads the local Nix store client-side only.",
            json!({"type": "object", "properties": {
                "cache": cache_prop(),
                "name": {"type": "string"},
                "version": {"type": "string"},
                "file_path": {"type": "string", "description": "Path of the local file to publish."},
                "from_derivation": {"type": "string", "description": "Optional derivation path whose provenance is resolved through the local Nix store."},
                "provenance_drv": {"type": "string"},
                "provenance_store_path": {"type": "string"},
                "provenance_system": {"type": "string"}},
                "required": ["cache", "name", "version", "file_path"]}),
            (false, false, false),
        ),
        (
            "artifact_list",
            "List one artifact name's recorded artifacts in a cache (A2), newest first. One explicit page: the result carries `total` and, when more remain, `next_offset` — pass it back as `offset` for the next page. Entries carry digest, size, signature, provenance (A4), pin posture, and latest status.",
            json!({"type": "object", "properties": {
                "cache": cache_prop(),
                "name": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1},
                "offset": {"type": "integer", "minimum": 0}},
                "required": ["cache", "name"]}),
            READ,
        ),
        (
            "artifact_index",
            "List the artifact names recorded in a cache (A2 index): per name, version and artifact counts, total size, and the version `latest` resolves to. One explicit page (`total` / `next_offset`), optionally filtered by `prefix`.",
            json!({"type": "object", "properties": {
                "cache": cache_prop(),
                "prefix": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1},
                "offset": {"type": "integer", "minimum": 0}},
                "required": ["cache"]}),
            READ,
        ),
        (
            "artifact_verify",
            "Download an artifact and verify it bunker-aware, exactly as the CLI's `artifact pull` verifies before writing: the digest must match the served ETag; the classical (Ed25519) signature is required and must verify when the cache's classical key is known; the SPHINCS+ (SLH-DSA) arm is required and must verify whenever the server advertises a SPHINCS+ key; verification fails closed in both directions. Nothing is written to disk. Returns the resolved version, digest, size, provenance, and which arms verified.",
            json!({"type": "object", "properties": {
                "cache": cache_prop(),
                "name": {"type": "string"},
                "version": {"type": "string", "default": "latest"},
                "file": {"type": "string"}},
                "required": ["cache", "name", "file"]}),
            READ,
        ),
        (
            "artifact_pin",
            "Set an artifact's retention pin (A3): pinned artifacts are exempt from retention pruning; unpinning returns the artifact to the retention policy. This is the pin posture only; `artifact_prune` runs the retention policy itself.",
            json!({"type": "object", "properties": {
                "cache": cache_prop(),
                "name": {"type": "string"},
                "version": {"type": "string"},
                "file": {"type": "string"},
                "pinned": {"type": "boolean"}},
                "required": ["cache", "name", "version", "file", "pinned"]}),
            (false, false, true),
        ),
        (
            "artifact_prune",
            "Run artifact retention for a cache — the server-side face of `bunkeradm artifact-retention`, over the cache's A3 policy (its own keep-last / max-age dimensions over the server defaults). Pinned artifacts and each name's `latest` target are never eligible. DRY RUN BY DEFAULT: omitting `dry_run`, or passing true, deletes nothing and reports exactly the eligible artifacts with the policy's reasons for each. Only an explicit `dry_run: false` executes the prune, through the server's logged deletion path; the report then names the same set and the pruned count.",
            json!({"type": "object", "properties": {
                "cache": cache_prop(),
                "dry_run": {"type": "boolean", "default": true, "description": "Omit or pass true for a dry run (nothing is deleted). Only an explicit false executes the prune."}},
                "required": ["cache"]}),
            (false, true, false),
        ),
        (
            "path_push",
            "Push store paths (and their closures, unless `no_closure`) from this host's Nix store to a cache — the CLI's `push`. Paths already in the cache or signed by an upstream cache are reported, not re-uploaded. Returns the uploaded / already-cached / in-upstream counts.",
            json!({"type": "object", "properties": {
                "cache": cache_prop(),
                "paths": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                "no_closure": {"type": "boolean", "default": false},
                "ignore_upstream_cache_filter": {"type": "boolean", "default": false}},
                "required": ["cache", "paths"]}),
            (false, false, false),
        ),
    ]
}

pub fn tool_definitions() -> Vec<Tool> {
    tool_specs()
        .into_iter()
        .map(
            |(name, description, schema, (read_only, destructive, idempotent))| {
                let Value::Object(map) = schema else {
                    unreachable!("tool schemas are objects");
                };
                let annotations = ToolAnnotations::from_raw(
                    None,
                    Some(read_only),
                    Some(destructive),
                    Some(idempotent),
                    Some(false),
                );
                Tool::new(name, description, map).with_annotations(annotations)
            },
        )
        .collect()
}

/// The `tools/list` payload as JSON (maintenance verb + tests).
pub fn tools_list_json() -> Value {
    serde_json::to_value(tool_definitions()).unwrap_or(Value::Null)
}

// ---------------------------------------------------------------------------
// Tool argument shapes

#[derive(Debug, Deserialize)]
struct CacheArgs {
    cache: String,
}

#[derive(Debug, Deserialize)]
struct ArtifactPushArgs {
    cache: String,
    name: String,
    version: String,
    file_path: String,
    from_derivation: Option<String>,
    provenance_drv: Option<String>,
    provenance_store_path: Option<String>,
    provenance_system: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ArtifactListArgs {
    cache: String,
    name: String,
    limit: Option<u64>,
    offset: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct ArtifactIndexArgs {
    cache: String,
    prefix: Option<String>,
    limit: Option<u64>,
    offset: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct ArtifactVerifyArgs {
    cache: String,
    name: String,
    #[serde(default = "default_version")]
    version: String,
    file: String,
}

fn default_version() -> String {
    "latest".to_string()
}

#[derive(Debug, Deserialize)]
struct ArtifactPinArgs {
    cache: String,
    name: String,
    version: String,
    file: String,
    pinned: bool,
}

#[derive(Debug, Deserialize)]
struct ArtifactPruneArgs {
    cache: String,
    /// Tri-state on purpose: absent and `true` are both dry
    /// runs; only an explicit `false` executes the prune.
    dry_run: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct PathPushArgs {
    cache: String,
    paths: Vec<String>,
    #[serde(default)]
    no_closure: bool,
    #[serde(default)]
    ignore_upstream_cache_filter: bool,
}

// ---------------------------------------------------------------------------
// Tool implementations — each is the CLI operation of the same
// name, driven through the shared library.

async fn cache_info(args: CacheArgs) -> Result<Value> {
    let config = ClientConfig::load()?;
    let cache_ref = CacheRef::from_str(&args.cache)?;
    let (_server_name, server, cache) = resolve_cache_ref(&config, &cache_ref)?;
    let client = ApiClient::new(&server)?;
    let info = client.get_cache_config(&cache).await?;
    Ok(serde_json::to_value(info)?)
}

async fn artifact_push(args: ArtifactPushArgs) -> Result<Value> {
    let file = PathBuf::from(&args.file_path);
    let filename = file
        .file_name()
        .ok_or_else(|| anyhow!("File path has no file name"))?
        .to_string_lossy()
        .into_owned();
    validate_artifact_address(&args.name, &args.version, &filename)?;
    let (sha, size) = hash_file(&file)?;
    let sha_hex = hex::encode(sha);
    let config = ClientConfig::load()?;
    let cache_ref = CacheRef::from_str(&args.cache)?;
    let (cache, client) = make_artifact_client(&config, &cache_ref).await?;
    let provenance = resolve_push_provenance(
        args.from_derivation.as_deref().map(std::path::Path::new),
        args.provenance_drv,
        args.provenance_store_path,
        args.provenance_system,
    )?;
    let info = ArtifactUploadRequest {
        cache: cache.clone(),
        name: args.name.clone(),
        version: args.version.clone(),
        filename: filename.clone(),
        provenance,
    };
    let response = client.upload_artifact(&info, &sha_hex, size, &file).await?;
    Ok(serde_json::to_value(response)?)
}

async fn artifact_list(args: ArtifactListArgs) -> Result<Value> {
    let config = ClientConfig::load()?;
    let cache_ref = CacheRef::from_str(&args.cache)?;
    let (cache, client) = make_artifact_client(&config, &cache_ref).await?;
    let page = client
        .list_artifacts(&cache, &args.name, args.limit, args.offset)
        .await?;
    Ok(serde_json::to_value(page)?)
}

async fn artifact_index(args: ArtifactIndexArgs) -> Result<Value> {
    let config = ClientConfig::load()?;
    let cache_ref = CacheRef::from_str(&args.cache)?;
    let (cache, client) = make_artifact_client(&config, &cache_ref).await?;
    let page = client
        .list_artifact_names(&cache, args.prefix.as_deref(), args.limit, args.offset)
        .await?;
    Ok(serde_json::to_value(page)?)
}

async fn artifact_verify(args: ArtifactVerifyArgs) -> Result<Value> {
    validate_artifact_address(&args.name, &args.version, &args.file)?;
    let config = ClientConfig::load()?;
    let cache_ref = CacheRef::from_str(&args.cache)?;
    let (_server_name, server, cache) = resolve_cache_ref(&config, &cache_ref)?;
    let client = ApiClient::new(&server)?;
    let pulled = pull_artifact(&client, &cache, &args.name, &args.version, &args.file).await?;
    Ok(json!({
        "name": args.name,
        "version": pulled.resolved_version.clone().unwrap_or_else(|| args.version.clone()),
        "resolved_version": pulled.resolved_version,
        "filename": args.file,
        "sha256": pulled.sha256,
        "size": pulled.bytes.len(),
        "classical_signature_verified": pulled.classical_signature_verified,
        "sphincs_signature_verified": pulled.sphincs_signature_verified,
        "provenance": pulled.provenance,
    }))
}

async fn artifact_pin(args: ArtifactPinArgs) -> Result<Value> {
    validate_artifact_address(&args.name, &args.version, &args.file)?;
    let config = ClientConfig::load()?;
    let cache_ref = CacheRef::from_str(&args.cache)?;
    let (cache, client) = make_artifact_client(&config, &cache_ref).await?;
    let entry = client
        .set_artifact_pinned(&cache, &args.name, &args.version, &args.file, args.pinned)
        .await?;
    Ok(serde_json::to_value(entry)?)
}

async fn artifact_prune(args: ArtifactPruneArgs) -> Result<Value> {
    let config = ClientConfig::load()?;
    let cache_ref = CacheRef::from_str(&args.cache)?;
    let (cache, client) = make_artifact_client(&config, &cache_ref).await?;
    let report = client.prune_artifacts(&cache, args.dry_run).await?;
    Ok(serde_json::to_value(report)?)
}

async fn path_push(args: PathPushArgs) -> Result<Value> {
    if args.paths.is_empty() {
        return Err(anyhow!("No paths specified."));
    }
    let config = ClientConfig::load()?;
    let cache_ref = CacheRef::from_str(&args.cache)?;
    let ctx = make_push_context(&config, &cache_ref).await?;
    let (uploaded, already_cached, in_upstream) = push_paths(
        &ctx,
        &args.paths,
        args.no_closure,
        args.ignore_upstream_cache_filter,
        false,
    )
    .await?;
    Ok(json!({
        "uploaded": uploaded,
        "already_cached": already_cached,
        "in_upstream": in_upstream,
    }))
}

async fn dispatch(name: &str, arguments: Value) -> Result<Value> {
    match name {
        "cache_info" => cache_info(serde_json::from_value(arguments)?).await,
        "artifact_push" => artifact_push(serde_json::from_value(arguments)?).await,
        "artifact_list" => artifact_list(serde_json::from_value(arguments)?).await,
        "artifact_index" => artifact_index(serde_json::from_value(arguments)?).await,
        "artifact_verify" => artifact_verify(serde_json::from_value(arguments)?).await,
        "artifact_pin" => artifact_pin(serde_json::from_value(arguments)?).await,
        "artifact_prune" => artifact_prune(serde_json::from_value(arguments)?).await,
        "path_push" => path_push(serde_json::from_value(arguments)?).await,
        _ => Err(anyhow!("unknown tool: {name}")),
    }
}

fn render(result: Result<Value>) -> CallToolResult {
    match result {
        Ok(value) => {
            let mut result = CallToolResult::success(vec![ContentBlock::text(
                serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string()),
            )]);
            result.structured_content = Some(value);
            result
        }
        Err(e) => CallToolResult::error(vec![ContentBlock::text(format!("{e:#}"))]),
    }
}

// ---------------------------------------------------------------------------
// The rmcp server

/// The server. Its state is the MCP Tasks runtime and the
/// adoption policy (see `tasks.rs`); every tool operation is
/// stateless, driven through the shared client library.
#[derive(Clone)]
pub struct BunkerMcp {
    task_manager: TaskManager,
    policy: tasks::TaskPolicy,
}

impl BunkerMcp {
    pub fn new() -> Self {
        BunkerMcp {
            task_manager: TaskManager::new(),
            policy: tasks::TaskPolicy::shipped(),
        }
    }
}

impl Default for BunkerMcp {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerHandler for BunkerMcp {
    fn get_info(&self) -> InitializeResult {
        let mut server_info = Implementation::default();
        server_info.name = "bunker-mcp".to_string();
        server_info.version = env!("CARGO_PKG_VERSION").to_string();
        let mut info = InitializeResult::default();
        info.protocol_version = ProtocolVersion::V_2026_07_28;
        let mut capabilities = ServerCapabilities::builder().enable_tools().build();
        let mut extensions = ExtensionCapabilities::new();
        extensions.insert(tasks::EXT_ID.to_string(), tasks::extension_settings());
        capabilities.extensions = Some(extensions);
        info.capabilities = capabilities;
        info.server_info = server_info;
        info
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(&[ProtocolVersion::V_2026_07_28])
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult {
            tools: tool_definitions(),
            ..Default::default()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let name = request.name.to_string();
        if !tool_specs().iter().any(|(n, _, _, _)| *n == name) {
            return Err(ErrorData::invalid_params(
                format!("unknown tool: {name}"),
                None,
            ));
        }
        let arguments = Value::Object(request.arguments.unwrap_or_default());
        // MCP Tasks (SEP-2663): a policy-augmented tool called by
        // a client that declared the extension on this request
        // returns a task handle; the work runs on the TaskManager
        // and its ordinary tool result lands inline in the
        // terminal `tasks/get`. Every other call — and every call
        // from a non-declaring client — is the synchronous shape
        // this server has always returned.
        let declared = context
            .client_capabilities()
            .is_some_and(|caps| caps.supports_tasks());
        if declared && self.policy.augments(&name) {
            let task_name = name.clone();
            let task = self
                .task_manager
                .spawn(tasks::task_options(), move |_ctx| -> TaskFuture {
                    Box::pin(async move { Ok(render(dispatch(&task_name, arguments).await)) })
                });
            return Ok(CreateTaskResult::new(task).into());
        }
        Ok(render(dispatch(&name, arguments).await).into())
    }

    /// SEP-2663 `tasks/get`: the task's current state, with the
    /// terminal result or error inlined. Unknown ids are the
    /// runtime's typed `-32602`.
    async fn get_task(
        &self,
        request: GetTaskParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<GetTaskResult, ErrorData> {
        Ok(GetTaskResult::new(
            self.task_manager.get_task(&request.task_id)?,
        ))
    }

    /// SEP-2663 `tasks/update`: deliver the client's
    /// inputResponses to the running work. Unknown or
    /// already-answered keys are ignored by the runtime, per
    /// spec; a partial set leaves the task `input_required`.
    async fn update_task(
        &self,
        request: UpdateTaskParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<(), ErrorData> {
        self.task_manager
            .update_task(&request.task_id, request.input_responses)
    }

    /// SEP-2663 `tasks/cancel`: cooperative cancellation. The
    /// ack is immediate; the task settles as the work decides.
    async fn cancel_task(
        &self,
        request: CancelTaskParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<(), ErrorData> {
        self.task_manager.cancel_task(&request.task_id)
    }
}

/// Duplex buffer between the era guard and the SDK service.
const DUPLEX_BUFFER_BYTES: usize = 1024 * 1024;
/// Bound on the pump drain at shutdown.
const PUMP_DRAIN_SECS: u64 = 2;

/// Serve behind the era guard: stdin → guard → duplex → SDK,
/// SDK responses pumped back to the shared stdout (the fleet
/// template's wiring, as in mesmer's main).
async fn run() -> std::io::Result<()> {
    let (client_side, server_side) = tokio::io::duplex(DUPLEX_BUFFER_BYTES);
    let (server_read, server_write) = tokio::io::split(server_side);
    let (client_read, client_write) = tokio::io::split(client_side);
    let stdout: guard::SharedStdout = Arc::new(Mutex::new(tokio::io::stdout()));
    let ordering = guard::Ordering::new();
    let serve = tokio::spawn(async move {
        let transport = AsyncRwTransport::new_server(server_read, server_write);
        match BunkerMcp::new().serve(transport).await {
            Ok(running) => running
                .waiting()
                .await
                .map(|_| ())
                .map_err(|e| std::io::Error::other(e.to_string())),
            // Bare EOF before any lifecycle frame is a clean end.
            Err(rmcp::service::ServerInitializeError::ConnectionClosed(_)) => Ok(()),
            Err(e) => Err(std::io::Error::other(e.to_string())),
        }
    });
    let mut pump = tokio::spawn(guard::pump(
        client_read,
        Arc::clone(&stdout),
        Arc::clone(&ordering),
    ));
    let guard_result = guard::run(tokio::io::stdin(), client_write, stdout, ordering).await;
    let serve_result = match serve.await {
        Ok(result) => result,
        Err(e) => Err(std::io::Error::other(e.to_string())),
    };
    let drain = std::time::Duration::from_secs(PUMP_DRAIN_SECS);
    if tokio::time::timeout(drain, &mut pump).await.is_err() {
        pump.abort();
    }
    guard_result.and(serve_result)
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(|s| s.as_str()) == Some("tools-list") {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({"tools": tools_list_json()}))?
        );
        return Ok(());
    }
    run().await.map_err(|e| anyhow!(e.to_string()))?;
    Ok(())
}
