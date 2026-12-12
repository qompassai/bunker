//! The Bunker client CLI. Store operations are driven through the
//! `nix`/`nix-store` command-line tools. The operations
//! themselves live in the `bunker_client` library, shared with
//! the `bunker-mcp` server; this binary is the hand surface.

use std::collections::HashSet;
use std::io::Read as _;
use std::path::PathBuf;
use std::str::FromStr;

use anyhow::{anyhow, bail, Result};
use clap::{Args, Parser, Subcommand};

use bunker_common::api::*;
use bunker_common::names::CacheName;
use bunker_client::{
    config_home, follow_store_path, fs_closure, hash_file, make_artifact_client,
    make_push_context, pull_artifact, push_paths, resolve_cache_ref, resolve_push_provenance,
    store_dir, validate_artifact_address, ApiClient, CacheRef, ClientConfig, ServerConfig,
    ServerTokenConfig,
};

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
            if bunker_common::names::validate_store_base_name(name).is_ok() {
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
    let (cache, client) = make_artifact_client(config, &cache_ref).await?;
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
            let (cache, client) = make_artifact_client(&config, &cache_ref).await?;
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
            let (cache, client) = make_artifact_client(&config, &cache_ref).await?;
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
            // The download is verified (digest + signature arms)
            // inside pull_artifact before anything is written.
            let pulled = pull_artifact(&client, &cache, &name, &version, &file).await?;
            let dest = output.unwrap_or_else(|| PathBuf::from(&file));
            let part_path = dest.with_extension("part");
            tokio::fs::write(&part_path, &pulled.bytes).await?;
            tokio::fs::rename(&part_path, &dest).await?;
            let shown_version = pulled.resolved_version.clone().unwrap_or(version);
            println!("Downloaded {name} {shown_version} ({file})");
            println!("sha256: {}", pulled.sha256);
            println!("size: {} bytes", pulled.bytes.len());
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
