//! Artifact commands.
//!
//! Artifacts are release binaries stored in a cache next to the
//! Nix binary cache data. They are addressed by content digest
//! on the server; `push` uploads them, `pull` downloads them
//! (verifying the bytes against the served digest), `ls` lists
//! what a cache holds, `pin`/`unpin` exempt an artifact from
//! retention pruning, and `rm` deletes them.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;

use crate::api::ApiClient;
use crate::cache::CacheRef;
use crate::cli::Opts;
use crate::config::Config;
use bunker::api::v1::artifacts::{ArtifactProvenance, ArtifactUploadRequest};

/// Manage release artifacts stored in a cache.
#[derive(Debug, Parser)]
pub struct Artifact {
    #[clap(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Ls(Ls),
    Pin(Pin),
    Pull(Pull),
    Push(Push),
    Rm(Rm),
    Unpin(Pin),
}

/// Download an artifact from a cache.
///
/// You need the `pull` permission on the cache (public caches
/// grant it to everyone).
///
/// The download is streamed to disk and verified against the
/// SHA-256 digest the server serves for the artifact. If the
/// bytes do not match the digest, the download is discarded
/// and the command fails — a corrupt or substituted artifact
/// is never left in place.
#[derive(Debug, Clone, Parser)]
#[command(disable_version_flag = true)]
struct Pull {
    /// The cache to download from.
    ///
    /// This can be either `servername:cachename` or `cachename`
    /// when using the default server.
    cache: CacheRef,

    /// Name of the artifact (e.g. `light-show`).
    #[clap(long)]
    name: String,

    /// Version of the artifact (e.g. `1.4.2`); `latest`
    /// resolves to the newest uploaded version.
    #[clap(long, default_value = "latest")]
    version: String,

    /// File name of the artifact (e.g. `light-show.tar.gz`).
    #[clap(long)]
    file: String,

    /// Where to write the artifact. Defaults to the artifact's
    /// file name in the current directory.
    output: Option<PathBuf>,
}

/// Upload an artifact to a cache.
///
/// You need the `push` permission on the cache.
///
/// The file is streamed to the server, never loaded into
/// memory. Its file name is sent as the artifact's filename;
/// rename the file first if it should be recorded under a
/// different name. The client computes the file's SHA-256
/// digest and size and declares them to the server, which
/// verifies what it receives against them.
///
/// Uploading the same name, version and file with identical
/// contents again succeeds without changing anything. The same
/// name and version with different contents is rejected:
/// versions are immutable once uploaded.
#[derive(Debug, Clone, Parser)]
#[command(disable_version_flag = true)]
struct Push {
    /// The cache to upload to.
    ///
    /// This can be either `servername:cachename` or `cachename`
    /// when using the default server.
    cache: CacheRef,

    /// Name of the artifact (e.g. `light-show`).
    #[clap(long)]
    name: String,

    /// Version of the artifact (e.g. `1.4.2`).
    #[clap(long)]
    version: String,

    /// The artifact file to upload.
    file: PathBuf,

    /// Record provenance for the artifact from this derivation
    /// (audit A4): the derivation path is recorded, and the
    /// store path it built (its first output) and its system
    /// are read from the derivation through the local Nix
    /// store. The provenance is bound into the artifact's
    /// signature at publish time.
    #[clap(long)]
    from_derivation: Option<PathBuf>,

    /// Record this derivation path as the artifact's
    /// provenance, instead of (or without) `--from-derivation`.
    #[clap(long)]
    provenance_drv: Option<String>,

    /// Record this store path as the artifact's provenance.
    /// Overrides the output `--from-derivation` resolves.
    #[clap(long)]
    provenance_store_path: Option<String>,

    /// Record this system as the artifact's provenance.
    /// Overrides the system `--from-derivation` resolves.
    #[clap(long)]
    provenance_system: Option<String>,
}

pub async fn run(opts: Opts) -> Result<()> {
    let sub = opts.command.as_artifact().unwrap();

    match &sub.command {
        Command::Ls(ls) => ls_artifacts(ls).await,
        Command::Pin(pin) => pin_artifact(pin, true).await,
        Command::Pull(pull) => pull_artifact(pull).await,
        Command::Push(push) => push_artifact(push).await,
        Command::Rm(rm) => rm_artifact(rm).await,
        Command::Unpin(pin) => pin_artifact(pin, false).await,
    }
}

async fn pull_artifact(args: &Pull) -> Result<()> {
    let config = Config::load()?;
    let (_server_name, server, cache_name) = config.resolve_cache(&args.cache)?;

    let mut api = ApiClient::from_server_config(server.clone())?;

    // Confirm remote cache validity, query cache config.
    let cache_config = api.get_cache_config(cache_name).await?;

    if let Some(api_endpoint) = &cache_config.api_endpoint {
        // Use delegated API endpoint.
        api.set_endpoint(api_endpoint)?;
    }

    let dest = args
        .output
        .clone()
        .unwrap_or_else(|| PathBuf::from(&args.file));

    let downloaded = api
        .download_artifact(
            cache_name,
            &args.name,
            &args.version,
            &args.file,
            &dest,
            cache_config.public_key.as_deref(),
        )
        .await?;

    println!(
        "Downloaded {} {} ({})",
        args.name, downloaded.version, args.file
    );
    println!("sha256: {}", downloaded.sha256);
    println!("size: {} bytes", downloaded.bytes_written);
    println!("saved to: {}", dest.display());

    Ok(())
}

async fn push_artifact(args: &Push) -> Result<()> {
    let filename = args
        .file
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow!("The file path {:?} has no usable file name", args.file))?
        .to_owned();

    let config = Config::load()?;
    let (_server_name, server, cache_name) = config.resolve_cache(&args.cache)?;

    let mut api = ApiClient::from_server_config(server.clone())?;

    // Confirm remote cache validity, query cache config.
    let cache_config = api.get_cache_config(cache_name).await?;

    if let Some(api_endpoint) = &cache_config.api_endpoint {
        // Use delegated API endpoint.
        api.set_endpoint(api_endpoint)?;
    }

    let (sha256, size) = hash_file(&args.file).await?;

    let provenance = resolve_push_provenance(args).await?;

    let request = ArtifactUploadRequest {
        cache: cache_name.to_owned(),
        name: args.name.clone(),
        version: args.version.clone(),
        filename,
        provenance: provenance.clone(),
    };

    let file = tokio::fs::File::open(&args.file).await?;
    let response = api.upload_artifact(&request, &sha256, size, file).await?;

    println!(
        "Uploaded {} {} ({})",
        response.name, response.version, response.filename
    );
    println!("sha256: {}", response.sha256);
    println!("size: {} bytes", response.size);
    if let Some(signature) = &response.signature {
        println!("signature: {}", signature);
    }
    if let Some(provenance) = &response.provenance {
        print_provenance(provenance);
    }

    Ok(())
}

/// Resolves the provenance a push declares (audit A4): the
/// explicit `--provenance-*` values win; `--from-derivation`
/// fills the rest in from the local Nix store. No flags at all
/// declares no provenance, exactly as before provenance
/// existed.
async fn resolve_push_provenance(args: &Push) -> Result<Option<ArtifactProvenance>> {
    let mut provenance = ArtifactProvenance {
        drv_path: args.provenance_drv.clone(),
        store_path: args.provenance_store_path.clone(),
        system: args.provenance_system.clone(),
    };

    if let Some(drv) = &args.from_derivation {
        let resolved = derivation_provenance(drv).await?;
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
/// This is a client-side read of the publisher's own store —
/// the bunker server never runs it (invariant I-7: the cache
/// is a rendezvous, not a computer).
async fn derivation_provenance(drv: &Path) -> Result<ArtifactProvenance> {
    let drv_arg = drv.display().to_string();

    let outputs = run_capture("nix-store", &["--query", "--outputs", &drv_arg]).await?;
    let store_path = outputs
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_owned);

    let show = run_capture("nix", &["derivation", "show", &drv_arg]).await?;
    let system = parse_derivation_system(&show)?;

    Ok(ArtifactProvenance {
        drv_path: Some(drv_arg),
        store_path,
        system,
    })
}

/// Extracts the `system` field from `nix derivation show`
/// output: a JSON object keyed by derivation path.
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

/// Runs a command and captures its stdout, naming the program
/// in every failure.
async fn run_capture(program: &str, args: &[&str]) -> Result<String> {
    let output = tokio::process::Command::new(program)
        .args(args)
        .output()
        .await
        .map_err(|e| anyhow!("could not run {} (is Nix installed?): {}", program, e))?;

    if !output.status.success() {
        return Err(anyhow!(
            "{} {} failed: {}",
            program,
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    Ok(String::from_utf8(output.stdout)?)
}

/// Prints recorded provenance in `key: value` lines.
fn print_provenance(provenance: &ArtifactProvenance) {
    if let Some(drv_path) = &provenance.drv_path {
        println!("provenance drv: {}", drv_path);
    }
    if let Some(store_path) = &provenance.store_path {
        println!("provenance store path: {}", store_path);
    }
    if let Some(system) = &provenance.system {
        println!("provenance system: {}", system);
    }
}

/// Delete an artifact from a cache.
///
/// You need the `delete` permission on the cache.
///
/// The version is named literally: unlike `pull`, `latest` is
/// not resolved, because a delete must name exactly the
/// artifact its caller means. Deleting a version the `latest`
/// pointer names moves the pointer to the newest remaining
/// version of the name. The stored object is removed when no
/// other artifact in the cache shares its contents.
#[derive(Debug, Clone, Parser)]
#[command(disable_version_flag = true)]
struct Rm {
    /// The cache to delete from.
    ///
    /// This can be either `servername:cachename` or `cachename`
    /// when using the default server.
    cache: CacheRef,

    /// Name of the artifact (e.g. `light-show`).
    #[clap(long)]
    name: String,

    /// Version of the artifact (e.g. `1.4.2`). Always a
    /// literal version; `latest` does not resolve here.
    #[clap(long)]
    version: String,

    /// File name of the artifact (e.g. `light-show.tar.gz`).
    #[clap(long)]
    file: String,
}

async fn rm_artifact(args: &Rm) -> Result<()> {
    let config = Config::load()?;
    let (_server_name, server, cache_name) = config.resolve_cache(&args.cache)?;

    let mut api = ApiClient::from_server_config(server.clone())?;

    // Confirm remote cache validity, query cache config.
    let cache_config = api.get_cache_config(cache_name).await?;

    if let Some(api_endpoint) = &cache_config.api_endpoint {
        // Use delegated API endpoint.
        api.set_endpoint(api_endpoint)?;
    }

    api.delete_artifact(cache_name, &args.name, &args.version, &args.file)
        .await?;

    println!("Deleted {} {} ({})", args.name, args.version, args.file);

    Ok(())
}

/// List the artifacts recorded in a cache (audit A2).
///
/// You need the `pull` permission on the cache (public caches
/// grant it to everyone).
///
/// Without `--name`, prints the cache's artifact index: every
/// artifact name with its version count, artifact count, total
/// size and the version its `latest` pointer resolves to.
/// With `--name`, prints that name's artifacts, newest first,
/// with their digests, sizes, retention flags and provenance.
/// Pages are followed automatically: the listing is complete
/// or the command fails — never silently truncated.
#[derive(Debug, Clone, Parser)]
#[command(disable_version_flag = true)]
struct Ls {
    /// The cache to list.
    ///
    /// This can be either `servername:cachename` or `cachename`
    /// when using the default server.
    cache: CacheRef,

    /// List this artifact name's artifacts instead of the
    /// cache index.
    #[clap(long)]
    name: Option<String>,

    /// Only list names starting with this prefix (index only).
    #[clap(long)]
    prefix: Option<String>,
}

async fn ls_artifacts(args: &Ls) -> Result<()> {
    let config = Config::load()?;
    let (_server_name, server, cache_name) = config.resolve_cache(&args.cache)?;

    let mut api = ApiClient::from_server_config(server.clone())?;

    // Confirm remote cache validity, query cache config.
    let cache_config = api.get_cache_config(cache_name).await?;

    if let Some(api_endpoint) = &cache_config.api_endpoint {
        // Use delegated API endpoint.
        api.set_endpoint(api_endpoint)?;
    }

    const PAGE: u64 = 200;

    if let Some(name) = &args.name {
        let mut offset = None;
        loop {
            let page = api
                .list_artifacts(cache_name, name, Some(PAGE), offset)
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
                        println!("    drv: {}", drv_path);
                    }
                    if let Some(store_path) = &provenance.store_path {
                        println!("    store: {}", store_path);
                    }
                    if let Some(system) = &provenance.system {
                        println!("    system: {}", system);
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
            let page = api
                .list_artifact_names(cache_name, args.prefix.as_deref(), Some(PAGE), offset)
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

/// Pin an artifact against retention pruning (`pin`), or
/// return it to the retention policy (`unpin`) (audit A3).
///
/// You need the `configure_cache` permission on the cache.
///
/// A pinned artifact is never pruned by retention, however old
/// it is or however many newer versions of its name exist.
#[derive(Debug, Clone, Parser)]
#[command(disable_version_flag = true)]
struct Pin {
    /// The cache the artifact belongs to.
    ///
    /// This can be either `servername:cachename` or `cachename`
    /// when using the default server.
    cache: CacheRef,

    /// Name of the artifact (e.g. `light-show`).
    #[clap(long)]
    name: String,

    /// Version of the artifact (e.g. `1.4.2`). Always a
    /// literal version; `latest` does not resolve here.
    #[clap(long)]
    version: String,

    /// File name of the artifact (e.g. `light-show.tar.gz`).
    #[clap(long)]
    file: String,
}

async fn pin_artifact(args: &Pin, pinned: bool) -> Result<()> {
    let config = Config::load()?;
    let (_server_name, server, cache_name) = config.resolve_cache(&args.cache)?;

    let mut api = ApiClient::from_server_config(server.clone())?;

    // Confirm remote cache validity, query cache config.
    let cache_config = api.get_cache_config(cache_name).await?;

    if let Some(api_endpoint) = &cache_config.api_endpoint {
        // Use delegated API endpoint.
        api.set_endpoint(api_endpoint)?;
    }

    let entry = api
        .set_artifact_pinned(cache_name, &args.name, &args.version, &args.file, pinned)
        .await?;

    println!(
        "{} {} ({}) pinned={}",
        entry.name, entry.version, entry.filename, entry.pinned
    );

    Ok(())
}

/// Computes the SHA-256 digest and byte count of a file,
/// streaming it in bounded chunks.
async fn hash_file(path: &Path) -> Result<(String, u64)> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut size: u64 = 0;
    let mut buf = vec![0u8; 64 * 1024];

    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }

    Ok((hex::encode(hasher.finalize()), size))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_system_from_derivation_show_output() {
        let json = r#"{"/nix/store/aaaa-widget-1.0.0.drv":{"system":"x86_64-linux","outputs":{}}}"#;
        assert_eq!(
            parse_derivation_system(json).unwrap().as_deref(),
            Some("x86_64-linux")
        );
        assert_eq!(parse_derivation_system("{}").unwrap(), None);
        assert!(parse_derivation_system("not json").is_err());
        assert!(parse_derivation_system("[]").is_err());
    }
}
