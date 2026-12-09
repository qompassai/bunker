use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};

use bunker_common::names::CacheNamePattern;
use bunker_common::token::Token;
use bunker_common::{HybridKeypair, SlhDsaKeypair};
use bunker_server::config::{load_config, read_hybrid_keypair_file, read_sphincs_keypair_file};
use bunker_server::custody::migrate_cache_keys;
use bunker_server::db::Db;

#[derive(Debug, Parser)]
#[command(name = "bunkeradm", version, about = "Bunker server administration")]
struct Opts {
    /// Path to the server configuration file.
    #[arg(short = 'f', long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generates a new hybrid signing key and prints it to stdout.
    GenerateHybridKey {
        /// Name of the key (e.g. `my-cache-1`).
        #[arg(long)]
        name: String,
    },
    /// Creates a new token signed with the configured JWT secret.
    MakeToken(Box<MakeTokenArgs>),
    /// Prints the hybrid public key for a hybrid secret key file.
    ShowHybridPublicKey {
        /// Path to the hybrid secret key file.
        secret_file: PathBuf,
    },
    /// Generates a new SPHINCS+ (SLH-DSA) signing key and prints it to stdout.
    GenerateSphincsKey {
        /// Name of the key (e.g. `my-cache-sphincs-1`).
        #[arg(long)]
        name: String,
    },
    /// Prints the SPHINCS+ public key for a SPHINCS+ secret key file.
    ShowSphincsPublicKey {
        /// Path to the SPHINCS+ secret key file.
        secret_file: PathBuf,
    },
    /// Moves per-cache private keys from the database into 0600
    /// files under the configured signing.cache-keys-dir.
    MigrateCacheKeys,
    /// Runs the artifact retention plan (follow-ons A3): names
    /// the policy in force — the cache's own values where set,
    /// the `[artifacts]` defaults otherwise — and exactly the
    /// artifacts the policy makes eligible for pruning. Pinned
    /// artifacts and the artifacts the `latest` pointers name are
    /// never eligible.
    ///
    /// The default mode is a dry run: nothing is deleted. Pass
    /// `--apply` to delete exactly the named set, through the
    /// same deletion path the delete endpoint uses.
    ArtifactRetention {
        /// The cache to run retention for. Without this flag the
        /// plan runs for every cache.
        #[arg(long)]
        cache: Option<String>,
        /// Delete the eligible artifacts. Without this flag the
        /// command is a dry run and deletes nothing.
        #[arg(long)]
        apply: bool,
    },
}

#[derive(Debug, clap::Args)]
struct MakeTokenArgs {
    /// Subject of the token.
    #[arg(long)]
    sub: String,

    /// How long the token is valid for (e.g. "1 year", "30 days").
    #[arg(long)]
    validity: humantime::Duration,

    /// Dump the claims instead of printing the encoded token.
    #[arg(long)]
    dump_claims: bool,

    /// Cache patterns to grant pull permission to.
    #[arg(long, value_name = "PATTERN")]
    pull: Vec<CacheNamePattern>,
    /// Cache patterns to grant push permission to.
    #[arg(long, value_name = "PATTERN")]
    push: Vec<CacheNamePattern>,
    /// Cache patterns to grant delete permission to.
    #[arg(long, value_name = "PATTERN")]
    delete: Vec<CacheNamePattern>,
    /// Cache patterns to grant create-cache permission to.
    #[arg(long, value_name = "PATTERN")]
    create_cache: Vec<CacheNamePattern>,
    /// Cache patterns to grant configure-cache permission to.
    #[arg(long, value_name = "PATTERN")]
    configure_cache: Vec<CacheNamePattern>,
    /// Cache patterns to grant configure-cache-retention permission to.
    #[arg(long, value_name = "PATTERN")]
    configure_cache_retention: Vec<CacheNamePattern>,
    /// Cache patterns to grant destroy-cache permission to.
    #[arg(long, value_name = "PATTERN")]
    destroy_cache: Vec<CacheNamePattern>,
}

fn main() -> Result<()> {
    let opts = Opts::parse();
    match opts.command {
        Command::GenerateHybridKey { name } => {
            let keypair = HybridKeypair::generate(&name)
                .map_err(|e| anyhow!("Failed to generate hybrid key: {e}"))?;
            println!("{}", keypair.export_keypair());
            Ok(())
        }
        Command::ShowHybridPublicKey { secret_file } => {
            let keypair = read_hybrid_keypair_file(&secret_file)?;
            println!("{}", keypair.to_public_key().export());
            Ok(())
        }
        Command::GenerateSphincsKey { name } => {
            let keypair = SlhDsaKeypair::generate(&name)
                .map_err(|e| anyhow!("Failed to generate SPHINCS+ key: {e}"))?;
            println!("{}", keypair.export_keypair());
            Ok(())
        }
        Command::ShowSphincsPublicKey { secret_file } => {
            let keypair = read_sphincs_keypair_file(&secret_file)?;
            println!("{}", keypair.to_public_key().export());
            Ok(())
        }
        Command::ArtifactRetention { cache, apply } => {
            let config = load_config(opts.config.as_deref(), false)?;
            let runtime = tokio::runtime::Runtime::new()?;
            let report = runtime.block_on(bunker_server::retention::run_with_config(
                &config,
                cache.as_deref(),
                apply,
            ))?;
            print!("{report}");
            Ok(())
        }
        Command::MigrateCacheKeys => {
            let config = load_config(opts.config.as_deref(), false)?;
            let dir = config.signing.cache_keys_dir.clone().ok_or_else(|| {
                anyhow!("signing.cache-keys-dir is not configured; set it before migrating cache keys")
            })?;
            let db = Db::open(&config.database.url)?;
            db.migrate()?;
            let report = migrate_cache_keys(&db, &dir)?;
            for name in &report.moved {
                println!("moved: {name}");
            }
            for name in &report.already_migrated {
                println!("already in file custody: {name}");
            }
            println!("{} moved, {} already in file custody", report.moved.len(), report.already_migrated.len());
            Ok(())
        }
        Command::MakeToken(args) => {
            let config = load_config(opts.config.as_deref(), false)?;
            let exp = (SystemTime::now() + *args.validity).duration_since(UNIX_EPOCH)?;
            let mut token = Token::new(args.sub.clone(), exp.as_secs());
            for pattern in &args.pull {
                token.get_or_insert_permission_mut(pattern.clone()).pull = true;
            }
            for pattern in &args.push {
                token.get_or_insert_permission_mut(pattern.clone()).push = true;
            }
            for pattern in &args.delete {
                token.get_or_insert_permission_mut(pattern.clone()).delete = true;
            }
            for pattern in &args.create_cache {
                token
                    .get_or_insert_permission_mut(pattern.clone())
                    .create_cache = true;
            }
            for pattern in &args.configure_cache {
                token
                    .get_or_insert_permission_mut(pattern.clone())
                    .configure_cache = true;
            }
            for pattern in &args.configure_cache_retention {
                token
                    .get_or_insert_permission_mut(pattern.clone())
                    .configure_cache_retention = true;
            }
            for pattern in &args.destroy_cache {
                token
                    .get_or_insert_permission_mut(pattern.clone())
                    .destroy_cache = true;
            }
            if args.dump_claims {
                println!("{}", serde_json::to_string(token.opaque_claims())?);
            } else {
                let encoded = token.encode(
                    &config.jwt.signing,
                    &config.jwt.token_bound_issuer,
                    &config.jwt.token_bound_audiences,
                )?;
                println!("{encoded}");
            }
            Ok(())
        }
    }
}
