use std::path::PathBuf;

use anyhow::{anyhow, Result};
use clap::Parser;
use sea_orm::Database;

use bunker_server::config::Config;
use bunker_server::database::cache_key_migration::migrate_cache_keys;

/// $ bunkeradm migrate-cache-keys
///
/// Moves every cache's classical signing keypair out of the
/// database into the configured `signing.cache-keys-dir`
/// directory (census S-3). Keys are moved, never regenerated:
/// each cache's public key is preserved byte for byte and
/// recorded on its row. Run the database migrations first
/// (`bunkerd --mode db-migrations`) so the `public_key` column
/// exists. The command refuses to run when no cache-keys
/// directory is configured.
#[derive(Debug, Parser)]
pub struct MigrateCacheKeys {
    /// Override the keys directory from the configuration.
    #[clap(long)]
    keys_dir: Option<PathBuf>,
}

pub async fn run(config: Config, args: &MigrateCacheKeys) -> Result<()> {
    let keys_dir = args
        .keys_dir
        .clone()
        .or_else(|| config.signing.cache_keys_dir.clone())
        .ok_or_else(|| {
            anyhow!(
                "no cache-keys directory: set signing.cache-keys-dir in the \
                 configuration or pass --keys-dir"
            )
        })?;

    let database = Database::connect(&config.database.url).await?;

    let report = migrate_cache_keys(&database, &keys_dir).await?;

    for name in &report.moved {
        println!("moved keypair of cache {name:?} to {}", keys_dir.display());
    }
    for name in &report.already_migrated {
        println!("cache {name:?} already in file custody; skipped");
    }
    println!(
        "done: {} moved, {} already migrated",
        report.moved.len(),
        report.already_migrated.len()
    );

    Ok(())
}
