use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, ValueEnum};

use bunker_server::config::load_config;

#[derive(Debug, Parser)]
#[command(name = "bunkerd", version, about = "Bunker server")]
struct Opts {
    /// Path to the configuration file.
    #[arg(short = 'f', long)]
    config: Option<PathBuf>,

    /// Listen address, overriding the configuration file.
    #[arg(short, long)]
    listen: Option<SocketAddr>,

    /// Server mode.
    #[arg(long, value_enum, default_value_t = ServerMode::Monolithic)]
    mode: ServerMode,

    /// Enable the tokio console.
    #[arg(long)]
    tokio_console: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ServerMode {
    Monolithic,
    ApiServer,
    GarbageCollector,
    DbMigrations,
    GarbageCollectorOnce,
    CheckConfig,
}

#[tokio::main]
async fn main() -> Result<()> {
    let opts = Opts::parse();
    let build_type = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    eprintln!("Bunker Server {} ({build_type})", env!("CARGO_PKG_VERSION"));

    let allow_oobe = matches!(opts.mode, ServerMode::Monolithic);
    let config = load_config(opts.config.as_deref(), allow_oobe)?;

    match opts.mode {
        ServerMode::Monolithic => {
            bunker_server::run_migrations(&config).await?;
            let config_api = config.clone();
            let api = tokio::spawn(async move {
                bunker_server::run_api_server(&config_api, opts.listen).await
            });
            let config_gc = config.clone();
            let gc = tokio::spawn(async move {
                let state_db = bunker_server::db::Db::open(&config_gc.database.url)?;
                let storage = bunker_server::storage::Storage::new(&config_gc.storage).await?;
                bunker_server::gc::run_loop(
                    std::sync::Arc::new(config_gc),
                    std::sync::Arc::new(state_db),
                    std::sync::Arc::new(storage),
                )
                .await;
                Ok::<(), anyhow::Error>(())
            });
            tokio::select! {
                r = api => r?,
                r = gc => r?,
            }?;
            Ok(())
        }
        ServerMode::ApiServer => bunker_server::run_api_server(&config, opts.listen).await,
        ServerMode::GarbageCollector => bunker_server::run_garbage_collection(&config).await,
        ServerMode::GarbageCollectorOnce => {
            bunker_server::run_migrations(&config).await?;
            bunker_server::run_garbage_collection_once(&config).await
        }
        ServerMode::DbMigrations => bunker_server::run_migrations(&config).await,
        ServerMode::CheckConfig => Ok(()),
    }
}
