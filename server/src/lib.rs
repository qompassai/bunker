pub mod app;
pub mod artifacts;
pub mod config;
pub mod custody;
pub mod db;
pub mod gc;
pub mod oobe;
pub mod retention;
pub mod storage;

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;

use crate::app::AppState;
use crate::config::Config;
use crate::db::Db;
use crate::storage::Storage;

async fn make_state(config: &Config) -> Result<AppState> {
    let db = Db::open(&config.database.url)?;
    db.migrate()?;
    let storage = Storage::new(&config.storage).await?;
    Ok(AppState {
        config: Arc::new(config.clone()),
        db: Arc::new(db),
        storage: Arc::new(storage),
    })
}

pub async fn run_migrations(config: &Config) -> Result<()> {
    let db = Db::open(&config.database.url)?;
    db.migrate()?;
    Ok(())
}

pub async fn run_api_server(config: &Config, listen_override: Option<SocketAddr>) -> Result<()> {
    let state = Arc::new(make_state(config).await?);
    if config.database.heartbeat {
        let db = state.db.clone();
        tokio::spawn(async move {
            loop {
                if let Err(e) = db.heartbeat() {
                    eprintln!("Database heartbeat failed: {e}");
                }
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            }
        });
    }
    let listen = listen_override.unwrap_or(config.listen);
    let listener = tokio::net::TcpListener::bind(listen).await?;
    eprintln!("Listening on {listen}");
    axum::serve(listener, app::router(state)).await?;
    Ok(())
}

pub async fn run_garbage_collection_once(config: &Config) -> Result<()> {
    let state = make_state(config).await?;
    state.db.migrate()?;
    gc::run_once(config, &state.db, &state.storage).await
}

pub async fn run_garbage_collection(config: &Config) -> Result<()> {
    let state = Arc::new(make_state(config).await?);
    state.db.migrate()?;
    gc::run_loop(
        state.config.clone(),
        state.db.clone(),
        state.storage.clone(),
    )
    .await;
    Ok(())
}
