//! Out-of-box experience: on the first run with no configuration,
//! generates a local SQLite + local-storage setup and a root token.

use std::io::Write;
use std::path::Path;

use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use bunker_common::names::CacheNamePattern;
use bunker_common::token::{SignatureType, Token};
use jwt_simple::algorithms::Ed25519KeyPair;
use jwt_simple::prelude::EdDSAKeyPairLike;

use crate::config::{get_xdg_config_path, get_xdg_data_path};

const TEMPLATE: &str = include_str!("config-template.toml");

pub fn run_oobe() -> Result<()> {
    let config_path = get_xdg_config_path()?;
    if config_path.exists() {
        return Ok(());
    }
    let data_path = get_xdg_data_path()?;

    let db_path = data_path.join("server.db");
    if !db_path.exists() {
        std::fs::File::create(&db_path)?;
    }
    let storage_path = data_path.join("storage");
    std::fs::create_dir_all(&storage_path)?;

    let keypair = Ed25519KeyPair::generate();
    let jwt_secret = BASE64.encode(keypair.to_pem());

    let database_url = format!("sqlite://{}?mode=rwc", db_path.display());
    let generated = TEMPLATE
        .replace("%database_url%", &database_url)
        .replace("%storage_path%", &storage_path.display().to_string())
        .replace("%token_ed25519_secret_base64%", &jwt_secret);

    let mut file = std::fs::File::create(&config_path)?;
    file.write_all(generated.as_bytes())?;

    let exp = (chrono::Utc::now() + chrono::Months::new(24)).timestamp();
    let mut token = Token::new("root".to_string(), exp as u64);
    let permission = token.get_or_insert_permission_mut(CacheNamePattern::new("*")?);
    permission.pull = true;
    permission.push = true;
    permission.delete = true;
    permission.create_cache = true;
    permission.configure_cache = true;
    permission.configure_cache_retention = true;
    permission.destroy_cache = true;
    let signature_type = SignatureType::EdDSA(Box::new(keypair));
    let root_token = token.encode(&signature_type, &None, &None)?;

    eprintln!();
    eprintln!("-----------------");
    eprintln!("Welcome to Bunker!");
    eprintln!();
    eprintln!("A simple setup using SQLite and local storage has been configured for you in:");
    eprintln!();
    eprintln!("    {}", config_path.display());
    eprintln!();
    eprintln!("Run the following command to log into this server:");
    eprintln!();
    eprintln!("    bunker login local http://localhost:8080 {root_token}");
    eprintln!();
    eprintln!("Documentations and guides:");
    eprintln!();
    eprintln!("    https://docs.bunker.rs");
    eprintln!();
    eprintln!("Enjoy!");
    eprintln!("-----------------");
    eprintln!();
    Ok(())
}

pub fn config_path_exists(path: &Path) -> bool {
    path.exists()
}
