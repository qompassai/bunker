//! Cache configuration endpoint.

use crate::api::v1::artifacts::reap_cache_artifact_objects;
use crate::database::entity::cache::{self, write_cache_keypair_file, Entity as Cache};
use crate::database::entity::Json as DbJson;
use crate::error::{ErrorKind, ServerError, ServerResult};
use crate::{RequestState, State};
use anyhow::anyhow;
use axum::extract::{Extension, Json, Path};
use bunker::api::v1::cache_config::{
    ArtifactRetentionConfig, CacheConfig, CreateCacheRequest, KeepLastConfig, KeypairConfig,
    MaxAgeConfig, RetentionPeriodConfig,
};
use bunker::cache::CacheName;
use bunker::signing::NixKeypair;
use chrono::Utc;
use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::ActiveValue::Set;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use tracing::instrument;
/// Persists a cache keypair under the configured custody rules
/// (census S-3), returning the `(keypair, public_key)` column
/// values to store: with a cache-keys directory configured, the
/// private keypair goes to its custody file and the database
/// keeps only the public key; without one, the keypair keeps the
/// legacy database custody and no public key is recorded.
fn persist_keypair(
    state: &State,
    cache_name: &CacheName,
    keypair: &NixKeypair,
) -> ServerResult<(String, Option<String>)> {
    match &state.config().signing.cache_keys_dir {
        Some(dir) => {
            write_cache_keypair_file(dir, cache_name.as_str(), keypair)?;
            Ok((String::new(), Some(keypair.export_public_key())))
        }
        None => Ok((keypair.export_keypair(), None)),
    }
}

#[instrument(skip_all, fields(cache_name))]
pub(crate) async fn get_cache_config(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
) -> ServerResult<Json<CacheConfig>> {
    let database = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(database, &cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;
    // F-1: `public_key` is always the cache's classical Ed25519 key —
    // the only key a stock Nix client can use. The hybrid key, when
    // configured, is served additionally under `hybrid_public_key`.
    let public_key = cache.public_key_from(state.config().signing.cache_keys_dir.as_deref())?;
    let hybrid_public_key = state
        .config()
        .hybrid_keypair()
        .map(|hybrid_keypair| hybrid_keypair.export_public_key());
    let retention_period_config = if let Some(period) = cache.retention_period {
        RetentionPeriodConfig::Period(period as u32)
    } else {
        RetentionPeriodConfig::Global
    };
    // The artifact retention policy (audit A3) is served only
    // when the cache carries one of its own: a cache without a
    // per-cache policy serves exactly the config shape it
    // served before the policy existed, and a consumer reads
    // the absent field as "inherits the server defaults".
    let artifact_retention = if cache.artifact_retention_keep_last.is_some()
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
    };
    Ok(Json(CacheConfig {
        substituter_endpoint: Some(req_state.substituter_endpoint(cache_name)?),
        api_endpoint: Some(req_state.api_endpoint()?),
        keypair: None,
        public_key: Some(public_key),
        hybrid_public_key,
        is_public: Some(cache.is_public),
        store_dir: Some(cache.store_dir),
        priority: Some(cache.priority),
        upstream_cache_key_names: Some(cache.upstream_cache_key_names.0),
        retention_period: Some(retention_period_config),
        artifact_retention,
    }))
}
#[instrument(skip_all, fields(cache_name, payload))]
pub(crate) async fn configure_cache(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
    Json(payload): Json<CacheConfig>,
) -> ServerResult<()> {
    let database = state.database().await?;
    let (cache, permission) = req_state
        .auth
        .auth_cache(database, &cache_name, |cache, permission| {
            permission.require_configure_cache()?;
            Ok((cache, permission.clone()))
        })
        .await?;

    let mut update = cache::ActiveModel {
        id: Set(cache.id),
        ..Default::default()
    };

    let mut modified = false;

    if let Some(keypair_cfg) = payload.keypair {
        let keypair = match keypair_cfg {
            KeypairConfig::Generate => NixKeypair::generate(cache_name.as_str())?,
            KeypairConfig::Keypair(k) => k,
        };
        let (db_keypair, public_key) = persist_keypair(&state, &cache_name, &keypair)?;
        update.keypair = Set(db_keypair);
        update.public_key = Set(public_key);
        modified = true;
    }
    if let Some(is_public) = payload.is_public {
        update.is_public = Set(is_public);
        modified = true;
    }
    if let Some(store_dir) = payload.store_dir {
        update.store_dir = Set(store_dir);
        modified = true;
    }
    if let Some(priority) = payload.priority {
        update.priority = Set(priority);
        modified = true;
    }
    if let Some(upstream_cache_key_names) = payload.upstream_cache_key_names {
        update.upstream_cache_key_names = Set(DbJson(upstream_cache_key_names));
        modified = true;
    }
    if let Some(retention_period_config) = payload.retention_period {
        permission.require_configure_cache_retention()?;

        match retention_period_config {
            RetentionPeriodConfig::Global => {
                update.retention_period = Set(None);
            }
            RetentionPeriodConfig::Period(period) => {
                update.retention_period =
                    Set(Some(period.try_into().map_err(|_| {
                        ErrorKind::RequestError(anyhow!("Invalid retention period"))
                    })?));
            }
        }

        modified = true;
    }
    if let Some(artifact_retention) = payload.artifact_retention {
        // The artifact retention policy is retention
        // configuration, so it takes the retention permission —
        // the same split the path-info retention period uses:
        // holding `configure_cache` alone does not entitle a
        // token to decide what the cache keeps (audit A3).
        permission.require_configure_cache_retention()?;

        if let Some(keep_last) = artifact_retention.keep_last {
            match keep_last {
                KeepLastConfig::Global => {
                    update.artifact_retention_keep_last = Set(None);
                }
                KeepLastConfig::Count(count) => {
                    update.artifact_retention_keep_last = Set(Some(count.try_into().map_err(
                        |_| ErrorKind::RequestError(anyhow!("Invalid artifact keep-last count")),
                    )?));
                }
            }

            modified = true;
        }
        if let Some(max_age) = artifact_retention.max_age {
            match max_age {
                MaxAgeConfig::Global => {
                    update.artifact_retention_max_age_seconds = Set(None);
                }
                MaxAgeConfig::Seconds(seconds) => {
                    update.artifact_retention_max_age_seconds =
                        Set(Some(seconds.try_into().map_err(|_| {
                            ErrorKind::RequestError(anyhow!("Invalid artifact max age"))
                        })?));
                }
            }

            modified = true;
        }
    }
    if modified {
        Cache::update(update)
            .exec(database)
            .await
            .map_err(ServerError::database_error)?;

        Ok(())
    } else {
        Err(ErrorKind::RequestError(anyhow!("No modifiable fields were set.")).into())
    }
}
#[instrument(skip_all, fields(cache_name))]
pub(crate) async fn destroy_cache(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
) -> ServerResult<()> {
    let database = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(database, &cache_name, |cache, permission| {
            permission.require_destroy_cache()?;
            Ok(cache)
        })
        .await?;

    if state.config.soft_delete_caches {
        // Perform soft deletion
        let deletion = Cache::update_many()
            .col_expr(cache::Column::DeletedAt, Expr::value(Some(Utc::now())))
            .filter(cache::Column::Id.eq(cache.id))
            .filter(cache::Column::DeletedAt.is_null())
            .exec(database)
            .await
            .map_err(ServerError::database_error)?;

        if deletion.rows_affected == 0 {
            Err(ErrorKind::NoSuchCache.into())
        } else {
            Ok(())
        }
    } else {
        // Hard destruction removes the cache's rows — the
        // artifact rows follow by foreign-key cascade — but
        // storage objects are not rows, and garbage collection
        // never sees artifacts. Reap the objects first, while
        // the rows that name them still exist; the reap is
        // best-effort per object (failures are logged there),
        // because the reverse order would orphan every object
        // whose row vanished first.
        //
        // An already soft-deleted cache keeps the existing
        // behavior exactly — the deletion below reports
        // NoSuchCache for it — so its objects are reaped only
        // when this delete will actually remove the rows.
        if cache.deleted_at.is_none() {
            let storage = state.storage().await?;
            reap_cache_artifact_objects(database, storage.as_ref().as_ref(), cache.id).await?;
        }

        let deletion = Cache::delete_many()
            .filter(cache::Column::Id.eq(cache.id))
            .filter(cache::Column::DeletedAt.is_null())
            .exec(database)
            .await
            .map_err(ServerError::database_error)?;

        if deletion.rows_affected == 0 {
            Err(ErrorKind::NoSuchCache.into())
        } else {
            Ok(())
        }
    }
}
#[instrument(skip_all, fields(cache_name, payload))]
pub(crate) async fn create_cache(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
    Json(payload): Json<CreateCacheRequest>,
) -> ServerResult<()> {
    let permission = req_state.auth.get_permission_for_cache(&cache_name, false);
    permission.require_create_cache()?;

    let database = state.database().await?;

    let keypair = match payload.keypair {
        KeypairConfig::Generate => NixKeypair::generate(cache_name.as_str())?,
        KeypairConfig::Keypair(k) => k,
    };
    let (db_keypair, public_key) = persist_keypair(&state, &cache_name, &keypair)?;

    let num_inserted = Cache::insert(cache::ActiveModel {
        name: Set(cache_name.to_string()),
        keypair: Set(db_keypair),
        public_key: Set(public_key),
        is_public: Set(payload.is_public),
        store_dir: Set(payload.store_dir),
        priority: Set(payload.priority),
        upstream_cache_key_names: Set(DbJson(payload.upstream_cache_key_names)),
        created_at: Set(Utc::now()),
        ..Default::default()
    })
    .on_conflict(
        OnConflict::column(cache::Column::Name)
            .do_nothing()
            .to_owned(),
    )
    .exec_without_returning(database)
    .await
    .map_err(ServerError::database_error)?;

    if num_inserted == 0 {
        Err(ErrorKind::CacheAlreadyExists.into())
    } else {
        Ok(())
    }
}
