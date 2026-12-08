pub(crate) mod artifacts;
mod cache_config;
mod get_missing_paths;
mod upload_path;

use axum::{
    Router,
    routing::{delete, get, patch, post, put},
};

pub(crate) fn get_router() -> Router {
    Router::new()
        .route("/_api/v1/artifacts", put(artifacts::upload_artifact))
        .route(
            "/_api/v1/artifacts/:cache",
            get(artifacts::list_artifact_names),
        )
        .route(
            "/_api/v1/artifacts/:cache/:name",
            get(artifacts::list_artifacts),
        )
        .route(
            "/_api/v1/artifacts/:cache/:name/:version/:file",
            delete(artifacts::delete_artifact).patch(artifacts::set_artifact_pinned),
        )
        .route(
            "/_api/v1/get-missing-paths",
            post(get_missing_paths::get_missing_paths),
        )
        .route("/_api/v1/upload-path", put(upload_path::upload_path))
        .route(
            "/:cache/bunker-cache-info",
            get(cache_config::get_cache_config),
        )
        .route(
            "/_api/v1/cache-config/:cache",
            get(cache_config::get_cache_config),
        )
        .route(
            "/_api/v1/cache-config/:cache",
            post(cache_config::create_cache),
        )
        .route(
            "/_api/v1/cache-config/:cache",
            patch(cache_config::configure_cache),
        )
        .route(
            "/_api/v1/cache-config/:cache",
            delete(cache_config::destroy_cache),
        )
}
