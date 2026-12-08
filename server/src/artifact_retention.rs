//! Artifact retention (audit A3).
//!
//! The artifact store records release binaries next to the Nix
//! binary cache data, and before this module nothing ever
//! pruned it: a cache's artifacts grew without bound. Retention
//! is the pruning mechanism, and it is deliberately shaped like
//! the rest of the system's destructive surface:
//!
//! - **Policy is data, resolved per cache.** A cache may carry
//!   its own keep-last count and max age (set through the
//!   cache-config API, under the retention permission); unset
//!   dimensions inherit the server-wide `[artifacts]` defaults;
//!   an explicit zero disables a dimension. With no dimension
//!   in force, nothing is ever pruned.
//! - **Two dimensions, conjunctive.** An artifact is eligible
//!   only when *every* configured dimension says prune: it is
//!   beyond the newest `keep_last` versions of its name *and*
//!   older than the max age. Either dimension alone restrains
//!   the other.
//! - **Exemptions are absolute.** The artifact a name's
//!   `latest` pointer names is never eligible — pruning must
//!   not move what `latest` serves — and neither is an artifact
//!   an operator has pinned.
//! - **Pruning is an explicit, logged act.** The periodic
//!   garbage collector runs the policy as one of its steps, and
//!   `bunkeradm artifact-retention` runs the same plan for one
//!   cache on demand — dry-run by default, deleting only under
//!   `--apply`. Every pruned artifact is logged by name,
//!   version and filename.
//! - **Deletion is the delete endpoint's deletion.** Eligible
//!   artifacts are removed through
//!   [`delete_artifact_record`], so the `latest` pointer is
//!   settled and a stored object survives while any recorded
//!   artifact still references its digest (invariant I-6).
//!   Retention can therefore never delete an artifact a live
//!   cache reference still needs: the pointer's target is
//!   exempt outright, and shared content is reference-counted.
//!
//! The cache remains a rendezvous, not a computer (invariant
//! I-7): retention reads recorded metadata and deletes recorded
//! artifacts; it builds nothing and executes nothing.

use std::collections::{HashMap, HashSet};

use anyhow::anyhow;
use bunker::cache::CacheName;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter};
use tracing::instrument;

use crate::api::v1::artifacts::delete_artifact_record;
use crate::config::{ArtifactsConfig, Config};
use crate::database::entity::artifact::{self, Entity as Artifact};
use crate::database::entity::artifact_latest::{self, Entity as ArtifactLatest};
use crate::database::entity::cache::{self, Entity as Cache};
use crate::error::ServerResult;
use crate::storage::StorageBackend;
use crate::StateInner;

/// A resolved artifact retention policy: the dimensions in
/// force for one cache, after per-cache values and server
/// defaults have been combined.
///
/// A dimension that is `None` does not restrain pruning
/// because it is *off*, not because it is satisfied — the
/// distinction is [`ArtifactRetentionPolicy::is_configured`]:
/// with both dimensions off, nothing is eligible at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactRetentionPolicy {
    /// Keep this many newest versions of each artifact name.
    pub keep_last: Option<u32>,

    /// Prune artifacts recorded more than this many seconds
    /// ago.
    pub max_age_seconds: Option<u64>,
}

impl ArtifactRetentionPolicy {
    /// Whether any dimension is in force. An unconfigured
    /// policy prunes nothing.
    pub fn is_configured(&self) -> bool {
        self.keep_last.is_some() || self.max_age_seconds.is_some()
    }
}

/// Resolves the retention policy in force for one cache.
///
/// A per-cache value wins over the server default; an explicit
/// per-cache zero disables the dimension for that cache even
/// when a default exists. A negative column value cannot be
/// produced through the API (values arrive as unsigned and are
/// range-checked on write); if one is ever read, the dimension
/// is treated as disabled rather than as a licence to prune.
pub fn resolve_policy(
    cache: &cache::Model,
    defaults: &ArtifactsConfig,
) -> ArtifactRetentionPolicy {
    let keep_last = match cache.artifact_retention_keep_last {
        Some(0) => None,
        Some(count) if count > 0 => Some(count as u32),
        Some(_) => None,
        None => (defaults.default_keep_last > 0).then_some(defaults.default_keep_last),
    };
    let max_age_seconds = match cache.artifact_retention_max_age_seconds {
        Some(0) => None,
        Some(seconds) if seconds > 0 => Some(seconds as u64),
        Some(_) => None,
        None => {
            let default = defaults.default_max_age;
            if default.is_zero() {
                None
            } else {
                Some(default.as_secs())
            }
        }
    };

    ArtifactRetentionPolicy {
        keep_last,
        max_age_seconds,
    }
}

/// Selects the artifacts a policy makes eligible for pruning.
///
/// Pure: the caller supplies the cache's recorded artifacts,
/// the ids its `latest` pointers name, the resolved policy and
/// the current time, and gets back the eligible artifact ids in
/// ascending order. Eligibility is decided per artifact name:
///
/// - the version rank is by recording order (highest artifact
///   id is the newest version of the name);
/// - an artifact is eligible only when every configured
///   dimension says prune — its rank exceeds `keep_last` *and*
///   it was recorded before the max-age cutoff;
/// - a pinned artifact, and the artifact a `latest` pointer
///   names, are never eligible.
pub fn select_eligible(
    artifacts: &[artifact::Model],
    latest_ids: &HashSet<i64>,
    policy: &ArtifactRetentionPolicy,
    now: DateTime<Utc>,
) -> Vec<i64> {
    if !policy.is_configured() {
        return Vec::new();
    }

    let cutoff = policy
        .max_age_seconds
        .map(|seconds| now - ChronoDuration::seconds(i64::try_from(seconds).unwrap_or(i64::MAX)));

    let mut by_name: HashMap<&str, Vec<&artifact::Model>> = HashMap::new();
    for artifact in artifacts {
        by_name.entry(artifact.name.as_str()).or_default().push(artifact);
    }

    let mut eligible = Vec::new();
    for group in by_name.values_mut() {
        group.sort_by_key(|artifact| std::cmp::Reverse(artifact.id));
        for (index, artifact) in group.iter().enumerate() {
            if artifact.pinned || latest_ids.contains(&artifact.id) {
                continue;
            }
            let rank = index as u64 + 1;
            let beyond_keep_last = policy
                .keep_last
                .is_none_or(|keep_last| rank > u64::from(keep_last));
            let beyond_max_age = cutoff.is_none_or(|cutoff| artifact.created_at < cutoff);
            if beyond_keep_last && beyond_max_age {
                eligible.push(artifact.id);
            }
        }
    }

    eligible.sort_unstable();
    eligible
}

/// Computes the pruning plan for one cache: the recorded
/// artifacts its resolved policy makes eligible, in ascending
/// id order. Reads only; deletes nothing.
pub async fn plan_cache_retention(
    database: &DatabaseConnection,
    cache_id: i64,
    policy: &ArtifactRetentionPolicy,
    now: DateTime<Utc>,
) -> ServerResult<Vec<artifact::Model>> {
    if !policy.is_configured() {
        return Ok(Vec::new());
    }

    let artifacts = Artifact::find()
        .filter(artifact::Column::CacheId.eq(cache_id))
        .all(database)
        .await
        .map_err(crate::error::ServerError::database_error)?;

    let pointers = ArtifactLatest::find()
        .filter(artifact_latest::Column::CacheId.eq(cache_id))
        .all(database)
        .await
        .map_err(crate::error::ServerError::database_error)?;
    let latest_ids: HashSet<i64> = pointers
        .iter()
        .map(|pointer| pointer.latest_artifact_id)
        .collect();

    let eligible_ids = select_eligible(&artifacts, &latest_ids, policy, now);
    let mut by_id: HashMap<i64, artifact::Model> =
        artifacts.into_iter().map(|artifact| (artifact.id, artifact)).collect();

    Ok(eligible_ids
        .into_iter()
        .filter_map(|id| by_id.remove(&id))
        .collect())
}

/// Deletes every artifact in a plan, through the one deletion
/// path recorded artifacts have
/// ([`delete_artifact_record`]), logging each pruned artifact.
async fn apply_plan(
    database: &DatabaseConnection,
    storage: &dyn StorageBackend,
    cache_id: i64,
    cache_name: &str,
    plan: &[artifact::Model],
) -> ServerResult<()> {
    for artifact in plan {
        delete_artifact_record(database, storage, cache_id, artifact).await?;
        tracing::info!(
            "Artifact retention pruned {} {} ({}) from cache {}",
            artifact.name,
            artifact.version,
            artifact.filename,
            cache_name
        );
    }

    Ok(())
}

/// The outcome of one retention pass over all caches.
#[derive(Debug, Default)]
pub struct ArtifactRetentionReport {
    /// One entry per cache that had artifacts pruned, with the
    /// pruned artifacts' `name version (filename)` labels.
    pub pruned: Vec<(String, Vec<String>)>,
}

/// Runs one retention pass over every cache, as the garbage
/// collector's artifact step.
///
/// Per-cache failures are logged and do not stop the pass: one
/// cache's corrupt row must not exempt every other cache from
/// its policy. Caches with no policy in force are skipped.
#[instrument(skip_all)]
pub async fn run_artifact_retention_gc(
    database: &DatabaseConnection,
    storage: &dyn StorageBackend,
    defaults: &ArtifactsConfig,
) -> ArtifactRetentionReport {
    let mut report = ArtifactRetentionReport::default();

    let caches = match Cache::find()
        .filter(cache::Column::DeletedAt.is_null())
        .all(database)
        .await
    {
        Ok(caches) => caches,
        Err(e) => {
            tracing::warn!("Artifact retention could not list caches: {}", e);
            return report;
        }
    };

    for cache in &caches {
        let policy = resolve_policy(cache, defaults);
        if !policy.is_configured() {
            continue;
        }

        let plan = match plan_cache_retention(database, cache.id, &policy, Utc::now()).await {
            Ok(plan) => plan,
            Err(e) => {
                tracing::warn!(
                    "Artifact retention could not plan cache {}: {}",
                    cache.name,
                    e
                );
                continue;
            }
        };
        if plan.is_empty() {
            continue;
        }

        match apply_plan(database, storage, cache.id, &cache.name, &plan).await {
            Ok(()) => {
                report.pruned.push((
                    cache.name.clone(),
                    plan.iter()
                        .map(|artifact| {
                            format!(
                                "{} {} ({})",
                                artifact.name, artifact.version, artifact.filename
                            )
                        })
                        .collect(),
                ));
            }
            Err(e) => {
                tracing::warn!(
                    "Artifact retention failed for cache {}: {}",
                    cache.name,
                    e
                );
            }
        }
    }

    report
}

/// Runs the retention plan for one named cache against a full
/// server configuration, as the `bunkeradm artifact-retention`
/// operator command drives it.
///
/// Dry-run unless `apply` is set: the returned text names the
/// policy in force and exactly the artifacts the plan selects,
/// so an operator reads the same set a real run would remove —
/// and with `apply`, the set it did remove.
pub async fn run_with_config(
    config: Config,
    cache_name: &CacheName,
    apply: bool,
) -> anyhow::Result<String> {
    let state = StateInner::new(config).await;
    let database = state.database().await?;
    let storage = state.storage().await?;

    let cache = Cache::find()
        .filter(cache::Column::Name.eq(cache_name.as_str()))
        .filter(cache::Column::DeletedAt.is_null())
        .one(database)
        .await
        .map_err(crate::error::ServerError::database_error)?
        .ok_or_else(|| anyhow!("no such cache: {}", cache_name.as_str()))?;

    let policy = resolve_policy(&cache, &state.config().artifacts);
    let plan = plan_cache_retention(database, cache.id, &policy, Utc::now()).await?;

    let mut out = String::new();
    out.push_str(&format!("cache: {}\n", cache.name));
    out.push_str(&format!(
        "policy: keep_last={:?}, max_age_seconds={:?}\n",
        policy.keep_last, policy.max_age_seconds
    ));
    out.push_str(&format!(
        "mode: {}\n",
        if apply { "apply" } else { "dry-run" }
    ));
    out.push_str(&format!("eligible: {} artifact(s)\n", plan.len()));
    for artifact in &plan {
        out.push_str(&format!(
            "  - {} {} ({}) sha256={} size={} recorded={}\n",
            artifact.name,
            artifact.version,
            artifact.filename,
            hex::encode(&artifact.sha256),
            artifact.size,
            artifact.created_at.to_rfc3339()
        ));
    }

    if apply {
        apply_plan(database, storage.as_ref().as_ref(), cache.id, &cache.name, &plan).await?;
        out.push_str(&format!("pruned: {} artifact(s)\n", plan.len()));
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2027-01-15T08:00:00Z, the fixed "now" of the selection
    /// tests.
    fn now() -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).unwrap()
    }

    fn model(id: i64, name: &str, age_seconds: i64, pinned: bool) -> artifact::Model {
        artifact::Model {
            id,
            cache_id: 1,
            name: name.to_owned(),
            version: format!("{id}.0.0"),
            filename: format!("{name}-{id}.tar.gz"),
            size: 10,
            sha256: vec![0u8; 32],
            content_type: "application/gzip".to_owned(),
            signature: None,
            provenance_drv_path: None,
            provenance_store_path: None,
            provenance_system: None,
            pinned,
            created_at: now() - ChronoDuration::seconds(age_seconds),
            updated_at: now(),
        }
    }

    fn policy(keep_last: Option<u32>, max_age_seconds: Option<u64>) -> ArtifactRetentionPolicy {
        ArtifactRetentionPolicy {
            keep_last,
            max_age_seconds,
        }
    }

    #[test]
    fn unconfigured_policy_prunes_nothing() {
        let artifacts = vec![model(1, "widget", 999_999, false)];
        assert!(select_eligible(&artifacts, &HashSet::new(), &policy(None, None), now()).is_empty());
    }

    #[test]
    fn keep_last_prunes_all_but_the_newest_versions() {
        // Four versions of one name, recorded oldest (id 1) to
        // newest (id 4); keep the newest two.
        let artifacts: Vec<_> = (1..=4).map(|id| model(id, "widget", 0, false)).collect();
        let eligible = select_eligible(&artifacts, &HashSet::new(), &policy(Some(2), None), now());
        assert_eq!(eligible, vec![1, 2]);
    }

    #[test]
    fn max_age_prunes_only_artifacts_older_than_the_cutoff() {
        let artifacts = vec![
            model(1, "widget", 100_000, false),
            model(2, "widget", 10, false),
        ];
        let eligible =
            select_eligible(&artifacts, &HashSet::new(), &policy(None, Some(3_600)), now());
        assert_eq!(eligible, vec![1]);
    }

    #[test]
    fn dimensions_are_conjunctive() {
        // keep_last=1 alone would prune ids 1 and 2; max_age
        // alone would prune ids 1 and 3 (both old). Together
        // they prune only id 1: id 2 is beyond keep-last but
        // young, id 3 is the newest (rank 1) though old.
        let artifacts = vec![
            model(1, "widget", 100_000, false),
            model(2, "widget", 10, false),
            model(3, "widget", 100_000, false),
        ];
        let eligible =
            select_eligible(&artifacts, &HashSet::new(), &policy(Some(1), Some(3_600)), now());
        assert_eq!(eligible, vec![1]);
    }

    #[test]
    fn pinned_and_latest_pointed_artifacts_are_exempt() {
        // Both dimensions at their most aggressive: everything
        // old and beyond the first version is eligible — except
        // the pinned artifact (id 1) and the one the `latest`
        // pointer names (id 2, an old version kept alive by the
        // pointer).
        let artifacts = vec![
            model(1, "widget", 100_000, true),
            model(2, "widget", 100_000, false),
            model(3, "widget", 100_000, false),
            model(4, "widget", 100_000, false),
        ];
        let latest: HashSet<i64> = [2].into_iter().collect();
        let eligible = select_eligible(&artifacts, &latest, &policy(Some(1), Some(3_600)), now());
        assert_eq!(eligible, vec![3]);
    }

    #[test]
    fn ranks_are_per_name() {
        // Two names interleaved by id: each name's newest
        // version survives keep_last=1.
        let artifacts = vec![
            model(1, "widget", 0, false),
            model(2, "gadget", 0, false),
            model(3, "widget", 0, false),
            model(4, "gadget", 0, false),
        ];
        let eligible = select_eligible(&artifacts, &HashSet::new(), &policy(Some(1), None), now());
        assert_eq!(eligible, vec![1, 2]);
    }
}
