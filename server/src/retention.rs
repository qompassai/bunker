//! Artifact retention (follow-ons A3), ported behaviorally from
//! the follow-ons branch at `8777455` and re-expressed in this
//! tree's idiom (rusqlite `Db`, file-custody keys, the delete
//! endpoint's record path).
//!
//! - **Policy is data, resolved per cache.** A cache may carry its
//!   own keep-last count and max age (set through the cache-config
//!   API, under `require_configure_cache_retention`); unset
//!   dimensions inherit the server-wide `[artifacts]` defaults; an
//!   explicit zero disables a dimension. With no dimension in
//!   force, nothing is ever pruned.
//! - **Two dimensions, conjunctive.** An artifact is eligible only
//!   when *every* configured dimension says prune: it is beyond
//!   the newest `keep_last` versions of its name *and* older than
//!   the max age. Either dimension alone restrains the other.
//! - **Exemptions are absolute.** The artifact a name's `latest`
//!   pointer names is never eligible, and neither is a pinned
//!   artifact. Design note (follow-ons record, commit `8777455`):
//!   keep-last ranks versions by recording order (highest artifact
//!   id = newest), and because uploads move the pointer in the
//!   same transaction, the pointer target is always rank 1 — so
//!   the latest exemption's teeth are against the *age* dimension,
//!   and as a guard if pointer semantics ever change; it is not
//!   redundant.
//! - **Pruning is an explicit, logged act.** The garbage
//!   collector runs the policy as its last step, and
//!   `bunkeradm artifact-retention` runs the same plan on demand —
//!   dry-run by default, deleting only under `--apply`. Every
//!   pruned artifact is logged by name, version and filename.
//! - **Deletion is the delete endpoint's deletion**
//!   ([`crate::artifacts::delete_artifact_record`]), so the
//!   `latest` pointer is settled and a stored object survives
//!   while any recorded artifact still references its digest.
//!
//! The cache remains a rendezvous, not a computer (invariant
//! I-7): retention reads recorded metadata and deletes recorded
//! artifacts; it builds nothing and executes nothing.

use std::collections::{HashMap, HashSet};

use anyhow::{anyhow, Result};

use crate::artifacts::delete_artifact_record;
use crate::config::{ArtifactsConfig, Config};
use crate::db::{now_secs, CacheRow, Db, ArtifactRow};
use crate::storage::Storage;

/// A resolved artifact retention policy: the dimensions in force
/// for one cache, after per-cache values and server defaults have
/// been combined. A dimension that is `None` is *off*; with both
/// dimensions off, nothing is eligible at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactRetentionPolicy {
    /// Keep this many newest versions of each artifact name.
    pub keep_last: Option<u32>,
    /// Prune artifacts recorded more than this many seconds ago.
    pub max_age_seconds: Option<u64>,
}

impl ArtifactRetentionPolicy {
    /// Whether any dimension is in force. An unconfigured policy
    /// prunes nothing.
    pub fn is_configured(&self) -> bool {
        self.keep_last.is_some() || self.max_age_seconds.is_some()
    }
}

/// Resolves the retention policy in force for one cache. A
/// per-cache value wins over the server default; an explicit
/// per-cache zero disables the dimension for that cache even when
/// a default exists. A negative column value cannot be produced
/// through the API (values arrive as unsigned); if one is ever
/// read, the dimension is treated as disabled rather than as a
/// licence to prune.
pub fn resolve_policy(cache: &CacheRow, defaults: &ArtifactsConfig) -> ArtifactRetentionPolicy {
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
            if defaults.default_max_age.is_zero() {
                None
            } else {
                Some(defaults.default_max_age.as_secs())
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
/// Pure: the caller supplies the cache's recorded artifacts, the
/// ids its `latest` pointers name, the resolved policy and the
/// current time (milliseconds since the epoch — this tree's
/// stored-timestamp unit), and gets back the eligible artifact
/// ids in ascending order. Eligibility is decided per artifact
/// name:
///
/// - the version rank is by recording order (highest artifact id
///   is the newest version of the name);
/// - an artifact is eligible only when every configured dimension
///   says prune — its rank exceeds `keep_last` *and* it was
///   recorded before the max-age cutoff;
/// - a pinned artifact, and the artifact a `latest` pointer
///   names, are never eligible.
pub fn select_eligible(
    artifacts: &[ArtifactRow],
    latest_ids: &HashSet<i64>,
    policy: &ArtifactRetentionPolicy,
    now_ms: i64,
) -> Vec<i64> {
    if !policy.is_configured() {
        return Vec::new();
    }
    let cutoff_ms = policy
        .max_age_seconds
        .map(|seconds| now_ms - (seconds as i64).saturating_mul(1000));

    let mut by_name: HashMap<&str, Vec<&ArtifactRow>> = HashMap::new();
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
            let beyond_max_age = cutoff_ms.is_none_or(|cutoff| artifact.created_at < cutoff);
            if beyond_keep_last && beyond_max_age {
                eligible.push(artifact.id);
            }
        }
    }
    eligible.sort_unstable();
    eligible
}

/// Computes the pruning plan for one cache: the recorded artifacts
/// its resolved policy makes eligible, in ascending id order.
/// Reads only; deletes nothing.
pub fn plan_cache_retention(
    db: &Db,
    cache: &CacheRow,
    policy: &ArtifactRetentionPolicy,
    now_ms: i64,
) -> Result<Vec<ArtifactRow>> {
    if !policy.is_configured() {
        return Ok(Vec::new());
    }
    let artifacts = db.all_artifacts_of_cache(cache.id)?;
    let latest_ids: HashSet<i64> = db
        .latest_artifact_ids(cache.id)?
        .into_iter()
        .map(|(_, id)| id)
        .collect();
    let eligible_ids = select_eligible(&artifacts, &latest_ids, policy, now_ms);
    let mut by_id: HashMap<i64, ArtifactRow> =
        artifacts.into_iter().map(|a| (a.id, a)).collect();
    Ok(eligible_ids
        .into_iter()
        .filter_map(|id| by_id.remove(&id))
        .collect())
}

/// Deletes every artifact in a plan, through the one deletion
/// path recorded artifacts have, logging each pruned artifact.
async fn apply_plan(db: &Db, storage: &Storage, cache_name: &str, plan: &[ArtifactRow]) {
    for artifact in plan {
        match delete_artifact_record(db, storage, artifact).await {
            Ok(()) => eprintln!(
                "Artifact retention pruned {} {} ({}) from cache {}",
                artifact.name, artifact.version, artifact.filename, cache_name
            ),
            Err(e) => eprintln!(
                "Artifact retention failed to prune {} {} ({}) from cache {}: {e}",
                artifact.name, artifact.version, artifact.filename, cache_name
            ),
        }
    }
}

/// The outcome of one retention pass over all caches.
#[derive(Debug, Default)]
pub struct ArtifactRetentionReport {
    /// One entry per cache that had artifacts pruned, with the
    /// pruned artifacts' `name version (filename)` labels.
    pub pruned: Vec<(String, Vec<String>)>,
}

/// Runs one retention pass over every cache, as the garbage
/// collector's last step. Per-cache failures are logged and do
/// not stop the pass: one cache's corrupt row must not exempt
/// every other cache from its policy. Caches with no policy in
/// force are skipped.
pub async fn run_artifact_retention_gc(
    db: &Db,
    storage: &Storage,
    defaults: &ArtifactsConfig,
) -> ArtifactRetentionReport {
    let mut report = ArtifactRetentionReport::default();
    let caches = match db.all_caches() {
        Ok(caches) => caches,
        Err(e) => {
            eprintln!("Artifact retention could not list caches: {e}");
            return report;
        }
    };
    for cache in &caches {
        let policy = resolve_policy(cache, defaults);
        if !policy.is_configured() {
            continue;
        }
        let plan = match plan_cache_retention(db, cache, &policy, now_secs()) {
            Ok(plan) => plan,
            Err(e) => {
                eprintln!(
                    "Artifact retention could not plan cache {}: {e}",
                    cache.name
                );
                continue;
            }
        };
        if plan.is_empty() {
            continue;
        }
        let labels: Vec<String> = plan
            .iter()
            .map(|a| format!("{} {} ({})", a.name, a.version, a.filename))
            .collect();
        apply_plan(db, storage, &cache.name, &plan).await;
        report.pruned.push((cache.name.clone(), labels));
    }
    report
}

/// Runs the retention plan for one named cache (or every cache,
/// when `cache_name` is `None`) against a full server
/// configuration, as `bunkeradm artifact-retention` drives it.
///
/// Dry-run unless `apply` is set: the returned text names the
/// policy in force and exactly the artifacts the plan selects, so
/// an operator reads the same set a real run would remove — and
/// with `apply`, the set it did remove.
pub async fn run_with_config(
    config: &Config,
    cache_name: Option<&str>,
    apply: bool,
) -> Result<String> {
    let db = Db::open(&config.database.url)?;
    db.migrate()?;
    let storage = Storage::new(&config.storage).await?;

    let caches = db.all_caches()?;
    let selected: Vec<&CacheRow> = match cache_name {
        Some(name) => {
            let cache = caches
                .iter()
                .find(|c| c.name == name)
                .ok_or_else(|| anyhow!("no such cache: {name}"))?;
            vec![cache]
        }
        None => caches.iter().collect(),
    };

    let mut out = String::new();
    for cache in selected {
        let policy = resolve_policy(cache, &config.artifacts);
        let plan = plan_cache_retention(&db, cache, &policy, now_secs())?;
        out.push_str(&format!("cache: {}\n", cache.name));
        out.push_str(&format!(
            "policy: keep_last={:?}, max_age_seconds={:?}\n",
            policy.keep_last, policy.max_age_seconds
        ));
        out.push_str(&format!("mode: {}\n", if apply { "apply" } else { "dry-run" }));
        out.push_str(&format!("eligible: {} artifact(s)\n", plan.len()));
        for artifact in &plan {
            out.push_str(&format!(
                "  - {} {} ({}) sha256={} size={} recorded={}\n",
                artifact.name,
                artifact.version,
                artifact.filename,
                hex::encode(&artifact.sha256),
                artifact.size,
                artifact.created_at,
            ));
        }
        if apply {
            apply_plan(&db, &storage, &cache.name, &plan).await;
            out.push_str(&format!("pruned: {} artifact(s)\n", plan.len()));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixed "now" of the selection tests, in this tree's
    /// millisecond timestamp unit (2027-01-15T08:00:00Z).
    fn now_ms() -> i64 {
        1_800_000_000_000
    }

    fn row(id: i64, name: &str, age_seconds: i64, pinned: bool) -> ArtifactRow {
        ArtifactRow {
            id,
            cache_id: 1,
            name: name.to_owned(),
            version: format!("{id}.0.0"),
            filename: format!("{name}-{id}.tar.gz"),
            size: 10,
            sha256: vec![0u8; 32],
            content_type: "application/gzip".to_owned(),
            created_at: now_ms() - age_seconds * 1000,
            updated_at: now_ms(),
            signature: None,
            sphincs_signature: None,
            drv_path: None,
            store_path: None,
            system: None,
            pinned,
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
        let artifacts = vec![row(1, "widget", 999_999, false)];
        assert!(select_eligible(&artifacts, &HashSet::new(), &policy(None, None), now_ms()).is_empty());
    }

    #[test]
    fn keep_last_prunes_all_but_the_newest_versions() {
        let artifacts: Vec<_> = (1..=4).map(|id| row(id, "widget", 0, false)).collect();
        let eligible = select_eligible(&artifacts, &HashSet::new(), &policy(Some(2), None), now_ms());
        assert_eq!(eligible, vec![1, 2]);
    }

    #[test]
    fn max_age_prunes_only_artifacts_older_than_the_cutoff() {
        let artifacts = vec![
            row(1, "widget", 100_000, false),
            row(2, "widget", 10, false),
        ];
        let eligible =
            select_eligible(&artifacts, &HashSet::new(), &policy(None, Some(3_600)), now_ms());
        assert_eq!(eligible, vec![1]);
    }

    #[test]
    fn dimensions_are_conjunctive() {
        // keep_last=1 alone would prune ids 1 and 2; max_age alone
        // would prune ids 1 and 3 (both old). Together they prune
        // only id 1: id 2 is beyond keep-last but young, id 3 is
        // the newest (rank 1) though old.
        let artifacts = vec![
            row(1, "widget", 100_000, false),
            row(2, "widget", 10, false),
            row(3, "widget", 100_000, false),
        ];
        let eligible =
            select_eligible(&artifacts, &HashSet::new(), &policy(Some(1), Some(3_600)), now_ms());
        assert_eq!(eligible, vec![1]);
    }

    #[test]
    fn pinned_and_latest_pointed_artifacts_are_exempt() {
        let artifacts = vec![
            row(1, "widget", 100_000, true),
            row(2, "widget", 100_000, false),
            row(3, "widget", 100_000, false),
            row(4, "widget", 100_000, false),
        ];
        let latest: HashSet<i64> = [2].into_iter().collect();
        let eligible = select_eligible(&artifacts, &latest, &policy(Some(1), Some(3_600)), now_ms());
        assert_eq!(eligible, vec![3]);
    }

    #[test]
    fn ranks_are_per_name() {
        let artifacts = vec![
            row(1, "widget", 0, false),
            row(2, "gadget", 0, false),
            row(3, "widget", 0, false),
            row(4, "gadget", 0, false),
        ];
        let eligible = select_eligible(&artifacts, &HashSet::new(), &policy(Some(1), None), now_ms());
        assert_eq!(eligible, vec![1, 2]);
    }
}
