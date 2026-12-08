use anyhow::Result;
use clap::Parser;

use bunker::cache::CacheName;
use bunker_server::artifact_retention::run_with_config;
use bunker_server::config::Config;

/// $ bunkeradm artifact-retention --cache <cache>
///
/// Runs the artifact retention plan for one cache (audit A3):
/// names the policy in force for the cache — its own values
/// where set, the `[artifacts]` defaults otherwise — and
/// exactly the artifacts the policy makes eligible for
/// pruning. Pinned artifacts and the artifacts the `latest`
/// pointers name are never eligible.
///
/// The default mode is a dry run: nothing is deleted. Pass
/// `--apply` to delete exactly the named set, through the same
/// deletion path the delete endpoint uses.
#[derive(Debug, Parser)]
pub struct ArtifactRetention {
    /// The cache to run retention for.
    #[clap(long)]
    cache: CacheName,

    /// Delete the eligible artifacts. Without this flag the
    /// command is a dry run and deletes nothing.
    #[clap(long)]
    apply: bool,
}

pub async fn run(config: Config, args: &ArtifactRetention) -> Result<()> {
    let report = run_with_config(config, &args.cache, args.apply).await?;
    print!("{report}");

    Ok(())
}
