//! MCP Tasks (`io.modelcontextprotocol/tasks`, SEP-2663): the
//! wired async face of bunker-mcp.
//!
//! The mechanism is WIRED and advertised: the handler advertises
//! the extension, the era guard forwards `tasks/get`,
//! `tasks/update`, and `tasks/cancel`, and the lifecycle runs on
//! rmcp's `TaskManager` — the SDK's own SEP-2663 runtime
//! (spec-exact wire shapes, unguessable UUID task ids, TTL sweep,
//! never-reused input keys, cooperative cancel). This module
//! carries what is bunker-specific rather than protocol-generic:
//! the adoption policy and the estate TTL/poll defaults.
//!
//! Adoption (the §1 fit test — long/waiting-shaped, same result,
//! caller can poll):
//!
//! - `artifact_push` — ELIGIBLE. Publishing an artefact is a
//!   network upload whose duration scales with artefact size;
//!   the task shape returns the identical upload result, only
//!   later, via `tasks/get`.
//! - `path_push` — ELIGIBLE. Pushing store paths uploads whole
//!   closures; duration scales with closure size exactly as
//!   `artifact_push` scales with file size, the result is the
//!   same counts object, and a caller that can poll for one can
//!   poll for the other. It meets the same fit test for the
//!   same reason.
//! - Every other tool stays synchronous: `cache_info`,
//!   `artifact_list`, `artifact_index`, and `artifact_verify`
//!   are reads, and `artifact_pin` / `artifact_prune` are single
//!   server round-trips; a task handle on any of them is pure
//!   overhead.
//!
//! A client that did not declare the extension on a request
//! gets the plain synchronous result — same bytes, no handle
//! (the additive-wiring rule: undeclared clients see today's
//! surface unchanged).

use rmcp::task_manager::TaskOptions;
use serde_json::{Map, Value};

/// The Tasks extension identifier (SEP-2663).
pub const EXT_ID: &str = rmcp::model::TASKS_EXTENSION_ID;
/// The estate's suggested poll interval for spawned tasks.
pub const POLL_MS: u64 = 250;
/// The estate's default task retention bound (15 minutes).
pub const TTL_MS: u64 = 900_000;

/// The settings object advertised for the extension: an empty
/// object — SEP-2663 defines no settings; presence is support.
pub fn extension_settings() -> Map<String, Value> {
    Map::new()
}

/// Which tools this server task-augments. Decided here, once;
/// the handler consults it per call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TaskPolicy;

impl TaskPolicy {
    /// The shipped policy: the two long, size-scaled uploads.
    pub fn shipped() -> Self {
        TaskPolicy
    }

    /// Whether a call to `tool` may return a task handle (for a
    /// client that declared the extension on that request).
    pub fn augments(&self, tool: &str) -> bool {
        matches!(tool, "artifact_push" | "path_push")
    }
}

/// Spawn options for an adopted task: the estate TTL/poll
/// defaults.
pub fn task_options() -> TaskOptions {
    TaskOptions::new()
        .with_ttl_ms(TTL_MS)
        .with_poll_interval_ms(POLL_MS)
}

#[cfg(test)]
mod tests {
    use super::*;

    // validation half
    #[test]
    fn extension_id_is_the_sep2663_identifier() {
        assert_eq!(EXT_ID, "io.modelcontextprotocol/tasks");
        assert!(extension_settings().is_empty());
    }

    #[test]
    fn shipped_policy_augments_the_two_uploads() {
        let policy = TaskPolicy::shipped();
        assert!(policy.augments("artifact_push"));
        assert!(policy.augments("path_push"));
    }

    #[test]
    fn task_options_carry_the_estate_defaults() {
        let options = task_options();
        assert_eq!(options.ttl_ms, Some(TTL_MS));
        assert_eq!(options.poll_interval_ms, Some(POLL_MS));
    }

    // adversarial half
    #[test]
    fn reads_and_round_trips_are_never_augmented() {
        let policy = TaskPolicy::shipped();
        for tool in [
            "cache_info",
            "artifact_list",
            "artifact_index",
            "artifact_verify",
            "artifact_pin",
            "artifact_prune",
            "",
            "artifact_push_2",
            "path_push_2",
        ] {
            assert!(!policy.augments(tool), "{tool} must stay synchronous");
        }
    }
}
