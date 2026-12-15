//! Era guard: the byte-level front door of the server.
//!
//! Ported from mesmer's `guard` module — the fleet era-guard
//! template (WS1 as amended by WS2 Wave 1 §3.1) — with the two
//! edition-2024 let-chains rewritten as nested conditionals for
//! this crate's edition 2021, and the test fixtures renamed to
//! this server's tools. Behaviour is otherwise identical.
//!
//! rmcp's service layer enforces the modern era at the message
//! level (discover negotiation, per-request `_meta` validation)
//! once the handler pins `supported_protocol_versions` to
//! 2026-07-28 — but it silently drops lines it cannot parse, and
//! it will still *answer* an `initialize` request (with the
//! unsupported-version refusal) only by failing the whole serve.
//! This guard sits in front of the SDK on stdio and owns the
//! framing contract:
//!
//! - malformed JSON → `-32700` (id null), oversized line →
//!   `-32700` with the remainder drained, non-object request →
//!   `-32600`; the server stays alive throughout. Line bound:
//!   4 MiB.
//! - `initialize` (any version) → the designed modern-only
//!   refusal, `-32022` naming the supported versions; the
//!   connection and the process stay up, so a probe can continue
//!   with modern frames.
//! - unknown methods → `-32601`; only `server/discover`,
//!   `tools/list`, and `tools/call` frames are forwarded.
//! - `ping` carrying the modern era's `_meta` fields → answered
//!   here with an empty result: ping is a stateless liveness
//!   check, and the SDK has no ping handler — a forwarded modern
//!   ping draws `-32601` once the service has served a request
//!   (measured on the installed build, 2026-12-08). A `ping`
//!   frame without those fields is forwarded untouched, so the
//!   SDK's `_meta` era refusals (`-32022` legacy, `-32602`
//!   missing/malformed) are preserved exactly.
//! - notifications (no `id`) are dropped silently — and never
//!   executed.
//!
//! Forwarded `tools/call` frames pass through except for shape
//! normalization inside the SDK's typed envelope: a
//! missing/non-object `params` becomes `{}`, a missing/non-string
//! tool `name` becomes `""` (dispatch then answers the surface's
//! unknown-tool error), and a non-object `arguments` becomes `{}`
//! (which is also exactly what a client encoding empty arguments
//! as `[]` meets).

use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, Stdin, Stdout,
    WriteHalf,
};
use tokio::sync::Mutex;

/// The one protocol version this server speaks.
pub const MODERN_VERSION: &str = "2026-07-28";
/// Maximum bytes in one JSON-RPC line (the fleet guard's bound).
const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;

const PARSE_ERROR: i32 = -32700;
const INVALID_REQUEST: i32 = -32600;
const METHOD_NOT_FOUND: i32 = -32601;
const INVALID_PARAMS: i32 = -32602;
const UNSUPPORTED_PROTOCOL_VERSION: i32 = -32022;

/// Stdout shared by the guard (its own error frames) and the pump
/// (SDK responses); one line is written per lock, never interleaved.
pub type SharedStdout = Arc<Mutex<Stdout>>;

/// Response-ordering state shared by the guard and the pump: the
/// ids of forwarded requests whose SDK response has not yet been
/// written to stdout. The guard never writes one of its own frames
/// while an earlier forwarded request is unanswered (without this,
/// a guard frame — answered instantly — overtakes the SDK's first
/// response, which pays the service bootstrap latency). The wait
/// is bounded at 5 s (WS2 W1 §3.1) so a dead SDK can never wedge
/// framing.
pub struct Ordering {
    outstanding: Mutex<Vec<Value>>,
    drained: tokio::sync::Notify,
}

impl Ordering {
    pub fn new() -> Arc<Self> {
        Arc::new(Ordering {
            outstanding: Mutex::new(Vec::new()),
            drained: tokio::sync::Notify::new(),
        })
    }

    async fn track(&self, id: Value) {
        self.outstanding.lock().await.push(id);
    }

    async fn complete(&self, id: &Value) {
        {
            let mut queue = self.outstanding.lock().await;
            if let Some(pos) = queue.iter().position(|q| q == id) {
                queue.remove(pos);
            }
        }
        self.drained.notify_waiters();
    }

    async fn wait_drained(&self) {
        let deadline = std::time::Duration::from_secs(5);
        let _ = tokio::time::timeout(deadline, async {
            loop {
                let notified = self.drained.notified();
                if self.outstanding.lock().await.is_empty() {
                    return;
                }
                notified.await;
            }
        })
        .await;
    }
}

fn error_frame(id: Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// The designed refusal of legacy-era contact (the SDK's own
/// `unsupported_protocol_version` payload shape).
fn unsupported_version_frame(id: Value, requested: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": UNSUPPORTED_PROTOCOL_VERSION,
            "message": "Unsupported protocol version",
            "data": {"requested": requested, "supported": [MODERN_VERSION]}
        }
    })
}

/// What the guard does with one inbound line.
#[derive(Debug, PartialEq)]
enum Action {
    /// Forward this (possibly shape-normalized) frame to the SDK.
    Forward(Value),
    /// Answer it here; the SDK never sees it.
    Respond(Value),
    /// Drop silently (blank line, notification).
    Drop,
}

/// Classify one line. Pure: unit-tested without any transport.
fn classify(line: &[u8]) -> Action {
    let text = String::from_utf8_lossy(line);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Action::Drop;
    }
    let value: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(_) => {
            return Action::Respond(error_frame(Value::Null, PARSE_ERROR, "parse error"));
        }
    };
    let Some(object) = value.as_object() else {
        return Action::Respond(error_frame(
            Value::Null,
            INVALID_REQUEST,
            "request must be a JSON object",
        ));
    };
    // No `id` key: a notification. Dropped silently, never executed.
    if !object.contains_key("id") {
        return Action::Drop;
    }
    let id = object.get("id").cloned().unwrap_or(Value::Null);
    let method = object.get("method").and_then(Value::as_str).unwrap_or("");
    match method {
        "initialize" => {
            let requested = object
                .get("params")
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str)
                .map_or(Value::Null, |v| Value::String(v.to_string()));
            Action::Respond(unsupported_version_frame(id, requested))
        }
        "server/discover" | "tools/list" => Action::Forward(normalize_params(value)),
        "ping" => {
            if ping_is_modern(&value) {
                Action::Respond(json!({"jsonrpc": "2.0", "id": id, "result": {}}))
            } else {
                Action::Forward(normalize_params(value))
            }
        }
        "tools/call" => Action::Forward(normalize_call(value)),
        "tasks/get" | "tasks/cancel" => match validate_task_ref(object, method) {
            Ok(()) => Action::Forward(normalize_params(value)),
            Err(message) => Action::Respond(error_frame(id, INVALID_PARAMS, &message)),
        },
        "tasks/update" => match validate_task_update(object) {
            Ok(()) => Action::Forward(normalize_params(value)),
            Err(message) => Action::Respond(error_frame(id, INVALID_PARAMS, &message)),
        },
        _ => Action::Respond(error_frame(id, METHOD_NOT_FOUND, "method not found")),
    }
}

/// A missing or non-object `params` becomes `{}` so the SDK's
/// typed envelope always parses.
fn normalize_params(mut value: Value) -> Value {
    let object = value.as_object_mut().expect("classified object");
    match object.get("params") {
        Some(p) if p.is_object() => {}
        _ => {
            object.insert("params".to_string(), json!({}));
        }
    }
    value
}

/// Ensure `params` exists as an object and return the frame's
/// params map for further normalization.
fn params_map(value: &mut Value) -> &mut serde_json::Map<String, Value> {
    let object = value.as_object_mut().expect("classified object");
    match object.get("params") {
        Some(p) if p.is_object() => {}
        _ => {
            object.insert("params".to_string(), json!({}));
        }
    }
    object
        .get_mut("params")
        .and_then(Value::as_object_mut)
        .expect("params normalized to an object")
}

/// Whether a frame's `params._meta` carries the modern era's
/// required fields, as the SDK validates them on every forwarded
/// request: `io.modelcontextprotocol/protocolVersion` naming the
/// modern version, and `io.modelcontextprotocol/clientCapabilities`
/// present as an object.
fn ping_is_modern(value: &Value) -> bool {
    let Some(meta) = value
        .get("params")
        .and_then(|p| p.get("_meta"))
        .and_then(Value::as_object)
    else {
        return false;
    };
    let version_ok = meta
        .get("io.modelcontextprotocol/protocolVersion")
        .and_then(Value::as_str)
        == Some(MODERN_VERSION);
    let caps_ok = meta
        .get("io.modelcontextprotocol/clientCapabilities")
        .is_some_and(Value::is_object);
    version_ok && caps_ok
}

/// Shape-check a `tasks/get` / `tasks/cancel` frame: the
/// params contract is a non-empty string `taskId`. A malformed
/// frame is refused here with `-32602` instead of dying inside
/// the SDK's typed parser.
fn validate_task_ref(object: &serde_json::Map<String, Value>, method: &str) -> Result<(), String> {
    let params = match object.get("params") {
        Some(p) if p.is_object() => p,
        _ => return Err(format!("{method} requires a taskId")),
    };
    match params.get("taskId").and_then(Value::as_str) {
        Some(task_id) if !task_id.is_empty() => Ok(()),
        _ => Err(format!("{method} requires a taskId")),
    }
}

/// Shape-check a `tasks/update` frame: the `taskId` contract
/// above, plus `inputResponses` must be a JSON object when
/// present (it is the response map the SDK routes by key).
fn validate_task_update(object: &serde_json::Map<String, Value>) -> Result<(), String> {
    validate_task_ref(object, "tasks/update")?;
    if let Some(params) = object.get("params") {
        if let Some(responses) = params.get("inputResponses") {
            if !responses.is_object() {
                return Err("inputResponses must be a JSON object".to_string());
            }
        }
    }
    Ok(())
}

/// Shape-normalize a `tools/call` frame: name → `""` if
/// missing/non-string, non-object arguments → `{}`.
fn normalize_call(mut value: Value) -> Value {
    let params = params_map(&mut value);
    match params.get("name") {
        Some(n) if n.is_string() => {}
        _ => {
            params.insert("name".to_string(), Value::String(String::new()));
        }
    }
    if let Some(arguments) = params.get("arguments") {
        if !arguments.is_object() {
            params.insert("arguments".to_string(), json!({}));
        }
    }
    value
}

async fn write_frame(stdout: &SharedStdout, frame: &Value) {
    let mut line = serde_json::to_string(frame).unwrap_or_default();
    line.push('\n');
    let mut out = stdout.lock().await;
    let _ = out.write_all(line.as_bytes()).await;
    let _ = out.flush().await;
}

async fn write_bytes(stdout: &SharedStdout, bytes: &[u8]) {
    let mut out = stdout.lock().await;
    let _ = out.write_all(bytes).await;
    let _ = out.flush().await;
}

/// One inbound line, bounded: the error trips when the content
/// (excluding the newline) reaches [`MAX_LINE_BYTES`]; an oversized
/// line's remainder is drained.
enum LineOutcome {
    Line(Vec<u8>),
    Oversized,
    Eof,
}

async fn next_line<R: AsyncBufRead + Unpin>(reader: &mut R) -> std::io::Result<LineOutcome> {
    let mut out: Vec<u8> = Vec::new();
    let mut content_len = 0usize;
    let mut oversized = false;
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            return Ok(if oversized {
                LineOutcome::Oversized
            } else if out.is_empty() && content_len == 0 {
                LineOutcome::Eof
            } else {
                LineOutcome::Line(out)
            });
        }
        match chunk.iter().position(|&b| b == b'\n') {
            Some(pos) => {
                content_len += pos;
                if content_len >= MAX_LINE_BYTES {
                    oversized = true;
                }
                if !oversized {
                    out.extend_from_slice(&chunk[..pos]);
                }
                reader.consume(pos + 1);
                return Ok(if oversized {
                    LineOutcome::Oversized
                } else {
                    LineOutcome::Line(out)
                });
            }
            None => {
                let len = chunk.len();
                content_len += len;
                if content_len >= MAX_LINE_BYTES {
                    oversized = true;
                    out.clear();
                } else {
                    out.extend_from_slice(chunk);
                }
                reader.consume(len);
            }
        }
    }
}

/// Run the guard until stdin reaches EOF, then shut the duplex
/// write side down: a split write half signals end-of-input to the
/// SDK service only through an explicit shutdown, never by being
/// dropped (both halves share ownership of the stream).
pub async fn run(
    stdin: Stdin,
    mut to_server: WriteHalf<DuplexStream>,
    stdout: SharedStdout,
    ordering: Arc<Ordering>,
) -> std::io::Result<()> {
    let result = forward_loop(stdin, &mut to_server, &stdout, &ordering).await;
    let _ = to_server.shutdown().await;
    result
}

async fn forward_loop(
    stdin: Stdin,
    to_server: &mut WriteHalf<DuplexStream>,
    stdout: &SharedStdout,
    ordering: &Ordering,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stdin);
    loop {
        match next_line(&mut reader).await? {
            LineOutcome::Eof => return Ok(()),
            LineOutcome::Oversized => {
                ordering.wait_drained().await;
                write_frame(
                    stdout,
                    &error_frame(Value::Null, PARSE_ERROR, "request line exceeds size bound"),
                )
                .await;
            }
            LineOutcome::Line(bytes) => match classify(&bytes) {
                Action::Drop => {}
                Action::Respond(frame) => {
                    ordering.wait_drained().await;
                    write_frame(stdout, &frame).await;
                }
                Action::Forward(frame) => {
                    if let Some(id) = frame.get("id").cloned() {
                        ordering.track(id).await;
                    }
                    let mut line = serde_json::to_string(&frame).unwrap_or_default();
                    line.push('\n');
                    to_server.write_all(line.as_bytes()).await?;
                    to_server.flush().await?;
                }
            },
        }
    }
}

/// Copy SDK responses from the duplex to stdout, one line at a time,
/// marking each answered request id complete for the guard's
/// ordering wait.
pub async fn pump(
    mut from_server: ReadHalf<DuplexStream>,
    stdout: SharedStdout,
    ordering: Arc<Ordering>,
) {
    let mut reader = BufReader::new(&mut from_server);
    let mut line: Vec<u8> = Vec::new();
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                write_bytes(&stdout, &line).await;
                if let Ok(frame) = serde_json::from_slice::<Value>(&line) {
                    if let Some(id) = frame.get("id") {
                        ordering.complete(id).await;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classify_str(s: &str) -> Action {
        classify(s.as_bytes())
    }

    #[test]
    fn blank_lines_and_notifications_drop() {
        assert_eq!(classify_str("  \n"), Action::Drop);
        assert_eq!(
            classify_str("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}"),
            Action::Drop
        );
        // Even a notification-shaped initialize is a notification.
        assert_eq!(
            classify_str("{\"jsonrpc\":\"2.0\",\"method\":\"initialize\",\"params\":{}}"),
            Action::Drop
        );
        // A notification-shaped tools/call drops unexecuted.
        assert_eq!(
            classify_str(
                "{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"cache_info\"}}"
            ),
            Action::Drop
        );
    }

    #[test]
    fn framing_errors_are_protocol_errors() {
        match classify_str("this is not json") {
            Action::Respond(f) => {
                assert_eq!(f["error"]["code"], PARSE_ERROR);
                assert_eq!(f["id"], Value::Null);
            }
            other => panic!("expected respond, got {other:?}"),
        }
        match classify_str("[1,2,3]") {
            Action::Respond(f) => assert_eq!(f["error"]["code"], INVALID_REQUEST),
            other => panic!("expected respond, got {other:?}"),
        }
    }

    #[test]
    fn initialize_is_refused_with_supported_versions() {
        let frame = "{\"id\":7,\"jsonrpc\":\"2.0\",\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\"}}";
        match classify_str(frame) {
            Action::Respond(f) => {
                assert_eq!(f["id"], 7);
                assert_eq!(f["error"]["code"], UNSUPPORTED_PROTOCOL_VERSION);
                assert_eq!(f["error"]["data"]["requested"], "2025-06-18");
                assert_eq!(f["error"]["data"]["supported"], json!(["2026-07-28"]));
            }
            other => panic!("expected respond, got {other:?}"),
        }
    }

    #[test]
    fn unknown_methods_are_method_not_found() {
        match classify_str("{\"id\":1,\"jsonrpc\":\"2.0\",\"method\":\"resources/list\"}") {
            Action::Respond(f) => {
                assert_eq!(f["error"]["code"], METHOD_NOT_FOUND);
                assert_eq!(f["error"]["message"], "method not found");
            }
            other => panic!("expected respond, got {other:?}"),
        }
    }

    #[test]
    fn malformed_calls_normalize() {
        match classify_str("{\"id\":1,\"method\":\"tools/call\"}") {
            Action::Forward(f) => assert_eq!(f["params"]["name"], ""),
            other => panic!("expected forward, got {other:?}"),
        }
        for frame in [
            "{\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"cache_info\",\"arguments\":[]}}",
            "{\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"cache_info\",\"arguments\":\"nope\"}}",
        ] {
            match classify_str(frame) {
                Action::Forward(f) => assert_eq!(f["params"]["arguments"], json!({})),
                other => panic!("expected forward for {frame}, got {other:?}"),
            }
        }
        match classify_str("{\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":42}}") {
            Action::Forward(f) => assert_eq!(f["params"]["name"], ""),
            other => panic!("expected forward, got {other:?}"),
        }
    }

    #[test]
    fn valid_modern_frames_forward() {
        for frame in [
            "{\"id\":1,\"method\":\"server/discover\",\"params\":{\"_meta\":{}}}",
            "{\"id\":2,\"method\":\"tools/list\",\"params\":{\"_meta\":{}}}",
            "{\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"cache_info\",\"arguments\":{},\"_meta\":{}}}",
        ] {
            match classify_str(frame) {
                Action::Forward(_) => {}
                other => panic!("expected forward for {frame}, got {other:?}"),
            }
        }
        match classify_str("{\"id\":9,\"method\":\"tools/list\",\"params\":\"x\"}") {
            Action::Forward(f) => assert_eq!(f["params"], json!({})),
            other => panic!("expected forward, got {other:?}"),
        }
    }

    #[test]
    fn tasks_frames_forward_and_malformed_refuse() {
        for frame in [
            "{\"id\":7,\"method\":\"tasks/get\",\"params\":{\"taskId\":\"9c1b2f3e-0000-4000-8000-000000000000\",\"_meta\":{}}}",
            "{\"id\":8,\"method\":\"tasks/update\",\"params\":{\"taskId\":\"9c1b2f3e-0000-4000-8000-000000000000\",\"inputResponses\":{\"approve\":{\"action\":\"accept\"}},\"_meta\":{}}}",
            "{\"id\":9,\"method\":\"tasks/cancel\",\"params\":{\"taskId\":\"9c1b2f3e-0000-4000-8000-000000000000\",\"_meta\":{}}}",
        ] {
            match classify_str(frame) {
                Action::Forward(_) => {}
                other => panic!("expected forward for {frame}, got {other:?}"),
            }
        }
        for (frame, message) in [
            ("{\"id\":1,\"method\":\"tasks/get\",\"params\":{}}", "tasks/get requires a taskId"),
            ("{\"id\":1,\"method\":\"tasks/get\"}", "tasks/get requires a taskId"),
            ("{\"id\":1,\"method\":\"tasks/get\",\"params\":{\"taskId\":7}}", "tasks/get requires a taskId"),
            ("{\"id\":1,\"method\":\"tasks/cancel\",\"params\":{\"taskId\":\"\"}}", "tasks/cancel requires a taskId"),
            ("{\"id\":1,\"method\":\"tasks/update\",\"params\":{}}", "tasks/update requires a taskId"),
            ("{\"id\":1,\"method\":\"tasks/update\",\"params\":{\"taskId\":\"x\",\"inputResponses\":\"nope\"}}", "inputResponses must be a JSON object"),
        ] {
            match classify_str(frame) {
                Action::Respond(f) => {
                    assert_eq!(f["error"]["code"], INVALID_PARAMS, "{frame}");
                    assert_eq!(f["error"]["message"], message, "{frame}");
                }
                other => panic!("expected respond for {frame}, got {other:?}"),
            }
        }
    }

    #[test]
    fn modern_ping_is_answered_at_the_guard() {
        let frame = "{\"id\":4,\"method\":\"ping\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}";
        match classify_str(frame) {
            Action::Respond(f) => {
                assert_eq!(f["id"], 4);
                assert_eq!(f["result"], json!({}));
                assert!(f.get("error").is_none());
            }
            other => panic!("expected respond, got {other:?}"),
        }
    }

    #[test]
    fn non_modern_ping_forwards_to_the_sdks_era_refusals() {
        // Legacy-era _meta: forwarded, so the SDK refuses it
        // (-32022). Missing or malformed _meta: forwarded, so the
        // SDK refuses it (-32602). The guard answers only a
        // modern-era ping; the era discipline is unchanged.
        for frame in [
            "{\"id\":1,\"method\":\"ping\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2025-06-18\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}",
            "{\"id\":2,\"method\":\"ping\"}",
            "{\"id\":3,\"method\":\"ping\",\"params\":{}}",
            "{\"id\":4,\"method\":\"ping\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\"}}}",
        ] {
            match classify_str(frame) {
                Action::Forward(_) => {}
                other => panic!("expected forward for {frame}, got {other:?}"),
            }
        }
    }
}
