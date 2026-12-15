//! The bunker-mcp MCP Tasks protocol proof (SEP-2663) — the
//! gate test for the wired Tasks surface.
//!
//! A scripted client drives the real `bunker-mcp` binary over
//! stdio through two sessions, in the template proof's shape
//! (`tests/tasks.rs` of the wannier rmcp template cell):
//! - Session A declares `io.modelcontextprotocol/tasks` in its
//!   per-request client capabilities: discover must advertise
//!   the extension back, an `artifact_push` call must return a
//!   `CreateTaskResult` with an unguessable (UUID) task id, and
//!   polling `tasks/get` must settle `completed` with the tool
//!   result inlined.
//! - Session B withholds the extension: the same call returns
//!   the plain synchronous result, no task handle (the
//!   structural degradation rule).
//!
//! The workload is deliberately serverless: the session's
//! `XDG_CONFIG_HOME` is an empty directory, so the push fails
//! fast with a tool-level error. A tool result with
//! `isError: true` is a *completed* task, not a failed one
//! (SEP-2663) — which is exactly the terminal shape asserted
//! here. The artefact-landed leg against a live bunkerd is the
//! lane's live proof, recorded in the lane record, not in this
//! test.
//!
//! Adversarial half: an unknown task id is a typed `-32602`;
//! a `taskId`-less `tasks/get` is refused at the era guard
//! with `-32602`; `tasks/get` from a non-declaring client is
//! refused `-32021` by the SDK's capability gate.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const EXT_ID: &str = "io.modelcontextprotocol/tasks";
const TIMEOUT: Duration = Duration::from_secs(60);
const POLL_EVERY: Duration = Duration::from_millis(150);
const POLL_BUDGET: Duration = Duration::from_secs(30);

struct Session {
    stdin: std::process::ChildStdin,
    lines: mpsc::Receiver<String>,
    next_id: i64,
    _child: Child,
    _config_dir: std::path::PathBuf,
}

fn spawn_server() -> Session {
    let config_dir =
        std::env::temp_dir().join(format!("bunker-mcp-tasks-wire-{}", std::process::id()));
    std::fs::create_dir_all(&config_dir).expect("config dir");
    let mut child = Command::new(env!("CARGO_BIN_EXE_bunker-mcp"))
        .env("XDG_CONFIG_HOME", &config_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn server");
    let stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if tx.send(line.clone()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    Session {
        stdin,
        lines: rx,
        next_id: 0,
        _child: child,
        _config_dir: config_dir,
    }
}

fn meta(client_capabilities: Value) -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": client_capabilities,
    })
}

fn tasks_capabilities() -> Value {
    json!({"extensions": {EXT_ID: {}}})
}

fn no_capabilities() -> Value {
    json!({})
}

impl Session {
    fn rpc(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        let frame = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let mut line = serde_json::to_string(&frame).unwrap();
        line.push('\n');
        self.stdin.write_all(line.as_bytes()).unwrap();
        self.stdin.flush().unwrap();
        loop {
            let line = self
                .lines
                .recv_timeout(TIMEOUT)
                .unwrap_or_else(|_| panic!("no response to {method} within {TIMEOUT:?}"));
            let frame: Value = serde_json::from_str(&line).expect("response is JSON");
            if frame.get("id").and_then(Value::as_i64) == Some(id) {
                return frame;
            }
        }
    }

    fn discover(&mut self, caps: Value) -> Value {
        self.rpc("server/discover", json!({"_meta": meta(caps)}))
    }

    fn push_call(&mut self, caps: Value, file_path: &str) -> Value {
        self.rpc(
            "tools/call",
            json!({
                "name": "artifact_push",
                "arguments": {
                    "cache": "testcache",
                    "name": "wire-probe",
                    "version": "0.1.0",
                    "file_path": file_path,
                },
                "_meta": meta(caps),
            }),
        )
    }

    fn get_task(&mut self, caps: Value, task_id: &str) -> Value {
        self.rpc("tasks/get", json!({"taskId": task_id, "_meta": meta(caps)}))
    }
}

fn write_probe_file() -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "bunker-mcp-tasks-wire-probe-{}.txt",
        std::process::id()
    ));
    std::fs::write(&path, b"bunker tasks wire probe\n").expect("probe file");
    path
}

fn is_uuid_shape(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == 5
        && parts.iter().map(|p| p.len()).collect::<Vec<_>>() == vec![8, 4, 4, 4, 12]
        && s.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

#[test]
fn tasks_lifecycle_and_degradation() {
    let probe = write_probe_file();
    let probe_str = probe.to_string_lossy().into_owned();

    // --- Session A: declaring client -------------------------
    let mut a = spawn_server();
    let discover = a.discover(tasks_capabilities());
    let extensions = &discover["result"]["capabilities"]["extensions"];
    assert_eq!(
        extensions[EXT_ID],
        json!({}),
        "discover must advertise the tasks extension as {{}}: {discover}"
    );

    let list = a.rpc("tools/list", json!({"_meta": meta(tasks_capabilities())}));
    let tools = list["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 8, "tools/list must still carry 8 tools");

    let created = a.push_call(tasks_capabilities(), &probe_str);
    let result = &created["result"];
    assert_eq!(
        result["resultType"],
        json!("task"),
        "declaring push must return a CreateTaskResult: {created}"
    );
    let task_id = result["taskId"].as_str().expect("taskId").to_string();
    assert!(
        is_uuid_shape(&task_id),
        "task id must be unguessable (UUID-shaped), got {task_id}"
    );
    assert_eq!(result["ttlMs"], json!(900_000));
    assert_eq!(result["pollIntervalMs"], json!(250));

    // Poll to the terminal state; the result is inlined.
    let deadline = Instant::now() + POLL_BUDGET;
    let terminal = loop {
        let got = a.get_task(tasks_capabilities(), &task_id);
        let status = got["result"]["status"].as_str().unwrap_or("");
        if matches!(status, "completed" | "failed" | "cancelled") {
            break got;
        }
        assert!(
            Instant::now() < deadline,
            "task {task_id} did not settle within {POLL_BUDGET:?}: {got}"
        );
        std::thread::sleep(POLL_EVERY);
    };
    assert_eq!(
        terminal["result"]["status"],
        json!("completed"),
        "a tool-level error is completed, not failed: {terminal}"
    );
    let inline = &terminal["result"]["result"];
    assert_eq!(inline["isError"], json!(true), "inline result: {terminal}");
    assert!(
        inline["content"][0]["text"]
            .as_str()
            .is_some_and(|t| !t.is_empty()),
        "inline result must carry the tool's error text: {terminal}"
    );

    // Adversarial: unknown task id is a typed -32602.
    let unknown = a.get_task(tasks_capabilities(), "9c1b2f3e-0000-4000-8000-000000000000");
    assert_eq!(unknown["error"]["code"], json!(-32602), "{unknown}");

    // Adversarial: taskId-less tasks/get is refused at the guard.
    let no_id = a.rpc("tasks/get", json!({"_meta": meta(tasks_capabilities())}));
    assert_eq!(no_id["error"]["code"], json!(-32602), "{no_id}");

    // Adversarial: tasks/get from a non-declaring client is
    // refused -32021 by the SDK's capability gate.
    let gated = a.get_task(no_capabilities(), &task_id);
    assert_eq!(gated["error"]["code"], json!(-32021), "{gated}");

    // --- Session B: non-declaring client ----------------------
    let mut b = spawn_server();
    let discover_b = b.discover(no_capabilities());
    assert_eq!(
        discover_b["result"]["capabilities"]["extensions"][EXT_ID],
        json!({}),
        "advertisement is unconditional: {discover_b}"
    );
    let sync = b.push_call(no_capabilities(), &probe_str);
    let result_b = &sync["result"];
    assert!(
        result_b.get("taskId").is_none(),
        "non-declaring push must not return a task handle: {sync}"
    );
    assert_eq!(
        result_b["isError"],
        json!(true),
        "non-declaring push keeps today's synchronous shape: {sync}"
    );
}
