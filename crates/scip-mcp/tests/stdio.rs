//! The real binary over stdio, in the modern era shape (fleet
//! D-113): sessions open with `server/discover`, every request
//! carries its protocol version in `params._meta`, the legacy
//! `initialize` handshake is refused by the era guard with
//! −32022, and failed executions come back as `isError` tool
//! results — never protocol errors.

use std::io::Write;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

const DEADLINE: Duration = Duration::from_secs(20);

/// The modern per-request metadata every frame carries.
const META: &str = r#""_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"test","version":"0"},"io.modelcontextprotocol/clientCapabilities":{}}"#;

fn discover(id: u64) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"server/discover","params":{{{META}}}}}"#)
}

fn request(id: u64, method: &str, params: &str) -> String {
    let params = if params.is_empty() {
        META.to_string()
    } else {
        format!("{params},{META}")
    };
    format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{{{params}}}}}"#)
}

fn spawn() -> Child {
    Command::new(env!("CARGO_BIN_EXE_scip"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn scip")
}

fn finish(mut child: Child, requests: &[String]) -> Output {
    {
        let mut stdin = child.stdin.take().expect("stdin");
        for request in requests {
            if writeln!(stdin, "{request}").is_err() {
                break;
            }
        }
    }
    let started = Instant::now();
    while child.try_wait().expect("poll").is_none() {
        if started.elapsed() > DEADLINE {
            child.kill().expect("kill");
            panic!("scip did not exit within {DEADLINE:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().expect("output")
}

fn by_id(output: &Output, id: u64) -> Value {
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("stdout is JSON-RPC only"))
        .find(|response| response["id"] == id)
        .unwrap_or_else(|| panic!("no response with id {id}"))
}

#[test]
fn ok_discover_and_tools_list_in_era_shape() {
    let output = finish(spawn(), &[discover(1), request(2, "tools/list", "")]);
    let discovered = by_id(&output, 1);
    assert!(discovered.get("error").is_none(), "{discovered}");
    let listed = by_id(&output, 2);
    let tools = listed["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 7);
    for tool in tools {
        assert!(
            tool["inputSchema"].get("properties").is_some(),
            "{} lacks properties",
            tool["name"]
        );
        assert!(
            tool["annotations"]["readOnlyHint"].is_boolean(),
            "{} lacks annotations",
            tool["name"]
        );
    }
}

#[test]
fn adv_initialize_is_refused_with_the_era_error() {
    let legacy = r#"{"jsonrpc":"2.0","id":9,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"legacy","version":"0"}}}"#;
    let output = finish(spawn(), &[legacy.to_string()]);
    let refused = by_id(&output, 9);
    assert_eq!(refused["error"]["code"], -32022);
    assert_eq!(refused["error"]["data"]["supported"][0], "2026-07-28");
}

#[test]
fn ok_tool_failures_are_is_error_results_not_protocol_errors() {
    let call = request(
        3,
        "tools/call",
        r#""name":"scip_index_status","arguments":{"tree":"/nonexistent/scip-fixture-tree"}"#,
    );
    let output = finish(spawn(), &[discover(1), call]);
    let answered = by_id(&output, 3);
    assert!(answered.get("error").is_none(), "{answered}");
    assert_eq!(answered["result"]["isError"], true);
}

#[test]
fn ok_status_of_unindexed_tree_is_a_clean_answer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let tree = dir.path().display().to_string();
    let call = request(
        3,
        "tools/call",
        &format!(r#""name":"scip_index_status","arguments":{{"tree":"{tree}"}}"#),
    );
    let output = finish(spawn(), &[discover(1), call]);
    let answered = by_id(&output, 3);
    assert!(answered.get("error").is_none(), "{answered}");
    assert_ne!(answered["result"]["isError"], true);
    let text = answered["result"]["content"][0]["text"]
        .as_str()
        .expect("text content");
    let payload: Value = serde_json::from_str(text).expect("payload is JSON");
    assert_eq!(payload["indexed"], false);
}
