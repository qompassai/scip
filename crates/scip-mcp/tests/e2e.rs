//! End-to-end: the real binary indexes the Lua fixture tree with
//! the real scip-lua indexer, then answers definition / reference
//! / search queries about its known symbols (`greet` is defined in
//! lib.lua and called from main.lua).
//!
//! The test skips — loudly, on stderr — when no scip-lua binary is
//! available (env `SCIP_LUA_BIN`, else the installed default
//! `/opt/lua-scip/bin/scip-lua`): an indexer-less machine cannot
//! run this leg, and a silent pass would be a lie.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

const DEADLINE: Duration = Duration::from_secs(120);
const META: &str = r#""_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"test","version":"0"},"io.modelcontextprotocol/clientCapabilities":{}}"#;

fn discover(id: u64) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"server/discover","params":{{{META}}}}}"#)
}

fn call(id: u64, name: &str, arguments: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{name}","arguments":{arguments},{META}}}}}"#
    )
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

fn tool_payload(output: &Output, id: u64) -> Value {
    let answered = by_id(output, id);
    assert!(answered.get("error").is_none(), "{answered}");
    assert_ne!(
        answered["result"]["isError"], true,
        "tool call {id} failed: {answered}"
    );
    let text = answered["result"]["content"][0]["text"]
        .as_str()
        .expect("text content");
    serde_json::from_str(text).expect("payload is JSON")
}

fn copy_fixture(dest: &Path) {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/lua-mini");
    // scip-lua's corpus convention indexes the `lua/` subtree of
    // the tree, so the fixture tree carries one.
    let lua_dir = dest.join("lua");
    std::fs::create_dir_all(&lua_dir).expect("create lua subtree");
    for file in ["lib.lua", "main.lua"] {
        std::fs::copy(fixture.join(file), lua_dir.join(file)).expect("copy fixture file");
    }
}

#[test]
fn ok_index_then_query_the_fixture_tree() {
    let lua_bin = std::env::var_os("SCIP_LUA_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/opt/lua-scip/bin/scip-lua"));
    if !lua_bin.exists() {
        eprintln!(
            "SKIP: no scip-lua at {} — the end-to-end indexer leg cannot run here",
            lua_bin.display()
        );
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    copy_fixture(dir.path());
    let tree = dir.path().display().to_string();

    let output = finish(
        spawn(),
        &[
            discover(1),
            call(2, "scip_index", &format!(r#"{{"tree":"{tree}"}}"#)),
            call(
                3,
                "scip_search_symbols",
                &format!(r#"{{"tree":"{tree}","query":"greet"}}"#),
            ),
            call(
                4,
                "scip_find_definition",
                &format!(r#"{{"tree":"{tree}","name":"greet"}}"#),
            ),
            call(
                5,
                "scip_find_references",
                &format!(r#"{{"tree":"{tree}","name":"greet"}}"#),
            ),
            call(6, "scip_index_status", &format!(r#"{{"tree":"{tree}"}}"#)),
        ],
    );

    let indexed = tool_payload(&output, 2);
    let languages = indexed["languages"].as_array().expect("language outcomes");
    let lua = languages
        .iter()
        .find(|outcome| outcome["language"] == "lua")
        .expect("lua outcome");
    assert_eq!(lua["ok"], true, "lua indexing failed: {lua}");
    assert!(
        lua["build"]["documents"].as_u64().expect("documents") >= 2,
        "{lua}"
    );

    let searched = tool_payload(&output, 3);
    assert!(
        searched["total"].as_u64().expect("search total") >= 1,
        "{searched}"
    );

    let definition = tool_payload(&output, 4);
    let definitions = definition["definitions"].as_array().expect("definitions");
    assert_eq!(definitions.len(), 1, "{definition}");
    assert!(
        definitions[0]["file"]
            .as_str()
            .expect("file")
            .ends_with("lib.lua"),
        "{definition}"
    );

    let references = tool_payload(&output, 5);
    assert!(
        references["total"].as_u64().expect("references total") >= 1,
        "{references}"
    );
    let files: Vec<&str> = references["references"]
        .as_array()
        .expect("references")
        .iter()
        .filter_map(|hit| hit["file"].as_str())
        .collect();
    assert!(
        files.iter().any(|file| file.ends_with("main.lua")),
        "{references}"
    );

    let status = tool_payload(&output, 6);
    assert_eq!(status["indexed"], true);
    assert_eq!(status["fresh"], true);
}
