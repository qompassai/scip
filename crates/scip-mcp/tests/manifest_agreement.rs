//! Manifest agreement: the agent card and server.json are a
//! provisioning pair (D-1605). Client configs for the estate's
//! agent runtimes are generated from card + server.json pairs, so
//! the join keys must agree exactly, from birth:
//!
//! - card `name` == server.json `title`
//! - card `version` == server.json `version`
//! - the card's MCP-interface extension `registryName` ==
//!   server.json `name`
//! - the card declares exactly one interface, bound with the
//!   qompass MCP custom binding (D-1607), whose `url` equals the
//!   extension's `invocation.command`
//! - `capabilities.stateTransitionHistory` is absent (it does not
//!   exist in A2A v1.0)

use std::path::PathBuf;

use serde_json::Value;

fn read_json(rel: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

fn card() -> Value {
    read_json("../../.well-known/agent-card.json")
}

fn server() -> Value {
    read_json("../../server.json")
}

#[test]
fn card_and_server_json_agree_on_the_join_keys() {
    let card = card();
    let server = server();
    assert_eq!(card["name"], server["title"], "card name / server title");
    assert_eq!(
        card["version"], server["version"],
        "card version / server version"
    );
    let extension = &card["capabilities"]["extensions"][0];
    assert_eq!(
        extension["params"]["registryName"], server["name"],
        "extension registryName / server name"
    );
}

#[test]
fn card_declares_one_stdio_interface_and_no_a2a_endpoint() {
    let card = card();
    let interfaces = card["supportedInterfaces"].as_array().expect("interfaces");
    assert_eq!(interfaces.len(), 1);
    assert_eq!(
        interfaces[0]["protocolBinding"],
        "https://qompass.ai/extensions/mcp-interface/v1"
    );
    let extension = &card["capabilities"]["extensions"][0];
    assert_eq!(
        extension["uri"], "https://qompass.ai/extensions/mcp-interface/v1",
        "extension uri is the binding uri"
    );
    assert_eq!(
        interfaces[0]["url"], extension["params"]["invocation"]["command"],
        "interface url == invocation command"
    );
    assert_eq!(
        extension["params"]["invocation"]["transport"], "stdio",
        "the interface is MCP over stdio"
    );
    assert!(
        card["capabilities"].get("stateTransitionHistory").is_none(),
        "stateTransitionHistory does not exist in A2A v1.0"
    );
}

#[test]
fn card_tool_list_matches_the_served_surface() {
    let card = card();
    let extension = &card["capabilities"]["extensions"][0];
    let card_tools: Vec<&str> = extension["params"]["tools"]
        .as_array()
        .expect("card tools")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let served: Value =
        serde_json::from_str(include_str!("../src/tools.json")).expect("tools.json parses");
    let mut served_names: Vec<&str> = served
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    let mut card_names = card_tools.clone();
    served_names.sort();
    card_names.sort();
    assert_eq!(card_names, served_names, "card tools == served tools");
}
