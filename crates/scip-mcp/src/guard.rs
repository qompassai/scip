//! Byte-level protocol-era guard for scip's stdio transport.
//!
//! scip serves exactly one protocol era, 2026-07-28 (the fleet
//! D-113 standardization). The guard owns the real stdin/stdout
//! byte streams and inspects every newline-delimited frame before
//! the rmcp SDK can see it:
//!
//! - `initialize` in any version is refused with the fleet's
//!   −32022 era refusal; the modern discovery handshake is
//!   `server/discover`, and requests carry their protocol version
//!   in `params._meta`.
//! - Malformed JSON and non-object frames are answered at the byte
//!   level (−32700 / −32600); the SDK never sees them.
//! - Notifications (frames without an `id`) are dropped silently
//!   and never executed.
//! - Requests outside scip's surface are answered −32601 here.
//! - Supported requests are normalized (missing `params` becomes
//!   `{}`; the tools/call shape is completed) and forwarded to the
//!   SDK over an in-process duplex — strictly one at a time: a
//!   frame is forwarded only after every earlier forwarded request
//!   has been answered (see [`Ordering::wait_drained_strict`]).
//!   The SDK spawns one task per request and those tasks race, so
//!   without this gate a pipelined `scip_index_status` can execute
//!   before the `scip_index` ahead of it and report a tree
//!   unindexed; wire order is the only order that exists, and the
//!   guard is the only component that sees it.
//!
//! The shape follows the fleet template proven in theodolite's,
//! ache's, and tackle's guards.

use std::sync::Arc;

use serde_json::{Value, json};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, Stdin, Stdout,
    WriteHalf,
};
use tokio::sync::Mutex;

/// Longest accepted client frame, in bytes (the fleet's 4 MiB
/// default).
pub const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;

/// The one protocol era scip serves.
pub const MODERN_VERSION: &str = "2026-07-28";

const PARSE_ERROR: i32 = -32700;
const INVALID_REQUEST: i32 = -32600;
const METHOD_NOT_FOUND: i32 = -32601;
const UNSUPPORTED_PROTOCOL_VERSION: i32 = -32022;

/// Stdout shared by the guard (its own error frames) and the pump
/// (SDK responses); one line is written per lock, never interleaved.
pub type SharedStdout = Arc<Mutex<Stdout>>;

/// Response-ordering state shared by the guard and the pump: the
/// ids of forwarded requests whose SDK response has not yet been
/// written to stdout. The guard never writes one of its own frames
/// while an earlier forwarded request is unanswered, and never
/// forwards the next request while one is unanswered either —
/// that second wait is what makes execution order equal wire
/// order despite the SDK's per-request task spawn.
pub struct Ordering {
    outstanding: Mutex<Vec<Value>>,
    drained: tokio::sync::Notify,
    closed: std::sync::atomic::AtomicBool,
}

impl Ordering {
    /// A fresh ordering tracker.
    pub fn new() -> Arc<Self> {
        Arc::new(Ordering {
            outstanding: Mutex::new(Vec::new()),
            drained: tokio::sync::Notify::new(),
            closed: std::sync::atomic::AtomicBool::new(false),
        })
    }

    async fn track(&self, id: Value) {
        self.outstanding.lock().await.push(id);
    }

    async fn complete(&self, id: &Value) {
        {
            let mut queue = self.outstanding.lock().await;
            if let Some(pos) = queue.iter().position(|queued| queued == id) {
                queue.remove(pos);
            }
        }
        self.drained.notify_waiters();
    }

    /// Mark the response stream closed: the pump has ended, so
    /// the SDK's transport is gone and no further response can ever
    /// arrive. Waiters wake and stop waiting — a request whose
    /// response can never come must not wedge the forward loop
    /// (and with it the whole process) forever.
    fn close(&self) {
        self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
        self.drained.notify_waiters();
    }

    /// Wait until no forwarded request is unanswered. Bounded: if
    /// the SDK died mid-request its response will never come, and
    /// the guard must go on answering framing errors regardless.
    async fn wait_drained(&self) {
        let deadline = std::time::Duration::from_secs(5);
        let _ = tokio::time::timeout(deadline, self.wait_drained_strict()).await;
    }

    /// Wait until no forwarded request is unanswered, with no
    /// deadline. This is the forward path's serialization gate:
    /// the next request reaches the SDK only once the previous
    /// response has been written to stdout, so a request can never
    /// overtake an earlier one still executing (an index build can
    /// legitimately run far past any fixed deadline, so a bounded
    /// wait would reopen the race it exists to close). The one
    /// escape is the pump closing the ordering (the SDK's
    /// transport is gone): then the wait ends and the forward
    /// write fails against the dead duplex, ending the session
    /// instead of hanging it.
    async fn wait_drained_strict(&self) {
        loop {
            let notified = self.drained.notified();
            if self.closed.load(std::sync::atomic::Ordering::SeqCst)
                || self.outstanding.lock().await.is_empty()
            {
                return;
            }
            notified.await;
        }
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
        Ok(value) => value,
        Err(error) => {
            return Action::Respond(error_frame(
                Value::Null,
                PARSE_ERROR,
                &format!("parse error: {error}"),
            ));
        }
    };
    let Some(object) = value.as_object() else {
        return Action::Respond(error_frame(
            Value::Null,
            INVALID_REQUEST,
            "request must be a JSON object",
        ));
    };
    // No `id` key: a notification. Dropped silently — and never
    // executed.
    if !object.contains_key("id") {
        return Action::Drop;
    }
    let id = object.get("id").cloned().unwrap_or(Value::Null);
    let method = object.get("method").and_then(Value::as_str).unwrap_or("");
    match method {
        "initialize" => {
            let requested = object
                .get("params")
                .and_then(|params| params.get("protocolVersion"))
                .and_then(Value::as_str)
                .map_or(Value::Null, |version| Value::String(version.to_string()));
            Action::Respond(unsupported_version_frame(id, requested))
        }
        "server/discover" | "ping" | "tools/list" => Action::Forward(normalize_params(value)),
        "tools/call" => Action::Forward(normalize_call(value)),
        other => Action::Respond(error_frame(
            id,
            METHOD_NOT_FOUND,
            &format!("method not supported by scip: {other}"),
        )),
    }
}

/// A missing or non-object `params` is normalized to `{}` so the
/// SDK's typed envelope always parses.
fn normalize_params(mut value: Value) -> Value {
    let object = value.as_object_mut().expect("classified object");
    match object.get("params") {
        Some(params) if params.is_object() => {}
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
        Some(params) if params.is_object() => {}
        _ => {
            object.insert("params".to_string(), json!({}));
        }
    }
    object
        .get_mut("params")
        .and_then(Value::as_object_mut)
        .expect("params normalized to an object")
}

/// Complete a `tools/call` frame: a missing or non-string `name`
/// becomes the empty string and non-object `arguments` become `{}`
/// so the SDK's typed request parses and the handler's own
/// validation answers (unknown tool / argument errors).
fn normalize_call(mut value: Value) -> Value {
    let params = params_map(&mut value);
    match params.get("name") {
        Some(name) if name.is_string() => {}
        _ => {
            params.insert("name".to_string(), Value::String(String::new()));
        }
    }
    if let Some(arguments) = params.get("arguments")
        && !arguments.is_object()
    {
        params.insert("arguments".to_string(), json!({}));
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
        match chunk.iter().position(|&byte| byte == b'\n') {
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
                    &error_frame(
                        Value::Null,
                        PARSE_ERROR,
                        &format!("frame exceeds the {MAX_LINE_BYTES}-byte MCP cap"),
                    ),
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
                    // Serialize on wire order: the SDK must finish
                    // (and the pump must write) the previous request
                    // before this one is forwarded, so execution
                    // order can never differ from arrival order.
                    ordering.wait_drained_strict().await;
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
            Ok(0) | Err(_) => break,
            Ok(_) => {
                write_bytes(&stdout, &line).await;
                if let Ok(frame) = serde_json::from_slice::<Value>(&line)
                    && let Some(id) = frame.get("id")
                {
                    ordering.complete(id).await;
                }
            }
        }
    }
    ordering.close();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classify_str(text: &str) -> Action {
        classify(text.as_bytes())
    }

    #[test]
    fn ok_blank_lines_and_notifications_drop() {
        assert_eq!(classify_str("  \n"), Action::Drop);
        assert_eq!(
            classify_str("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}"),
            Action::Drop
        );
        assert_eq!(
            classify_str(
                "{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"scip_index\"}}"
            ),
            Action::Drop
        );
    }

    #[test]
    fn ok_framing_errors_are_typed() {
        match classify_str("this is not json") {
            Action::Respond(frame) => {
                assert_eq!(frame["error"]["code"], PARSE_ERROR);
                assert_eq!(frame["id"], Value::Null);
            }
            other => panic!("expected respond, got {other:?}"),
        }
        match classify_str("[1,2,3]") {
            Action::Respond(frame) => assert_eq!(frame["error"]["code"], INVALID_REQUEST),
            other => panic!("expected respond, got {other:?}"),
        }
    }

    #[test]
    fn adv_initialize_is_refused_with_supported_versions() {
        let frame = "{\"id\":7,\"jsonrpc\":\"2.0\",\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\"}}";
        match classify_str(frame) {
            Action::Respond(frame) => {
                assert_eq!(frame["id"], 7);
                assert_eq!(frame["error"]["code"], UNSUPPORTED_PROTOCOL_VERSION);
                assert_eq!(frame["error"]["data"]["requested"], "2024-11-05");
                assert_eq!(frame["error"]["data"]["supported"], json!(["2026-07-28"]));
            }
            other => panic!("expected respond, got {other:?}"),
        }
    }

    #[test]
    fn adv_unknown_methods_are_refused_by_name() {
        match classify_str("{\"id\":1,\"jsonrpc\":\"2.0\",\"method\":\"resources/list\"}") {
            Action::Respond(frame) => {
                assert_eq!(frame["error"]["code"], METHOD_NOT_FOUND);
                assert_eq!(
                    frame["error"]["message"],
                    "method not supported by scip: resources/list"
                );
            }
            other => panic!("expected respond, got {other:?}"),
        }
    }

    #[test]
    fn ok_supported_methods_forward_normalized() {
        match classify_str("{\"id\":2,\"jsonrpc\":\"2.0\",\"method\":\"tools/list\"}") {
            Action::Forward(frame) => assert_eq!(frame["params"], json!({})),
            other => panic!("expected forward, got {other:?}"),
        }
        match classify_str(
            "{\"id\":4,\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"scip_index\",\"arguments\":5}}",
        ) {
            Action::Forward(frame) => assert_eq!(frame["params"]["arguments"], json!({})),
            other => panic!("expected forward, got {other:?}"),
        }
    }
}
