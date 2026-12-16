//! scip's MCP handler on the raw rmcp `ServerHandler` surface.
//!
//! The tool definitions are data, not macro output: `tools.json`
//! carries the definitions exactly as served, parsed into rmcp
//! `Tool` values at list time (the fleet's raw-tools pattern,
//! proven in ache and tackle), so the served surface is a reviewed
//! artifact rather than a codegen side effect. Dispatch is
//! hand-written per tool: every argument is validated in this
//! layer, all work happens in `scip-core`, and every failure of a
//! valid call returns an `isError` tool result — never a protocol
//! error.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ErrorData,
    Implementation, InitializeResult, ListToolsResult, PaginatedRequestParams, ProtocolVersion,
    ServerCapabilities, Tool, ToolAnnotations,
};
use rmcp::service::{RequestContext, RoleServer};
use scip_core::{
    CoreError, IndexerPaths, Language, TreeIndex, index_status, index_tree, load_tree_index,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};

/// The served tool definitions, as data (see the module docs).
const TOOLS_JSON: &str = include_str!("tools.json");

/// The tool definitions exactly as served, parsed from the data
/// table. A parse failure yields an empty surface rather than a
/// panic (the table is a compile-time artifact; the tests pin its
/// shape).
pub fn tool_list() -> Value {
    serde_json::from_str(TOOLS_JSON).unwrap_or(Value::Null)
}

fn build_tools() -> Vec<Tool> {
    let Value::Array(definitions) = tool_list() else {
        return Vec::new();
    };
    definitions
        .iter()
        .filter_map(|definition| {
            let name = definition.get("name")?.as_str()?.to_string();
            let description = definition
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let schema = definition.get("inputSchema")?.as_object()?.clone();
            let mut tool = Tool::new(name, description, schema);
            if let Some(annotations) = definition.get("annotations") {
                let flag = |key: &str| annotations.get(key).and_then(Value::as_bool);
                tool.annotations = Some(ToolAnnotations::from_raw(
                    None,
                    flag("readOnlyHint"),
                    flag("destructiveHint"),
                    flag("idempotentHint"),
                    flag("openWorldHint"),
                ));
            }
            Some(tool)
        })
        .collect()
}

fn text_result(text: String, is_error: bool) -> CallToolResult {
    if is_error {
        CallToolResult::error(vec![ContentBlock::text(text)])
    } else {
        CallToolResult::success(vec![ContentBlock::text(text)])
    }
}

/// A successful result: the payload as pretty JSON text.
fn json_result(payload: &Value) -> CallToolResult {
    text_result(
        serde_json::to_string_pretty(payload).unwrap_or_else(|_| "{}".to_string()),
        false,
    )
}

/// A failed execution of a valid call: `isError`, with the typed
/// core failure rendered as the message.
fn error_result(error: &CoreError) -> CallToolResult {
    text_result(error.to_string(), true)
}

/// Deserialize tool arguments; a shape failure is a tool error
/// carrying the serde detail.
fn parse_params<T: for<'de> Deserialize<'de>>(arguments: &Map<String, Value>) -> Result<T, String> {
    serde_json::from_value(Value::Object(arguments.clone()))
        .map_err(|error| format!("invalid arguments: {error}"))
}

#[derive(Deserialize)]
struct TreeParams {
    tree: String,
}

#[derive(Deserialize)]
struct IndexParams {
    tree: String,
    languages: Option<Vec<String>>,
    deadline_secs: Option<u64>,
}

#[derive(Deserialize)]
struct DefinitionParams {
    tree: String,
    name: Option<String>,
    symbol: Option<String>,
    file: Option<String>,
}

#[derive(Deserialize)]
struct ReferencesParams {
    tree: String,
    name: Option<String>,
    symbol: Option<String>,
    include_definitions: Option<bool>,
    limit: Option<u64>,
    offset: Option<u64>,
}

#[derive(Deserialize)]
struct FileParams {
    tree: String,
    file: String,
}

#[derive(Deserialize)]
struct SearchParams {
    tree: String,
    query: String,
    limit: Option<u64>,
    offset: Option<u64>,
}

/// Clamp a caller's page size into the core's bounds.
fn page_size(limit: Option<u64>) -> usize {
    usize::try_from(limit.unwrap_or(scip_core::config::result_limit_default() as u64))
        .unwrap_or(scip_core::config::result_limit_default())
        .clamp(1, scip_core::RESULT_LIMIT_MAX)
}

/// Clamp a caller's page offset (any non-negative value).
fn page_offset(offset: Option<u64>) -> usize {
    usize::try_from(offset.unwrap_or(0)).unwrap_or(usize::MAX)
}

/// A stamp over a tree's store files (sizes + mtimes), used to
/// key the loaded-index cache: any rebuild changes the stamp.
fn store_stamp(tree: &Path) -> Option<u64> {
    let meta = std::fs::metadata(scip_core::store::meta_path(tree)).ok()?;
    let mut stamp = meta.len() ^ mtime_nanos(&meta);
    let meta_text = std::fs::read_to_string(scip_core::store::meta_path(tree)).ok()?;
    let parsed: scip_core::store::IndexMeta = serde_json::from_str(&meta_text).ok()?;
    for build in &parsed.languages {
        let path = scip_core::store::store_dir(tree).join(&build.index_file);
        if let Ok(file_meta) = std::fs::metadata(&path) {
            stamp =
                stamp.wrapping_mul(1_099_511_628_211) ^ file_meta.len() ^ mtime_nanos(&file_meta);
        }
    }
    Some(stamp)
}

fn mtime_nanos(metadata: &std::fs::Metadata) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0)
}

/// The freshness block every index-consuming response carries:
/// the tree hash of the index actually used and, when HEAD's
/// tree differs, a STALE verdict (Phase B) — a stale index is
/// never presented as current.
fn freshness_block(tree: &Path) -> Value {
    match scip_core::fresh::freshness_status(tree, &scip_core::fresh::store_root()) {
        Ok(status) => json!({
            "indexed_tree_hash": status.indexed_tree_hash,
            "current_tree_hash": status.current_tree_hash,
            "verdict": status.verdict,
            "index_age_secs": status.index_age_secs,
        }),
        Err(error) => json!({"verdict": "NONE", "detail": error.to_string()}),
    }
}

/// The scip MCP server: indexer paths resolved at startup, plus a
/// stamp-keyed cache of loaded tree indexes (indexes are immutable
/// between rebuilds, and a rebuild changes the stamp).
pub struct ScipServer {
    indexer_paths: IndexerPaths,
    cache: Mutex<HashMap<PathBuf, (u64, Arc<TreeIndex>)>>,
    /// Tool calls execute one at a time. Arrival order itself is
    /// enforced by the guard, which forwards each request only
    /// after the previous response has been written (the SDK
    /// spawns a task per request and those tasks race for this
    /// gate, so the gate alone never ordered anything). These
    /// tools compose sequentially — a query issued after an index
    /// call in the same session must see that call's store, not
    /// race ahead of the indexer and report the tree unindexed.
    dispatch_gate: Mutex<()>,
}

impl ScipServer {
    /// A server with indexer paths resolved from the environment.
    pub fn new(indexer_paths: IndexerPaths) -> ScipServer {
        ScipServer {
            indexer_paths,
            cache: Mutex::new(HashMap::new()),
            dispatch_gate: Mutex::new(()),
        }
    }

    /// The loaded index for a tree, from cache when the store's
    /// stamp is unchanged.
    fn load(&self, tree: &Path) -> Result<Arc<TreeIndex>, CoreError> {
        let canonical = scip_core::store::canonical_tree(tree)?;
        let stamp = store_stamp(&canonical);
        if let Some(stamp) = stamp {
            let cache = self.cache.lock().expect("cache lock");
            if let Some((cached_stamp, index)) = cache.get(&canonical)
                && *cached_stamp == stamp
            {
                return Ok(Arc::clone(index));
            }
        }
        let index = Arc::new(load_tree_index(&canonical)?);
        if let Some(stamp) = stamp {
            let mut cache = self.cache.lock().expect("cache lock");
            cache.insert(canonical, (stamp, Arc::clone(&index)));
        }
        Ok(index)
    }

    /// Dispatch one tool call. Every outcome is a tool result:
    /// argument failures and core failures are `isError` results,
    /// never protocol errors. Calls are serialized on the dispatch
    /// gate (see the field's note).
    fn dispatch(&self, name: &str, arguments: &Map<String, Value>) -> CallToolResult {
        let _gate = self.dispatch_gate.lock().expect("dispatch gate lock");
        match name {
            "scip_index" => self.tool_index(arguments),
            "scip_index_status" => self.tool_index_status(arguments),
            "scip_find_definition" => self.tool_find_definition(arguments),
            "scip_find_references" => self.tool_find_references(arguments),
            "scip_symbols_in_file" => self.tool_symbols_in_file(arguments, false),
            "scip_document_outline" => self.tool_symbols_in_file(arguments, true),
            "scip_search_symbols" => self.tool_search_symbols(arguments),
            _ => text_result(format!("unknown tool: {name}"), true),
        }
    }

    fn tool_index(&self, arguments: &Map<String, Value>) -> CallToolResult {
        let params: IndexParams = match parse_params(arguments) {
            Ok(params) => params,
            Err(detail) => return text_result(detail, true),
        };
        let only = match params.languages {
            Some(names) => {
                let mut languages = Vec::new();
                for name in &names {
                    match Language::from_name(name) {
                        Some(language) => languages.push(language),
                        None => {
                            return text_result(
                                format!("invalid arguments: unknown language {name}"),
                                true,
                            );
                        }
                    }
                }
                Some(languages)
            }
            None => None,
        };
        let deadline = params
            .deadline_secs
            .unwrap_or_else(scip_core::indexer::default_deadline_secs);
        match index_tree(
            Path::new(&params.tree),
            only.as_deref(),
            &self.indexer_paths,
            deadline,
        ) {
            Ok(report) => json_result(&json!({
                "index_freshness": freshness_block(Path::new(&params.tree)),
                "tree": report.tree,
                "store": report.store,
                "git_exclude_updated": report.git_exclude_updated,
                "gitignore_mentions_store": report.gitignore_mentions_store,
                "languages": report.outcomes,
                "detected_not_attempted": report.detected_not_attempted,
            })),
            Err(error) => error_result(&error),
        }
    }

    fn tool_index_status(&self, arguments: &Map<String, Value>) -> CallToolResult {
        let params: TreeParams = match parse_params(arguments) {
            Ok(params) => params,
            Err(detail) => return text_result(detail, true),
        };
        match index_status(Path::new(&params.tree)) {
            Ok(status) => match serde_json::to_value(&status) {
                Ok(mut value) => {
                    // Phase B: extend (never replace) the status
                    // with the tree-hash freshness verdict.
                    let block = freshness_block(Path::new(&params.tree));
                    value["freshness_verdict"] = block["verdict"].clone();
                    value["indexed_tree_hash"] = block["indexed_tree_hash"].clone();
                    value["current_tree_hash"] = block["current_tree_hash"].clone();
                    value["index_age_secs"] = block["index_age_secs"].clone();
                    json_result(&value)
                }
                Err(error) => text_result(format!("cannot render status: {error}"), true),
            },
            Err(error) => error_result(&error),
        }
    }

    fn tool_find_definition(&self, arguments: &Map<String, Value>) -> CallToolResult {
        let params: DefinitionParams = match parse_params(arguments) {
            Ok(params) => params,
            Err(detail) => return text_result(detail, true),
        };
        let index = match self.load(Path::new(&params.tree)) {
            Ok(index) => index,
            Err(error) => return error_result(&error),
        };
        let symbols = match resolve_symbol(&index, params.symbol.as_deref(), params.name.as_deref())
        {
            Ok(symbols) => symbols,
            Err(error) => return error_result(&error),
        };
        let definitions = index.find_definitions(&symbols, params.file.as_deref());
        let info = symbols.first().and_then(|symbol| index.symbol_info(symbol));
        json_result(&json!({
            "index_freshness": freshness_block(Path::new(&params.tree)),
            "symbols": symbols,
            "info": info,
            "definitions": definitions,
            "total": definitions.len(),
        }))
    }

    fn tool_find_references(&self, arguments: &Map<String, Value>) -> CallToolResult {
        let params: ReferencesParams = match parse_params(arguments) {
            Ok(params) => params,
            Err(detail) => return text_result(detail, true),
        };
        let index = match self.load(Path::new(&params.tree)) {
            Ok(index) => index,
            Err(error) => return error_result(&error),
        };
        if params.symbol.is_none()
            && let Some(name) = params.name.as_deref()
        {
            let candidates = index.resolve_name(name);
            if candidates.len() > 1 {
                let described: Vec<Value> = candidates
                    .iter()
                    .map(|symbol| {
                        let info = index.symbol_info(symbol);
                        json!({
                            "symbol": symbol,
                            "display_name": info.map(|info| info.display_name.clone()),
                            "kind": info.map(|info| info.kind.clone()),
                        })
                    })
                    .collect();
                return json_result(&json!({
                    "index_freshness": freshness_block(Path::new(&params.tree)),
                    "ambiguous": true,
                    "candidates": described,
                    "note": "the name resolves to more than one symbol; re-call with an exact symbol",
                }));
            }
        }
        let symbols = match resolve_symbol(&index, params.symbol.as_deref(), params.name.as_deref())
        {
            Ok(symbols) => symbols,
            Err(error) => return error_result(&error),
        };
        let symbol = symbols.first().expect("resolve yields at least one");
        let (total, page) = index.find_references(
            symbol,
            params.include_definitions.unwrap_or(false),
            page_size(params.limit),
            page_offset(params.offset),
        );
        json_result(&json!({
            "index_freshness": freshness_block(Path::new(&params.tree)),
            "symbol": symbol,
            "total": total,
            "offset": page_offset(params.offset),
            "references": page,
            "truncated": total > page_offset(params.offset) + page.len(),
        }))
    }

    fn tool_symbols_in_file(
        &self,
        arguments: &Map<String, Value>,
        outline: bool,
    ) -> CallToolResult {
        let params: FileParams = match parse_params(arguments) {
            Ok(params) => params,
            Err(detail) => return text_result(detail, true),
        };
        let index = match self.load(Path::new(&params.tree)) {
            Ok(index) => index,
            Err(error) => return error_result(&error),
        };
        if !index.has_document(&params.file) {
            return error_result(&CoreError::FileNotIndexed(params.file.clone()));
        }
        let definitions = index.definitions_in_file(&params.file);
        let entries: Vec<Value> = definitions
            .iter()
            .map(|definition| {
                let info = index.symbol_info(&definition.symbol);
                if outline {
                    json!({
                        "symbol": definition.symbol,
                        "display_name": definition.display_name,
                        "kind": definition.kind,
                        "range": definition.range,
                        "enclosing": info
                            .and_then(|info| info.enclosing_symbol.as_ref())
                            .and_then(|symbol| index.symbol_info(symbol))
                            .map(|info| info.display_name.clone()),
                    })
                } else {
                    json!({
                        "symbol": definition.symbol,
                        "display_name": definition.display_name,
                        "kind": definition.kind,
                        "range": definition.range,
                        "enclosing_symbol": info.and_then(|info| info.enclosing_symbol.clone()),
                        "documentation": info.map(|info| info.documentation.clone()).unwrap_or_default(),
                    })
                }
            })
            .collect();
        json_result(&json!({
            "index_freshness": freshness_block(Path::new(&params.tree)),
            "file": params.file,
            "total": entries.len(),
            "symbols": entries,
        }))
    }

    fn tool_search_symbols(&self, arguments: &Map<String, Value>) -> CallToolResult {
        let params: SearchParams = match parse_params(arguments) {
            Ok(params) => params,
            Err(detail) => return text_result(detail, true),
        };
        if params.query.trim().is_empty() {
            return text_result(
                "invalid arguments: query must not be empty".to_string(),
                true,
            );
        }
        let index = match self.load(Path::new(&params.tree)) {
            Ok(index) => index,
            Err(error) => return error_result(&error),
        };
        let offset = page_offset(params.offset);
        let (total, page) = index.search_symbols(&params.query, page_size(params.limit), offset);
        json_result(&json!({
            "index_freshness": freshness_block(Path::new(&params.tree)),
            "query": params.query,
            "total": total,
            "offset": offset,
            "symbols": page,
            "truncated": total > offset + page.len(),
        }))
    }
}

/// Resolve the caller's `symbol` (exact) or `name` (display-name
/// resolution) argument to canonical symbol strings.
fn resolve_symbol(
    index: &TreeIndex,
    symbol: Option<&str>,
    name: Option<&str>,
) -> Result<Vec<String>, CoreError> {
    match (symbol, name) {
        (Some(symbol), _) => {
            if index.symbol_info(symbol).is_some()
                || !index
                    .find_definitions(&[symbol.to_string()], None)
                    .is_empty()
            {
                Ok(vec![symbol.to_string()])
            } else {
                Err(CoreError::SymbolNotFound(symbol.to_string()))
            }
        }
        (None, Some(name)) => {
            let resolved = index.resolve_name(name);
            if resolved.is_empty() {
                Err(CoreError::SymbolNotFound(name.to_string()))
            } else {
                Ok(resolved)
            }
        }
        (None, None) => Err(CoreError::InvalidArgument(
            "one of symbol or name is required".to_string(),
        )),
    }
}

impl ServerHandler for ScipServer {
    fn get_info(&self) -> InitializeResult {
        let mut info = InitializeResult::default();
        info.protocol_version = ProtocolVersion::V_2026_07_28;
        info.capabilities = ServerCapabilities::builder().enable_tools().build();
        info.server_info =
            Implementation::new("scip", env!("CARGO_PKG_VERSION")).with_title("Scip");
        info.instructions = Some(
            "scip — SCIP code intelligence over whole-tree static indexes: index a tree once \
             (scip_index), check freshness (scip_index_status), then query definitions, \
             references, per-file symbols, name search, and document outlines from the index. \
             Complements theodolite's live LSP: scip answers from a stored index (fast, \
             whole-tree, possibly stale — check status), theodolite answers from live \
             language servers. Positions are 0-based (line, character), ranges end-exclusive."
                .to_string(),
        );
        info
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult {
            tools: build_tools(),
            ..Default::default()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let arguments = request.arguments.unwrap_or_default();
        Ok(self.dispatch(&request.name, &arguments).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ok_tools_json_is_the_declared_surface() {
        let tools = build_tools();
        assert_eq!(tools.len(), 7);
        let mut names: Vec<String> = tools.iter().map(|tool| tool.name.to_string()).collect();
        names.sort();
        assert_eq!(
            names,
            [
                "scip_document_outline",
                "scip_find_definition",
                "scip_find_references",
                "scip_index",
                "scip_index_status",
                "scip_search_symbols",
                "scip_symbols_in_file",
            ]
        );
        for tool in &tools {
            assert!(
                tool.input_schema.contains_key("properties"),
                "{} lacks properties",
                tool.name
            );
            let annotations = tool.annotations.as_ref().expect("annotations from birth");
            assert!(annotations.read_only_hint.is_some(), "{}", tool.name);
        }
    }
}
