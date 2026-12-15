//! Structural census (the tree-sitter layer, 2026-12-15):
//! per generation, beside the textual census in the same
//! content-addressed store entry, a structural manifest
//! (`ts-census.json`) recording what the tree *is* — counts
//! of named syntactic constructions (method calls, unsafe
//! blocks, impl blocks, lambdas, attribute-set bindings)
//! measured by parsing the tree with tree-sitter grammars.
//!
//! The three layers answer different questions. SCIP resolves
//! symbols; the ripgrep census counts text; neither can count
//! a syntactic construction — an `impl` inside a function
//! body, an @-pattern lambda — because a construction is
//! neither a symbol nor a text pattern. This layer counts
//! constructions, and only constructions: a count here is a
//! statement about parse trees, never about text (comments,
//! strings, and macro token trees contain no construction
//! nodes) and never about identity (two identical
//! constructions in different files are two counts).
//!
//! The instrument is the estate's own counter, built from
//! the 2026-12-15 ast-grep bake-off prototype: named
//! S-expression query files are configuration of record
//! (versioned, living in this repo as `ts-queries/`,
//! embedded at build time; overridable by a store-root
//! directory or the `SCIP_FRESH_TS_QUERIES` env directory,
//! mirroring the census pattern set's load order), and the
//! grammars are Cargo.lock pins the estate controls. That
//! pinning is the point: a longitudinal census is only as
//! good as its instrument's stability, and the bake-off
//! showed the failure shape to fear is silent semantic
//! drift in someone else's pattern language (ast-grep's
//! CLI pattern passed its fixture and quietly missed
//! @-pattern lambdas on the real tree). ast-grep therefore
//! stays the differential oracle — run at census time and
//! diffed — and this counter is the census of record.
//!
//! `ts-census.json` is deliberately a pure function of the
//! tree and the configuration: it carries no timestamp and
//! no machine path, so two runs over the same tree produce
//! byte-identical manifests. A manifest stamps the query
//! set's name, version, and canonical SHA-256, the counter
//! method version, and the grammar versions: a count is
//! only longitudinal under identical stamps, and
//! [`diff_ts_census`] refuses — by name — any section whose
//! stamps differ between the two sides.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tree_sitter::{Language, Parser, Query, QueryCursor, StreamingIterator};

use crate::error::CoreError;
use crate::fresh::{RepoIdentity, entry_dir, repo_identity, sha256_hex};
use crate::store::{canonical_tree, now_unix};

/// The structural census file's name inside a store entry.
pub const TS_CENSUS_FILE: &str = "ts-census.json";
/// Structural census manifest schema version written by
/// this build.
pub const TS_CENSUS_VERSION: u32 = 1;
/// Environment override for the query-set directory.
pub const QUERIES_ENV: &str = "SCIP_FRESH_TS_QUERIES";
/// The counter method version: file selection, parsing,
/// and counting semantics as one stamp.
pub const COUNTER_METHOD: &str = "ts-count/1";
/// tree-sitter core version this build pins (Cargo.lock).
pub const GRAMMAR_CORE: &str = "tree-sitter 0.25.10";
/// Rust grammar version this build pins (Cargo.lock).
pub const GRAMMAR_RUST: &str = "tree-sitter-rust 0.24.2";
/// Nix grammar version this build pins (Cargo.lock).
pub const GRAMMAR_NIX: &str = "tree-sitter-nix 0.3.0";
/// The inventory rule, stated in every manifest: the file
/// list is the bare-chain view of the tree stated in the
/// rule text itself, filtered to the languages this layer
/// parses. It deliberately differs from the textual
/// census's inventory chain, which prepends the shared
/// base args (`--hidden` among them): the two inventories
/// diverge exactly on hidden files, and this layer's chain
/// is the one the ast-grep differential of record is built
/// on (NixOS tree: 151 .nix files here, 154 under the
/// census chain).
pub const INVENTORY_RULE: &str = "file list = `rg --files \
    --no-require-git --sort path` at the tree root, filtered to \
    the .rs and .nix extensions the structural layer parses: \
    hidden files and directories are excluded (no `--hidden`), \
    so .git internals are never listed; tree-local \
    .gitignore/.ignore rules are respected whether or not a .git \
    directory is present (--no-require-git); rg's default \
    handling of ambient ignore files (global, parent) applies — \
    they are not disabled; symlinked directories are not \
    descended (no `--follow`); paths are decoded lossy UTF-8";
/// The counting rule, stated in every manifest.
pub const COUNTING_RULE: &str = "ts-count/1: each file is parsed once \
    with its language's pinned grammar; a query's count in a file is \
    the number of distinct nodes captured as @cap by that query in \
    that file (a node captured by two matches counts once — the \
    dedupe set is per file, because tree-sitter node ids are unique \
    only within one parse tree; a set shared across files silently \
    drops colliding nodes, the bake-off prototype's Divergence 1); \
    a query's total is the sum of its per-file counts; a spans-mode \
    query additionally sums, over its distinct captured nodes, \
    end_row - start_row + 1; files whose first 8192 bytes contain a \
    NUL byte are binary and are tallied, never parsed; files over \
    16 MiB are tallied as oversize, never parsed; a file whose parse \
    tree contains error nodes is counted from its recovered tree \
    and tallied under parse_errors";

// ---------------------------------------------------------------------------
// Query sets (configuration of record)
// ---------------------------------------------------------------------------

/// How one query's matches are counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryMode {
    /// Distinct captured nodes.
    Nodes,
    /// Distinct captured nodes, plus the lines they span.
    Spans,
}

/// One query's metadata, as written in `queries.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct QueryMeta {
    /// Stable query name (`rust-unwrap-calls`, ...).
    name: String,
    /// The bake-off question this query answers (`Q1`, ...).
    question: String,
    /// Language key (`rust` | `nix`).
    lang: String,
    /// Query file path, relative to the query-set directory.
    file: String,
    /// The count mode.
    mode: QueryMode,
}

/// The query-set file (`queries.json`) before its `.scm`
/// contents are resolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct QuerySetFile {
    /// Set name (`estate-ts-queries`).
    name: String,
    /// Set version; bumped on any query change.
    version: u32,
    /// The queries, in report order.
    queries: Vec<QueryMeta>,
}

/// One named query: metadata plus its `.scm` text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuerySpec {
    /// Stable query name.
    pub name: String,
    /// The bake-off question this query answers.
    pub question: String,
    /// Language key (`rust` | `nix`).
    pub lang: String,
    /// Query file path within the query-set directory.
    pub file: String,
    /// The count mode.
    pub mode: QueryMode,
    /// The query text (an S-expression over node kinds,
    /// capturing the counted nodes as `@cap`).
    pub scm: String,
}

/// A versioned set of named queries. Counts are only
/// longitudinal within one set identity (name + version +
/// canonical hash, the hash covering the `.scm` contents).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuerySet {
    /// Set name (`estate-ts-queries`).
    pub name: String,
    /// Set version; bumped on any query change.
    pub version: u32,
    /// The queries, in report order.
    pub queries: Vec<QuerySpec>,
}

/// The embedded query files, by set-relative path.
const EMBEDDED_SCM: &[(&str, &str)] = &[
    (
        "rust/unwrap-calls.scm",
        include_str!("../ts-queries/rust/unwrap-calls.scm"),
    ),
    (
        "rust/unsafe-blocks.scm",
        include_str!("../ts-queries/rust/unsafe-blocks.scm"),
    ),
    (
        "rust/impl-blocks.scm",
        include_str!("../ts-queries/rust/impl-blocks.scm"),
    ),
    (
        "rust/expect-calls.scm",
        include_str!("../ts-queries/rust/expect-calls.scm"),
    ),
    (
        "nix/functions.scm",
        include_str!("../ts-queries/nix/functions.scm"),
    ),
    (
        "nix/attrset-bindings.scm",
        include_str!("../ts-queries/nix/attrset-bindings.scm"),
    ),
];

impl QuerySet {
    /// The embedded set of record (this repo's
    /// `ts-queries/` directory).
    pub fn embedded() -> QuerySet {
        let file: QuerySetFile = serde_json::from_str(include_str!("../ts-queries/queries.json"))
            .expect("the embedded query set metadata parses");
        let queries = file
            .queries
            .into_iter()
            .map(|meta| {
                let scm = EMBEDDED_SCM
                    .iter()
                    .find(|(path, _)| *path == meta.file)
                    .map(|(_, text)| text.to_string())
                    .expect("every embedded query file is present");
                QuerySpec {
                    name: meta.name,
                    question: meta.question,
                    lang: meta.lang,
                    file: meta.file,
                    mode: meta.mode,
                    scm,
                }
            })
            .collect();
        QuerySet {
            name: file.name,
            version: file.version,
            queries,
        }
    }

    /// Load the query set from a directory holding
    /// `queries.json` and the `.scm` files it names.
    fn load_dir(dir: &Path) -> Option<QuerySet> {
        let text = std::fs::read_to_string(dir.join("queries.json")).ok()?;
        let file: QuerySetFile = serde_json::from_str(&text).ok()?;
        let mut queries = Vec::new();
        for meta in file.queries {
            let scm = std::fs::read_to_string(dir.join(&meta.file)).ok()?;
            queries.push(QuerySpec {
                name: meta.name,
                question: meta.question,
                lang: meta.lang,
                file: meta.file,
                mode: meta.mode,
                scm,
            });
        }
        Some(QuerySet {
            name: file.name,
            version: file.version,
            queries,
        })
    }

    /// Load the query set: the directory at
    /// `SCIP_FRESH_TS_QUERIES`, else
    /// `<store-root>/ts-queries/`, else the embedded set —
    /// the census pattern set's load order.
    pub fn load(store_root: &Path) -> QuerySet {
        if let Some(dir) = std::env::var_os(QUERIES_ENV).map(PathBuf::from)
            && let Some(set) = QuerySet::load_dir(&dir)
        {
            return set;
        }
        if let Some(set) = QuerySet::load_dir(&store_root.join("ts-queries")) {
            return set;
        }
        QuerySet::embedded()
    }

    /// SHA-256 of the set's canonical serialization: two
    /// directories that resolve to the same set (metadata +
    /// `.scm` contents) hash identically.
    pub fn sha256(&self) -> String {
        let canonical = serde_json::to_string(self).expect("query set serializes");
        sha256_hex(canonical.as_bytes())
    }

    /// The stamp a manifest carries for this set.
    pub fn stamp(&self) -> QuerySetStamp {
        QuerySetStamp {
            name: self.name.clone(),
            version: self.version,
            sha256: self.sha256(),
        }
    }
}

/// A query set's identity as stamped into a manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuerySetStamp {
    /// Set name.
    pub name: String,
    /// Set version.
    pub version: u32,
    /// Canonical SHA-256 of the set (metadata + `.scm`
    /// contents).
    pub sha256: String,
}

/// The grammar versions a manifest carries: the counting
/// semantics are a function of the queries *and* the
/// grammars that produce the trees they run over.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrammarStamps {
    /// tree-sitter core (`tree-sitter X.Y.Z`).
    pub core: String,
    /// The Rust grammar (`tree-sitter-rust X.Y.Z`).
    pub rust: String,
    /// The Nix grammar (`tree-sitter-nix X.Y.Z`).
    pub nix: String,
}

impl GrammarStamps {
    /// This build's stamps (the Cargo.lock pins).
    pub fn current() -> GrammarStamps {
        GrammarStamps {
            core: GRAMMAR_CORE.to_string(),
            rust: GRAMMAR_RUST.to_string(),
            nix: GRAMMAR_NIX.to_string(),
        }
    }
}

// ---------------------------------------------------------------------------
// Structural census manifest
// ---------------------------------------------------------------------------

/// One language's file tallies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LangTally {
    /// Files inventoried for this language.
    pub files: u64,
    /// Files actually parsed.
    pub parsed: u64,
    /// Parsed files whose trees contain error nodes
    /// (counted from the recovered tree).
    pub parse_errors: u64,
    /// Files classified binary (tallied, never parsed).
    pub binary_files: u64,
    /// Files over the parse bound (tallied, never parsed).
    pub oversize_files: u64,
    /// Files listed but unreadable.
    pub unreadable_files: u64,
}

/// One query's measured count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryCount {
    /// Query name (from the set).
    pub name: String,
    /// The bake-off question the query answers.
    pub question: String,
    /// Language key.
    pub lang: String,
    /// The count mode the numbers are in.
    pub mode: QueryMode,
    /// Distinct captured nodes, summed over files.
    pub count: u64,
    /// Lines spanned by the captured nodes (spans mode
    /// only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span_lines: Option<u64>,
}

/// One store entry's structural census: the complete
/// structural record for one tree hash of one repo. A pure
/// function of the tree and the configuration — no
/// timestamp, no machine path — so twin runs are
/// byte-identical.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsCensusManifest {
    /// Structural census schema version.
    pub version: u32,
    /// Store owner segment.
    pub owner: String,
    /// Store repo segment.
    pub repo: String,
    /// The repo's remote URL at generation time.
    pub remote_url: Option<String>,
    /// The git tree hash this census describes.
    pub tree_hash: String,
    /// The commit hash HEAD pointed at.
    pub commit_hash: String,
    /// The producing tool's name.
    pub tool_name: String,
    /// The producing tool's version.
    pub tool_version: String,
    /// The query set the counts were computed under.
    pub query_set: QuerySetStamp,
    /// The counter method version (`ts-count/1`).
    pub counter_method: String,
    /// The grammar versions that produced the trees.
    pub grammars: GrammarStamps,
    /// The inventory rule, verbatim.
    pub inventory_rule: String,
    /// The counting rule, verbatim.
    pub counting_rule: String,
    /// Total files inventoried for parsed languages.
    pub files_total: u64,
    /// Per-language tallies, language order.
    pub by_lang: BTreeMap<String, LangTally>,
    /// Per-query counts, query-set order.
    pub queries: Vec<QueryCount>,
}

// ---------------------------------------------------------------------------
// Bounded subprocess runner (the census flavour: generous
// stdout bound — a file list is data, not a log tail)
// ---------------------------------------------------------------------------

/// One finished subprocess.
struct ToolRun {
    /// Process exit code, when it exited normally.
    code: Option<i32>,
    /// Captured stdout.
    stdout: Vec<u8>,
    /// Captured stderr (tail kept).
    stderr: Vec<u8>,
}

/// Drain one pipe on its own thread, keeping at most
/// `keep` bytes (the whole stream for stdout, a tail for
/// stderr) and counting the rest.
fn drain_ts(pipe: impl Read + Send + 'static, keep: usize) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut reader = pipe;
        let mut kept: Vec<u8> = Vec::new();
        let mut buffer = [0u8; 8192];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    let chunk = &buffer[..n];
                    if kept.len() < keep {
                        let take = (keep - kept.len()).min(chunk.len());
                        kept.extend_from_slice(&chunk[..take]);
                    } else if keep > 0 {
                        // Tail semantics for stderr: slide.
                        let tail = keep.min(chunk.len());
                        kept.drain(..kept.len().saturating_sub(keep - tail));
                        kept.extend_from_slice(&chunk[chunk.len() - tail..]);
                    }
                }
                Err(_) => break,
            }
        }
        kept
    })
}

/// Run a tool with a deadline and bounded capture. Always
/// reaped; a deadline excess or an output overflow is an
/// error, never a silent truncation.
fn run_tool(
    program: &str,
    args: &[String],
    cwd: &Path,
    deadline_secs: u64,
) -> Result<ToolRun, String> {
    let mut child = Command::new(program)
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("cannot spawn {program}: {error}"))?;
    let stdout_thread = child
        .stdout
        .take()
        .map(|pipe| drain_ts(pipe, crate::census::CENSUS_OUTPUT_BYTES_MAX));
    let stderr_thread = child.stderr.take().map(|pipe| drain_ts(pipe, 64 * 1024));
    let deadline = Duration::from_secs(deadline_secs.max(1));
    let started = Instant::now();
    let code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) => {
                if started.elapsed() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "{program} exceeded its {deadline_secs}-second deadline"
                    ));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => return Err(format!("waiting on {program}: {error}")),
        }
    };
    let stdout = stdout_thread
        .and_then(|thread| thread.join().ok())
        .unwrap_or_default();
    let stderr = stderr_thread
        .and_then(|thread| thread.join().ok())
        .unwrap_or_default();
    if stdout.len() >= crate::census::CENSUS_OUTPUT_BYTES_MAX {
        return Err(format!(
            "{program} produced more than {} bytes of output",
            crate::census::CENSUS_OUTPUT_BYTES_MAX
        ));
    }
    Ok(ToolRun {
        code,
        stdout,
        stderr,
    })
}

/// The last 300 characters of a stderr capture, for error
/// strings.
fn stderr_tail(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let tail: String = text
        .chars()
        .rev()
        .take(300)
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    tail.trim().to_string()
}

/// The inventoried file list (tree-relative paths): the
/// bare chain `rg --files --no-require-git --sort path`.
/// This is deliberately NOT the flag chain
/// `census::rg_files` runs: the census prepends its shared
/// base args (`--hidden`, `--no-ignore-global`,
/// `--no-ignore-parent`, `-g '!.git/**'`), so the textual
/// inventory counts hidden files and this one does not —
/// the two layers' inventories diverge exactly on hidden
/// files. The first differential run caught this build
/// using the census chain, counting 154 .nix files on the
/// NixOS tree where this chain counts 151; the
/// differential of record (and its predicted counts) is
/// built on this chain.
fn rg_files(tree: &Path, deadline_secs: u64) -> Result<Vec<String>, String> {
    let args = vec![
        "--files".to_string(),
        "--no-require-git".to_string(),
        "--sort".to_string(),
        "path".to_string(),
    ];
    let run = run_tool("rg", &args, tree, deadline_secs)?;
    match run.code {
        Some(0) | Some(1) => {
            let text = String::from_utf8_lossy(&run.stdout);
            let files: Vec<String> = text
                .lines()
                .filter(|line| !line.is_empty())
                .map(|line| line.to_string())
                .collect();
            if files.len() > crate::census::CENSUS_FILES_MAX {
                return Err(format!(
                    "file inventory of {} files exceeds the census bound of {}",
                    files.len(),
                    crate::census::CENSUS_FILES_MAX
                ));
            }
            Ok(files)
        }
        other => Err(format!(
            "rg --files exited {other:?} (stderr tail: {})",
            stderr_tail(&run.stderr)
        )),
    }
}

// ---------------------------------------------------------------------------
// The counter
// ---------------------------------------------------------------------------

/// The tree-sitter language and file extension for a
/// query-set language key.
fn language(lang: &str) -> Option<(Language, &'static str)> {
    match lang {
        "rust" => Some((tree_sitter_rust::LANGUAGE.into(), "rs")),
        "nix" => Some((tree_sitter_nix::LANGUAGE.into(), "nix")),
        _ => None,
    }
}

/// One compiled query, ready to run over parse trees.
struct CompiledQuery {
    /// The set entry it came from.
    spec: QuerySpec,
    /// The compiled tree-sitter query.
    query: Query,
    /// Index of the `@cap` capture.
    cap_index: u32,
}

/// Compile one language's queries. A bad query is a loud
/// error: a census under a broken instrument is worse than
/// no census.
fn compile_queries(lang: &str, specs: &[QuerySpec]) -> Result<Vec<CompiledQuery>, String> {
    let (language, _) = language(lang).ok_or_else(|| format!("unknown language {lang:?}"))?;
    let mut compiled = Vec::new();
    for spec in specs {
        let query = Query::new(&language, &spec.scm)
            .map_err(|error| format!("bad query {} ({}): {error}", spec.name, spec.file))?;
        let cap_index = query
            .capture_index_for_name("cap")
            .ok_or_else(|| format!("query {} captures no @cap", spec.name))?;
        compiled.push(CompiledQuery {
            spec: spec.clone(),
            query,
            cap_index,
        });
    }
    Ok(compiled)
}

/// Whether a byte prefix classifies a file binary (the
/// `lines/1` sniff, reused): a NUL in the first
/// `BINARY_SNIFF_BYTES` bytes.
fn is_binary(bytes: &[u8]) -> bool {
    let sniff = &bytes[..bytes.len().min(crate::census::BINARY_SNIFF_BYTES)];
    sniff.contains(&0)
}

/// Compute one tree's structural census. Pure measurement:
/// reads the tree, writes nothing. Errors are strings (the
/// caller turns them into outcome data, mirroring
/// `ensure`).
pub fn compute_ts_census(
    tree: &Path,
    identity: &RepoIdentity,
    tree_hash: &str,
    commit: &str,
    set: &QuerySet,
    deadline_secs: u64,
) -> Result<TsCensusManifest, String> {
    let started = Instant::now();
    let files = rg_files(tree, deadline_secs)?;

    // Group the set's queries by language, compiling each
    // language's queries once.
    let mut langs: Vec<String> = Vec::new();
    for spec in &set.queries {
        if !langs.contains(&spec.lang) {
            langs.push(spec.lang.clone());
        }
    }
    let mut compiled: BTreeMap<String, Vec<CompiledQuery>> = BTreeMap::new();
    for lang in &langs {
        let specs: Vec<QuerySpec> = set
            .queries
            .iter()
            .filter(|spec| &spec.lang == lang)
            .cloned()
            .collect();
        compiled.insert(lang.clone(), compile_queries(lang, &specs)?);
    }

    // Per-query accumulators, in set order.
    let mut counts: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut by_lang: BTreeMap<String, LangTally> = BTreeMap::new();
    let mut files_total: u64 = 0;

    for lang in &langs {
        let (ts_language, extension) = language(lang).expect("language checked above");
        let mut parser = Parser::new();
        parser
            .set_language(&ts_language)
            .map_err(|error| format!("cannot load the {lang} grammar: {error}"))?;
        let queries = compiled.get(lang).expect("compiled above");
        let mut tally = LangTally::default();
        for relative in files.iter().filter(|path| {
            Path::new(path)
                .extension()
                .is_some_and(|ext| ext == extension)
        }) {
            if started.elapsed() > Duration::from_secs(deadline_secs.max(1)) {
                return Err(format!(
                    "structural census exceeded its {deadline_secs}-second deadline"
                ));
            }
            tally.files += 1;
            files_total += 1;
            let path = tree.join(relative);
            let Ok(metadata) = path.symlink_metadata() else {
                tally.unreadable_files += 1;
                continue;
            };
            if !metadata.file_type().is_file() {
                // Symlinks and special files: counted as
                // files, never followed or read (the stated
                // rule).
                continue;
            }
            if metadata.len() > crate::census::LINE_FILE_BYTES_MAX {
                tally.oversize_files += 1;
                continue;
            }
            let Ok(bytes) = std::fs::read(&path) else {
                tally.unreadable_files += 1;
                continue;
            };
            if is_binary(&bytes) {
                tally.binary_files += 1;
                continue;
            }
            let Some(parsed_tree) = parser.parse(&bytes, None) else {
                tally.unreadable_files += 1;
                continue;
            };
            tally.parsed += 1;
            if parsed_tree.root_node().has_error() {
                tally.parse_errors += 1;
            }
            for compiled_query in queries {
                // The dedupe set is per (file, query):
                // node ids are unique only within one parse
                // tree, so a set shared across files
                // silently drops nodes whose ids collide
                // with an earlier file's (bake-off
                // Divergence 1, found by the prototype's
                // aggregate-vs-per-file cross-check).
                let mut seen: BTreeSet<usize> = BTreeSet::new();
                let mut cursor = QueryCursor::new();
                let mut matches = cursor.matches(
                    &compiled_query.query,
                    parsed_tree.root_node(),
                    bytes.as_slice(),
                );
                let entry = counts.entry(compiled_query.spec.name.clone()).or_default();
                while let Some(m) = matches.next() {
                    for capture in m.captures {
                        if capture.index == compiled_query.cap_index
                            && seen.insert(capture.node.id())
                        {
                            entry.0 += 1;
                            entry.1 += (capture.node.end_position().row
                                - capture.node.start_position().row
                                + 1) as u64;
                        }
                    }
                }
            }
        }
        by_lang.insert(lang.clone(), tally);
    }

    let queries = set
        .queries
        .iter()
        .map(|spec| {
            let (count, span_lines) = counts.get(&spec.name).copied().unwrap_or_default();
            QueryCount {
                name: spec.name.clone(),
                question: spec.question.clone(),
                lang: spec.lang.clone(),
                mode: spec.mode,
                count,
                span_lines: match spec.mode {
                    QueryMode::Spans => Some(span_lines),
                    QueryMode::Nodes => None,
                },
            }
        })
        .collect();

    Ok(TsCensusManifest {
        version: TS_CENSUS_VERSION,
        owner: identity.owner.clone(),
        repo: identity.repo.clone(),
        remote_url: identity.remote_url.clone(),
        tree_hash: tree_hash.to_string(),
        commit_hash: commit.to_string(),
        tool_name: "scip".to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        query_set: set.stamp(),
        counter_method: COUNTER_METHOD.to_string(),
        grammars: GrammarStamps::current(),
        inventory_rule: INVENTORY_RULE.to_string(),
        counting_rule: COUNTING_RULE.to_string(),
        files_total,
        by_lang,
        queries,
    })
}

// ---------------------------------------------------------------------------
// Store IO and the ensure lifecycle
// ---------------------------------------------------------------------------

/// A structural census's path inside its store entry.
pub fn ts_census_path(root: &Path, identity: &RepoIdentity, tree_hash: &str) -> PathBuf {
    entry_dir(root, identity, tree_hash).join(TS_CENSUS_FILE)
}

/// Read an entry's structural census, when one exists.
pub fn read_ts_census(
    root: &Path,
    identity: &RepoIdentity,
    tree_hash: &str,
) -> Option<TsCensusManifest> {
    let text = std::fs::read_to_string(ts_census_path(root, identity, tree_hash)).ok()?;
    serde_json::from_str(&text).ok()
}

/// Write a structural census into its entry (created when
/// absent — a census does not need an index to describe
/// its tree), atomically, like the store's other records.
fn write_ts_census(root: &Path, manifest: &TsCensusManifest) -> Result<(), CoreError> {
    let identity = RepoIdentity {
        remote_url: manifest.remote_url.clone(),
        mirror_path: String::new(),
        owner: manifest.owner.clone(),
        repo: manifest.repo.clone(),
    };
    let path = ts_census_path(root, &identity, &manifest.tree_hash);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| CoreError::io(parent, error))?;
    }
    let text = serde_json::to_string_pretty(manifest).expect("ts census serializes");
    let temp = path.with_extension("json.tmp");
    std::fs::write(&temp, text).map_err(|error| CoreError::io(&temp, error))?;
    std::fs::rename(&temp, &path).map_err(|error| CoreError::io(&path, error))
}

/// What a structural census ensure did.
#[derive(Debug, Clone, Serialize)]
pub struct TsCensusOutcome {
    /// `current` | `generated` | `failed`.
    pub action: String,
    /// Human-readable detail.
    pub detail: String,
    /// The census, when current or generated by this run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest: Option<TsCensusManifest>,
}

/// Compute-or-refresh the structural census for one known
/// tree hash. Never fails the caller: measurement failures
/// are outcome data, mirroring the index `ensure`.
pub fn ensure_ts_census_at(
    repo: &Path,
    root: &Path,
    identity: &RepoIdentity,
    tree_hash: &str,
    commit: &str,
    deadline_secs: u64,
) -> TsCensusOutcome {
    let set = QuerySet::load(root);
    if let Some(existing) = read_ts_census(root, identity, tree_hash)
        && existing.query_set == set.stamp()
        && existing.counter_method == COUNTER_METHOD
        && existing.grammars == GrammarStamps::current()
    {
        return TsCensusOutcome {
            action: "current".to_string(),
            detail: "structural census for the current tree hash exists under the \
                     current query set, counter method, and grammars"
                .to_string(),
            manifest: Some(existing),
        };
    }
    match compute_ts_census(repo, identity, tree_hash, commit, &set, deadline_secs) {
        Ok(manifest) => match write_ts_census(root, &manifest) {
            Ok(()) => TsCensusOutcome {
                action: "generated".to_string(),
                detail: format!(
                    "structural census generated: {} files, query set {} v{}",
                    manifest.files_total, manifest.query_set.name, manifest.query_set.version
                ),
                manifest: Some(manifest),
            },
            Err(error) => TsCensusOutcome {
                action: "failed".to_string(),
                detail: format!("structural census computed but not stored: {error}"),
                manifest: None,
            },
        },
        Err(detail) => TsCensusOutcome {
            action: "failed".to_string(),
            detail,
            manifest: None,
        },
    }
}

/// Compute-or-refresh the structural census for a repo's
/// HEAD tree.
pub fn ensure_ts_census(
    repo: &Path,
    root: &Path,
    deadline_secs: u64,
) -> Result<TsCensusOutcome, CoreError> {
    let canonical = canonical_tree(repo)?;
    let identity = repo_identity(&canonical);
    let Some(tree_hash) = crate::fresh::current_tree_hash(&canonical) else {
        return Ok(TsCensusOutcome {
            action: "failed".to_string(),
            detail: "not a git repository with a HEAD commit".to_string(),
            manifest: None,
        });
    };
    let commit = crate::fresh::current_commit(&canonical).unwrap_or_default();
    Ok(ensure_ts_census_at(
        &canonical,
        root,
        &identity,
        &tree_hash,
        &commit,
        deadline_secs,
    ))
}

/// A repo's structural census presence for the freshness
/// status.
#[derive(Debug, Clone, Serialize)]
pub struct TsCensusStatus {
    /// A structural census exists for the tree in question.
    pub present: bool,
    /// Its query-set version, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query_set_version: Option<u32>,
    /// Whether its query-set stamp is the loaded set's.
    pub query_set_current: bool,
}

/// The structural census status of one tree hash.
pub fn ts_census_status(root: &Path, identity: &RepoIdentity, tree_hash: &str) -> TsCensusStatus {
    match read_ts_census(root, identity, tree_hash) {
        Some(census) => TsCensusStatus {
            present: true,
            query_set_version: Some(census.query_set.version),
            query_set_current: census.query_set == QuerySet::load(root).stamp(),
        },
        None => TsCensusStatus {
            present: false,
            query_set_version: None,
            query_set_current: false,
        },
    }
}

// ---------------------------------------------------------------------------
// Longitudinal diff
// ---------------------------------------------------------------------------

/// Per-language tally deltas (to − from).
#[derive(Debug, Clone, Serialize)]
pub struct LangTallyDelta {
    /// Language key.
    pub lang: String,
    /// Files delta.
    pub files: i64,
    /// Parsed-files delta.
    pub parsed: i64,
    /// Parse-error-files delta.
    pub parse_errors: i64,
}

/// One query's count delta (to − from).
#[derive(Debug, Clone, Serialize)]
pub struct QueryDelta {
    /// Query name.
    pub name: String,
    /// The from count.
    pub from: u64,
    /// The to count.
    pub to: u64,
    /// Signed delta.
    pub delta: i64,
    /// The from span-line total (spans mode only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub span_lines_from: Option<u64>,
    /// The to span-line total (spans mode only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub span_lines_to: Option<u64>,
    /// Signed span-line delta (spans mode only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub span_lines_delta: Option<i64>,
}

/// The longitudinal diff of two structural censuses of one
/// repo, section by section under the stamp discipline:
/// the file tallies are comparable only under an identical
/// counter method, and the query counts only under
/// identical counter method, query set, and grammars;
/// every refused section is named in `mismatches`, and
/// `comparable` is true only when no section was refused.
#[derive(Debug, Clone, Serialize)]
pub struct TsCensusDiff {
    /// Store owner segment.
    pub owner: String,
    /// Store repo segment.
    pub repo: String,
    /// The from generation's tree hash.
    pub from_tree_hash: String,
    /// The to generation's tree hash.
    pub to_tree_hash: String,
    /// True when every section was comparable.
    pub comparable: bool,
    /// Named stamp mismatches, one per refused section.
    pub mismatches: Vec<String>,
    /// The file-tally delta, when comparable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<LangTallyDelta>>,
    /// The query deltas, when comparable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queries: Option<Vec<QueryDelta>>,
}

/// Signed delta of two counts.
fn count_delta(to: u64, from: u64) -> i64 {
    (to as i64).saturating_sub(from as i64)
}

/// Diff two structural censuses of one repo, section by
/// section, under the stamp discipline.
pub fn diff_ts_census(from: &TsCensusManifest, to: &TsCensusManifest) -> TsCensusDiff {
    let mut mismatches: Vec<String> = Vec::new();
    let method_agrees = from.counter_method == to.counter_method;

    let files = if method_agrees {
        let keys: BTreeSet<&String> = from.by_lang.keys().chain(to.by_lang.keys()).collect();
        let empty = LangTally::default();
        Some(
            keys.into_iter()
                .filter_map(|key| {
                    let f = from.by_lang.get(key).unwrap_or(&empty);
                    let t = to.by_lang.get(key).unwrap_or(&empty);
                    let delta = LangTallyDelta {
                        lang: key.clone(),
                        files: count_delta(t.files, f.files),
                        parsed: count_delta(t.parsed, f.parsed),
                        parse_errors: count_delta(t.parse_errors, f.parse_errors),
                    };
                    if delta.files != 0 || delta.parsed != 0 || delta.parse_errors != 0 {
                        Some(delta)
                    } else {
                        None
                    }
                })
                .collect(),
        )
    } else {
        mismatches.push(format!(
            "counter method mismatch: {} vs {} — sections refused",
            from.counter_method, to.counter_method
        ));
        None
    };

    let mut query_mismatches: Vec<String> = Vec::new();
    if from.query_set != to.query_set {
        query_mismatches.push(format!(
            "query set mismatch: {} v{} ({}) vs {} v{} ({}) — query section refused",
            from.query_set.name,
            from.query_set.version,
            &from.query_set.sha256[..12.min(from.query_set.sha256.len())],
            to.query_set.name,
            to.query_set.version,
            &to.query_set.sha256[..12.min(to.query_set.sha256.len())]
        ));
    }
    if from.grammars != to.grammars {
        query_mismatches.push(format!(
            "grammar mismatch: {} / {} / {} vs {} / {} / {} — query section refused",
            from.grammars.core,
            from.grammars.rust,
            from.grammars.nix,
            to.grammars.core,
            to.grammars.rust,
            to.grammars.nix
        ));
    }
    let queries = if method_agrees && query_mismatches.is_empty() {
        let from_counts: BTreeMap<&str, &QueryCount> = from
            .queries
            .iter()
            .map(|query| (query.name.as_str(), query))
            .collect();
        Some(
            to.queries
                .iter()
                .map(|query| {
                    let before = from_counts.get(query.name.as_str());
                    let from_count = before.map(|count| count.count).unwrap_or(0);
                    let from_span = before.and_then(|count| count.span_lines);
                    QueryDelta {
                        name: query.name.clone(),
                        from: from_count,
                        to: query.count,
                        delta: count_delta(query.count, from_count),
                        span_lines_from: from_span,
                        span_lines_to: query.span_lines,
                        span_lines_delta: match (from_span, query.span_lines) {
                            (Some(f), Some(t)) => Some(count_delta(t, f)),
                            _ => None,
                        },
                    }
                })
                .collect(),
        )
    } else {
        mismatches.extend(query_mismatches);
        None
    };

    TsCensusDiff {
        owner: to.owner.clone(),
        repo: to.repo.clone(),
        from_tree_hash: from.tree_hash.clone(),
        to_tree_hash: to.tree_hash.clone(),
        comparable: mismatches.is_empty(),
        mismatches,
        files,
        queries,
    }
}

// ---------------------------------------------------------------------------
// Bloch registration payload
// ---------------------------------------------------------------------------

/// The bloch edit-record for one structural census: id,
/// subjects, answer, source. Parallel to the textual
/// census record (its own id prefix), SFW
/// code-intelligence metadata.
pub fn bloch_ts_census_record(
    manifest: &TsCensusManifest,
) -> (String, Vec<String>, String, String) {
    let slug = |s: &str| {
        s.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect::<String>()
    };
    let id = format!(
        "scip-tscensus-{}-{}-{}",
        slug(&manifest.owner),
        slug(&manifest.repo),
        &manifest.tree_hash[..12.min(manifest.tree_hash.len())]
    );
    let answer = serde_json::to_string(&serde_json::json!({
        "repo": format!("{}/{}", manifest.owner, manifest.repo),
        "tree_hash": manifest.tree_hash,
        "commit_hash": manifest.commit_hash,
        "registered_at_unix": now_unix(),
        "query_set": {
            "name": manifest.query_set.name,
            "version": manifest.query_set.version,
            "sha256": manifest.query_set.sha256,
        },
        "counter_method": manifest.counter_method,
        "grammars": {
            "core": manifest.grammars.core,
            "rust": manifest.grammars.rust,
            "nix": manifest.grammars.nix,
        },
        "files_total": manifest.files_total,
        "queries": manifest.queries.iter().map(|query| {
            let mut entry = serde_json::json!({
                "name": query.name,
                "count": query.count,
            });
            if let Some(span_lines) = query.span_lines {
                entry["span_lines"] = serde_json::json!(span_lines);
            }
            entry
        }).collect::<Vec<_>>(),
    }))
    .expect("bloch ts census answer serializes");
    let subjects = vec![
        format!("scip ts-census {}/{}", manifest.owner, manifest.repo),
        format!("scip-tscensus {}", manifest.tree_hash),
    ];
    let source = format!(
        "scip-fresh {} (ts-census scip-tscensus/1)",
        manifest.tool_version
    );
    (id, subjects, answer, source)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_identity() -> RepoIdentity {
        RepoIdentity {
            remote_url: None,
            mirror_path: String::new(),
            owner: "local".to_string(),
            repo: "fixture".to_string(),
        }
    }

    /// Write a tree of (relative path, contents) pairs
    /// into a fresh temp directory.
    fn fixture_tree(tag: &str, files: &[(&str, &str)]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("scip-tscensus-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (relative, contents) in files {
            let path = dir.join(relative);
            std::fs::create_dir_all(path.parent().expect("fixture path has a parent"))
                .expect("mkdir fixture");
            std::fs::write(&path, contents).expect("write fixture");
        }
        dir
    }

    fn compute(tree: &Path) -> TsCensusManifest {
        compute_ts_census(
            tree,
            &fixture_identity(),
            "treehash",
            "commithash",
            &QuerySet::embedded(),
            60,
        )
        .expect("fixture census computes")
    }

    fn count_of(manifest: &TsCensusManifest, name: &str) -> (u64, Option<u64>) {
        let query = manifest
            .queries
            .iter()
            .find(|query| query.name == name)
            .expect("query present");
        (query.count, query.span_lines)
    }

    const Q1: &str = include_str!("../tests/fixtures/tscensus/q1_unwrap.rs");
    const Q2: &str = include_str!("../tests/fixtures/tscensus/q2_unsafe.rs");
    const Q3: &str = include_str!("../tests/fixtures/tscensus/q3_impl.rs");
    const Q4: &str = include_str!("../tests/fixtures/tscensus/q4_expect.rs");
    const Q56: &str = include_str!("../tests/fixtures/tscensus/q56_nix.nix");
    const Q5_AT: &str = include_str!("../tests/fixtures/tscensus/q5_at_patterns.nix");

    /// The embedded set is the six bake-off questions,
    /// and its canonical stamp is stable across loads.
    #[test]
    fn embedded_set_shape_and_stamp_stability() {
        let set = QuerySet::embedded();
        assert_eq!(set.name, "estate-ts-queries");
        assert_eq!(set.version, 1);
        let names: Vec<&str> = set
            .queries
            .iter()
            .map(|query| query.name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "rust-unwrap-calls",
                "rust-unsafe-blocks",
                "rust-impl-blocks",
                "rust-expect-calls",
                "nix-functions",
                "nix-attrset-bindings",
            ]
        );
        assert_eq!(set.sha256(), QuerySet::embedded().sha256());
        assert_eq!(set.stamp().sha256.len(), 64);
    }

    /// Q1 fixture: hand count of `.unwrap()` calls = 10
    /// (adversarial comment/string/raw-string/name-prefix
    /// cases all count 0).
    #[test]
    fn fixture_q1_unwrap_exact() {
        let tree = fixture_tree("q1", &[("q1_unwrap.rs", Q1)]);
        let manifest = compute(&tree);
        assert_eq!(count_of(&manifest, "rust-unwrap-calls"), (10, None));
        assert_eq!(manifest.by_lang["rust"].parsed, 1);
    }

    /// Q2 fixture: hand count of unsafe blocks = 4,
    /// spanning 10 lines total (unsafe fn/impl/trait are
    /// not blocks).
    #[test]
    fn fixture_q2_unsafe_exact() {
        let tree = fixture_tree("q2", &[("q2_unsafe.rs", Q2)]);
        let manifest = compute(&tree);
        assert_eq!(count_of(&manifest, "rust-unsafe-blocks"), (4, Some(10)));
    }

    /// Q3 fixture: hand count of impl blocks = 5,
    /// including the generic impl and the impl inside a
    /// function body (macro token trees count 0).
    #[test]
    fn fixture_q3_impl_exact() {
        let tree = fixture_tree("q3", &[("q3_impl.rs", Q3)]);
        let manifest = compute(&tree);
        assert_eq!(count_of(&manifest, "rust-impl-blocks"), (5, None));
    }

    /// Q4 fixture: hand count of `.expect(...)` calls = 5.
    #[test]
    fn fixture_q4_expect_exact() {
        let tree = fixture_tree("q4", &[("q4_expect.rs", Q4)]);
        let manifest = compute(&tree);
        assert_eq!(count_of(&manifest, "rust-expect-calls"), (5, None));
    }

    /// Q5/Q6 fixture: hand counts of Nix function
    /// definitions = 3 and attribute-set bindings = 11
    /// (let bindings and inherit are not bindings of an
    /// attrset; the let inside an attrset value still does
    /// not count).
    #[test]
    fn fixture_q56_nix_exact() {
        let tree = fixture_tree("q56", &[("q56_nix.nix", Q56)]);
        let manifest = compute(&tree);
        assert_eq!(count_of(&manifest, "nix-functions"), (3, None));
        assert_eq!(count_of(&manifest, "nix-attrset-bindings"), (11, None));
        assert_eq!(manifest.by_lang["nix"].parsed, 1);
    }

    /// The per-file dedupe regression (bake-off
    /// Divergence 1): the same fixture file three times in
    /// one tree must count three times. The prototype's
    /// shared dedupe set counted it once (15 expected, 5
    /// returned), because tree-sitter node ids are unique
    /// only within one parse tree.
    #[test]
    fn per_file_dedupe_counts_each_file_independently() {
        let tree = fixture_tree("dedupe", &[("a.rs", Q3), ("b.rs", Q3), ("c.rs", Q3)]);
        let manifest = compute(&tree);
        assert_eq!(count_of(&manifest, "rust-impl-blocks"), (15, None));
        assert_eq!(manifest.by_lang["rust"].parsed, 3);
    }

    /// The @-pattern coverage pin (bake-off Divergence 2,
    /// inverted): the lambda forms ast-grep's CLI pattern
    /// silently missed on the real tree are counted here,
    /// because the query names the node kind. Hand counts:
    /// 5 function definitions (three @-pattern forms, one
    /// plain lambda, one formals lambda), 5 attrset
    /// bindings.
    #[test]
    fn at_pattern_lambdas_are_counted() {
        let tree = fixture_tree("at", &[("q5_at_patterns.nix", Q5_AT)]);
        let manifest = compute(&tree);
        assert_eq!(count_of(&manifest, "nix-functions"), (5, None));
        assert_eq!(count_of(&manifest, "nix-attrset-bindings"), (5, None));
    }

    /// Twin runs over the same tree produce byte-identical
    /// manifests (no timestamp, no machine path).
    #[test]
    fn twin_run_byte_identical() {
        let tree = fixture_tree("twin", &[("q1_unwrap.rs", Q1), ("q56_nix.nix", Q56)]);
        let first = serde_json::to_string_pretty(&compute(&tree)).expect("serialize");
        let second = serde_json::to_string_pretty(&compute(&tree)).expect("serialize");
        assert_eq!(first, second);
    }

    /// The diff of a manifest with itself: comparable,
    /// every delta zero.
    #[test]
    fn diff_identical_is_zero() {
        let tree = fixture_tree("diff0", &[("q3_impl.rs", Q3)]);
        let manifest = compute(&tree);
        let diff = diff_ts_census(&manifest, &manifest);
        assert!(diff.comparable);
        assert!(diff.mismatches.is_empty());
        let queries = diff.queries.expect("queries comparable");
        assert!(queries.iter().all(|query| query.delta == 0));
    }

    /// A query-set stamp mismatch refuses the query
    /// section by name while the file tallies still diff.
    #[test]
    fn diff_refuses_query_set_mismatch_by_name() {
        let tree = fixture_tree("diffq", &[("q3_impl.rs", Q3)]);
        let from = compute(&tree);
        let mut to = from.clone();
        to.query_set.version += 1;
        let diff = diff_ts_census(&from, &to);
        assert!(!diff.comparable);
        assert!(diff.queries.is_none());
        assert!(diff.files.is_some());
        assert!(
            diff.mismatches
                .iter()
                .any(|mismatch| mismatch.contains("query set mismatch")),
            "mismatches: {:?}",
            diff.mismatches
        );
    }

    /// A counter-method mismatch refuses both sections:
    /// no number crosses a method boundary.
    #[test]
    fn diff_refuses_counter_method_mismatch() {
        let tree = fixture_tree("diffm", &[("q3_impl.rs", Q3)]);
        let from = compute(&tree);
        let mut to = from.clone();
        to.counter_method = "ts-count/2".to_string();
        let diff = diff_ts_census(&from, &to);
        assert!(!diff.comparable);
        assert!(diff.queries.is_none());
        assert!(diff.files.is_none());
        assert!(
            diff.mismatches
                .iter()
                .any(|mismatch| mismatch.contains("counter method mismatch")),
            "mismatches: {:?}",
            diff.mismatches
        );
    }

    /// The bloch payload carries the stamps and counts,
    /// under the layer's own id prefix.
    #[test]
    fn bloch_record_shape() {
        let tree = fixture_tree("bloch", &[("q1_unwrap.rs", Q1)]);
        let mut manifest = compute(&tree);
        manifest.owner = "NTRanch".to_string();
        manifest.repo = "torogao".to_string();
        manifest.tree_hash = "47be67d3bc920e5b5be297c709e9c9dfb89061be".to_string();
        let (id, subjects, answer, source) = bloch_ts_census_record(&manifest);
        assert_eq!(id, "scip-tscensus-ntranch-torogao-47be67d3bc92");
        assert_eq!(subjects.len(), 2);
        assert!(answer.contains("rust-unwrap-calls"));
        assert!(answer.contains("ts-count/1"));
        assert!(source.contains("ts-census scip-tscensus/1"));
    }
}
