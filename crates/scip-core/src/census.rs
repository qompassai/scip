//! Textual census (the ripgrep layer, 2026-12-15): per
//! generation, beside the SCIP index in the same
//! content-addressed store entry, a census manifest
//! (`census.json`) recording what the tree *says* — file
//! inventory, line counts, named-pattern counts, and a
//! dependency snapshot — where the index records what the
//! tree *means* (resolved symbols). The two layers answer
//! different questions: SCIP cannot count an edition pin or
//! a TODO marker (they live in text, not symbols), and the
//! census cannot resolve a reference (a match is text, not
//! identity).
//!
//! The instrument is `rg` itself, run as a bounded
//! subprocess: the file inventory is `rg --files` under an
//! explicitly stated ignore rule, and every pattern count is
//! an `rg` search over the same rule, so the counts are
//! exactly what the estate's standard search tool reports.
//! Pattern sets are configuration of record (versioned,
//! living in this repo as `census-patterns.json`, embedded
//! at build time; overridable by a store-root file or the
//! `SCIP_FRESH_CENSUS_PATTERNS` env file, mirroring the
//! indexer registry's load order). A census manifest stamps
//! the pattern set's name, version, and canonical SHA-256,
//! plus a method version per section (inventory, lines,
//! deps): a count is only longitudinal under an identical
//! stamp, and [`diff_census`] refuses — by name — any
//! section whose stamp differs between the two sides.
//!
//! `census.json` is deliberately a pure function of the
//! tree and the configuration: it carries no timestamp and
//! no machine path, so two runs over the same tree produce
//! byte-identical manifests (the generation time lives in
//! the entry's index manifest and in the bloch record).
//! The census rides the index generation lifecycle:
//! `ensure` computes or refreshes it whenever it generates
//! or verifies an entry, under the same broker deferral;
//! the standalone `census` CLI command is the manual /
//! backfill surface and runs immediately.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::fresh::{RepoIdentity, entry_dir, repo_identity, sha256_hex};
use crate::store::{canonical_tree, now_unix};

/// The census file's name inside a store entry.
pub const CENSUS_FILE: &str = "census.json";
/// Census manifest schema version written by this build.
pub const CENSUS_VERSION: u32 = 1;
/// Environment override for the pattern-set file.
pub const PATTERNS_ENV: &str = "SCIP_FRESH_CENSUS_PATTERNS";
/// Method stamp for the file-inventory section.
pub const INVENTORY_METHOD: &str = "rg-files/1";
/// Method stamp for the line-count section.
pub const LINE_METHOD: &str = "lines/1";
/// Method stamp for the dependency-snapshot section.
pub const DEPS_METHOD: &str = "deps/1";
/// Most files one census will inventory (the store walk's
/// own bound, reused).
pub const CENSUS_FILES_MAX: usize = crate::WALK_FILES_MAX;
/// Largest file whose lines are counted; larger files are
/// inventoried and tallied as oversize, never read.
pub const LINE_FILE_BYTES_MAX: u64 = 16 * 1024 * 1024;
/// Bytes sniffed for a NUL when classifying a file binary.
pub const BINARY_SNIFF_BYTES: usize = 8192;
/// Most stdout bytes one census subprocess may produce.
pub const CENSUS_OUTPUT_BYTES_MAX: usize = 64 * 1024 * 1024;
/// The extension key for files with no extension.
pub const NO_EXTENSION: &str = "[noext]";
/// The inventory rule, stated in every manifest: the file
/// list is the source-tree view of the tree.
pub const INVENTORY_RULE: &str = "file list = `rg --files --hidden \
    --no-ignore-global --no-ignore-parent --no-require-git --sort path \
    -g '!.git/**'` at the tree root: hidden files are counted, tree-local \
    .gitignore/.ignore rules are respected whether or not a .git directory \
    is present (VCS-ignored build output is excluded; an exported tree \
    censuses identically to its worktree), ambient ignore files (global, \
    parent) are not, and .git internals are always excluded; symlinks are \
    listed and counted as files but never followed or read; paths are \
    decoded lossy UTF-8";
/// The line-count rule, stated in every manifest.
pub const LINE_RULE: &str = "lines/1: a line is a maximal run of bytes \
    terminated by LF, plus one final unterminated run when the file is \
    non-empty and does not end in LF; a blank line contains only space, \
    tab, or CR bytes; a file whose first 8192 bytes contain a NUL byte is \
    binary and contributes no lines; files over 16 MiB and unreadable \
    files contribute no lines and are tallied separately; comments are \
    not split out (that would need a parser, not a census)";
/// The non-Cargo dependency rule, stated in snapshots it
/// produces.
pub const LOCKFILE_RULE: &str = "root-level lockfile/manifest hashes \
    only, from a fixed known-file list; no resolved dependency graph \
    exists for this ecosystem in the census and none is claimed — a \
    hash change in the diff means the file changed, nothing more";

// ---------------------------------------------------------------------------
// Pattern sets (configuration of record)
// ---------------------------------------------------------------------------

/// How one pattern's matches are counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CountMode {
    /// Files containing at least one match (`rg
    /// --files-with-matches`).
    Files,
    /// Files containing no match (`rg
    /// --files-without-match`).
    FilesWithout,
    /// Matching lines, summed over files (`rg --count`).
    Lines,
}

/// One named pattern in a pattern set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatternSpec {
    /// Stable pattern name (`rust-edition-2021`, ...).
    pub name: String,
    /// The ripgrep regex, passed verbatim as `-e`.
    pub regex: String,
    /// Optional file-glob scope, passed verbatim as `-g`;
    /// absent means every inventoried file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub glob: Option<String>,
    /// The count mode.
    pub mode: CountMode,
}

/// A versioned set of named patterns. Counts are only
/// longitudinal within one set identity (name + version +
/// canonical hash).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatternSet {
    /// Set name (`estate-census-patterns`).
    pub name: String,
    /// Set version; bumped on any pattern change.
    pub version: u32,
    /// The patterns, in report order.
    pub patterns: Vec<PatternSpec>,
}

impl PatternSet {
    /// The embedded set of record (this repo's
    /// `census-patterns.json`).
    pub fn embedded() -> PatternSet {
        serde_json::from_str(include_str!("../census-patterns.json"))
            .expect("the embedded census pattern set parses")
    }

    /// Load the pattern set: the file at
    /// `SCIP_FRESH_CENSUS_PATTERNS`, else
    /// `<store-root>/census-patterns.json`, else the
    /// embedded set — the indexer registry's load order.
    pub fn load(store_root: &Path) -> PatternSet {
        let path = std::env::var_os(PATTERNS_ENV)
            .map(PathBuf::from)
            .unwrap_or_else(|| store_root.join("census-patterns.json"));
        if let Ok(text) = std::fs::read_to_string(&path)
            && let Ok(set) = serde_json::from_str::<PatternSet>(&text)
        {
            return set;
        }
        PatternSet::embedded()
    }

    /// SHA-256 of the set's canonical serialization: two
    /// files that parse to the same set hash identically.
    pub fn sha256(&self) -> String {
        let canonical = serde_json::to_string(self).expect("pattern set serializes");
        sha256_hex(canonical.as_bytes())
    }

    /// The stamp a manifest carries for this set.
    pub fn stamp(&self) -> PatternSetStamp {
        PatternSetStamp {
            name: self.name.clone(),
            version: self.version,
            sha256: self.sha256(),
        }
    }
}

/// A pattern set's identity as stamped into a manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatternSetStamp {
    /// Set name.
    pub name: String,
    /// Set version.
    pub version: u32,
    /// Canonical SHA-256 of the set.
    pub sha256: String,
}

/// The per-section method versions a manifest carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MethodStamps {
    /// Inventory method (`rg-files/1`).
    pub inventory: String,
    /// Line-count method (`lines/1`).
    pub lines: String,
    /// Dependency-snapshot method (`deps/1`).
    pub deps: String,
}

impl MethodStamps {
    /// This build's stamps.
    pub fn current() -> MethodStamps {
        MethodStamps {
            inventory: INVENTORY_METHOD.to_string(),
            lines: LINE_METHOD.to_string(),
            deps: DEPS_METHOD.to_string(),
        }
    }
}

// ---------------------------------------------------------------------------
// Census manifest
// ---------------------------------------------------------------------------

/// Per-extension census counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionCounts {
    /// Files with this extension.
    pub files: u64,
    /// Bytes of regular files with this extension.
    pub bytes: u64,
    /// Lines (the `lines/1` rule).
    pub lines: u64,
    /// Blank lines within them.
    pub blank_lines: u64,
}

/// One pattern's measured count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatternCount {
    /// Pattern name (from the set).
    pub name: String,
    /// The count mode the number is in.
    pub mode: CountMode,
    /// The count.
    pub count: u64,
}

/// One resolved dependency (or workspace member).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepEntry {
    /// Package name.
    pub name: String,
    /// Package version, as resolved.
    pub version: String,
    /// The source (`registry+...`, `git+...`), when the
    /// resolver names one; path/workspace packages have
    /// none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// One lockfile/manifest file in a dependency snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepFile {
    /// Tree-relative path.
    pub path: String,
    /// `lockfile` or `manifest`.
    pub role: String,
    /// SHA-256 of the file's bytes.
    pub sha256: String,
}

/// A generation's dependency snapshot. `status` is
/// `resolved` (a real resolved graph — Cargo only, today),
/// `snapshot` (lockfile/manifest hashes only), or
/// `unavailable` (the ecosystem offered nothing the census
/// may honestly claim, with the reason in `detail`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepsSnapshot {
    /// Ecosystem name (`cargo`, `lockfiles`, `none`).
    pub ecosystem: String,
    /// `resolved` | `snapshot` | `unavailable`.
    pub status: String,
    /// The rule applied and its limits, in words.
    pub detail: String,
    /// Workspace members (Cargo route), sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workspace_members: Vec<DepEntry>,
    /// Resolved dependencies (Cargo route), sorted and
    /// deduplicated.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<DepEntry>,
    /// Lockfile/manifest files with hashes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<DepFile>,
}

/// One store entry's textual census: the complete census
/// record for one tree hash of one repo. A pure function of
/// the tree and the configuration — no timestamp, no
/// machine path — so twin runs are byte-identical.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CensusManifest {
    /// Census schema version.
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
    /// The pattern set the counts were computed under.
    pub pattern_set: PatternSetStamp,
    /// The method versions per section.
    pub methods: MethodStamps,
    /// The ripgrep version that measured (first `--version`
    /// line).
    pub rg_version: String,
    /// The inventory rule, verbatim.
    pub inventory_rule: String,
    /// The line-count rule, verbatim.
    pub line_rule: String,
    /// Total files inventoried.
    pub files_total: u64,
    /// Total bytes of regular files.
    pub bytes_total: u64,
    /// Total lines (non-binary, in-bound files).
    pub lines_total: u64,
    /// Total blank lines within them.
    pub blank_lines_total: u64,
    /// Files classified binary (no lines counted).
    pub binary_files: u64,
    /// Files over the line-count bound (no lines counted).
    pub oversize_files: u64,
    /// Files listed but unreadable (no bytes or lines).
    pub unreadable_files: u64,
    /// Per-extension counts, extension order.
    pub by_extension: BTreeMap<String, ExtensionCounts>,
    /// Per-pattern counts, pattern-set order.
    pub patterns: Vec<PatternCount>,
    /// The dependency snapshot.
    pub deps: DepsSnapshot,
}

// ---------------------------------------------------------------------------
// Bounded subprocess runner (census flavour: generous stdout
// bound — a file list is data, not a log tail)
// ---------------------------------------------------------------------------

/// One finished census subprocess.
struct ToolRun {
    /// Process exit code, when it exited normally.
    code: Option<i32>,
    /// Captured stdout.
    stdout: Vec<u8>,
    /// Captured stderr (tail kept).
    stderr: Vec<u8>,
}

/// Run a census tool with a deadline and bounded capture.
/// Always reaped; a deadline excess or an output overflow
/// is an error, never a silent truncation.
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
    let stdout_thread = child.stdout.take().map(|pipe| drain_census(pipe, true));
    let stderr_thread = child.stderr.take().map(|pipe| drain_census(pipe, false));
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
    if stdout.len() > CENSUS_OUTPUT_BYTES_MAX {
        return Err(format!(
            "{program} produced more than {CENSUS_OUTPUT_BYTES_MAX} bytes of output"
        ));
    }
    Ok(ToolRun {
        code,
        stdout,
        stderr,
    })
}

/// Drain one pipe on a thread. Stdout is kept whole (the
/// caller bounds it); stderr keeps its tail, like the
/// indexer runner.
fn drain_census(mut pipe: impl Read + Send + 'static, whole: bool) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut kept: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    kept.extend_from_slice(&chunk[..read]);
                    if !whole && kept.len() > crate::INDEXER_OUTPUT_BYTES_MAX {
                        let excess = kept.len() - crate::INDEXER_OUTPUT_BYTES_MAX;
                        kept.drain(..excess);
                    }
                }
            }
        }
        kept
    })
}

/// The last 200 characters of a byte buffer, lossy.
fn stderr_tail(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let tail: String = text
        .chars()
        .rev()
        .take(200)
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    let tail = tail.trim();
    if tail.is_empty() {
        "(no output)".to_string()
    } else {
        tail.to_string()
    }
}

/// Probe the ripgrep version (first `--version` line);
/// `unknown` when the probe fails — but a census that
/// cannot run rg at all fails in the inventory step, so
/// this stamp never carries a census by itself.
fn rg_version() -> String {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    match run_tool("rg", &["--version".to_string()], &cwd, 10) {
        Ok(run) if run.code == Some(0) => String::from_utf8_lossy(&run.stdout)
            .lines()
            .next()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty())
            .unwrap_or_else(|| "unknown".to_string()),
        _ => "unknown".to_string(),
    }
}

// ---------------------------------------------------------------------------
// Measurement: inventory, lines, patterns
// ---------------------------------------------------------------------------

/// The ignore-chain flags every census rg run shares, so
/// the inventory and the pattern counts see the same tree.
fn rg_base_args() -> Vec<String> {
    vec![
        "--no-messages".to_string(),
        "--hidden".to_string(),
        "--no-ignore-global".to_string(),
        "--no-ignore-parent".to_string(),
        "--no-require-git".to_string(),
        "-g".to_string(),
        "!.git/**".to_string(),
    ]
}

/// The inventoried file list (tree-relative paths, sorted
/// by rg itself).
fn rg_files(tree: &Path, deadline_secs: u64) -> Result<Vec<String>, String> {
    let mut args = rg_base_args();
    args.extend([
        "--files".to_string(),
        "--sort".to_string(),
        "path".to_string(),
    ]);
    let run = run_tool("rg", &args, tree, deadline_secs)?;
    match run.code {
        Some(0) | Some(1) => {
            let text = String::from_utf8_lossy(&run.stdout);
            let files: Vec<String> = text
                .lines()
                .filter(|line| !line.is_empty())
                .map(|line| line.to_string())
                .collect();
            if files.len() > CENSUS_FILES_MAX {
                return Err(format!(
                    "file inventory of {} files exceeds the census bound of {CENSUS_FILES_MAX}",
                    files.len()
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

/// One file's line facts under the `lines/1` rule.
struct LineFacts {
    /// Bytes read.
    bytes: u64,
    /// Lines.
    lines: u64,
    /// Blank lines.
    blank_lines: u64,
    /// Whether the file classified binary.
    binary: bool,
}

/// Count one regular file's lines from its bytes.
fn count_lines(bytes: &[u8]) -> LineFacts {
    let sniff = &bytes[..bytes.len().min(BINARY_SNIFF_BYTES)];
    if sniff.contains(&0) {
        return LineFacts {
            bytes: bytes.len() as u64,
            lines: 0,
            blank_lines: 0,
            binary: true,
        };
    }
    let mut lines: u64 = 0;
    let mut blank: u64 = 0;
    let mut start = 0usize;
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'\n' {
            lines += 1;
            if bytes[start..index]
                .iter()
                .all(|b| matches!(b, b' ' | b'\t' | b'\r'))
            {
                blank += 1;
            }
            start = index + 1;
        }
    }
    if start < bytes.len() {
        lines += 1;
        if bytes[start..]
            .iter()
            .all(|b| matches!(b, b' ' | b'\t' | b'\r'))
        {
            blank += 1;
        }
    }
    LineFacts {
        bytes: bytes.len() as u64,
        lines,
        blank_lines: blank,
        binary: false,
    }
}

/// The lowercase extension key for a relative path.
fn extension_key(relative: &str) -> String {
    Path::new(relative)
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.to_lowercase())
        .unwrap_or_else(|| NO_EXTENSION.to_string())
}

/// Count one pattern over the tree with rg.
fn rg_count(tree: &Path, spec: &PatternSpec, deadline_secs: u64) -> Result<u64, String> {
    let mut args = rg_base_args();
    if let Some(glob) = &spec.glob {
        args.push("-g".to_string());
        args.push(glob.clone());
    }
    match spec.mode {
        CountMode::Lines => args.push("--count".to_string()),
        CountMode::Files => args.push("--files-with-matches".to_string()),
        CountMode::FilesWithout => args.push("--files-without-match".to_string()),
    }
    if spec.mode == CountMode::Lines {
        args.push("--with-filename".to_string());
    }
    args.push("-e".to_string());
    args.push(spec.regex.clone());
    let run = run_tool("rg", &args, tree, deadline_secs)?;
    match run.code {
        Some(1) => Ok(0),
        Some(0) => {
            let text = String::from_utf8_lossy(&run.stdout);
            match spec.mode {
                CountMode::Lines => {
                    let mut total: u64 = 0;
                    for line in text.lines().filter(|line| !line.is_empty()) {
                        let (_, count) = line.rsplit_once(':').ok_or_else(|| {
                            format!("pattern {}: unparseable rg --count line {line:?}", spec.name)
                        })?;
                        let count: u64 = count.trim().parse().map_err(|_| {
                            format!("pattern {}: unparseable rg --count line {line:?}", spec.name)
                        })?;
                        total += count;
                    }
                    Ok(total)
                }
                CountMode::Files | CountMode::FilesWithout => {
                    Ok(text.lines().filter(|line| !line.is_empty()).count() as u64)
                }
            }
        }
        other => Err(format!(
            "pattern {}: rg exited {other:?} (stderr tail: {})",
            spec.name,
            stderr_tail(&run.stderr)
        )),
    }
}

// ---------------------------------------------------------------------------
// Dependency snapshots
// ---------------------------------------------------------------------------

/// Sort and deduplicate a dependency list (name, version,
/// source order — versions are labels here, not semver).
fn sort_deps(deps: &mut Vec<DepEntry>) {
    deps.sort_by(|a, b| {
        (&a.name, &a.version, &a.source).cmp(&(&b.name, &b.version, &b.source))
    });
    deps.dedup();
}

/// Parse `cargo metadata` output into (workspace members,
/// resolved dependencies). Pure: the caller runs the tool.
/// Machine paths in the metadata are never read — only
/// name, version, and source are carried.
pub fn parse_cargo_metadata(text: &str) -> Result<(Vec<DepEntry>, Vec<DepEntry>), String> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|error| format!("cargo metadata JSON: {error}"))?;
    let member_ids: HashSet<&str> = value
        .get("workspace_members")
        .and_then(|members| members.as_array())
        .map(|members| members.iter().filter_map(|id| id.as_str()).collect())
        .unwrap_or_default();
    let packages = value
        .get("packages")
        .and_then(|packages| packages.as_array())
        .ok_or("cargo metadata JSON: no packages array")?;
    let mut members: Vec<DepEntry> = Vec::new();
    let mut dependencies: Vec<DepEntry> = Vec::new();
    for package in packages {
        let entry = DepEntry {
            name: package
                .get("name")
                .and_then(|name| name.as_str())
                .unwrap_or("")
                .to_string(),
            version: package
                .get("version")
                .and_then(|version| version.as_str())
                .unwrap_or("")
                .to_string(),
            source: package
                .get("source")
                .and_then(|source| source.as_str())
                .map(|source| source.to_string()),
        };
        let id = package.get("id").and_then(|id| id.as_str()).unwrap_or("");
        if member_ids.contains(id) {
            members.push(entry);
        } else {
            dependencies.push(entry);
        }
    }
    sort_deps(&mut members);
    sort_deps(&mut dependencies);
    Ok((members, dependencies))
}

/// Hash one tree-relative file for a snapshot, when it
/// exists and is a regular file.
fn dep_file(tree: &Path, relative: &str, role: &str) -> Option<DepFile> {
    let path = tree.join(relative);
    let metadata = std::fs::metadata(&path).ok()?;
    if !metadata.is_file() {
        return None;
    }
    let sha256 = crate::fresh::sha256_file(&path).ok()?;
    Some(DepFile {
        path: relative.to_string(),
        role: role.to_string(),
        sha256,
    })
}

/// The known lockfile/manifest names for the non-Cargo
/// snapshot route (root level only).
const LOCKFILE_NAMES: [&str; 10] = [
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lockb",
    "Gemfile.lock",
    "Pipfile.lock",
    "poetry.lock",
    "composer.lock",
    "go.sum",
    "flake.lock",
];
/// The known manifest names paired with them.
const MANIFEST_NAMES: [&str; 7] = [
    "package.json",
    "go.mod",
    "Pipfile",
    "Gemfile",
    "composer.json",
    "requirements.txt",
    "pyproject.toml",
];

/// Snapshot a tree's dependency position. Never fails:
/// what cannot be honestly claimed is `unavailable` with
/// the reason in `detail`.
pub fn snapshot_deps(tree: &Path, deadline_secs: u64) -> DepsSnapshot {
    if tree.join("Cargo.toml").is_file() {
        return snapshot_cargo(tree, deadline_secs);
    }
    let mut files: Vec<DepFile> = Vec::new();
    for name in LOCKFILE_NAMES {
        if let Some(file) = dep_file(tree, name, "lockfile") {
            files.push(file);
        }
    }
    for name in MANIFEST_NAMES {
        if let Some(file) = dep_file(tree, name, "manifest") {
            files.push(file);
        }
    }
    if files.is_empty() {
        return DepsSnapshot {
            ecosystem: "none".to_string(),
            status: "unavailable".to_string(),
            detail: "no Cargo.toml and no known lockfile or manifest at the tree root; \
                     the census records no dependency position for this tree"
                .to_string(),
            workspace_members: Vec::new(),
            dependencies: Vec::new(),
            files: Vec::new(),
        };
    }
    DepsSnapshot {
        ecosystem: "lockfiles".to_string(),
        status: "snapshot".to_string(),
        detail: LOCKFILE_RULE.to_string(),
        workspace_members: Vec::new(),
        dependencies: Vec::new(),
        files,
    }
}

/// The Cargo route: a resolved graph from `cargo metadata`
/// against the committed lockfile. The census never writes
/// a lockfile — without one, resolution is not attempted.
fn snapshot_cargo(tree: &Path, deadline_secs: u64) -> DepsSnapshot {
    let mut files: Vec<DepFile> = Vec::new();
    if let Some(file) = dep_file(tree, "Cargo.toml", "manifest") {
        files.push(file);
    }
    let lock = dep_file(tree, "Cargo.lock", "lockfile");
    let unavailable = |detail: String, files: Vec<DepFile>| DepsSnapshot {
        ecosystem: "cargo".to_string(),
        status: "unavailable".to_string(),
        detail,
        workspace_members: Vec::new(),
        dependencies: Vec::new(),
        files,
    };
    let Some(lock) = lock else {
        return unavailable(
            "no Cargo.lock at the tree root; resolution not attempted \
             (the census never writes a lockfile)"
                .to_string(),
            files,
        );
    };
    files.push(lock);
    let args: Vec<String> = [
        "metadata",
        "--format-version",
        "1",
        "--locked",
        "--offline",
    ]
    .iter()
    .map(|arg| arg.to_string())
    .collect();
    let run = match run_tool("cargo", &args, tree, deadline_secs) {
        Ok(run) => run,
        Err(detail) => return unavailable(detail, files),
    };
    if run.code != Some(0) {
        return unavailable(
            format!(
                "cargo metadata --locked --offline exited {:?} (stderr tail: {})",
                run.code,
                stderr_tail(&run.stderr)
            ),
            files,
        );
    }
    let text = String::from_utf8_lossy(&run.stdout);
    match parse_cargo_metadata(&text) {
        Ok((members, dependencies)) => DepsSnapshot {
            ecosystem: "cargo".to_string(),
            status: "resolved".to_string(),
            detail: "resolved dependency set from `cargo metadata --format-version 1 \
                     --locked --offline` against the committed Cargo.lock; \
                     name + version + source only, sorted and deduplicated; \
                     machine paths are never read"
                .to_string(),
            workspace_members: members,
            dependencies,
            files,
        },
        Err(detail) => unavailable(detail, files),
    }
}

// ---------------------------------------------------------------------------
// The census computation
// ---------------------------------------------------------------------------

/// Compute one tree's census. Pure measurement: reads the
/// tree, writes nothing. Errors are strings (the caller
/// turns them into outcome data, mirroring `ensure`).
pub fn compute_census(
    tree: &Path,
    identity: &RepoIdentity,
    tree_hash: &str,
    commit: &str,
    set: &PatternSet,
    deadline_secs: u64,
) -> Result<CensusManifest, String> {
    let files = rg_files(tree, deadline_secs)?;
    let mut by_extension: BTreeMap<String, ExtensionCounts> = BTreeMap::new();
    let mut files_total: u64 = 0;
    let mut bytes_total: u64 = 0;
    let mut lines_total: u64 = 0;
    let mut blank_lines_total: u64 = 0;
    let mut binary_files: u64 = 0;
    let mut oversize_files: u64 = 0;
    let mut unreadable_files: u64 = 0;
    for relative in &files {
        files_total += 1;
        let counts = by_extension.entry(extension_key(relative)).or_default();
        counts.files += 1;
        let path = tree.join(relative);
        let Ok(metadata) = path.symlink_metadata() else {
            unreadable_files += 1;
            continue;
        };
        if !metadata.file_type().is_file() {
            // Symlinks and special files: counted as files,
            // never followed or read (the stated rule).
            continue;
        }
        let len = metadata.len();
        if len > LINE_FILE_BYTES_MAX {
            counts.bytes += len;
            bytes_total += len;
            oversize_files += 1;
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            unreadable_files += 1;
            continue;
        };
        let facts = count_lines(&bytes);
        counts.bytes += facts.bytes;
        bytes_total += facts.bytes;
        counts.lines += facts.lines;
        counts.blank_lines += facts.blank_lines;
        lines_total += facts.lines;
        blank_lines_total += facts.blank_lines;
        if facts.binary {
            binary_files += 1;
        }
    }
    let mut patterns: Vec<PatternCount> = Vec::new();
    for spec in &set.patterns {
        patterns.push(PatternCount {
            name: spec.name.clone(),
            mode: spec.mode,
            count: rg_count(tree, spec, deadline_secs)?,
        });
    }
    Ok(CensusManifest {
        version: CENSUS_VERSION,
        owner: identity.owner.clone(),
        repo: identity.repo.clone(),
        remote_url: identity.remote_url.clone(),
        tree_hash: tree_hash.to_string(),
        commit_hash: commit.to_string(),
        tool_name: "scip".to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        pattern_set: set.stamp(),
        methods: MethodStamps::current(),
        rg_version: rg_version(),
        inventory_rule: INVENTORY_RULE.to_string(),
        line_rule: LINE_RULE.to_string(),
        files_total,
        bytes_total,
        lines_total,
        blank_lines_total,
        binary_files,
        oversize_files,
        unreadable_files,
        by_extension,
        patterns,
        deps: snapshot_deps(tree, deadline_secs),
    })
}

// ---------------------------------------------------------------------------
// Store IO and the ensure lifecycle
// ---------------------------------------------------------------------------

/// A census's path inside its store entry.
pub fn census_path(root: &Path, identity: &RepoIdentity, tree_hash: &str) -> PathBuf {
    entry_dir(root, identity, tree_hash).join(CENSUS_FILE)
}

/// Read an entry's census, when one exists.
pub fn read_census(
    root: &Path,
    identity: &RepoIdentity,
    tree_hash: &str,
) -> Option<CensusManifest> {
    let text = std::fs::read_to_string(census_path(root, identity, tree_hash)).ok()?;
    serde_json::from_str(&text).ok()
}

/// Write a census into its entry (created when absent —
/// a census does not need an index to describe its tree),
/// atomically, like the store's other records.
fn write_census(root: &Path, manifest: &CensusManifest) -> Result<(), CoreError> {
    let identity = RepoIdentity {
        remote_url: manifest.remote_url.clone(),
        mirror_path: String::new(),
        owner: manifest.owner.clone(),
        repo: manifest.repo.clone(),
    };
    let path = census_path(root, &identity, &manifest.tree_hash);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| CoreError::io(parent, error))?;
    }
    let text = serde_json::to_string_pretty(manifest).expect("census serializes");
    let temp = path.with_extension("json.tmp");
    std::fs::write(&temp, text).map_err(|error| CoreError::io(&temp, error))?;
    std::fs::rename(&temp, &path).map_err(|error| CoreError::io(&path, error))
}

/// What a census ensure did.
#[derive(Debug, Clone, Serialize)]
pub struct CensusOutcome {
    /// `current` | `generated` | `failed`.
    pub action: String,
    /// Human-readable detail.
    pub detail: String,
    /// The census, when current or generated by this run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest: Option<CensusManifest>,
}

/// Compute-or-refresh the census for one known tree hash.
/// Never fails the caller: measurement failures are
/// outcome data, mirroring the index `ensure`.
pub fn ensure_census_at(
    repo: &Path,
    root: &Path,
    identity: &RepoIdentity,
    tree_hash: &str,
    commit: &str,
    deadline_secs: u64,
) -> CensusOutcome {
    let set = PatternSet::load(root);
    if let Some(existing) = read_census(root, identity, tree_hash)
        && existing.pattern_set == set.stamp()
        && existing.methods == MethodStamps::current()
        && existing.rg_version == rg_version()
    {
        return CensusOutcome {
            action: "current".to_string(),
            detail: "census for the current tree hash exists under the current \
                     pattern set, methods, and ripgrep version"
                .to_string(),
            manifest: Some(existing),
        };
    }
    match compute_census(repo, identity, tree_hash, commit, &set, deadline_secs) {
        Ok(manifest) => match write_census(root, &manifest) {
            Ok(()) => CensusOutcome {
                action: "generated".to_string(),
                detail: format!(
                    "census generated: {} files, {} lines, pattern set {} v{}",
                    manifest.files_total,
                    manifest.lines_total,
                    manifest.pattern_set.name,
                    manifest.pattern_set.version
                ),
                manifest: Some(manifest),
            },
            Err(error) => CensusOutcome {
                action: "failed".to_string(),
                detail: format!("census computed but not stored: {error}"),
                manifest: None,
            },
        },
        Err(detail) => CensusOutcome {
            action: "failed".to_string(),
            detail,
            manifest: None,
        },
    }
}

/// Compute-or-refresh the census for a repo's HEAD tree.
pub fn ensure_census(
    repo: &Path,
    root: &Path,
    deadline_secs: u64,
) -> Result<CensusOutcome, CoreError> {
    let canonical = canonical_tree(repo)?;
    let identity = repo_identity(&canonical);
    let Some(tree_hash) = crate::fresh::current_tree_hash(&canonical) else {
        return Ok(CensusOutcome {
            action: "failed".to_string(),
            detail: "not a git repository with a HEAD commit".to_string(),
            manifest: None,
        });
    };
    let commit = crate::fresh::current_commit(&canonical).unwrap_or_default();
    Ok(ensure_census_at(
        &canonical,
        root,
        &identity,
        &tree_hash,
        &commit,
        deadline_secs,
    ))
}

/// A repo's census presence for the freshness status.
#[derive(Debug, Clone, Serialize)]
pub struct CensusStatus {
    /// A census exists for the tree in question.
    pub present: bool,
    /// Its pattern-set version, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern_set_version: Option<u32>,
    /// Whether its pattern-set stamp is the loaded set's.
    pub pattern_set_current: bool,
}

/// The census status of one tree hash.
pub fn census_status(root: &Path, identity: &RepoIdentity, tree_hash: &str) -> CensusStatus {
    match read_census(root, identity, tree_hash) {
        Some(census) => CensusStatus {
            present: true,
            pattern_set_version: Some(census.pattern_set.version),
            pattern_set_current: census.pattern_set == PatternSet::load(root).stamp(),
        },
        None => CensusStatus {
            present: false,
            pattern_set_version: None,
            pattern_set_current: false,
        },
    }
}

// ---------------------------------------------------------------------------
// Longitudinal diff
// ---------------------------------------------------------------------------

/// Per-extension deltas (to − from).
#[derive(Debug, Clone, Serialize)]
pub struct ExtensionDelta {
    /// Extension key.
    pub extension: String,
    /// File delta.
    pub files: i64,
    /// Byte delta.
    pub bytes: i64,
    /// Line delta.
    pub lines: i64,
    /// Blank-line delta.
    pub blank_lines: i64,
}

/// The inventory section of a census diff.
#[derive(Debug, Clone, Serialize)]
pub struct InventoryDelta {
    /// Total file delta.
    pub files_total: i64,
    /// Total byte delta.
    pub bytes_total: i64,
    /// Total line delta.
    pub lines_total: i64,
    /// Total blank-line delta.
    pub blank_lines_total: i64,
    /// Binary-file delta.
    pub binary_files: i64,
    /// Per-extension deltas, nonzero only, extension order.
    pub extensions: Vec<ExtensionDelta>,
}

/// One pattern's delta.
#[derive(Debug, Clone, Serialize)]
pub struct PatternDelta {
    /// Pattern name.
    pub name: String,
    /// Count at the from generation.
    pub from: u64,
    /// Count at the to generation.
    pub to: u64,
    /// to − from.
    pub delta: i64,
}

/// A dependency that kept its name and source but moved
/// version.
#[derive(Debug, Clone, Serialize)]
pub struct VersionMove {
    /// Package name.
    pub name: String,
    /// The source, when named.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Version at the from generation.
    pub from_version: String,
    /// Version at the to generation.
    pub to_version: String,
}

/// The dependency section of a census diff.
#[derive(Debug, Clone, Serialize)]
pub struct DepsDelta {
    /// Snapshot status at the from generation.
    pub status_from: String,
    /// Snapshot status at the to generation.
    pub status_to: String,
    /// Dependencies only at the to generation.
    pub added: Vec<DepEntry>,
    /// Dependencies only at the from generation.
    pub removed: Vec<DepEntry>,
    /// Same name+source, different single version.
    pub version_moved: Vec<VersionMove>,
    /// Workspace members only at the to generation.
    pub members_added: Vec<DepEntry>,
    /// Workspace members only at the from generation.
    pub members_removed: Vec<DepEntry>,
    /// Snapshot files only at the to generation.
    pub files_added: Vec<String>,
    /// Snapshot files only at the from generation.
    pub files_removed: Vec<String>,
    /// Snapshot files present both sides, hash changed.
    pub files_changed: Vec<String>,
}

/// The longitudinal diff of two censuses of one repo. A
/// section is present only when its stamps match across
/// the two sides; every refused section is named in
/// `mismatches`, and `comparable` is true only when no
/// section was refused.
#[derive(Debug, Clone, Serialize)]
pub struct CensusDiff {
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
    /// The inventory delta, when comparable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inventory: Option<InventoryDelta>,
    /// The pattern deltas, when comparable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub patterns: Option<Vec<PatternDelta>>,
    /// The dependency delta, when comparable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deps: Option<DepsDelta>,
}

/// Signed delta of two counts.
fn count_delta(to: u64, from: u64) -> i64 {
    (to as i64).saturating_sub(from as i64)
}

/// Diff two dependency lists: exact adds/removes, with a
/// single-version change on a shared (name, source)
/// reported as a version move instead of a remove+add.
fn diff_dep_lists(
    from: &[DepEntry],
    to: &[DepEntry],
) -> (Vec<DepEntry>, Vec<DepEntry>, Vec<VersionMove>) {
    let group = |deps: &[DepEntry]| -> BTreeMap<(String, Option<String>), BTreeSet<String>> {
        let mut grouped: BTreeMap<(String, Option<String>), BTreeSet<String>> = BTreeMap::new();
        for dep in deps {
            grouped
                .entry((dep.name.clone(), dep.source.clone()))
                .or_default()
                .insert(dep.version.clone());
        }
        grouped
    };
    let from_grouped = group(from);
    let to_grouped = group(to);
    let mut added: Vec<DepEntry> = Vec::new();
    let mut removed: Vec<DepEntry> = Vec::new();
    let mut moved: Vec<VersionMove> = Vec::new();
    let keys: BTreeSet<&(String, Option<String>)> =
        from_grouped.keys().chain(to_grouped.keys()).collect();
    for key in keys {
        let from_versions = from_grouped.get(key);
        let to_versions = to_grouped.get(key);
        if from_versions == to_versions {
            continue;
        }
        if let (Some(from_set), Some(to_set)) = (from_versions, to_versions)
            && from_set.len() == 1
            && to_set.len() == 1
        {
            moved.push(VersionMove {
                name: key.0.clone(),
                source: key.1.clone(),
                from_version: from_set.iter().next().expect("singleton").clone(),
                to_version: to_set.iter().next().expect("singleton").clone(),
            });
            continue;
        }
        if let Some(to_set) = to_versions {
            for version in to_set {
                if from_versions.is_none_or(|set| !set.contains(version)) {
                    added.push(DepEntry {
                        name: key.0.clone(),
                        version: version.clone(),
                        source: key.1.clone(),
                    });
                }
            }
        }
        if let Some(from_set) = from_versions {
            for version in from_set {
                if to_versions.is_none_or(|set| !set.contains(version)) {
                    removed.push(DepEntry {
                        name: key.0.clone(),
                        version: version.clone(),
                        source: key.1.clone(),
                    });
                }
            }
        }
    }
    sort_deps(&mut added);
    sort_deps(&mut removed);
    (added, removed, moved)
}

/// Set difference of two entry lists (no move detection).
fn diff_entry_sets(from: &[DepEntry], to: &[DepEntry]) -> (Vec<DepEntry>, Vec<DepEntry>) {
    let key = |dep: &DepEntry| (dep.name.clone(), dep.version.clone(), dep.source.clone());
    let from_keys: BTreeSet<_> = from.iter().map(key).collect();
    let to_keys: BTreeSet<_> = to.iter().map(key).collect();
    let mut added: Vec<DepEntry> = to
        .iter()
        .filter(|dep| !from_keys.contains(&key(dep)))
        .cloned()
        .collect();
    let mut removed: Vec<DepEntry> = from
        .iter()
        .filter(|dep| !to_keys.contains(&key(dep)))
        .cloned()
        .collect();
    sort_deps(&mut added);
    sort_deps(&mut removed);
    (added, removed)
}

/// Diff two dependency snapshots.
fn diff_deps(from: &DepsSnapshot, to: &DepsSnapshot) -> DepsDelta {
    let (added, removed, version_moved) = diff_dep_lists(&from.dependencies, &to.dependencies);
    let (members_added, members_removed) =
        diff_entry_sets(&from.workspace_members, &to.workspace_members);
    let from_files: BTreeMap<&str, &str> = from
        .files
        .iter()
        .map(|file| (file.path.as_str(), file.sha256.as_str()))
        .collect();
    let to_files: BTreeMap<&str, &str> = to
        .files
        .iter()
        .map(|file| (file.path.as_str(), file.sha256.as_str()))
        .collect();
    let mut files_added: Vec<String> = Vec::new();
    let mut files_removed: Vec<String> = Vec::new();
    let mut files_changed: Vec<String> = Vec::new();
    for (path, hash) in &to_files {
        match from_files.get(path) {
            None => files_added.push(path.to_string()),
            Some(old) if old != hash => files_changed.push(path.to_string()),
            Some(_) => {}
        }
    }
    for path in from_files.keys() {
        if !to_files.contains_key(path) {
            files_removed.push(path.to_string());
        }
    }
    DepsDelta {
        status_from: from.status.clone(),
        status_to: to.status.clone(),
        added,
        removed,
        version_moved,
        members_added,
        members_removed,
        files_added,
        files_removed,
        files_changed,
    }
}

/// Diff two censuses of one repo, section by section,
/// under the stamp discipline.
pub fn diff_census(from: &CensusManifest, to: &CensusManifest) -> CensusDiff {
    let mut mismatches: Vec<String> = Vec::new();

    let inventory = if from.methods.inventory == to.methods.inventory
        && from.methods.lines == to.methods.lines
    {
        let mut extensions: Vec<ExtensionDelta> = Vec::new();
        let keys: BTreeSet<&String> = from
            .by_extension
            .keys()
            .chain(to.by_extension.keys())
            .collect();
        for key in keys {
            let empty = ExtensionCounts::default();
            let f = from.by_extension.get(key).unwrap_or(&empty);
            let t = to.by_extension.get(key).unwrap_or(&empty);
            let delta = ExtensionDelta {
                extension: key.clone(),
                files: count_delta(t.files, f.files),
                bytes: count_delta(t.bytes, f.bytes),
                lines: count_delta(t.lines, f.lines),
                blank_lines: count_delta(t.blank_lines, f.blank_lines),
            };
            if delta.files != 0 || delta.bytes != 0 || delta.lines != 0 || delta.blank_lines != 0
            {
                extensions.push(delta);
            }
        }
        Some(InventoryDelta {
            files_total: count_delta(to.files_total, from.files_total),
            bytes_total: count_delta(to.bytes_total, from.bytes_total),
            lines_total: count_delta(to.lines_total, from.lines_total),
            blank_lines_total: count_delta(to.blank_lines_total, from.blank_lines_total),
            binary_files: count_delta(to.binary_files, from.binary_files),
            extensions,
        })
    } else {
        mismatches.push(format!(
            "inventory/lines method mismatch: {} + {} vs {} + {} — section refused",
            from.methods.inventory, from.methods.lines, to.methods.inventory, to.methods.lines
        ));
        None
    };

    let patterns = if from.pattern_set == to.pattern_set {
        let from_counts: BTreeMap<&str, u64> = from
            .patterns
            .iter()
            .map(|pattern| (pattern.name.as_str(), pattern.count))
            .collect();
        Some(
            to.patterns
                .iter()
                .map(|pattern| {
                    let before = from_counts.get(pattern.name.as_str()).copied().unwrap_or(0);
                    PatternDelta {
                        name: pattern.name.clone(),
                        from: before,
                        to: pattern.count,
                        delta: count_delta(pattern.count, before),
                    }
                })
                .collect(),
        )
    } else {
        mismatches.push(format!(
            "pattern set mismatch: {} v{} ({}) vs {} v{} ({}) — section refused",
            from.pattern_set.name,
            from.pattern_set.version,
            &from.pattern_set.sha256[..12.min(from.pattern_set.sha256.len())],
            to.pattern_set.name,
            to.pattern_set.version,
            &to.pattern_set.sha256[..12.min(to.pattern_set.sha256.len())]
        ));
        None
    };

    let deps = if from.methods.deps == to.methods.deps {
        Some(diff_deps(&from.deps, &to.deps))
    } else {
        mismatches.push(format!(
            "deps method mismatch: {} vs {} — section refused",
            from.methods.deps, to.methods.deps
        ));
        None
    };

    CensusDiff {
        owner: to.owner.clone(),
        repo: to.repo.clone(),
        from_tree_hash: from.tree_hash.clone(),
        to_tree_hash: to.tree_hash.clone(),
        comparable: mismatches.is_empty(),
        mismatches,
        inventory,
        patterns,
        deps,
    }
}

// ---------------------------------------------------------------------------
// Bloch registration payload
// ---------------------------------------------------------------------------

/// The bloch edit-record for one census: id, subjects,
/// answer, source. Parallel to the index record (its own
/// id prefix), SFW code-intelligence metadata.
pub fn bloch_census_record(
    manifest: &CensusManifest,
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
        "scip-census-{}-{}-{}",
        slug(&manifest.owner),
        slug(&manifest.repo),
        &manifest.tree_hash[..12.min(manifest.tree_hash.len())]
    );
    let answer = serde_json::to_string(&serde_json::json!({
        "repo": format!("{}/{}", manifest.owner, manifest.repo),
        "tree_hash": manifest.tree_hash,
        "commit_hash": manifest.commit_hash,
        "registered_at_unix": now_unix(),
        "pattern_set": {
            "name": manifest.pattern_set.name,
            "version": manifest.pattern_set.version,
            "sha256": manifest.pattern_set.sha256,
        },
        "methods": {
            "inventory": manifest.methods.inventory,
            "lines": manifest.methods.lines,
            "deps": manifest.methods.deps,
        },
        "rg_version": manifest.rg_version,
        "files_total": manifest.files_total,
        "lines_total": manifest.lines_total,
        "patterns": manifest.patterns.iter().map(|pattern| serde_json::json!({
            "name": pattern.name,
            "count": pattern.count,
        })).collect::<Vec<_>>(),
        "deps": {
            "ecosystem": manifest.deps.ecosystem,
            "status": manifest.deps.status,
            "dependencies": manifest.deps.dependencies.len(),
            "workspace_members": manifest.deps.workspace_members.len(),
        },
    }))
    .expect("bloch census answer serializes");
    let subjects = vec![
        format!("scip census {}/{}", manifest.owner, manifest.repo),
        format!("scip-census {}", manifest.tree_hash),
    ];
    let source = format!(
        "scip-fresh {} (census scip-census/1)",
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

    /// A tree with hand-known census facts: an edition-2021
    /// root manifest, an edition-less sub manifest, two
    /// `.rs` files (one TODO, one unsafe block, one blank
    /// line), a markdown file, a binary file, a hidden file,
    /// and a gitignored directory that must not appear.
    fn fixture_tree(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("scip-census-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).expect("mkdir src");
        std::fs::create_dir_all(dir.join("sub")).expect("mkdir sub");
        std::fs::create_dir_all(dir.join("sub2")).expect("mkdir sub2");
        std::fs::create_dir_all(dir.join("ignored")).expect("mkdir ignored");
        std::fs::write(dir.join(".gitignore"), "ignored/\n").expect("write gitignore");
        std::fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"fx\"\nedition = \"2021\"\n",
        )
        .expect("write root manifest");
        std::fs::write(dir.join("sub").join("Cargo.toml"), "[package]\nname = \"sub\"\n")
            .expect("write sub manifest");
        std::fs::write(
            dir.join("sub2").join("Cargo.toml"),
            "[package]\nname = \"sub2\"\nedition.workspace = true\n",
        )
        .expect("write sub2 manifest");
        std::fs::write(
            dir.join("src").join("main.rs"),
            "fn main() {}\n\n// TODO: fix\nlet x = unsafe { 1 };\n",
        )
        .expect("write main.rs");
        std::fs::write(dir.join("src").join("lib.rs"), "pub fn f() {}\n").expect("write lib.rs");
        std::fs::write(dir.join("notes.md"), "hello\n\nworld\n").expect("write notes");
        std::fs::write(dir.join("blob.bin"), [0u8, 1, 2, 3]).expect("write blob");
        std::fs::write(dir.join(".hidden.txt"), "secret\n").expect("write hidden");
        std::fs::write(dir.join("ignored").join("skip.rs"), "pub fn skipped() {}\n")
            .expect("write ignored");
        dir
    }

    fn fixture_census(tag: &str) -> (PathBuf, CensusManifest) {
        let dir = fixture_tree(tag);
        let census = compute_census(
            &dir,
            &fixture_identity(),
            "treehash",
            "commithash",
            &PatternSet::embedded(),
            60,
        )
        .expect("census computes");
        (dir, census)
    }

    #[test]
    fn ok_pattern_set_seed_loads_and_hashes_stably() {
        let set = PatternSet::embedded();
        assert_eq!(set.name, "estate-census-patterns");
        assert_eq!(set.version, 1);
        let names: Vec<&str> = set.patterns.iter().map(|spec| spec.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "rust-edition-2021",
                "rust-edition-2024",
                "rust-edition-workspace",
                "rust-edition-unset",
                "rust-unsafe-block",
                "rust-unsafe-decl",
                "todo-marker",
                "fixme-marker",
            ]
        );
        assert_eq!(set.sha256(), PatternSet::embedded().sha256());
        assert_eq!(set.stamp().sha256.len(), 64);
    }

    #[test]
    fn ok_count_lines_rule() {
        let facts = count_lines(b"");
        assert_eq!((facts.lines, facts.blank_lines, facts.binary), (0, 0, false));
        let facts = count_lines(b"\n");
        assert_eq!((facts.lines, facts.blank_lines), (1, 1));
        let facts = count_lines(b"a");
        assert_eq!((facts.lines, facts.blank_lines), (1, 0));
        let facts = count_lines(b"a\n");
        assert_eq!((facts.lines, facts.blank_lines), (1, 0));
        let facts = count_lines(b"a\n\nb");
        assert_eq!((facts.lines, facts.blank_lines), (3, 1));
        let facts = count_lines(b" \t\r\nx");
        assert_eq!((facts.lines, facts.blank_lines), (2, 1));
        assert!(count_lines(b"\0abc").binary);
    }

    #[test]
    fn ok_census_fixture_counts_exact() {
        let (dir, census) = fixture_census("counts");
        assert_eq!(census.files_total, 9);
        assert_eq!(census.lines_total, 18);
        assert_eq!(census.blank_lines_total, 2);
        assert_eq!(census.binary_files, 1);
        let ext = |key: &str| census.by_extension.get(key).cloned().unwrap_or_default();
        assert_eq!((ext("toml").files, ext("toml").lines), (3, 8));
        assert_eq!(
            (ext("rs").files, ext("rs").lines, ext("rs").blank_lines),
            (2, 5, 1)
        );
        assert_eq!(
            (ext("md").files, ext("md").lines, ext("md").blank_lines),
            (1, 3, 1)
        );
        assert_eq!((ext("bin").files, ext("bin").lines, ext("bin").bytes), (1, 0, 4));
        assert_eq!((ext("txt").files, ext("txt").lines), (1, 1));
        assert_eq!((ext(NO_EXTENSION).files, ext(NO_EXTENSION).lines), (1, 1));
        let count = |name: &str| {
            census
                .patterns
                .iter()
                .find(|pattern| pattern.name == name)
                .map(|pattern| pattern.count)
        };
        assert_eq!(count("rust-edition-2021"), Some(1));
        assert_eq!(count("rust-edition-2024"), Some(0));
        assert_eq!(count("rust-edition-workspace"), Some(1));
        // Only `sub` is unset: `sub2` inherits via
        // edition.workspace, which the unset regex's
        // `[.=]` class covers.
        assert_eq!(count("rust-edition-unset"), Some(1));
        assert_eq!(count("rust-unsafe-block"), Some(1));
        assert_eq!(count("rust-unsafe-decl"), Some(0));
        assert_eq!(count("todo-marker"), Some(1));
        assert_eq!(count("fixme-marker"), Some(0));
        // Cargo tree without a lockfile: honestly unavailable.
        assert_eq!(census.deps.ecosystem, "cargo");
        assert_eq!(census.deps.status, "unavailable");
        assert_eq!(census.deps.files.len(), 1);
        assert_eq!(census.deps.files[0].path, "Cargo.toml");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ok_census_twin_run_byte_identical() {
        let (dir, first) = fixture_census("twin");
        let second = compute_census(
            &dir,
            &fixture_identity(),
            "treehash",
            "commithash",
            &PatternSet::embedded(),
            60,
        )
        .expect("second census computes");
        assert_eq!(
            serde_json::to_string_pretty(&first).expect("serialize first"),
            serde_json::to_string_pretty(&second).expect("serialize second")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ok_diff_reports_deltas() {
        let (dir, before) = fixture_census("diff");
        std::fs::write(dir.join("notes.md"), "hello\n\nworld\nTODO again\n").expect("mutate");
        let after = compute_census(
            &dir,
            &fixture_identity(),
            "treehash2",
            "commithash2",
            &PatternSet::embedded(),
            60,
        )
        .expect("second census computes");
        let diff = diff_census(&before, &after);
        assert!(diff.comparable, "mismatches: {:?}", diff.mismatches);
        let patterns = diff.patterns.expect("patterns comparable");
        let todo = patterns
            .iter()
            .find(|delta| delta.name == "todo-marker")
            .expect("todo delta");
        assert_eq!((todo.from, todo.to, todo.delta), (1, 2, 1));
        let inventory = diff.inventory.expect("inventory comparable");
        assert_eq!(inventory.files_total, 0);
        assert_eq!(inventory.lines_total, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ok_diff_pattern_version_mismatch_refused_by_name() {
        let (_, before) = fixture_census("mismatch");
        let mut after = before.clone();
        after.pattern_set.version = 2;
        after.pattern_set.sha256 = "0".repeat(64);
        let diff = diff_census(&before, &after);
        assert!(!diff.comparable);
        assert!(diff.patterns.is_none());
        assert_eq!(diff.mismatches.len(), 1);
        assert!(diff.mismatches[0].contains("pattern set mismatch"));
        // Other sections still diff: the refusal is per-section.
        assert!(diff.inventory.is_some());
        assert!(diff.deps.is_some());
    }

    #[test]
    fn ok_parse_cargo_metadata_normalizes() {
        let text = r#"{"packages":[
            {"name":"zeta","version":"0.2.0","source":"registry+https://github.com/rust-lang/crates.io-index","id":"registry+x#zeta@0.2.0"},
            {"name":"alpha","version":"1.0.0","source":null,"id":"path+file:///x/alpha#1.0.0"},
            {"name":"zeta","version":"0.2.0","source":"registry+https://github.com/rust-lang/crates.io-index","id":"registry+x#zeta@0.2.0"},
            {"name":"mid","version":"3.1.0","source":"git+https://example.com/mid#abc","id":"git+x#mid@3.1.0"}
        ],"workspace_members":["path+file:///x/alpha#1.0.0"]}"#;
        let (members, dependencies) = parse_cargo_metadata(text).expect("parses");
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].name, "alpha");
        assert_eq!(dependencies.len(), 2);
        assert_eq!(dependencies[0].name, "mid");
        assert_eq!(dependencies[1].name, "zeta");
    }

    #[test]
    fn ok_lockfile_snapshot_hashes() {
        let dir = std::env::temp_dir().join(format!("scip-census-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("package-lock.json"), "{}").expect("write lock");
        std::fs::write(dir.join("package.json"), "{}").expect("write manifest");
        let snapshot = snapshot_deps(&dir, 60);
        assert_eq!(snapshot.ecosystem, "lockfiles");
        assert_eq!(snapshot.status, "snapshot");
        assert_eq!(snapshot.files.len(), 2);
        assert_eq!(snapshot.files[0].path, "package-lock.json");
        assert_eq!(snapshot.files[0].sha256, sha256_hex(b"{}"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ok_deps_diff_version_move() {
        let entry = |name: &str, version: &str| DepEntry {
            name: name.to_string(),
            version: version.to_string(),
            source: Some("registry+https://github.com/rust-lang/crates.io-index".to_string()),
        };
        let snapshot = |deps: Vec<DepEntry>| DepsSnapshot {
            ecosystem: "cargo".to_string(),
            status: "resolved".to_string(),
            detail: String::new(),
            workspace_members: Vec::new(),
            dependencies: deps,
            files: Vec::new(),
        };
        let from = snapshot(vec![entry("foo", "1.0.0"), entry("baz", "2.0.0")]);
        let to = snapshot(vec![entry("foo", "1.1.0"), entry("bar", "0.1.0")]);
        let delta = diff_deps(&from, &to);
        assert_eq!(delta.version_moved.len(), 1);
        assert_eq!(delta.version_moved[0].name, "foo");
        assert_eq!(delta.version_moved[0].from_version, "1.0.0");
        assert_eq!(delta.version_moved[0].to_version, "1.1.0");
        assert_eq!(delta.added.len(), 1);
        assert_eq!(delta.added[0].name, "bar");
        assert_eq!(delta.removed.len(), 1);
        assert_eq!(delta.removed[0].name, "baz");
    }
}
