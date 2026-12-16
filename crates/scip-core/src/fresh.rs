//! Freshness machinery (Phase B, 2026-12-15): a content-addressed
//! index store, an indexer-pluggable generation step, tiered
//! freshness policy, git hooks, and the reconcile sweep's core.
//!
//! The store root (default `~/.local/share/scip-index-store`,
//! override `SCIP_INDEX_STORE`) is laid out
//! `<owner>/<repo>/<git-tree-hash>/` holding one
//! `index-<indexer>.scip` per indexer that produced an index, a
//! convenience copy of the primary index as `index.scip`, and
//! `manifest.json` — the build record (repo identity, tree and
//! commit hashes, per-indexer identity/version/sha256/bytes).
//! A `latest.json` beside the tree-hash directories names the
//! most recently *generated* entry — which may index a
//! historical tree (a scratch-worktree or longitudinal
//! generation), so freshness never reads it: status resolves
//! the current tree's own entry directly, and otherwise the
//! newest entry actually present. Freshness is a tree-hash
//! comparison, never a guess: an index whose tree hash
//! differs from HEAD's is STALE and is never presented as
//! current. An entry for the current tree that does not cover
//! every detected indexer — one failed during generation
//! (recorded in the manifest), or one the registry has since
//! learned to detect — is PARTIAL and is never presented as
//! FRESH: partiality is a named verdict, not a footnote.
//!
//! Indexers are configuration, not code, wherever they share the
//! emit-`index.scip` pattern: the registry (built-in defaults,
//! overridable by `<store-root>/indexers.json` or
//! `SCIP_FRESH_INDEXERS`) describes each indexer by name,
//! extensions, binary (path or PATH name, env-overridable), argv
//! template (`{tree}` / `{out}` / `{outdir}` placeholders), and
//! output mode. The five estate indexers wired into
//! [`crate::indexer`] (lua, go, ruby, clang, java) are `builtin`
//! entries delegating to `index_tree`; every other entry — the
//! Rust route (`rust-analyzer scip`, or `scip-rust` when so
//! configured) and any future upstream SCIP indexer — is a
//! `generic` subprocess entry. Adding a generic indexer is a
//! config edit; a new indexer *family* whose CLI does not emit
//! `index.scip` through an argv template is the only case that
//! needs code.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::indexer::{IndexerPaths, Language, index_tree};
use crate::store::{canonical_tree, now_unix};

/// Environment override for the store root.
pub const STORE_ROOT_ENV: &str = "SCIP_INDEX_STORE";
/// Environment override for the indexer registry file.
pub const INDEXERS_ENV: &str = "SCIP_FRESH_INDEXERS";
/// The recipe that produces store entries; bumped when the
/// generation procedure changes shape.
pub const RECIPE_VERSION: &str = "scip-fresh/1";
/// Manifest schema version written by this build.
pub const MANIFEST_VERSION: u32 = 1;
/// First line of the managed block inside an installed hook.
pub const HOOK_MARKER_BEGIN: &str = "# >>> scip-fresh hook (managed) >>>";
/// Last line of the managed block inside an installed hook.
pub const HOOK_MARKER_END: &str = "# <<< scip-fresh hook (managed) <<<";
/// Hook names the freshness machinery manages.
pub const HOOK_NAMES: [&str; 3] = ["post-commit", "post-merge", "post-checkout"];
/// Broker CPU-class lock the broker holds while a job runs;
/// `ensure` defers (pending marker) rather than contend.
pub const BROKER_CPU_LOCK: &str = "/tmp/primo-heavy.cpu.lock";
/// Most files the coverage walk visits.
pub const COVERAGE_FILES_MAX: u64 = 200_000;
/// Largest `.rs` file whose lines are counted for the tier metric.
pub const LOC_FILE_BYTES_MAX: u64 = 4 * 1024 * 1024;

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4), dependency-free: the store's integrity
// hash must not wait on a new crates.io dependency landing.
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// SHA-256 of a byte string, lowercase hex.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

/// SHA-256 of a file's bytes, lowercase hex.
pub fn sha256_file(path: &Path) -> Result<String, CoreError> {
    let bytes = std::fs::read(path).map_err(|error| CoreError::io(path, error))?;
    Ok(sha256_hex(&bytes))
}

// ---------------------------------------------------------------------------
// Identity, git facts
// ---------------------------------------------------------------------------

/// A repository's identity in the store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoIdentity {
    /// `origin` remote URL, when the repo has one.
    pub remote_url: Option<String>,
    /// Canonical local path of the repo (the mirror path).
    pub mirror_path: String,
    /// Store path segment: the remote's owner, or `local`.
    pub owner: String,
    /// Store path segment: the repository name.
    pub repo: String,
}

/// Run git in a repo and return trimmed stdout on success.
fn git(repo: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() { None } else { Some(text) }
}

/// Parse an owner/repo slug out of a git remote URL. Handles
/// `git@host:owner/repo.git`, `https://host/owner/repo.git`,
/// and `ssh://git@host/owner/repo`.
pub fn parse_remote_slug(url: &str) -> Option<(String, String)> {
    let trimmed = url.trim().trim_end_matches('/').trim_end_matches(".git");
    let tail = if let Some((_, tail)) = trimmed.rsplit_once(':') {
        // scp-like syntax only when there is no scheme.
        if trimmed.contains("://") {
            trimmed
        } else {
            tail
        }
    } else {
        trimmed
    };
    let parts: Vec<&str> = tail.split('/').filter(|part| !part.is_empty()).collect();
    if parts.len() < 2 {
        return None;
    }
    let repo = parts[parts.len() - 1];
    let owner = parts[parts.len() - 2];
    let clean = |s: &str| {
        s.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                    c
                } else {
                    '-'
                }
            })
            .collect::<String>()
    };
    Some((clean(owner), clean(repo)))
}

/// The identity of the repo at a path.
pub fn repo_identity(repo: &Path) -> RepoIdentity {
    let remote_url = git(repo, &["remote", "get-url", "origin"]);
    let (owner, name) = remote_url
        .as_deref()
        .and_then(parse_remote_slug)
        .unwrap_or_else(|| {
            let dir = repo
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
                .unwrap_or_else(|| "repo".to_string());
            ("local".to_string(), dir)
        });
    RepoIdentity {
        remote_url,
        mirror_path: repo.display().to_string(),
        owner,
        repo: name,
    }
}

/// `git rev-parse HEAD^{tree}` — the tree hash freshness keys on.
pub fn current_tree_hash(repo: &Path) -> Option<String> {
    git(repo, &["rev-parse", "HEAD^{tree}"])
}

/// `git rev-parse HEAD`.
pub fn current_commit(repo: &Path) -> Option<String> {
    git(repo, &["rev-parse", "HEAD"])
}

/// The tree hash a commit points at (`<commit>^{tree}`).
pub fn tree_hash_of_commit(repo: &Path, commit: &str) -> Option<String> {
    git(repo, &["rev-parse", &format!("{commit}^{{tree}}")])
}

/// The current branch name, when HEAD is on one.
pub fn current_branch(repo: &Path) -> Option<String> {
    git(repo, &["symbolic-ref", "--short", "HEAD"])
}

// ---------------------------------------------------------------------------
// Indexer registry (configuration-pluggable)
// ---------------------------------------------------------------------------

/// How an indexer's index arrives on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputMode {
    /// The argv names the exact output file (`{out}`).
    File,
    /// The argv names an output directory (`{outdir}`) into
    /// which the indexer writes `index.scip`.
    OutDir,
}

/// One indexer's registry entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexerSpec {
    /// Stable indexer name (`lua`, `rust`, `typescript`, ...).
    pub name: String,
    /// `builtin` delegates to `crate::indexer::index_tree`;
    /// `generic` runs the argv template as a subprocess.
    #[serde(rename = "kind")]
    pub kind: IndexerKind,
    /// Language labels this indexer serves.
    pub languages: Vec<String>,
    /// File extensions (no dot, lowercase) that route a tree to
    /// this indexer.
    pub extensions: Vec<String>,
    /// Generic only: binary path or PATH name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary: Option<String>,
    /// Generic only: environment variable overriding `binary`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_env: Option<String>,
    /// Generic only: argv template (binary excluded) with
    /// `{tree}` / `{out}` / `{outdir}` placeholders.
    #[serde(default)]
    pub args: Vec<String>,
    /// Generic only: where the index lands.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<OutputMode>,
    /// Arguments that print the indexer's version (first line
    /// is recorded); empty means no probe is attempted.
    #[serde(default)]
    pub version_args: Vec<String>,
}

/// Whether an indexer runs through the built-in machinery or a
/// generic argv-template subprocess.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexerKind {
    /// Delegates to `crate::indexer::index_tree`.
    Builtin,
    /// An argv-template subprocess emitting `index.scip`.
    Generic,
}

/// The indexer registry: every indexer the freshness machinery
/// knows, in preference order (the first successful indexer is
/// an entry's primary).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexerRegistry {
    /// Registry schema version.
    pub version: u32,
    /// The indexers, in preference order.
    pub indexers: Vec<IndexerSpec>,
}

impl IndexerRegistry {
    /// The built-in registry: the estate's five wired indexers
    /// (diver's set: lua via scip-lua whole-tree, go, ruby,
    /// clang, java) plus the generic routes. The Rust route
    /// defaults to `rust-analyzer scip` (the recipe's standard
    /// route check: rust-analyzer when present, `scip-rust`
    /// when configured via `SCIP_RUST_BIN` / the registry file).
    /// The TypeScript/JavaScript and Python routes
    /// (scip-typescript / scip-python, Apache-2.0 npm indexers)
    /// were adopted 2026-12-15 on the Phase E census flag
    /// (Owner ruling): the same emit-`index.scip` pattern,
    /// carried as pure registry entries. The Dart route
    /// (scip_dart, Apache-2.0, pub) joined the same day under
    /// the Owner's widened adoption ruling. The .NET route
    /// (scip-dotnet, Apache-2.0, NuGet tool) joined once the
    /// generic runner learned the `{project}` placeholder:
    /// `index` requires an explicit solution/project path, so
    /// the runner discovers it in the tree at generation time
    /// (solutions outrank project files; shallowest, then
    /// lexicographic). The Apex route
    /// (scip-apex, a community indexer with no licence stated
    /// upstream) joined 2026-12-15 under the Owner's
    /// coverage-completion ruling: `index` requires an explicit
    /// source directory, so the entry indexes the tree root --
    /// the shape Diver already used. scip-php remains deliberately NOT
    /// registered: its only Packagist release pins a protobuf
    /// range blocked by a live security advisory (see the
    /// adoption record, 2026-12-15).
    pub fn builtin() -> IndexerRegistry {
        let builtin = |name: &str, languages: &[&str], extensions: &[&str]| IndexerSpec {
            name: name.to_string(),
            kind: IndexerKind::Builtin,
            languages: languages.iter().map(|s| s.to_string()).collect(),
            extensions: extensions.iter().map(|s| s.to_string()).collect(),
            binary: None,
            binary_env: None,
            args: Vec::new(),
            output: None,
            version_args: vec!["--version".to_string()],
        };
        IndexerRegistry {
            version: 1,
            indexers: vec![
                builtin("lua", &["lua"], &["lua"]),
                builtin("go", &["go"], &["go"]),
                builtin("ruby", &["ruby"], &["rb", "rake", "gemspec"]),
                builtin(
                    "clang",
                    &["c", "cpp"],
                    &["c", "h", "cc", "cpp", "cxx", "hpp", "hh"],
                ),
                builtin("java", &["java"], &["java"]),
                IndexerSpec {
                    name: "rust".to_string(),
                    kind: IndexerKind::Generic,
                    languages: vec!["rust".to_string()],
                    extensions: vec!["rs".to_string()],
                    binary: Some("rust-analyzer".to_string()),
                    binary_env: Some("SCIP_RUST_BIN".to_string()),
                    args: vec![
                        "scip".to_string(),
                        "{tree}".to_string(),
                        "--output".to_string(),
                        "{out}".to_string(),
                    ],
                    output: Some(OutputMode::File),
                    version_args: vec!["--version".to_string()],
                },
                IndexerSpec {
                    name: "typescript".to_string(),
                    kind: IndexerKind::Generic,
                    languages: vec!["typescript".to_string(), "javascript".to_string()],
                    extensions: vec![
                        "ts".to_string(),
                        "tsx".to_string(),
                        "mts".to_string(),
                        "cts".to_string(),
                        "js".to_string(),
                        "jsx".to_string(),
                        "mjs".to_string(),
                        "cjs".to_string(),
                        "svelte".to_string(),
                    ],
                    binary: Some("scip-typescript".to_string()),
                    binary_env: Some("SCIP_TYPESCRIPT_BIN".to_string()),
                    args: vec![
                        "index".to_string(),
                        "--output".to_string(),
                        "{out}".to_string(),
                    ],
                    output: Some(OutputMode::File),
                    version_args: vec!["--version".to_string()],
                },
                IndexerSpec {
                    name: "python".to_string(),
                    kind: IndexerKind::Generic,
                    languages: vec!["python".to_string()],
                    extensions: vec!["py".to_string(), "pyi".to_string()],
                    binary: Some("scip-python".to_string()),
                    binary_env: Some("SCIP_PYTHON_BIN".to_string()),
                    args: vec![
                        "index".to_string(),
                        "--output".to_string(),
                        "{out}".to_string(),
                    ],
                    output: Some(OutputMode::File),
                    version_args: vec!["--version".to_string()],
                },
                IndexerSpec {
                    name: "dart".to_string(),
                    kind: IndexerKind::Generic,
                    languages: vec!["dart".to_string()],
                    extensions: vec!["dart".to_string()],
                    binary: Some("scip_dart".to_string()),
                    binary_env: Some("SCIP_DART_BIN".to_string()),
                    args: vec!["--output".to_string(), "{out}".to_string()],
                    output: Some(OutputMode::File),
                    version_args: vec!["--version".to_string()],
                },
                IndexerSpec {
                    name: "dotnet".to_string(),
                    kind: IndexerKind::Generic,
                    languages: vec!["csharp".to_string()],
                    extensions: vec![
                        "cs".to_string(),
                        "csproj".to_string(),
                        "sln".to_string(),
                        "slnx".to_string(),
                        "vb".to_string(),
                    ],
                    binary: Some("scip-dotnet".to_string()),
                    binary_env: Some("SCIP_DOTNET_BIN".to_string()),
                    args: vec![
                        "index".to_string(),
                        "{project}".to_string(),
                        "--output".to_string(),
                        "{out}".to_string(),
                    ],
                    output: Some(OutputMode::File),
                    version_args: vec!["--version".to_string()],
                },
                IndexerSpec {
                    name: "apex".to_string(),
                    kind: IndexerKind::Generic,
                    languages: vec!["apex".to_string()],
                    extensions: vec!["cls".to_string(), "trigger".to_string()],
                    binary: Some("scip-apex".to_string()),
                    binary_env: Some("SCIP_APEX_BIN".to_string()),
                    args: vec![
                        "index".to_string(),
                        ".".to_string(),
                        "--output".to_string(),
                        "{out}".to_string(),
                    ],
                    output: Some(OutputMode::File),
                    // scip-apex offers no version flag or subcommand;
                    // the index it emits self-reports the tool version.
                    version_args: vec![],
                },
            ],
        }
    }

    /// Load the registry: the file at `SCIP_FRESH_INDEXERS`,
    /// else `<store-root>/indexers.json`, else the built-ins.
    pub fn load(store_root: &Path) -> IndexerRegistry {
        let path = std::env::var_os(INDEXERS_ENV)
            .map(PathBuf::from)
            .or_else(crate::config::indexers_file)
            .unwrap_or_else(|| store_root.join("indexers.json"));
        if let Ok(text) = std::fs::read_to_string(&path)
            && let Ok(registry) = serde_json::from_str::<IndexerRegistry>(&text)
        {
            return registry;
        }
        IndexerRegistry::builtin()
    }

    /// The spec serving an extension, when one does.
    pub fn for_extension(&self, extension: &str) -> Option<&IndexerSpec> {
        self.indexers
            .iter()
            .find(|spec| spec.extensions.iter().any(|ext| ext == extension))
    }
}

// ---------------------------------------------------------------------------
// Store records
// ---------------------------------------------------------------------------

/// One indexer's contribution to a store entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestIndexer {
    /// Registry name of the indexer.
    pub name: String,
    /// Languages it indexed.
    pub languages: Vec<String>,
    /// The binary that ran (path as invoked).
    pub binary: String,
    /// The indexer's self-reported version (first line of its
    /// version probe), or `unknown`.
    pub indexer_version: String,
    /// Entry-relative index file.
    pub index_file: String,
    /// SHA-256 of the index file.
    pub sha256: String,
    /// Index file size in bytes.
    pub bytes: u64,
    /// Documents in the index, when it decoded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub documents: Option<usize>,
    /// Distinct symbols in the index, when it decoded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbols: Option<usize>,
}

/// One indexer's failure during a generation: the named
/// record a partial entry carries so the failure can never be
/// swallowed by a sibling indexer's success.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFailure {
    /// Registry name of the indexer that failed (or
    /// `index_tree` when the built-in batch runner failed
    /// before per-language outcomes existed).
    pub indexer: String,
    /// The failure detail, as reported by the runner.
    pub detail: String,
}

/// One backfill event recorded in a manifest: an indexer
/// section supplied to an existing entry after its original
/// generation, with its own provenance (the entry's original
/// generation record is never rewritten).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestBackfill {
    /// Registry name of the indexer whose section was added.
    pub indexer: String,
    /// When the backfill ran, unix seconds.
    pub backfilled_at_unix: u64,
    /// The tool version that ran the backfill.
    pub tool_version: String,
}

/// A store entry's manifest: the complete build record for one
/// tree hash of one repo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreManifest {
    /// Manifest schema version.
    pub version: u32,
    /// Store owner segment.
    pub owner: String,
    /// Store repo segment.
    pub repo: String,
    /// The repo's remote URL at generation time.
    pub remote_url: Option<String>,
    /// The repo's local path at generation time.
    pub mirror_path: String,
    /// The git tree hash this entry indexes.
    pub tree_hash: String,
    /// The commit hash HEAD pointed at.
    pub commit_hash: String,
    /// Generation time, unix seconds.
    pub generated_at_unix: u64,
    /// The recipe that produced the entry.
    pub recipe_version: String,
    /// The producing tool's name.
    pub tool_name: String,
    /// The producing tool's version.
    pub tool_version: String,
    /// Entry-relative primary index file (`index.scip`).
    pub primary_index_file: String,
    /// SHA-256 of the primary index file.
    pub index_sha256: String,
    /// Primary index file size in bytes.
    pub index_bytes: u64,
    /// One record per indexer that produced an index.
    pub indexers: Vec<ManifestIndexer>,
    /// Indexers detected for the tree that failed to produce
    /// an index, recorded by the generation (or by a backfill
    /// that retried them). Empty for a complete entry.
    /// Entries written before this field existed deserialize
    /// with it empty; their completeness against a since-grown
    /// registry is judged by status (the missing-indexer
    /// comparison), not by this field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<ManifestFailure>,
    /// Backfill events that supplied indexer sections after
    /// the original generation, in the order they ran. The
    /// sections they added are ordinary `indexers` records;
    /// this log is their provenance. Empty for an entry no
    /// backfill has touched.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backfills: Vec<ManifestBackfill>,
}

impl StoreManifest {
    /// Whether the entry's own record names an indexer
    /// failure: a partial entry, never a complete one.
    pub fn is_partial(&self) -> bool {
        !self.failures.is_empty()
    }
}

/// The newest-entry pointer beside a repo's tree-hash dirs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatestPointer {
    /// The newest entry's tree hash.
    pub tree_hash: String,
    /// The commit that entry was generated at.
    pub commit_hash: String,
    /// When it was generated, unix seconds.
    pub generated_at_unix: u64,
}

/// One registered repo in `<store-root>/registry.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredRepo {
    /// Canonical repo path.
    pub path: String,
    /// Store owner segment.
    pub owner: String,
    /// Store repo segment.
    pub repo: String,
    /// Remote URL, when known.
    pub remote_url: Option<String>,
    /// First registration time, unix seconds.
    pub registered_at_unix: u64,
}

/// The repo registry the sweep enumerates.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoRegistry {
    /// Registered repos, path order.
    pub repos: Vec<RegisteredRepo>,
}

/// A deferred-generation marker in `<store-root>/pending/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingMarker {
    /// The repo awaiting generation.
    pub repo_path: String,
    /// Store owner segment.
    pub owner: String,
    /// Store repo segment.
    pub repo: String,
    /// The tree hash awaiting an index, when known.
    pub tree_hash: Option<String>,
    /// When deferral was recorded, unix seconds.
    pub requested_at_unix: u64,
    /// Why generation deferred.
    pub reason: String,
    /// The surface that deferred (`hook` / `sweep` / `manual`).
    pub via: String,
}

// ---------------------------------------------------------------------------
// Policy and verdicts
// ---------------------------------------------------------------------------

/// The tiered freshness policy. Defaults are the Owner's:
/// per-commit indexing only for small workspaces — workspace
/// member count ≤ 8 OR total `.rs` LOC ≤ 50k; everything else
/// is merge-tier (indexed on merge-to-main and by the sweep).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreshPolicy {
    /// Per-commit tier ceiling on workspace member count.
    pub per_commit_max_members: u64,
    /// Per-commit tier ceiling on total `.rs` lines.
    pub per_commit_max_loc: u64,
}

impl Default for FreshPolicy {
    fn default() -> Self {
        FreshPolicy {
            per_commit_max_members: 8,
            per_commit_max_loc: 50_000,
        }
    }
}

impl FreshPolicy {
    /// Load `<store-root>/policy.json`, else the defaults.
    pub fn load(store_root: &Path) -> FreshPolicy {
        let path = store_root.join("policy.json");
        if let Ok(text) = std::fs::read_to_string(&path)
            && let Ok(policy) = serde_json::from_str::<FreshPolicy>(&text)
        {
            return policy;
        }
        FreshPolicy::default()
    }
}

/// A repo's freshness tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// Index on every commit (hooks generate inline).
    PerCommit,
    /// Index on merge-to-main; hooks defer off-main commits to
    /// the sweep via a pending marker.
    MergeOnly,
}

/// The tier a repo's measured shape earns under a policy. The
/// metric: workspace member count (root `Cargo.toml` workspace
/// members; 1 for a non-workspace or non-Cargo project) and
/// total `.rs` lines of code.
pub fn tier_for(members: u64, rust_loc: u64, policy: &FreshPolicy) -> Tier {
    if members <= policy.per_commit_max_members || rust_loc <= policy.per_commit_max_loc {
        Tier::PerCommit
    } else {
        Tier::MergeOnly
    }
}

/// A freshness verdict. A stale index is never `Fresh`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Verdict {
    /// Indexed tree hash == current HEAD tree hash, and the
    /// entry covers every detected indexer.
    Fresh,
    /// Indexed tree hash == current HEAD tree hash, but the
    /// entry is partial: a detected indexer failed during
    /// generation, or one the current registry detects is
    /// absent from the entry.
    Partial,
    /// An index exists but names a different tree hash.
    Stale,
    /// No index exists for the repo.
    None,
}

/// One indexer's coverage line in a status report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoverageEntry {
    /// Indexer name.
    pub indexer: String,
    /// Languages the indexer serves.
    pub languages: Vec<String>,
    /// Files in the tree routed to this indexer.
    pub detected_files: u64,
    /// Whether the newest store entry carries this indexer.
    pub indexed: bool,
    /// This indexer's verdict (the entry's, when indexed).
    pub verdict: Verdict,
}

/// The full freshness status of one repo.
#[derive(Debug, Clone, Serialize)]
pub struct FreshnessStatus {
    /// Canonical repo path.
    pub repo_path: String,
    /// Store owner segment.
    pub owner: String,
    /// Store repo segment.
    pub repo: String,
    /// Remote URL, when known.
    pub remote_url: Option<String>,
    /// HEAD's tree hash right now.
    pub current_tree_hash: Option<String>,
    /// HEAD commit right now.
    pub current_commit: Option<String>,
    /// The newest entry's tree hash, when an index exists.
    pub indexed_tree_hash: Option<String>,
    /// The commit the newest entry was generated at.
    pub indexed_commit: Option<String>,
    /// The verdict.
    pub verdict: Verdict,
    /// Whether the resolved entry is partial (the `Partial`
    /// verdict when it is also current): recorded indexer
    /// failures exist, or a currently-detected indexer is
    /// absent from the entry.
    pub partial: bool,
    /// Indexer failures recorded in the resolved entry's
    /// manifest, when it carries any.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<ManifestFailure>,
    /// Indexers the loaded registry detects in the current
    /// tree but the current tree's entry does not carry: the
    /// sections a backfill can supply. Empty unless the
    /// resolved entry is the current tree's.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_indexers: Vec<String>,
    /// Age of the newest entry, seconds, when one exists.
    pub index_age_secs: Option<u64>,
    /// The repo's tier under the loaded policy.
    pub tier: Tier,
    /// Measured workspace member count.
    pub workspace_members: u64,
    /// Measured total `.rs` lines.
    pub rust_loc: u64,
    /// Per-indexer coverage.
    pub coverage: Vec<CoverageEntry>,
    /// Whether a pending (deferred generation) marker exists.
    pub pending: bool,
    /// The textual census position for the current tree,
    /// when a tree hash is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub census: Option<crate::census::CensusStatus>,
}

// ---------------------------------------------------------------------------
// Store paths and IO
// ---------------------------------------------------------------------------

/// The store root: `SCIP_INDEX_STORE`, else the config file's
/// `store_root` (`$XDG_CONFIG_HOME/scip/scip.toml`), else
/// `~/.local/share/scip-index-store`.
pub fn store_root() -> PathBuf {
    if let Some(root) = std::env::var_os(STORE_ROOT_ENV) {
        return PathBuf::from(root);
    }
    if let Some(root) = crate::config::store_root() {
        return root;
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/nonexistent"));
    home.join(".local").join("share").join("scip-index-store")
}

/// A repo's directory in the store.
pub fn repo_store_dir(root: &Path, identity: &RepoIdentity) -> PathBuf {
    root.join(&identity.owner).join(&identity.repo)
}

/// One entry's directory.
pub fn entry_dir(root: &Path, identity: &RepoIdentity, tree_hash: &str) -> PathBuf {
    repo_store_dir(root, identity).join(tree_hash)
}

fn write_json_atomic(path: &Path, value: &impl Serialize) -> Result<(), CoreError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| CoreError::io(parent, error))?;
    }
    let text = serde_json::to_string_pretty(value).expect("store records serialize");
    let temp = path.with_extension("json.tmp");
    std::fs::write(&temp, text).map_err(|error| CoreError::io(&temp, error))?;
    std::fs::rename(&temp, path).map_err(|error| CoreError::io(path, error))
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

/// Read an entry's manifest, when the entry exists.
pub fn read_manifest(
    root: &Path,
    identity: &RepoIdentity,
    tree_hash: &str,
) -> Option<StoreManifest> {
    read_json(&entry_dir(root, identity, tree_hash).join("manifest.json"))
}

/// Read a repo's newest-entry pointer.
pub fn read_latest(root: &Path, identity: &RepoIdentity) -> Option<LatestPointer> {
    read_json(&repo_store_dir(root, identity).join("latest.json"))
}

/// The newest entry actually present in a repo's store: the
/// manifest with the greatest generation time across the
/// repo's tree-hash directories. Ties break on tree hash, so
/// the choice is deterministic. An entry whose manifest does
/// not parse is skipped — an unreadable entry is not evidence.
/// This, not `latest.json`, is the fallback freshness reads:
/// generation overwrites the pointer with whatever tree was
/// generated last, including historical trees.
pub fn newest_entry(root: &Path, identity: &RepoIdentity) -> Option<StoreManifest> {
    let entries = std::fs::read_dir(repo_store_dir(root, identity)).ok()?;
    let mut best: Option<StoreManifest> = None;
    for entry in entries.flatten() {
        let Some(manifest) = read_json::<StoreManifest>(&entry.path().join("manifest.json")) else {
            continue;
        };
        let wins = match &best {
            None => true,
            Some(current) => {
                (manifest.generated_at_unix, manifest.tree_hash.as_str())
                    > (current.generated_at_unix, current.tree_hash.as_str())
            }
        };
        if wins {
            best = Some(manifest);
        }
    }
    best
}

/// Verify an entry: its primary index exists and hashes to the
/// manifest's recorded sha256 and byte size.
pub fn verify_entry(root: &Path, manifest: &StoreManifest) -> bool {
    let identity = RepoIdentity {
        remote_url: manifest.remote_url.clone(),
        mirror_path: manifest.mirror_path.clone(),
        owner: manifest.owner.clone(),
        repo: manifest.repo.clone(),
    };
    let primary =
        entry_dir(root, &identity, &manifest.tree_hash).join(&manifest.primary_index_file);
    let Ok(metadata) = std::fs::metadata(&primary) else {
        return false;
    };
    if metadata.len() != manifest.index_bytes {
        return false;
    }
    sha256_file(&primary).is_ok_and(|hash| hash == manifest.index_sha256)
}

/// The pending marker's path for a repo.
pub fn pending_path(root: &Path, identity: &RepoIdentity) -> PathBuf {
    root.join("pending")
        .join(format!("{}--{}.json", identity.owner, identity.repo))
}

fn write_pending(
    root: &Path,
    identity: &RepoIdentity,
    repo: &Path,
    tree_hash: Option<String>,
    reason: &str,
    via: Via,
) -> Result<(), CoreError> {
    let marker = PendingMarker {
        repo_path: repo.display().to_string(),
        owner: identity.owner.clone(),
        repo: identity.repo.clone(),
        tree_hash,
        requested_at_unix: now_unix(),
        reason: reason.to_string(),
        via: via.name().to_string(),
    };
    write_json_atomic(&pending_path(root, identity), &marker)
}

fn clear_pending(root: &Path, identity: &RepoIdentity) {
    let _ = std::fs::remove_file(pending_path(root, identity));
}

/// Load the repo registry (empty when absent or unreadable).
pub fn load_registry(root: &Path) -> RepoRegistry {
    read_json(&root.join("registry.json")).unwrap_or_default()
}

/// Register a repo in the registry (idempotent upsert).
pub fn register_repo(root: &Path, repo: &Path, identity: &RepoIdentity) -> Result<(), CoreError> {
    let mut registry = load_registry(root);
    let path = repo.display().to_string();
    if let Some(existing) = registry.repos.iter_mut().find(|entry| entry.path == path) {
        existing.owner = identity.owner.clone();
        existing.repo = identity.repo.clone();
        existing.remote_url = identity.remote_url.clone();
    } else {
        registry.repos.push(RegisteredRepo {
            path,
            owner: identity.owner.clone(),
            repo: identity.repo.clone(),
            remote_url: identity.remote_url.clone(),
            registered_at_unix: now_unix(),
        });
        registry.repos.sort_by(|a, b| a.path.cmp(&b.path));
    }
    write_json_atomic(&root.join("registry.json"), &registry)
}

// ---------------------------------------------------------------------------
// Coverage walk and tier metrics
// ---------------------------------------------------------------------------

/// Measured a tree: files per extension, `.rs` LOC, and the
/// workspace member count. Bounded like the store's own walk;
/// symlinks are not followed, `.git` / `.scip` / `target` are
/// skipped.
pub fn measure_tree(tree: &Path) -> (BTreeMap<String, u64>, u64, u64) {
    let mut by_extension: BTreeMap<String, u64> = BTreeMap::new();
    let mut rust_loc: u64 = 0;
    let mut visited: u64 = 0;
    let mut stack: Vec<(PathBuf, usize)> = vec![(tree.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > crate::WALK_DEPTH_MAX {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
        paths.sort();
        for path in paths {
            let Ok(file_type) = path.symlink_metadata().map(|meta| meta.file_type()) else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                let name = path.file_name().map(|n| n.to_string_lossy().to_string());
                if matches!(name.as_deref(), Some(".git" | ".scip" | "target")) {
                    continue;
                }
                stack.push((path, depth + 1));
                continue;
            }
            if !file_type.is_file() || visited >= COVERAGE_FILES_MAX {
                continue;
            }
            visited += 1;
            if let Some(extension) = path.extension().and_then(|ext| ext.to_str()) {
                let extension = extension.to_lowercase();
                *by_extension.entry(extension.clone()).or_insert(0) += 1;
                if extension == "rs"
                    && let Ok(metadata) = std::fs::metadata(&path)
                    && metadata.len() <= LOC_FILE_BYTES_MAX
                    && let Ok(bytes) = std::fs::read(&path)
                {
                    rust_loc += bytes.iter().filter(|byte| **byte == b'\n').count() as u64;
                }
            }
        }
    }
    (by_extension, rust_loc, workspace_members(tree))
}

/// Workspace member count: the root `Cargo.toml`'s workspace
/// members when it declares a workspace, else 1.
pub fn workspace_members(tree: &Path) -> u64 {
    let Ok(text) = std::fs::read_to_string(tree.join("Cargo.toml")) else {
        return 1;
    };
    let Some(members_at) = text.find("members") else {
        return 1;
    };
    let rest = &text[members_at..];
    let Some(open) = rest.find('[') else { return 1 };
    let Some(close) = rest.find(']') else {
        return 1;
    };
    let count = rest[open..close].matches('"').count() as u64 / 2;
    if count == 0 { 1 } else { count }
}

// ---------------------------------------------------------------------------
// Freshness status
// ---------------------------------------------------------------------------

/// Indexers the registry detects in a measured tree but an
/// entry does not carry: the registry-growth gap (an indexer
/// adopted after the entry was generated, or one that failed
/// and was never retried). Detection is the registry's own
/// rule — any file with a served extension.
pub fn missing_indexers(
    registry: &IndexerRegistry,
    by_extension: &BTreeMap<String, u64>,
    present: &[String],
) -> Vec<String> {
    registry
        .indexers
        .iter()
        .filter(|spec| {
            spec.extensions
                .iter()
                .map(|ext| by_extension.get(ext).copied().unwrap_or(0))
                .sum::<u64>()
                > 0
        })
        .filter(|spec| !present.contains(&spec.name))
        .map(|spec| spec.name.clone())
        .collect()
}

/// The freshness status of one repo against the store.
pub fn freshness_status(repo: &Path, root: &Path) -> Result<FreshnessStatus, CoreError> {
    let canonical = canonical_tree(repo)?;
    let identity = repo_identity(&canonical);
    let registry = IndexerRegistry::load(root);
    let policy = FreshPolicy::load(root);
    let (by_extension, rust_loc, members) = measure_tree(&canonical);
    let current_tree = current_tree_hash(&canonical);
    let current_commit = current_commit(&canonical);

    // The indexed tree: resolve the current tree's own entry
    // directly — the store is content-addressed by tree hash,
    // so an entry for HEAD's tree is the freshness fact.
    // latest.json is NOT consulted: generation overwrites it
    // with whatever tree was generated last, including
    // historical trees from scratch worktrees, so the pointer
    // can name a tree that is not the repo's newest relevant
    // entry (the 2026-12-15 pointer defect, reproduced live:
    // torogao read STALE while its current tree's entry sat
    // in the store). Without a current-tree entry, the newest
    // entry actually present carries the Stale report; without
    // any entry, fall back to the per-tree store's build
    // record (its fingerprint's HEAD, resolved to a tree hash).
    let mut indexed_tree: Option<String> = None;
    let mut indexed_commit: Option<String> = None;
    let mut indexed_at: Option<u64> = None;
    let mut indexed_indexers: Vec<String> = Vec::new();
    let mut manifest_failures: Vec<ManifestFailure> = Vec::new();
    let current_manifest = current_tree
        .as_deref()
        .and_then(|tree| read_manifest(root, &identity, tree));
    let resolved = current_manifest.or_else(|| newest_entry(root, &identity));
    if let Some(manifest) = resolved {
        indexed_tree = Some(manifest.tree_hash.clone());
        indexed_commit = Some(manifest.commit_hash.clone());
        indexed_at = Some(manifest.generated_at_unix);
        manifest_failures = manifest.failures.clone();
        indexed_indexers = manifest
            .indexers
            .iter()
            .map(|indexer| indexer.name.clone())
            .collect();
    } else if let Ok(Some(meta)) = crate::store::read_meta(&canonical)
        && let Some(head) = &meta.fingerprint.git_head
    {
        indexed_commit = Some(head.clone());
        indexed_tree = tree_hash_of_commit(&canonical, head);
        indexed_at = Some(meta.built_at_unix);
        indexed_indexers = meta
            .languages
            .iter()
            .map(|build| build.language.name().to_string())
            .collect();
    }

    // Partiality is judged only for the current tree's own
    // entry: a stale entry's gaps are the staleness itself.
    // A current entry is partial when its manifest records a
    // failure, or when the registry — possibly grown since
    // the entry was generated — detects an indexer the entry
    // does not carry.
    let is_current = matches!(
        (&indexed_tree, &current_tree),
        (Some(indexed), Some(current)) if indexed == current
    );
    let missing: Vec<String> = if is_current {
        missing_indexers(&registry, &by_extension, &indexed_indexers)
    } else {
        Vec::new()
    };
    let partial = is_current && (!manifest_failures.is_empty() || !missing.is_empty());
    let verdict = match (&indexed_tree, &current_tree) {
        (Some(indexed), Some(current)) if indexed == current && partial => Verdict::Partial,
        (Some(indexed), Some(current)) if indexed == current => Verdict::Fresh,
        (Some(_), _) => Verdict::Stale,
        (None, _) => Verdict::None,
    };
    let coverage = registry
        .indexers
        .iter()
        .map(|spec| {
            let detected = spec
                .extensions
                .iter()
                .map(|ext| by_extension.get(ext).copied().unwrap_or(0))
                .sum();
            let indexed = indexed_indexers.contains(&spec.name);
            CoverageEntry {
                indexer: spec.name.clone(),
                languages: spec.languages.clone(),
                detected_files: detected,
                indexed,
                verdict: if indexed { verdict } else { Verdict::None },
            }
        })
        .collect();
    let census = current_tree
        .as_ref()
        .map(|tree| crate::census::census_status(root, &identity, tree));
    Ok(FreshnessStatus {
        repo_path: canonical.display().to_string(),
        owner: identity.owner.clone(),
        repo: identity.repo.clone(),
        remote_url: identity.remote_url.clone(),
        current_tree_hash: current_tree,
        current_commit,
        indexed_tree_hash: indexed_tree,
        indexed_commit,
        verdict,
        partial,
        failures: manifest_failures,
        missing_indexers: missing,
        index_age_secs: indexed_at.map(|at| now_unix().saturating_sub(at)),
        tier: tier_for(members, rust_loc, &policy),
        workspace_members: members,
        rust_loc,
        coverage,
        pending: pending_path(root, &identity).exists(),
        census,
    })
}

// ---------------------------------------------------------------------------
// Generation
// ---------------------------------------------------------------------------

/// Which surface asked for generation; the tier and broker
/// rules key on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Via {
    /// A git hook (detached): merge-tier off-main defers, a
    /// busy broker defers.
    Hook,
    /// The reconcile sweep: already broker-admitted, applies
    /// merge-tier to every repo.
    Sweep,
    /// A human or agent at the CLI: generates unless the broker
    /// is busy, in which case it defers with a pending marker.
    Manual,
}

impl Via {
    /// The surface's stable name.
    pub fn name(self) -> &'static str {
        match self {
            Via::Hook => "hook",
            Via::Sweep => "sweep",
            Via::Manual => "manual",
        }
    }
}

/// Options for one `ensure` run.
#[derive(Debug, Clone)]
pub struct EnsureOpts {
    /// The asking surface.
    pub via: Via,
    /// Regenerate even when the current entry verifies.
    pub force: bool,
    /// Per-indexer deadline, seconds.
    pub deadline_secs: u64,
}

/// What an `ensure` run did.
#[derive(Debug, Clone, Serialize)]
pub struct EnsureOutcome {
    /// `current` | `generated` | `deferred` | `failed`.
    pub action: String,
    /// The repo's tree hash at decision time, when known.
    pub tree_hash: Option<String>,
    /// Human-readable detail.
    pub detail: String,
    /// The store manifest, when the entry is current or was
    /// generated by this run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest: Option<StoreManifest>,
    /// Whether the entry this outcome reports is partial: a
    /// detected indexer failed during generation, or one the
    /// current registry detects is absent from the entry. A
    /// partial entry is never a complete one, on any surface.
    pub partial: bool,
    /// Indexer failures recorded in the entry's manifest,
    /// when it carries any.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<ManifestFailure>,
    /// Detected indexers absent from the entry, when any:
    /// the sections a backfill can supply.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_indexers: Vec<String>,
    /// The textual census outcome, when this run generated
    /// or verified an entry (the census rides the index
    /// lifecycle; its failures are data, never `ensure`'s).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub census: Option<crate::census::CensusOutcome>,
}

/// Whether the broker's CPU class is currently held: a
/// non-blocking flock attempt on its lock file. A missing flock
/// binary or lock file reads as "not busy" (the broker is not
/// running anything we can contend with).
pub fn broker_busy() -> bool {
    Command::new("flock")
        .args(["-n", BROKER_CPU_LOCK, "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| !status.success())
}

/// An entry's partiality against the loaded registry: the
/// failures its manifest records, and the detected indexers
/// it does not carry. Either makes the entry partial.
fn partiality(
    repo: &Path,
    root: &Path,
    manifest: &StoreManifest,
) -> (bool, Vec<ManifestFailure>, Vec<String>) {
    let registry = IndexerRegistry::load(root);
    let (by_extension, _, _) = measure_tree(repo);
    let present: Vec<String> = manifest
        .indexers
        .iter()
        .map(|indexer| indexer.name.clone())
        .collect();
    let missing = missing_indexers(&registry, &by_extension, &present);
    let failures = manifest.failures.clone();
    let partial = !failures.is_empty() || !missing.is_empty();
    (partial, failures, missing)
}

/// The detail suffix naming an entry's partiality: every
/// failure and every absent indexer, by name.
fn partial_detail(failures: &[ManifestFailure], missing: &[String]) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !failures.is_empty() {
        parts.push(format!(
            "indexer failures recorded: {}",
            failures
                .iter()
                .map(|failure| format!("{} ({})", failure.indexer, failure.detail))
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }
    if !missing.is_empty() {
        parts.push(format!("indexers absent: {}", missing.join(", ")));
    }
    format!("; PARTIAL: {}", parts.join("; "))
}

/// Generate-if-stale for one repo: the heart of the freshness
/// machinery. Never fails the caller for an indexer failure —
/// failures are outcomes, not errors; errors are reserved for
/// an unusable repo path.
pub fn ensure(repo: &Path, root: &Path, opts: &EnsureOpts) -> Result<EnsureOutcome, CoreError> {
    let canonical = canonical_tree(repo)?;
    let identity = repo_identity(&canonical);
    let _ = register_repo(root, &canonical, &identity);
    let Some(tree_hash) = current_tree_hash(&canonical) else {
        return Ok(EnsureOutcome {
            action: "failed".to_string(),
            tree_hash: None,
            detail: "not a git repository with a HEAD commit".to_string(),
            manifest: None,
            partial: false,
            failures: Vec::new(),
            missing_indexers: Vec::new(),
            census: None,
        });
    };
    let commit = current_commit(&canonical).unwrap_or_default();

    if !opts.force
        && let Some(manifest) = read_manifest(root, &identity, &tree_hash)
        && verify_entry(root, &manifest)
    {
        clear_pending(root, &identity);
        let census = crate::census::ensure_census_at(
            &canonical,
            root,
            &identity,
            &tree_hash,
            &commit,
            opts.deadline_secs,
        );
        let (partial, failures, missing) = partiality(&canonical, root, &manifest);
        let mut detail = "index for the current tree hash already exists and verifies".to_string();
        if partial {
            detail.push_str(&partial_detail(&failures, &missing));
        }
        return Ok(EnsureOutcome {
            action: "current".to_string(),
            tree_hash: Some(tree_hash),
            detail,
            manifest: Some(manifest),
            partial,
            failures,
            missing_indexers: missing,
            census: Some(census),
        });
    }

    // Tier gate: a hook on a merge-tier repo defers off-main
    // commits to the sweep. The sweep and the CLI generate.
    if opts.via == Via::Hook {
        let status = freshness_status(&canonical, root)?;
        if status.tier == Tier::MergeOnly && current_branch(&canonical).as_deref() != Some("main") {
            let reason = "merge-tier repo: off-main commit defers to the sweep".to_string();
            write_pending(
                root,
                &identity,
                &canonical,
                Some(tree_hash.clone()),
                &reason,
                opts.via,
            )?;
            return Ok(EnsureOutcome {
                action: "deferred".to_string(),
                tree_hash: Some(tree_hash),
                detail: reason,
                manifest: None,
                partial: false,
                failures: Vec::new(),
                missing_indexers: Vec::new(),
                census: None,
            });
        }
    }

    // Broker gate: hooks and manual runs never contend with a
    // running heavy job; they record a pending marker instead.
    if opts.via != Via::Sweep && broker_busy() {
        let reason = "broker CPU class is busy; generation deferred to the sweep".to_string();
        write_pending(
            root,
            &identity,
            &canonical,
            Some(tree_hash.clone()),
            &reason,
            opts.via,
        )?;
        return Ok(EnsureOutcome {
            action: "deferred".to_string(),
            tree_hash: Some(tree_hash),
            detail: reason.to_string(),
            manifest: None,
            partial: false,
            failures: Vec::new(),
            missing_indexers: Vec::new(),
            census: None,
        });
    }

    match generate(&canonical, &identity, root, &tree_hash, &commit, opts) {
        Ok(manifest) => {
            clear_pending(root, &identity);
            let census = crate::census::ensure_census_at(
                &canonical,
                root,
                &identity,
                &tree_hash,
                &commit,
                opts.deadline_secs,
            );
            let (partial, failures, missing) = partiality(&canonical, root, &manifest);
            let mut detail = format!(
                "generated with {} indexer(s): {}",
                manifest.indexers.len(),
                manifest
                    .indexers
                    .iter()
                    .map(|indexer| indexer.name.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if partial {
                detail.push_str(&partial_detail(&failures, &missing));
            }
            Ok(EnsureOutcome {
                action: "generated".to_string(),
                tree_hash: Some(tree_hash),
                detail,
                manifest: Some(manifest),
                partial,
                failures,
                missing_indexers: missing,
                census: Some(census),
            })
        }
        Err(detail) => Ok(EnsureOutcome {
            action: "failed".to_string(),
            tree_hash: Some(tree_hash),
            detail,
            manifest: None,
            partial: false,
            failures: Vec::new(),
            missing_indexers: Vec::new(),
            census: None,
        }),
    }
}

/// One produced index, staged for the entry assembly.
struct Produced {
    spec_name: String,
    languages: Vec<String>,
    binary: String,
    source: PathBuf,
}

/// Run the registry's indexers against one tree and collect
/// what they produce: the production half of `generate`,
/// shared with `backfill` (which restricts `only` to the
/// sections an existing entry lacks). Detection is the
/// registry's own rule — any file with a served extension.
/// Generic-indexer scratch dirs are left under
/// `<root>/.scratch` for the caller to clean once the
/// produced files have been copied out.
fn produce_indexes(
    repo: &Path,
    root: &Path,
    registry: &IndexerRegistry,
    only: Option<&[String]>,
    deadline_secs: u64,
) -> (Vec<Produced>, Vec<ManifestFailure>) {
    let (by_extension, _, _) = measure_tree(repo);
    let wanted =
        |spec: &IndexerSpec| only.is_none_or(|names| names.iter().any(|name| name == &spec.name));
    let detected = |spec: &IndexerSpec| {
        spec.extensions
            .iter()
            .map(|ext| by_extension.get(ext).copied().unwrap_or(0))
            .sum::<u64>()
            > 0
    };

    let mut produced: Vec<Produced> = Vec::new();
    let mut failures: Vec<ManifestFailure> = Vec::new();

    // Built-in indexers delegate to index_tree, which fills the
    // per-tree store; their files are staged from there.
    let builtin_languages: Vec<Language> = registry
        .indexers
        .iter()
        .filter(|spec| spec.kind == IndexerKind::Builtin && wanted(spec) && detected(spec))
        .filter_map(|spec| Language::from_name(&spec.name))
        .collect();
    if !builtin_languages.is_empty() {
        let paths = IndexerPaths::from_env();
        match index_tree(repo, Some(&builtin_languages), &paths, deadline_secs) {
            Ok(report) => {
                for outcome in &report.outcomes {
                    if outcome.ok {
                        produced.push(Produced {
                            spec_name: outcome.language.name().to_string(),
                            languages: vec![outcome.language.name().to_string()],
                            binary: paths.for_language(outcome.language).display().to_string(),
                            source: crate::store::index_file_path(repo, outcome.language),
                        });
                    } else if let Some(error) = &outcome.error {
                        failures.push(ManifestFailure {
                            indexer: outcome.language.name().to_string(),
                            detail: error.clone(),
                        });
                    }
                }
            }
            Err(error) => failures.push(ManifestFailure {
                indexer: "index_tree".to_string(),
                detail: error.to_string(),
            }),
        }
    }

    // Generic indexers run their argv template into a scratch
    // directory under the store root.
    let scratch_root = root.join(".scratch");
    for spec in registry
        .indexers
        .iter()
        .filter(|spec| spec.kind == IndexerKind::Generic && wanted(spec) && detected(spec))
    {
        let scratch = scratch_root.join(format!("{}-{}", spec.name, std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        if let Err(error) = std::fs::create_dir_all(&scratch) {
            failures.push(ManifestFailure {
                indexer: spec.name.clone(),
                detail: format!("scratch: {error}"),
            });
            continue;
        }
        match run_generic_indexer(spec, repo, &scratch, deadline_secs) {
            Ok((index_file, binary)) => produced.push(Produced {
                spec_name: spec.name.clone(),
                languages: spec.languages.clone(),
                binary,
                source: index_file,
            }),
            Err(detail) => failures.push(ManifestFailure {
                indexer: spec.name.clone(),
                detail,
            }),
        }
    }
    (produced, failures)
}

/// Copy one produced index into an entry assembly dir and
/// build its manifest record (hash, size, decoded counts).
fn stage_indexer(
    temp: &Path,
    registry: &IndexerRegistry,
    item: &Produced,
) -> Result<ManifestIndexer, String> {
    let file_name = format!("index-{}.scip", item.spec_name);
    let dest = temp.join(&file_name);
    std::fs::copy(&item.source, &dest)
        .map_err(|error| format!("copy {}: {error}", item.spec_name))?;
    let bytes = std::fs::metadata(&dest).map(|meta| meta.len()).unwrap_or(0);
    let sha256 = sha256_file(&dest).map_err(|error| format!("hash: {error}"))?;
    let loaded = crate::TreeIndex::load_file(&dest, &item.spec_name);
    let spec = registry
        .indexers
        .iter()
        .find(|spec| spec.name == item.spec_name);
    Ok(ManifestIndexer {
        name: item.spec_name.clone(),
        languages: item.languages.clone(),
        binary: item.binary.clone(),
        indexer_version: spec
            .map(|spec| probe_version(spec, &item.binary))
            .unwrap_or_else(|| "unknown".to_string()),
        index_file: file_name,
        sha256,
        bytes,
        documents: loaded.as_ref().map(|index| index.document_count()).ok(),
        symbols: loaded.as_ref().map(|index| index.symbol_count()).ok(),
    })
}

/// Generate the store entry for one tree hash. On success the
/// manifest is returned; on failure a detail string (no indexer
/// produced anything, or the entry could not be assembled).
fn generate(
    repo: &Path,
    identity: &RepoIdentity,
    root: &Path,
    tree_hash: &str,
    commit: &str,
    opts: &EnsureOpts,
) -> Result<StoreManifest, String> {
    let registry = IndexerRegistry::load(root);
    let (produced, failures) = produce_indexes(repo, root, &registry, None, opts.deadline_secs);

    if produced.is_empty() {
        return Err(format!(
            "no indexer produced an index ({})",
            if failures.is_empty() {
                "no indexable language detected".to_string()
            } else {
                failures
                    .iter()
                    .map(|failure| format!("{}: {}", failure.indexer, failure.detail))
                    .collect::<Vec<_>>()
                    .join("; ")
            }
        ));
    }

    // Assemble the entry in a temp dir, then rename into place.
    let repo_dir = repo_store_dir(root, identity);
    std::fs::create_dir_all(&repo_dir).map_err(|error| format!("store dir: {error}"))?;
    let temp = repo_dir.join(format!(".tmp-{tree_hash}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp);
    std::fs::create_dir_all(&temp).map_err(|error| format!("entry temp dir: {error}"))?;

    let mut manifest_indexers: Vec<ManifestIndexer> = Vec::new();
    for item in &produced {
        manifest_indexers.push(stage_indexer(&temp, &registry, item)?);
    }
    // Clean the generic scratch dirs now that files are copied.
    let _ = std::fs::remove_dir_all(root.join(".scratch"));

    let primary = &manifest_indexers[0];
    let primary_dest = temp.join("index.scip");
    std::fs::copy(temp.join(&primary.index_file), &primary_dest)
        .map_err(|error| format!("primary copy: {error}"))?;
    let manifest = StoreManifest {
        version: MANIFEST_VERSION,
        owner: identity.owner.clone(),
        repo: identity.repo.clone(),
        remote_url: identity.remote_url.clone(),
        mirror_path: identity.mirror_path.clone(),
        tree_hash: tree_hash.to_string(),
        commit_hash: commit.to_string(),
        generated_at_unix: now_unix(),
        recipe_version: RECIPE_VERSION.to_string(),
        tool_name: "scip".to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        primary_index_file: "index.scip".to_string(),
        index_sha256: primary.sha256.clone(),
        index_bytes: primary.bytes,
        indexers: manifest_indexers,
        failures,
        backfills: Vec::new(),
    };
    write_json_atomic(&temp.join("manifest.json"), &manifest)
        .map_err(|error| format!("manifest: {error}"))?;
    let entry = entry_dir(root, identity, tree_hash);
    if entry.exists() {
        let _ = std::fs::remove_dir_all(&temp);
    } else {
        std::fs::rename(&temp, &entry).map_err(|error| format!("entry rename: {error}"))?;
    }
    let latest = LatestPointer {
        tree_hash: tree_hash.to_string(),
        commit_hash: commit.to_string(),
        generated_at_unix: manifest.generated_at_unix,
    };
    write_json_atomic(&repo_dir.join("latest.json"), &latest)
        .map_err(|error| format!("latest pointer: {error}"))?;
    Ok(manifest)
}

/// What a `backfill` run did.
#[derive(Debug, Clone, Serialize)]
pub struct BackfillOutcome {
    /// `backfilled` | `already-complete` | `failed`.
    pub action: String,
    /// The entry's tree hash, when an entry was addressed.
    pub tree_hash: Option<String>,
    /// Indexer sections this run added.
    pub added: Vec<String>,
    /// Indexers attempted that failed; the failure is now
    /// recorded in the entry's manifest.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<ManifestFailure>,
    /// Human-readable detail.
    pub detail: String,
    /// The entry's manifest after the run, when one exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest: Option<StoreManifest>,
}

/// Run a git command in `repo`, discarding its output; the
/// failure detail names the command.
fn git_quiet(repo: &Path, args: &[&str]) -> Result<(), String> {
    let status = Command::new("git")
        .args(args)
        .current_dir(repo)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|error| format!("git {}: {error}", args.join(" ")))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("git {} exited {status}", args.join(" ")))
    }
}

/// Supply the indexer sections an existing store entry lacks:
/// the write-once backfill. Store entries are keyed by tree
/// hash and never regenerated at the same hash, so an indexer
/// adopted after an entry was generated could never reach it
/// (the ECC case: a go+rust entry at a tree the registry now
/// also routes to python). A backfill runs only the missing
/// indexers against a checkout of the entry's own tree and
/// augments the entry in place.
///
/// Why in-place augmentation preserves the store's integrity:
/// the entry key is the tree hash — a fact about the input,
/// not a hash of the entry's contents — and every file in the
/// entry is sha256-recorded in the manifest, which
/// `verify_entry` re-checks. The augmented entry assembles
/// beside the original and swaps in by rename, each added
/// section hash-recorded like an original, and the manifest
/// gains a `backfills` provenance record per section while
/// the original generation fields (timestamp, tool, per-
/// indexer records) are never rewritten. A superseding-entry
/// shape was rejected: every consumer resolves entries by
/// tree hash, so a second directory for one tree would fork
/// the keying.
///
/// Callers run this verb brokered, like generation; it does
/// no broker gating of its own.
pub fn backfill(
    repo: &Path,
    root: &Path,
    tree_hash: Option<&str>,
    deadline_secs: u64,
) -> Result<BackfillOutcome, CoreError> {
    let canonical = canonical_tree(repo)?;
    let identity = repo_identity(&canonical);
    let failed = |tree: Option<String>, detail: String| BackfillOutcome {
        action: "failed".to_string(),
        tree_hash: tree,
        added: Vec::new(),
        failures: Vec::new(),
        detail,
        manifest: None,
    };
    let Some(manifest) = (match tree_hash {
        Some(tree) => read_manifest(root, &identity, tree),
        None => newest_entry(root, &identity),
    }) else {
        return Ok(failed(
            tree_hash.map(str::to_string),
            "no store entry to backfill".to_string(),
        ));
    };
    let registry = IndexerRegistry::load(root);
    let scratch_root = root.join(".scratch");
    let checkout = scratch_root.join(format!("backfill-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&checkout);
    if let Err(error) = std::fs::create_dir_all(&scratch_root) {
        return Ok(failed(
            Some(manifest.tree_hash.clone()),
            format!("scratch root: {error}"),
        ));
    }
    let checkout_arg = checkout.display().to_string();
    if let Err(detail) = git_quiet(
        &canonical,
        &[
            "worktree",
            "add",
            "--detach",
            &checkout_arg,
            &manifest.commit_hash,
        ],
    ) {
        let _ = std::fs::remove_dir_all(&checkout);
        return Ok(failed(Some(manifest.tree_hash.clone()), detail));
    }
    let outcome = backfill_at_checkout(
        &identity,
        root,
        &registry,
        manifest,
        &checkout,
        deadline_secs,
    );
    // Always deregister the worktree and drop the scratch
    // dirs this run used (its own, pid-suffixed).
    let _ = git_quiet(
        &canonical,
        &["worktree", "remove", "--force", &checkout_arg],
    );
    let _ = git_quiet(&canonical, &["worktree", "prune"]);
    let _ = std::fs::remove_dir_all(&checkout);
    for spec in &registry.indexers {
        let _ = std::fs::remove_dir_all(scratch_root.join(format!(
            "{}-{}",
            spec.name,
            std::process::id()
        )));
    }
    Ok(outcome)
}

/// The backfill proper, against an already-checked-out tree.
/// Mutates and persists the entry's manifest on every path
/// that changes it.
fn backfill_at_checkout(
    identity: &RepoIdentity,
    root: &Path,
    registry: &IndexerRegistry,
    mut manifest: StoreManifest,
    checkout: &Path,
    deadline_secs: u64,
) -> BackfillOutcome {
    let tree_hash = manifest.tree_hash.clone();
    let failed = |detail: String, manifest: StoreManifest| BackfillOutcome {
        action: "failed".to_string(),
        tree_hash: Some(tree_hash.clone()),
        added: Vec::new(),
        failures: manifest.failures.clone(),
        detail,
        manifest: Some(manifest),
    };
    let (by_extension, _, _) = measure_tree(checkout);
    let present: Vec<String> = manifest
        .indexers
        .iter()
        .map(|indexer| indexer.name.clone())
        .collect();
    let missing = missing_indexers(registry, &by_extension, &present);
    if missing.is_empty() {
        return BackfillOutcome {
            action: "already-complete".to_string(),
            tree_hash: Some(tree_hash),
            added: Vec::new(),
            failures: Vec::new(),
            detail: "entry already carries every detected indexer".to_string(),
            manifest: Some(manifest),
        };
    }
    let (produced, failures) =
        produce_indexes(checkout, root, registry, Some(&missing), deadline_secs);
    // A retried indexer replaces its prior failure record,
    // whether it now succeeds (record dropped) or fails again
    // (record refreshed). The built-in batch runner records a
    // wholesale failure under the alias `index_tree`, not the
    // language's spec name, so the alias counts as retried
    // whenever a built-in spec was.
    let mut retried = missing.clone();
    if missing.iter().any(|name| {
        registry
            .indexers
            .iter()
            .any(|spec| &spec.name == name && spec.kind == IndexerKind::Builtin)
    }) {
        retried.push("index_tree".to_string());
    }
    manifest
        .failures
        .retain(|failure| !retried.contains(&failure.indexer));
    manifest.failures.extend(failures.iter().cloned());
    if produced.is_empty() {
        // Nothing supplied: persist the refreshed failure
        // records so the retry is on the entry's record.
        let path = entry_dir(root, identity, &tree_hash).join("manifest.json");
        if let Err(error) = write_json_atomic(&path, &manifest) {
            return failed(format!("manifest rewrite: {error}"), manifest);
        }
        return failed(
            format!(
                "no missing indexer produced ({}); failures recorded in the manifest",
                failures
                    .iter()
                    .map(|failure| failure.indexer.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            manifest,
        );
    }
    // Assemble the augmented entry beside the original: every
    // existing file carried over, the new sections staged in,
    // then a rename swap.
    let entry = entry_dir(root, identity, &tree_hash);
    let repo_dir = repo_store_dir(root, identity);
    let temp = repo_dir.join(format!(".tmp-backfill-{tree_hash}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp);
    let assemble =
        |manifest: &StoreManifest, temp: &Path| -> Result<(Vec<String>, StoreManifest), String> {
            std::fs::create_dir_all(temp).map_err(|error| format!("entry temp dir: {error}"))?;
            let read = std::fs::read_dir(&entry).map_err(|error| format!("read entry: {error}"))?;
            for item in read.flatten() {
                let path = item.path();
                if path.is_file() {
                    let dest = temp.join(item.file_name());
                    std::fs::copy(&path, &dest)
                        .map_err(|error| format!("carry {}: {error}", path.display()))?;
                }
            }
            let mut added: Vec<String> = Vec::new();
            let mut indexers: Vec<ManifestIndexer> = Vec::new();
            for item in &produced {
                indexers.push(stage_indexer(temp, registry, item)?);
                added.push(item.spec_name.clone());
            }
            let mut manifest = manifest.clone();
            manifest.indexers.extend(indexers);
            for name in &added {
                manifest.backfills.push(ManifestBackfill {
                    indexer: name.clone(),
                    backfilled_at_unix: now_unix(),
                    tool_version: env!("CARGO_PKG_VERSION").to_string(),
                });
            }
            write_json_atomic(&temp.join("manifest.json"), &manifest)
                .map_err(|error| format!("manifest: {error}"))?;
            Ok((added, manifest))
        };
    let (added, augmented) = match assemble(&manifest, &temp) {
        Ok(pair) => pair,
        Err(detail) => {
            let _ = std::fs::remove_dir_all(&temp);
            return failed(detail, manifest);
        }
    };
    let aside = repo_dir.join(format!(".old-backfill-{tree_hash}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&aside);
    if let Err(error) = std::fs::rename(&entry, &aside) {
        let _ = std::fs::remove_dir_all(&temp);
        return failed(format!("entry swap (aside): {error}"), manifest);
    }
    if let Err(error) = std::fs::rename(&temp, &entry) {
        let _ = std::fs::rename(&aside, &entry);
        return failed(format!("entry swap (in): {error}"), manifest);
    }
    let _ = std::fs::remove_dir_all(&aside);
    let mut detail = format!(
        "backfilled {} indexer(s): {}",
        added.len(),
        added.join(", ")
    );
    if !failures.is_empty() {
        detail.push_str(&partial_detail(&failures, &[]));
    }
    BackfillOutcome {
        action: "backfilled".to_string(),
        tree_hash: Some(tree_hash),
        added,
        failures,
        detail,
        manifest: Some(augmented),
    }
}

/// Resolve a generic spec's binary: env override, else the
/// configured path or PATH name.
fn generic_binary(spec: &IndexerSpec) -> String {
    if let Some(env_name) = &spec.binary_env
        && let Some(value) = std::env::var_os(env_name)
    {
        return value.to_string_lossy().to_string();
    }
    spec.binary.clone().unwrap_or_else(|| spec.name.clone())
}

/// Discover the project file a `{project}` argv placeholder
/// names: the solution or project file an indexer such as
/// scip-dotnet must be handed explicitly. Solutions
/// (.sln/.slnx) outrank project files (.csproj/.vbproj);
/// within a class the shallowest path wins and ties break
/// lexicographically, so the choice is deterministic. The
/// walk is bounded (depth and entries) and skips VCS and
/// build-output directories. Returns the tree-relative path,
/// since the indexer runs with the tree as its cwd.
fn discover_project_file(tree: &Path) -> Result<PathBuf, String> {
    const SKIP_DIRS: [&str; 6] = [".git", ".scratch", "bin", "node_modules", "obj", "target"];
    const MAX_DEPTH: usize = 8;
    const MAX_ENTRIES: usize = 8192;
    let mut solutions: Vec<PathBuf> = Vec::new();
    let mut projects: Vec<PathBuf> = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(tree.to_path_buf(), 0)];
    let mut visited: usize = 0;
    while let Some((dir, depth)) = stack.pop() {
        if visited > MAX_ENTRIES {
            break;
        }
        let Ok(read) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<(String, PathBuf, bool)> = read
            .flatten()
            .map(|entry| {
                (
                    entry.file_name().to_string_lossy().to_string(),
                    entry.path(),
                    entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false),
                )
            })
            .collect();
        entries.sort();
        for (name, path, is_dir) in entries {
            visited += 1;
            if is_dir {
                if depth < MAX_DEPTH && !SKIP_DIRS.contains(&name.as_str()) {
                    stack.push((path, depth + 1));
                }
            } else {
                let lower = name.to_ascii_lowercase();
                if lower.ends_with(".sln") || lower.ends_with(".slnx") {
                    solutions.push(path);
                } else if lower.ends_with(".csproj") || lower.ends_with(".vbproj") {
                    projects.push(path);
                }
            }
        }
    }
    let pick = |candidates: &[PathBuf]| -> Option<PathBuf> {
        candidates
            .iter()
            .min_by(|a, b| {
                a.components()
                    .count()
                    .cmp(&b.components().count())
                    .then_with(|| a.cmp(b))
            })
            .cloned()
    };
    let found = pick(&solutions).or_else(|| pick(&projects));
    match found {
        Some(path) => path
            .strip_prefix(tree)
            .map(Path::to_path_buf)
            .map_err(|error| format!("project path not under tree: {error}")),
        None => Err(
            "argv template names {project} but no .sln/.slnx/.csproj/.vbproj found in tree"
                .to_string(),
        ),
    }
}

/// Run one generic indexer under a deadline. Returns the
/// produced index file and the binary as invoked.
fn run_generic_indexer(
    spec: &IndexerSpec,
    tree: &Path,
    scratch: &Path,
    deadline_secs: u64,
) -> Result<(PathBuf, String), String> {
    let binary = generic_binary(spec);
    let out = scratch.join("index.scip");
    let project = if spec.args.iter().any(|arg| arg.contains("{project}")) {
        Some(discover_project_file(tree)?)
    } else {
        None
    };
    let substitute = |arg: &str| {
        let replaced = arg
            .replace("{tree}", &tree.display().to_string())
            .replace("{out}", &out.display().to_string())
            .replace("{outdir}", &scratch.display().to_string());
        match &project {
            Some(path) => replaced.replace("{project}", &path.display().to_string()),
            None => replaced,
        }
    };
    let args: Vec<String> = spec.args.iter().map(|arg| substitute(arg)).collect();
    let (status, _, stderr) = run_bounded(&binary, &args, tree, deadline_secs)?;
    if !status {
        return Err(format!(
            "indexer exited non-zero (stderr tail: {})",
            tail(&stderr)
        ));
    }
    if !out.exists() {
        return Err(format!(
            "indexer exited 0 but produced no index at {}",
            out.display()
        ));
    }
    Ok((out, binary))
}

/// Probe an indexer's version: run its version args, keep the
/// first stdout line; any failure reads `unknown`.
fn probe_version(spec: &IndexerSpec, binary: &str) -> String {
    if spec.version_args.is_empty() {
        return "unknown".to_string();
    }
    let args: Vec<&str> = spec.version_args.iter().map(String::as_str).collect();
    match run_bounded_str(binary, &args, 10) {
        Ok((true, stdout)) => stdout
            .lines()
            .next()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty())
            .unwrap_or_else(|| "unknown".to_string()),
        _ => "unknown".to_string(),
    }
}

/// Run a subprocess with a deadline and bounded capture.
/// Returns (success, stdout) as lossy text.
fn run_bounded_str(
    program: &str,
    args: &[&str],
    deadline_secs: u64,
) -> Result<(bool, String), String> {
    let owned: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let (success, stdout, _) = run_bounded(program, &owned, &cwd, deadline_secs)?;
    Ok((success, String::from_utf8_lossy(&stdout).to_string()))
}

/// The bounded subprocess runner (argv only, drained pipes,
/// kill on deadline, always reaped).
fn run_bounded(
    program: &str,
    args: &[String],
    cwd: &Path,
    deadline_secs: u64,
) -> Result<(bool, Vec<u8>, Vec<u8>), String> {
    let mut child = Command::new(program)
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("cannot spawn {program}: {error}"))?;
    let stdout_thread = child.stdout.take().map(drain_pipe);
    let stderr_thread = child.stderr.take().map(drain_pipe);
    let deadline = Duration::from_secs(deadline_secs.max(1));
    let started = Instant::now();
    let success = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) => {
                if started.elapsed() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("exceeded its {deadline_secs}-second deadline"));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => return Err(format!("waiting on indexer: {error}")),
        }
    };
    let stdout = stdout_thread
        .and_then(|thread| thread.join().ok())
        .unwrap_or_default();
    let stderr = stderr_thread
        .and_then(|thread| thread.join().ok())
        .unwrap_or_default();
    Ok((success, stdout, stderr))
}

fn drain_pipe(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut kept: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    kept.extend_from_slice(&chunk[..read]);
                    if kept.len() > crate::INDEXER_OUTPUT_BYTES_MAX {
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
fn tail(bytes: &[u8]) -> String {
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

// ---------------------------------------------------------------------------
// Hooks
// ---------------------------------------------------------------------------

/// The hooks directory for a repo, respecting
/// `core.hooksPath` and worktree gitdirs (`git rev-parse
/// --git-path hooks` answers all of it).
pub fn hooks_dir(repo: &Path) -> Option<PathBuf> {
    let relative = git(repo, &["rev-parse", "--git-path", "hooks"])?;
    let path = PathBuf::from(&relative);
    if path.is_absolute() {
        Some(path)
    } else {
        Some(repo.join(path))
    }
}

/// The managed hook block for one hook file. The block never
/// fails or blocks the git operation: it detaches `ensure`
/// with all output discarded and the script exits 0 by
/// construction (the block is not the script's last word only
/// when user content follows; git ignores hook exit codes for
/// these three hooks regardless — post-commit, post-merge and
/// post-checkout are advisory in git itself).
pub fn hook_block(fresh_bin: &Path) -> String {
    format!(
        "{BEGIN}\n\
         # Refresh the SCIP index store in the background. A failing or\n\
         # slow freshness run must never fail or delay the git operation:\n\
         # detached, silenced, and this hook always exits 0.\n\
         SCIP_FRESH_BIN=\"{bin}\"\n\
         if [ -x \"$SCIP_FRESH_BIN\" ]; then\n\
         \x20   SCIP_FRESH_REPO=\"$(git rev-parse --show-toplevel 2>/dev/null || pwd)\"\n\
         \x20   (nohup \"$SCIP_FRESH_BIN\" ensure --repo \"$SCIP_FRESH_REPO\" --via hook >/dev/null 2>&1 &) || true\n\
         fi\n\
         {END}\n",
        BEGIN = HOOK_MARKER_BEGIN,
        bin = fresh_bin.display(),
        END = HOOK_MARKER_END,
    )
}

/// Install (or refresh) the managed block in one hook file.
/// Returns whether the file changed.
pub fn install_hook_file(path: &Path, fresh_bin: &Path) -> Result<bool, CoreError> {
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let block = hook_block(fresh_bin);
    let updated = if let (Some(begin), Some(end)) = (
        existing.find(HOOK_MARKER_BEGIN),
        existing.find(HOOK_MARKER_END),
    ) {
        let end = end + HOOK_MARKER_END.len();
        let mut out = String::new();
        out.push_str(&existing[..begin]);
        out.push_str(block.trim_end());
        out.push_str(&existing[end..]);
        out
    } else if existing.is_empty() {
        format!("#!/bin/sh\n{block}")
    } else {
        let mut out = existing.clone();
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&block);
        out
    };
    if updated == existing {
        return Ok(false);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| CoreError::io(parent, error))?;
    }
    std::fs::write(path, &updated).map_err(|error| CoreError::io(path, error))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(path)
            .map(|meta| meta.permissions())
            .unwrap_or_else(|_| std::fs::Permissions::from_mode(0o755));
        permissions.set_mode(0o755);
        std::fs::set_permissions(path, permissions).map_err(|error| CoreError::io(path, error))?;
    }
    Ok(true)
}

/// Remove the managed block from one hook file. A file left
/// holding only a shebang is deleted. Returns whether the
/// file changed.
pub fn uninstall_hook_file(path: &Path) -> Result<bool, CoreError> {
    let Ok(existing) = std::fs::read_to_string(path) else {
        return Ok(false);
    };
    let (Some(begin), Some(end)) = (
        existing.find(HOOK_MARKER_BEGIN),
        existing.find(HOOK_MARKER_END),
    ) else {
        return Ok(false);
    };
    let end = end + HOOK_MARKER_END.len();
    let mut rest = String::new();
    rest.push_str(&existing[..begin]);
    rest.push_str(&existing[end..]);
    let rest = rest.trim_start_matches("#!/bin/sh\n").trim();
    if rest.is_empty() {
        std::fs::remove_file(path).map_err(|error| CoreError::io(path, error))?;
    } else {
        let mut out = existing[..begin].to_string();
        out.push_str(&existing[end..]);
        std::fs::write(path, out).map_err(|error| CoreError::io(path, error))?;
    }
    Ok(true)
}

/// Install the three freshness hooks into a repo.
pub fn install_hooks(repo: &Path, fresh_bin: &Path) -> Result<Vec<String>, CoreError> {
    let canonical = canonical_tree(repo)?;
    let dir = hooks_dir(&canonical)
        .ok_or_else(|| CoreError::InvalidArgument("cannot resolve hooks dir".to_string()))?;
    let mut changed = Vec::new();
    for name in HOOK_NAMES {
        if install_hook_file(&dir.join(name), fresh_bin)? {
            changed.push(name.to_string());
        }
    }
    Ok(changed)
}

/// Remove the three freshness hooks from a repo.
pub fn uninstall_hooks(repo: &Path) -> Result<Vec<String>, CoreError> {
    let canonical = canonical_tree(repo)?;
    let dir = hooks_dir(&canonical)
        .ok_or_else(|| CoreError::InvalidArgument("cannot resolve hooks dir".to_string()))?;
    let mut changed = Vec::new();
    for name in HOOK_NAMES {
        if uninstall_hook_file(&dir.join(name))? {
            changed.push(name.to_string());
        }
    }
    Ok(changed)
}

// ---------------------------------------------------------------------------
// Sweep
// ---------------------------------------------------------------------------

/// One repo's line in a sweep report.
#[derive(Debug, Clone, Serialize)]
pub struct SweepEntry {
    /// The repo path.
    pub repo_path: String,
    /// The ensure action (`current` / `generated` / ...).
    pub action: String,
    /// Detail.
    pub detail: String,
    /// Whether the repo's entry is partial (a detected
    /// indexer failed or is absent).
    pub partial: bool,
    /// The manifest, when generated by this sweep (the caller
    /// registers these in bloch).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest: Option<StoreManifest>,
    /// The census, when generated by this sweep alongside
    /// the entry (the caller registers these in bloch too).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub census: Option<crate::census::CensusManifest>,
}

/// A sweep's full report.
#[derive(Debug, Clone, Serialize)]
pub struct SweepReport {
    /// Repos examined.
    pub checked: usize,
    /// Entries generated.
    pub generated: usize,
    /// Entries already current.
    pub current: usize,
    /// Generations deferred.
    pub deferred: usize,
    /// Generations failed.
    pub failed: usize,
    /// Repos whose entry is partial.
    pub partial: usize,
    /// Per-repo lines.
    pub entries: Vec<SweepEntry>,
}

/// Enumerate the repos a sweep covers: the registry, the
/// store's own population (manifests name their mirror path),
/// and the estate mirror trees (`~/.GH/Qompass/*`,
/// `~/.GH/NTRanch/*`) that are git repos.
pub fn sweep_population(root: &Path) -> Vec<PathBuf> {
    let mut seen: Vec<PathBuf> = Vec::new();
    let mut push = |path: PathBuf| {
        if path.is_dir() && !seen.contains(&path) {
            seen.push(path);
        }
    };
    for repo in load_registry(root).repos {
        push(PathBuf::from(repo.path));
    }
    // Store population: <root>/<owner>/<repo>/<tree>/manifest.json
    if let Ok(owners) = std::fs::read_dir(root) {
        for owner in owners.flatten() {
            let Ok(repos) = std::fs::read_dir(owner.path()) else {
                continue;
            };
            for repo in repos.flatten() {
                let Ok(entries) = std::fs::read_dir(repo.path()) else {
                    continue;
                };
                for entry in entries.flatten() {
                    if let Some(manifest) =
                        read_json::<StoreManifest>(&entry.path().join("manifest.json"))
                    {
                        push(PathBuf::from(manifest.mirror_path));
                    }
                }
            }
        }
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        for tree in [
            home.join(".GH").join("Qompass"),
            home.join(".GH").join("NTRanch"),
        ] {
            if let Ok(entries) = std::fs::read_dir(&tree) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.join(".git").exists() {
                        push(path);
                    }
                }
            }
        }
    }
    seen.sort();
    seen
}

/// Run one reconcile sweep: for every enumerated repo, ensure
/// the current tree is indexed (merge-tier applied to all),
/// clearing pending markers as entries land.
pub fn sweep(root: &Path, deadline_secs: u64) -> SweepReport {
    let population = sweep_population(root);
    let mut report = SweepReport {
        checked: population.len(),
        generated: 0,
        current: 0,
        deferred: 0,
        failed: 0,
        partial: 0,
        entries: Vec::new(),
    };
    for repo in population {
        let outcome = ensure(
            &repo,
            root,
            &EnsureOpts {
                via: Via::Sweep,
                force: false,
                deadline_secs,
            },
        );
        match outcome {
            Ok(outcome) => {
                match outcome.action.as_str() {
                    "generated" => report.generated += 1,
                    "current" => report.current += 1,
                    "deferred" => report.deferred += 1,
                    _ => report.failed += 1,
                }
                if outcome.partial {
                    report.partial += 1;
                }
                let census = outcome
                    .census
                    .as_ref()
                    .filter(|census| census.action == "generated")
                    .and_then(|census| census.manifest.clone());
                report.entries.push(SweepEntry {
                    repo_path: repo.display().to_string(),
                    action: outcome.action,
                    detail: outcome.detail,
                    partial: outcome.partial,
                    manifest: outcome.manifest,
                    census,
                });
            }
            Err(error) => {
                report.failed += 1;
                report.entries.push(SweepEntry {
                    repo_path: repo.display().to_string(),
                    action: "failed".to_string(),
                    detail: error.to_string(),
                    partial: false,
                    manifest: None,
                    census: None,
                });
            }
        }
    }
    report
}

// ---------------------------------------------------------------------------
// Bloch registration payload
// ---------------------------------------------------------------------------

/// The bloch edit-record for one store entry: id, subjects,
/// answer, source. The CLI face (`bloch editrecord`) carries
/// it; the record is SFW code-intelligence metadata.
pub fn bloch_record(manifest: &StoreManifest) -> (String, Vec<String>, String, String) {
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
        "scip-index-{}-{}-{}",
        slug(&manifest.owner),
        slug(&manifest.repo),
        &manifest.tree_hash[..12.min(manifest.tree_hash.len())]
    );
    let answer = serde_json::to_string(&serde_json::json!({
        "repo": format!("{}/{}", manifest.owner, manifest.repo),
        "remote_url": manifest.remote_url,
        "mirror_path": manifest.mirror_path,
        "tree_hash": manifest.tree_hash,
        "commit_hash": manifest.commit_hash,
        "generated_at_unix": manifest.generated_at_unix,
        "index_sha256": manifest.index_sha256,
        "index_bytes": manifest.index_bytes,
        "indexers": manifest.indexers.iter().map(|indexer| serde_json::json!({
            "name": indexer.name,
            "version": indexer.indexer_version,
            "sha256": indexer.sha256,
            "bytes": indexer.bytes,
        })).collect::<Vec<_>>(),
        "failures": manifest.failures.iter().map(|failure| serde_json::json!({
            "indexer": failure.indexer,
            "detail": failure.detail,
        })).collect::<Vec<_>>(),
        "backfills": manifest.backfills.iter().map(|backfill| serde_json::json!({
            "indexer": backfill.indexer,
            "backfilled_at_unix": backfill.backfilled_at_unix,
            "tool_version": backfill.tool_version,
        })).collect::<Vec<_>>(),
        "partial": manifest.is_partial(),
        "recipe_version": manifest.recipe_version,
    }))
    .expect("bloch answer serializes");
    let subjects = vec![
        format!("scip index {}/{}", manifest.owner, manifest.repo),
        format!("scip-index {}", manifest.tree_hash),
    ];
    let source = format!(
        "scip-fresh {} (recipe {})",
        manifest.tool_version, manifest.recipe_version
    );
    (id, subjects, answer, source)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ok_sha256_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn ok_remote_slug_parses() {
        assert_eq!(
            parse_remote_slug("git@github.com:qompassai/scip.git"),
            Some(("qompassai".to_string(), "scip".to_string()))
        );
        assert_eq!(
            parse_remote_slug("https://github.com/NTRanch/torogao.git"),
            Some(("NTRanch".to_string(), "torogao".to_string()))
        );
        assert_eq!(
            parse_remote_slug("ssh://git@github.com/qompassai/bloch"),
            Some(("qompassai".to_string(), "bloch".to_string()))
        );
        assert_eq!(parse_remote_slug("scip"), None);
    }

    #[test]
    fn ok_tier_thresholds() {
        let policy = FreshPolicy::default();
        assert_eq!(tier_for(8, 9_999_999, &policy), Tier::PerCommit);
        assert_eq!(tier_for(9, 50_000, &policy), Tier::PerCommit);
        assert_eq!(tier_for(9, 50_001, &policy), Tier::MergeOnly);
        assert_eq!(tier_for(100, 1_000_000, &policy), Tier::MergeOnly);
    }

    #[test]
    fn ok_builtin_registry_covers_diver_set_and_generic_routes() {
        let registry = IndexerRegistry::builtin();
        let names: Vec<&str> = registry
            .indexers
            .iter()
            .map(|spec| spec.name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "lua",
                "go",
                "ruby",
                "clang",
                "java",
                "rust",
                "typescript",
                "python",
                "dart",
                "dotnet",
                "apex"
            ]
        );
        let rust = registry.for_extension("rs").expect("rust routes .rs");
        assert_eq!(rust.kind, IndexerKind::Generic);
        let typescript = registry.for_extension("ts").expect("typescript routes .ts");
        assert_eq!(typescript.kind, IndexerKind::Generic);
        assert_eq!(typescript.binary.as_deref(), Some("scip-typescript"));
        assert_eq!(
            registry
                .for_extension("py")
                .expect("python routes .py")
                .binary
                .as_deref(),
            Some("scip-python")
        );
        assert_eq!(
            registry
                .for_extension("dart")
                .expect("dart routes .dart")
                .binary
                .as_deref(),
            Some("scip_dart")
        );
        let dotnet = registry.for_extension("cs").expect("dotnet routes .cs");
        assert_eq!(dotnet.kind, IndexerKind::Generic);
        assert_eq!(dotnet.binary.as_deref(), Some("scip-dotnet"));
        assert!(
            dotnet.args.iter().any(|arg| arg == "{project}"),
            "dotnet's argv names the discovered project file"
        );
        let apex = registry.for_extension("cls").expect("apex routes .cls");
        assert_eq!(apex.kind, IndexerKind::Generic);
        assert_eq!(apex.binary.as_deref(), Some("scip-apex"));
        assert!(
            apex.args.iter().any(|arg| arg == "."),
            "apex's argv names the tree root as the source dir"
        );
        assert_eq!(
            registry
                .for_extension("trigger")
                .expect("apex routes .trigger")
                .name,
            "apex"
        );
        assert_eq!(
            registry.for_extension("lua").expect("lua").kind,
            IndexerKind::Builtin
        );
        // A config-added generic indexer joins by data alone.
        let text = serde_json::to_string(&registry).expect("serialize");
        let back: IndexerRegistry = serde_json::from_str(&text).expect("parse");
        assert_eq!(registry, back);
    }

    #[test]
    fn ok_project_discovery_prefers_shallowest_solution() {
        let dir = std::env::temp_dir().join(format!("scip-fresh-project-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let nested = dir.join("App");
        std::fs::create_dir_all(&nested).expect("mkdir");
        std::fs::write(nested.join("App.csproj"), "<Project/>").expect("write csproj");
        // A project file alone is discovered, tree-relative.
        assert_eq!(
            discover_project_file(&dir).expect("discover csproj"),
            Path::new("App").join("App.csproj")
        );
        // A solution outranks the project file.
        std::fs::write(dir.join("Mini.sln"), "solution").expect("write sln");
        assert_eq!(
            discover_project_file(&dir).expect("discover sln"),
            Path::new("Mini.sln")
        );
        // Build-output directories are skipped: a solution
        // under obj/ does not shadow the real one.
        let obj = dir.join("obj");
        std::fs::create_dir_all(&obj).expect("mkdir obj");
        std::fs::write(obj.join("Shadow.sln"), "shadow").expect("write shadow");
        assert_eq!(
            discover_project_file(&dir).expect("discover still sln"),
            Path::new("Mini.sln")
        );
        let _ = std::fs::remove_dir_all(&dir);
        // No project anywhere is a named failure, not a panic.
        let empty =
            std::env::temp_dir().join(format!("scip-fresh-project-empty-{}", std::process::id()));
        std::fs::create_dir_all(&empty).expect("mkdir empty");
        let error = discover_project_file(&empty).expect_err("no project must fail");
        assert!(error.contains("no .sln"), "named failure: {error}");
        let _ = std::fs::remove_dir_all(&empty);
    }

    #[test]
    fn ok_hook_install_uninstall_idempotent() {
        let dir = std::env::temp_dir().join(format!("scip-fresh-hooks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let hook = dir.join("post-commit");
        std::fs::write(&hook, "#!/bin/sh\necho user-hook\n").expect("seed hook");
        let bin = Path::new("/opt/scip/bin/scip-fresh");
        assert!(install_hook_file(&hook, bin).expect("install"));
        assert!(!install_hook_file(&hook, bin).expect("reinstall is a no-op"));
        let text = std::fs::read_to_string(&hook).expect("read");
        assert!(text.contains("echo user-hook"), "user content kept");
        assert_eq!(text.matches(HOOK_MARKER_BEGIN).count(), 1);
        assert!(uninstall_hook_file(&hook).expect("uninstall"));
        let text = std::fs::read_to_string(&hook).expect("read after");
        assert!(text.contains("echo user-hook"));
        assert!(!text.contains(HOOK_MARKER_BEGIN));
        assert!(!uninstall_hook_file(&hook).expect("second uninstall is a no-op"));
        // A hook that is only ours is deleted outright.
        let solo = dir.join("post-merge");
        assert!(install_hook_file(&solo, bin).expect("install solo"));
        assert!(uninstall_hook_file(&solo).expect("uninstall solo"));
        assert!(!solo.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ok_manifest_and_bloch_record_round_trip() {
        let manifest = StoreManifest {
            version: MANIFEST_VERSION,
            owner: "qompassai".to_string(),
            repo: "scip".to_string(),
            remote_url: Some("git@github.com:qompassai/scip.git".to_string()),
            mirror_path: "/home/phaedrus/.GH/Qompass/scip".to_string(),
            tree_hash: "0123456789abcdef0123456789abcdef01234567".to_string(),
            commit_hash: "89abcdef012345670123456789abcdef01234567".to_string(),
            generated_at_unix: 42,
            recipe_version: RECIPE_VERSION.to_string(),
            tool_name: "scip".to_string(),
            tool_version: "0.2.0".to_string(),
            primary_index_file: "index.scip".to_string(),
            index_sha256: sha256_hex(b"abc"),
            index_bytes: 3,
            indexers: Vec::new(),
            failures: Vec::new(),
            backfills: Vec::new(),
        };
        let text = serde_json::to_string(&manifest).expect("serialize");
        let back: StoreManifest = serde_json::from_str(&text).expect("parse");
        assert_eq!(manifest, back);
        let (id, subjects, answer, _) = bloch_record(&manifest);
        assert_eq!(id, "scip-index-qompassai-scip-0123456789ab");
        assert_eq!(subjects.len(), 2);
        assert!(answer.contains("0123456789abcdef"));
    }

    fn fixture_manifest(
        identity: &RepoIdentity,
        mirror: &Path,
        tree_hash: &str,
        generated_at_unix: u64,
    ) -> StoreManifest {
        StoreManifest {
            version: MANIFEST_VERSION,
            owner: identity.owner.clone(),
            repo: identity.repo.clone(),
            remote_url: identity.remote_url.clone(),
            mirror_path: mirror.display().to_string(),
            tree_hash: tree_hash.to_string(),
            commit_hash: "89abcdef012345670123456789abcdef01234567".to_string(),
            generated_at_unix,
            recipe_version: RECIPE_VERSION.to_string(),
            tool_name: "scip".to_string(),
            tool_version: "0.2.2".to_string(),
            primary_index_file: "index.scip".to_string(),
            index_sha256: sha256_hex(b"abc"),
            index_bytes: 3,
            indexers: vec![ManifestIndexer {
                name: "rust".to_string(),
                languages: vec!["rust".to_string()],
                binary: "rust-analyzer".to_string(),
                indexer_version: "unknown".to_string(),
                index_file: "index-rust.scip".to_string(),
                sha256: sha256_hex(b"abc"),
                bytes: 3,
                documents: None,
                symbols: None,
            }],
            failures: Vec::new(),
            backfills: Vec::new(),
        }
    }

    fn write_entry(root: &Path, manifest: &StoreManifest) {
        let identity = RepoIdentity {
            remote_url: manifest.remote_url.clone(),
            mirror_path: manifest.mirror_path.clone(),
            owner: manifest.owner.clone(),
            repo: manifest.repo.clone(),
        };
        let dir = entry_dir(root, &identity, &manifest.tree_hash);
        std::fs::create_dir_all(&dir).expect("entry dir");
        let text = serde_json::to_string(manifest).expect("serialize manifest");
        std::fs::write(dir.join("manifest.json"), text).expect("write manifest");
    }

    #[test]
    fn ok_newest_entry_picks_greatest_generation_time() {
        let root = std::env::temp_dir().join(format!("scip-fresh-newest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("store root");
        let mirror = Path::new("/home/phaedrus/.GH/Qompass/fixture");
        let identity = RepoIdentity {
            remote_url: Some("git@github.com:qompassai/fixture.git".to_string()),
            mirror_path: mirror.display().to_string(),
            owner: "qompassai".to_string(),
            repo: "fixture".to_string(),
        };
        assert!(newest_entry(&root, &identity).is_none(), "empty store");
        write_entry(
            &root,
            &fixture_manifest(
                &identity,
                mirror,
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                100,
            ),
        );
        write_entry(
            &root,
            &fixture_manifest(
                &identity,
                mirror,
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                300,
            ),
        );
        write_entry(
            &root,
            &fixture_manifest(
                &identity,
                mirror,
                "cccccccccccccccccccccccccccccccccccccccc",
                200,
            ),
        );
        // An unreadable manifest is skipped, never evidence.
        let bad = entry_dir(&root, &identity, "dddddddddddddddddddddddddddddddddddddddd");
        std::fs::create_dir_all(&bad).expect("bad entry dir");
        std::fs::write(bad.join("manifest.json"), "not json").expect("write bad manifest");
        let newest = newest_entry(&root, &identity).expect("newest entry");
        assert_eq!(newest.tree_hash, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        assert_eq!(newest.generated_at_unix, 300);
        // Ties break on tree hash so the choice is deterministic.
        write_entry(
            &root,
            &fixture_manifest(
                &identity,
                mirror,
                "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                300,
            ),
        );
        let newest = newest_entry(&root, &identity).expect("newest entry after tie");
        assert_eq!(newest.tree_hash, "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
        let _ = std::fs::remove_dir_all(&root);
    }

    fn git_ok(repo: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            .output()
            .expect("git runs");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn fixture_repo(tag: &str) -> (PathBuf, String) {
        let dir =
            std::env::temp_dir().join(format!("scip-fresh-status-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("repo dir");
        git_ok(&dir, &["init", "-q", "."]);
        std::fs::write(dir.join("lib.rs"), "pub fn f() {}\n").expect("seed file");
        git_ok(&dir, &["add", "-A"]);
        git_ok(
            &dir,
            &[
                "-c",
                "user.email=t@t",
                "-c",
                "user.name=t",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "base",
            ],
        );
        let tree = git_ok(&dir, &["rev-parse", "HEAD^{tree}"]);
        (dir, tree)
    }

    fn write_pointer(root: &Path, identity: &RepoIdentity, tree_hash: &str, at: u64) {
        let pointer = LatestPointer {
            tree_hash: tree_hash.to_string(),
            commit_hash: "89abcdef012345670123456789abcdef01234567".to_string(),
            generated_at_unix: at,
        };
        write_json_atomic(
            &repo_store_dir(root, identity).join("latest.json"),
            &pointer,
        )
        .expect("write pointer");
    }

    #[test]
    fn ok_freshness_status_ignores_latest_pointer() {
        // The 2026-12-15 pointer defect as a fixture: an entry
        // for the current tree exists, but latest.json names a
        // historical tree generated later. Status must resolve
        // the current tree's own entry and read Fresh.
        let (repo, tree) = fixture_repo("pointer");
        let root =
            std::env::temp_dir().join(format!("scip-fresh-store-pointer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("store root");
        let canonical = canonical_tree(&repo).expect("canonical repo");
        let identity = repo_identity(&canonical);
        write_entry(&root, &fixture_manifest(&identity, &canonical, &tree, 100));
        let historical = "ffffffffffffffffffffffffffffffffffffffff";
        write_entry(
            &root,
            &fixture_manifest(&identity, &canonical, historical, 999),
        );
        write_pointer(&root, &identity, historical, 999);
        let status = freshness_status(&repo, &root).expect("status");
        assert_eq!(status.verdict, Verdict::Fresh);
        assert_eq!(status.indexed_tree_hash.as_deref(), Some(tree.as_str()));
        let _ = std::fs::remove_dir_all(&repo);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ok_freshness_status_stale_names_newest_present_entry() {
        // No entry for the current tree: the Stale report names
        // the newest entry actually present, even when the
        // pointer names an older one.
        let (repo, _tree) = fixture_repo("stale");
        let root =
            std::env::temp_dir().join(format!("scip-fresh-store-stale-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("store root");
        let canonical = canonical_tree(&repo).expect("canonical repo");
        let identity = repo_identity(&canonical);
        write_entry(
            &root,
            &fixture_manifest(
                &identity,
                &canonical,
                "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                500,
            ),
        );
        write_entry(
            &root,
            &fixture_manifest(
                &identity,
                &canonical,
                "dddddddddddddddddddddddddddddddddddddddd",
                100,
            ),
        );
        write_pointer(
            &root,
            &identity,
            "dddddddddddddddddddddddddddddddddddddddd",
            100,
        );
        let status = freshness_status(&repo, &root).expect("status");
        assert_eq!(status.verdict, Verdict::Stale);
        assert_eq!(
            status.indexed_tree_hash.as_deref(),
            Some("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee")
        );
        let _ = std::fs::remove_dir_all(&repo);
        let _ = std::fs::remove_dir_all(&root);
    }

    fn fixture_repo_files(tag: &str, files: &[(&str, &str)]) -> (PathBuf, String) {
        let dir = std::env::temp_dir().join(format!("scip-fresh-gen-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("repo dir");
        git_ok(&dir, &["init", "-q", "."]);
        for (name, body) in files {
            std::fs::write(dir.join(name), body).expect("seed file");
        }
        git_ok(&dir, &["add", "-A"]);
        git_ok(
            &dir,
            &[
                "-c",
                "user.email=t@t",
                "-c",
                "user.name=t",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "base",
            ],
        );
        let tree = git_ok(&dir, &["rev-parse", "HEAD^{tree}"]);
        (dir, tree)
    }

    fn fake_spec(name: &str, ext: &str, binary: &str, args: &[&str]) -> IndexerSpec {
        IndexerSpec {
            name: name.to_string(),
            kind: IndexerKind::Generic,
            languages: vec![ext.to_string()],
            extensions: vec![ext.to_string()],
            binary: Some(binary.to_string()),
            binary_env: None,
            args: args.iter().map(|arg| arg.to_string()).collect(),
            output: Some(OutputMode::File),
            version_args: Vec::new(),
        }
    }

    fn write_registry(root: &Path, specs: Vec<IndexerSpec>) {
        let registry = IndexerRegistry {
            version: 1,
            indexers: specs,
        };
        std::fs::write(
            root.join("indexers.json"),
            serde_json::to_string(&registry).expect("registry json"),
        )
        .expect("write registry");
    }

    fn fixture_store(tag: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("scip-fresh-store-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("store root");
        root
    }

    #[test]
    fn ok_partial_generation_records_failures() {
        // The failure-swallowing defect as a fixture: one
        // indexer produces, one fails. Before the cure the
        // failure vanished and the entry read FRESH; now the
        // manifest records it and every surface names the
        // entry PARTIAL.
        let (repo, _tree) =
            fixture_repo_files("partial", &[("a.aaa", "alpha\n"), ("b.bbb", "beta\n")]);
        let root = fixture_store("partial");
        write_registry(
            &root,
            vec![
                fake_spec(
                    "works",
                    "aaa",
                    "/bin/sh",
                    &["-c", "printf fake-index > {out}"],
                ),
                fake_spec("broken", "bbb", "/bin/false", &[]),
            ],
        );
        let outcome = ensure(
            &repo,
            &root,
            &EnsureOpts {
                via: Via::Sweep,
                force: false,
                deadline_secs: 30,
            },
        )
        .expect("ensure");
        assert_eq!(outcome.action, "generated");
        assert!(outcome.partial, "outcome must name partiality: {outcome:?}");
        assert_eq!(outcome.failures.len(), 1);
        assert_eq!(outcome.failures[0].indexer, "broken");
        assert!(
            outcome.detail.contains("PARTIAL"),
            "detail: {}",
            outcome.detail
        );
        let manifest = outcome.manifest.expect("manifest");
        assert!(manifest.is_partial());
        assert_eq!(manifest.indexers.len(), 1);
        let status = freshness_status(&repo, &root).expect("status");
        assert_eq!(status.verdict, Verdict::Partial);
        assert!(status.partial);
        assert_eq!(status.failures.len(), 1);
        assert_eq!(status.missing_indexers, vec!["broken".to_string()]);
        let _ = std::fs::remove_dir_all(&repo);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ok_complete_generation_reads_fresh() {
        let (repo, _tree) =
            fixture_repo_files("complete", &[("a.aaa", "alpha\n"), ("b.bbb", "beta\n")]);
        let root = fixture_store("complete");
        write_registry(
            &root,
            vec![
                fake_spec(
                    "works",
                    "aaa",
                    "/bin/sh",
                    &["-c", "printf fake-index > {out}"],
                ),
                fake_spec(
                    "alsoworks",
                    "bbb",
                    "/bin/sh",
                    &["-c", "printf fake-index > {out}"],
                ),
            ],
        );
        let outcome = ensure(
            &repo,
            &root,
            &EnsureOpts {
                via: Via::Sweep,
                force: false,
                deadline_secs: 30,
            },
        )
        .expect("ensure");
        assert_eq!(outcome.action, "generated");
        assert!(!outcome.partial);
        assert!(outcome.failures.is_empty());
        let status = freshness_status(&repo, &root).expect("status");
        assert_eq!(status.verdict, Verdict::Fresh);
        assert!(!status.partial);
        let _ = std::fs::remove_dir_all(&repo);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ok_status_partial_for_registry_growth() {
        // The ECC shape: an entry written before an indexer
        // was adopted carries no failure record (the field did
        // not exist), yet status must not call it complete —
        // the registry now detects an indexer it lacks.
        let (repo, tree) =
            fixture_repo_files("growth", &[("a.aaa", "alpha\n"), ("b.bbb", "beta\n")]);
        let root = fixture_store("growth");
        write_registry(
            &root,
            vec![
                fake_spec(
                    "works",
                    "aaa",
                    "/bin/sh",
                    &["-c", "printf fake-index > {out}"],
                ),
                fake_spec(
                    "late",
                    "bbb",
                    "/bin/sh",
                    &["-c", "printf fake-index > {out}"],
                ),
            ],
        );
        let canonical = canonical_tree(&repo).expect("canonical repo");
        let identity = repo_identity(&canonical);
        let mut manifest = fixture_manifest(&identity, &canonical, &tree, 100);
        manifest.indexers = vec![ManifestIndexer {
            name: "works".to_string(),
            languages: vec!["aaa".to_string()],
            binary: "/bin/sh".to_string(),
            indexer_version: "unknown".to_string(),
            index_file: "index-works.scip".to_string(),
            sha256: sha256_hex(b"abc"),
            bytes: 3,
            documents: None,
            symbols: None,
        }];
        write_entry(&root, &manifest);
        let status = freshness_status(&repo, &root).expect("status");
        assert_eq!(status.verdict, Verdict::Partial);
        assert!(status.partial);
        assert!(status.failures.is_empty());
        assert_eq!(status.missing_indexers, vec!["late".to_string()]);
        let _ = std::fs::remove_dir_all(&repo);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ok_backfill_supplies_missing_section() {
        // The write-once gap as a fixture: generation under a
        // one-indexer registry is complete; the registry then
        // grows a second indexer (the adoption shape), status
        // reads PARTIAL, and a backfill supplies the missing
        // section in place — original generation record intact.
        let (repo, tree) =
            fixture_repo_files("backfill", &[("a.aaa", "alpha\n"), ("b.bbb", "beta\n")]);
        let root = fixture_store("backfill");
        write_registry(
            &root,
            vec![fake_spec(
                "works",
                "aaa",
                "/bin/sh",
                &["-c", "printf fake-index > {out}"],
            )],
        );
        let outcome = ensure(
            &repo,
            &root,
            &EnsureOpts {
                via: Via::Sweep,
                force: false,
                deadline_secs: 30,
            },
        )
        .expect("ensure");
        assert_eq!(outcome.action, "generated");
        let generated_at = outcome.manifest.expect("manifest").generated_at_unix;
        write_registry(
            &root,
            vec![
                fake_spec(
                    "works",
                    "aaa",
                    "/bin/sh",
                    &["-c", "printf fake-index > {out}"],
                ),
                fake_spec(
                    "late",
                    "bbb",
                    "/bin/sh",
                    &["-c", "printf fake-index > {out}"],
                ),
            ],
        );
        let status = freshness_status(&repo, &root).expect("status");
        assert_eq!(status.verdict, Verdict::Partial);
        assert_eq!(status.missing_indexers, vec!["late".to_string()]);
        let outcome = backfill(&repo, &root, None, 30).expect("backfill");
        assert_eq!(outcome.action, "backfilled");
        assert_eq!(outcome.added, vec!["late".to_string()]);
        let manifest = outcome.manifest.expect("manifest");
        assert_eq!(manifest.indexers.len(), 2);
        assert_eq!(manifest.backfills.len(), 1);
        assert_eq!(manifest.backfills[0].indexer, "late");
        assert_eq!(manifest.generated_at_unix, generated_at);
        let canonical = canonical_tree(&repo).expect("canonical");
        let identity = repo_identity(&canonical);
        let entry = entry_dir(&root, &identity, &tree);
        assert!(entry.join("index-late.scip").is_file());
        assert!(verify_entry(&root, &manifest));
        let status = freshness_status(&repo, &root).expect("status");
        assert_eq!(status.verdict, Verdict::Fresh);
        let outcome = backfill(&repo, &root, None, 30).expect("backfill again");
        assert_eq!(outcome.action, "already-complete");
        let _ = std::fs::remove_dir_all(&repo);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ok_backfill_records_failed_retry() {
        // The missing indexer fails again on the backfill:
        // the failure lands in the manifest (the retry is on
        // the entry's record), and status keeps reading
        // PARTIAL with the failure named.
        let (repo, _tree) =
            fixture_repo_files("backfillfail", &[("a.aaa", "alpha\n"), ("b.bbb", "beta\n")]);
        let root = fixture_store("backfillfail");
        write_registry(
            &root,
            vec![fake_spec(
                "works",
                "aaa",
                "/bin/sh",
                &["-c", "printf fake-index > {out}"],
            )],
        );
        let outcome = ensure(
            &repo,
            &root,
            &EnsureOpts {
                via: Via::Sweep,
                force: false,
                deadline_secs: 30,
            },
        )
        .expect("ensure");
        assert_eq!(outcome.action, "generated");
        write_registry(
            &root,
            vec![
                fake_spec(
                    "works",
                    "aaa",
                    "/bin/sh",
                    &["-c", "printf fake-index > {out}"],
                ),
                fake_spec("late", "bbb", "/bin/false", &[]),
            ],
        );
        let outcome = backfill(&repo, &root, None, 30).expect("backfill");
        assert_eq!(outcome.action, "failed");
        let manifest = outcome.manifest.expect("manifest");
        assert_eq!(manifest.failures.len(), 1);
        assert_eq!(manifest.failures[0].indexer, "late");
        let status = freshness_status(&repo, &root).expect("status");
        assert_eq!(status.verdict, Verdict::Partial);
        assert_eq!(status.failures.len(), 1);
        let _ = std::fs::remove_dir_all(&repo);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ok_backfill_without_entry_fails_as_data() {
        let (repo, _tree) = fixture_repo_files("nobackfill", &[("a.aaa", "alpha\n")]);
        let root = fixture_store("nobackfill");
        write_registry(
            &root,
            vec![fake_spec(
                "works",
                "aaa",
                "/bin/sh",
                &["-c", "printf fake-index > {out}"],
            )],
        );
        let outcome = backfill(&repo, &root, None, 30).expect("backfill");
        assert_eq!(outcome.action, "failed");
        assert!(outcome.manifest.is_none());
        let _ = std::fs::remove_dir_all(&repo);
        let _ = std::fs::remove_dir_all(&root);
    }
}
