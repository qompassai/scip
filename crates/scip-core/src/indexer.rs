//! Indexer invocation: language detection, the installed SCIP
//! indexers as bounded subprocesses, and the `index_tree`
//! orchestration that fills a tree's store.
//!
//! Subprocess discipline (Tiger Style): argv only, never a shell;
//! stdout/stderr drained on threads into bounded buffers; a hard
//! deadline with kill on expiry; the child is always reaped.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::store::{
    IndexMeta, LanguageBuild, META_VERSION, canonical_tree, index_file_path, now_unix, read_meta,
    store_dir, walk_tree, write_meta,
};
use crate::{
    INDEXER_DEADLINE_SECS_DEFAULT, INDEXER_DEADLINE_SECS_MAX, INDEXER_OUTPUT_BYTES_MAX, TreeIndex,
};

/// A language an installed SCIP indexer can index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    /// Lua, via the estate's scip-lua.
    Lua,
    /// Go, via scip-go.
    Go,
    /// Ruby, via scip-ruby.
    Ruby,
    /// C/C++, via scip-clang (needs a compilation database).
    Clang,
    /// Java, via scip-java (needs a Maven/Gradle project).
    Java,
}

impl Language {
    /// The language's stable lowercase name (store file names,
    /// metadata, tool output).
    pub fn name(self) -> &'static str {
        match self {
            Language::Lua => "lua",
            Language::Go => "go",
            Language::Ruby => "ruby",
            Language::Clang => "clang",
            Language::Java => "java",
        }
    }

    /// Parse a caller-supplied language name.
    pub fn from_name(name: &str) -> Option<Language> {
        match name.to_lowercase().as_str() {
            "lua" => Some(Language::Lua),
            "go" => Some(Language::Go),
            "ruby" => Some(Language::Ruby),
            "clang" | "c" | "cpp" | "c++" => Some(Language::Clang),
            "java" => Some(Language::Java),
            _ => None,
        }
    }

    /// The language a file belongs to, by extension, when an
    /// installed indexer covers it.
    pub fn from_path(path: &Path) -> Option<Language> {
        let extension = path.extension()?.to_str()?.to_lowercase();
        match extension.as_str() {
            "lua" => Some(Language::Lua),
            "go" => Some(Language::Go),
            "rb" | "rake" | "gemspec" => Some(Language::Ruby),
            "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" => Some(Language::Clang),
            "java" => Some(Language::Java),
            _ => None,
        }
    }

    /// Every language, in stable order.
    pub const ALL: [Language; 5] = [
        Language::Lua,
        Language::Go,
        Language::Ruby,
        Language::Clang,
        Language::Java,
    ];
}

/// Where the indexer binaries live. Resolved once at startup from
/// environment overrides over the estate's installed defaults.
#[derive(Debug, Clone)]
pub struct IndexerPaths {
    /// `SCIP_LUA_BIN`, default `/opt/lua-scip/bin/scip-lua`.
    pub lua: PathBuf,
    /// `SCIP_GO_BIN`, default `$HOME/.local/bin/scip-go`.
    pub go: PathBuf,
    /// `SCIP_RUBY_BIN`, default `$HOME/.local/bin/scip-ruby`.
    pub ruby: PathBuf,
    /// `SCIP_CLANG_BIN`, default `$HOME/.local/bin/scip-clang`.
    pub clang: PathBuf,
    /// `SCIP_JAVA_BIN`, default `$HOME/.local/bin/scip-java`.
    pub java: PathBuf,
}

impl IndexerPaths {
    /// Resolve from the process environment.
    pub fn from_env() -> IndexerPaths {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/nonexistent"));
        let local_bin = home.join(".local").join("bin");
        // Precedence per path: env var > config file
        // (`$XDG_CONFIG_HOME/scip/scip.toml`, `[indexers]`) >
        // the installed default below.
        let pick = |key: &str, name: &str, default: PathBuf| {
            std::env::var_os(key)
                .map(PathBuf::from)
                .or_else(|| crate::config::indexer_path(name))
                .unwrap_or(default)
        };
        IndexerPaths {
            lua: pick(
                "SCIP_LUA_BIN",
                "lua",
                PathBuf::from("/opt/lua-scip/bin/scip-lua"),
            ),
            go: pick("SCIP_GO_BIN", "go", local_bin.join("scip-go")),
            ruby: pick("SCIP_RUBY_BIN", "ruby", local_bin.join("scip-ruby")),
            clang: pick("SCIP_CLANG_BIN", "clang", local_bin.join("scip-clang")),
            java: pick("SCIP_JAVA_BIN", "java", local_bin.join("scip-java")),
        }
    }

    /// The configured binary for one language.
    pub fn for_language(&self, language: Language) -> &Path {
        match language {
            Language::Lua => &self.lua,
            Language::Go => &self.go,
            Language::Ruby => &self.ruby,
            Language::Clang => &self.clang,
            Language::Java => &self.java,
        }
    }
}

/// One language's outcome in an `index_tree` run.
#[derive(Debug, Clone, Serialize)]
pub struct LanguageOutcome {
    /// The language attempted.
    pub language: Language,
    /// Whether an index was produced and stored.
    pub ok: bool,
    /// The build record when `ok`; the failure detail when not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build: Option<LanguageBuild>,
    /// Why indexing failed, when it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The full report of one `index_tree` run.
#[derive(Debug, Clone, Serialize)]
pub struct IndexReport {
    /// The tree indexed (canonical).
    pub tree: String,
    /// Where the index artefacts were written.
    pub store: String,
    /// Whether `.scip/` was added to the tree's `.git/info/exclude`
    /// by this run (local-only ignore; no tracked file touched).
    pub git_exclude_updated: bool,
    /// Whether the tree's tracked `.gitignore` already names the
    /// store (informational; the result is honest either way).
    pub gitignore_mentions_store: bool,
    /// One outcome per attempted language.
    pub outcomes: Vec<LanguageOutcome>,
    /// Languages detected in the tree but not attempted (filtered
    /// out by the caller, or none).
    pub detected_not_attempted: Vec<Language>,
}

/// Index a tree: census its languages, run each selected indexer
/// into a scratch directory, move the produced indexes into the
/// store, and write fresh metadata. A language whose indexer is
/// missing or fails is reported in its outcome; the run as a whole
/// fails only when the tree itself is unusable or no language
/// could be indexed at all.
pub fn index_tree(
    tree: &Path,
    only: Option<&[Language]>,
    paths: &IndexerPaths,
    deadline_secs: u64,
) -> Result<IndexReport, CoreError> {
    let deadline_secs = deadline_secs.clamp(1, INDEXER_DEADLINE_SECS_MAX);
    let canonical = canonical_tree(tree)?;
    let (fingerprint, census) = walk_tree(&canonical)?;
    let detected: BTreeSet<Language> = census.keys().copied().collect();
    let selected: Vec<Language> = Language::ALL
        .into_iter()
        .filter(|language| detected.contains(language))
        .filter(|language| only.is_none_or(|list| list.contains(language)))
        .collect();
    if selected.is_empty() {
        return Err(CoreError::InvalidArgument(format!(
            "no indexable language selected (detected: {})",
            detected
                .iter()
                .map(|language| language.name())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    let store = store_dir(&canonical);
    std::fs::create_dir_all(&store).map_err(|error| CoreError::io(&store, error))?;
    let git_exclude_updated = ensure_git_exclude(&canonical);
    let gitignore_mentions_store = gitignore_mentions_store(&canonical);

    let mut outcomes = Vec::new();
    let mut builds: Vec<LanguageBuild> = Vec::new();
    // Languages indexed by an earlier run and not re-attempted keep
    // their build records only when this run re-indexes nothing of
    // theirs AND their index file still exists; simpler and more
    // honest: metadata describes exactly what this run produced,
    // plus surviving records for languages not selected this time.
    if let Ok(Some(previous)) = read_meta(&canonical) {
        for build in previous.languages {
            if !selected.contains(&build.language) && store.join(&build.index_file).exists() {
                builds.push(build);
            }
        }
    }
    for language in &selected {
        let outcome = index_one_language(&canonical, *language, paths, deadline_secs);
        match outcome {
            Ok(build) => {
                builds.push(build.clone());
                outcomes.push(LanguageOutcome {
                    language: *language,
                    ok: true,
                    build: Some(build),
                    error: None,
                });
            }
            Err(CoreError::IndexerFailed { detail, .. }) => {
                outcomes.push(LanguageOutcome {
                    language: *language,
                    ok: false,
                    build: None,
                    error: Some(detail),
                });
            }
            Err(error) => return Err(error),
        }
    }
    if builds.is_empty() {
        let details = outcomes
            .iter()
            .filter_map(|outcome| outcome.error.clone())
            .collect::<Vec<_>>()
            .join("; ");
        return Err(CoreError::IndexerFailed {
            language: "all".to_string(),
            detail: format!("no language could be indexed: {details}"),
        });
    }
    builds.sort_by_key(|build| build.language);
    let meta = IndexMeta {
        version: META_VERSION,
        built_at_unix: now_unix(),
        tool_name: "scip".to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        languages: builds,
        fingerprint,
    };
    write_meta(&canonical, &meta)?;
    let detected_not_attempted = detected
        .difference(&selected.iter().copied().collect())
        .copied()
        .collect();
    Ok(IndexReport {
        tree: canonical.display().to_string(),
        store: store.display().to_string(),
        git_exclude_updated,
        gitignore_mentions_store,
        outcomes,
        detected_not_attempted,
    })
}

/// Run one language's indexer and store its index.
fn index_one_language(
    tree: &Path,
    language: Language,
    paths: &IndexerPaths,
    deadline_secs: u64,
) -> Result<LanguageBuild, CoreError> {
    let binary = paths.for_language(language);
    if !binary.exists() {
        return Err(CoreError::IndexerFailed {
            language: language.name().to_string(),
            detail: format!("indexer not found at {}", binary.display()),
        });
    }
    let store = store_dir(tree);
    let scratch = store.join(format!(".tmp-{}", language.name()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).map_err(|error| CoreError::io(&scratch, error))?;
    let produced = run_indexer(language, binary, tree, &scratch, deadline_secs);
    let result = produced.and_then(|run| {
        let source = run.index_file;
        let dest = index_file_path(tree, language);
        std::fs::rename(&source, &dest).map_err(|error| CoreError::io(&dest, error))?;
        let loaded = TreeIndex::load_file(&dest, language.name())?;
        Ok(LanguageBuild {
            language,
            indexer: binary.display().to_string(),
            index_file: format!("index-{}.scip", language.name()),
            documents: loaded.document_count(),
            symbols: loaded.symbol_count(),
            definitions: loaded.definition_count(),
            occurrences: loaded.occurrence_count(),
            duration_ms: run.duration_ms,
        })
    });
    let _ = std::fs::remove_dir_all(&scratch);
    result
}

/// The command line and working directory for one indexer, plus
/// where it will write its index. Each indexer has its own CLI;
/// these are the installed binaries' documented shapes.
struct IndexerInvocation {
    program: PathBuf,
    args: Vec<String>,
    cwd: PathBuf,
    index_file: PathBuf,
}

fn invocation(
    language: Language,
    binary: &Path,
    tree: &Path,
    scratch: &Path,
) -> Result<IndexerInvocation, CoreError> {
    let out = scratch.join("index.scip");
    let fail = |detail: &str| CoreError::IndexerFailed {
        language: language.name().to_string(),
        detail: detail.to_string(),
    };
    match language {
        // scip-lua: `--corpus <dir> --out-dir <dir>`, writes
        // `index.scip` into the out dir. Its corpus convention is
        // to index the `lua/` subtree of the corpus root (it was
        // built for Neovim-config-shaped trees); a tree without
        // one has nothing it can attempt, so say so instead of
        // letting it exit 1 with the fact buried in its stderr.
        Language::Lua => {
            if !tree.join("lua").is_dir() {
                return Err(fail(
                    "scip-lua indexes the lua/ subtree of a tree (its corpus \
                     convention); this tree has no lua/ directory",
                ));
            }
            Ok(IndexerInvocation {
                program: binary.to_path_buf(),
                args: vec![
                    "--corpus".to_string(),
                    tree.display().to_string(),
                    "--out-dir".to_string(),
                    scratch.display().to_string(),
                ],
                cwd: tree.to_path_buf(),
                index_file: out,
            })
        }
        // scip-go indexes the module rooted at its working
        // directory and takes `--output`.
        Language::Go => Ok(IndexerInvocation {
            program: binary.to_path_buf(),
            args: vec!["--output".to_string(), out.display().to_string()],
            cwd: tree.to_path_buf(),
            index_file: out,
        }),
        // scip-ruby expects a Bundler project at its working
        // directory and takes `--output`.
        Language::Ruby => Ok(IndexerInvocation {
            program: binary.to_path_buf(),
            args: vec!["--output".to_string(), out.display().to_string()],
            cwd: tree.to_path_buf(),
            index_file: out,
        }),
        // scip-clang needs a compilation database; without one
        // there is nothing honest to attempt.
        Language::Clang => {
            let compdb = [
                tree.join("compile_commands.json"),
                tree.join("build/compile_commands.json"),
            ]
            .into_iter()
            .find(|path| path.exists())
            .ok_or_else(|| fail("no compile_commands.json at the tree root or build/"))?;
            Ok(IndexerInvocation {
                program: binary.to_path_buf(),
                args: vec![
                    format!("--compdb-path={}", compdb.display()),
                    format!("--output={}", out.display()),
                ],
                cwd: tree.to_path_buf(),
                index_file: out,
            })
        }
        // scip-java drives the project's own build tool; without a
        // build file there is nothing honest to attempt.
        Language::Java => {
            let has_build = tree.join("pom.xml").exists()
                || tree.join("build.gradle").exists()
                || tree.join("build.gradle.kts").exists();
            if !has_build {
                return Err(fail("no pom.xml or build.gradle at the tree root"));
            }
            Ok(IndexerInvocation {
                program: binary.to_path_buf(),
                args: vec!["index".to_string(), format!("--output={}", out.display())],
                cwd: tree.to_path_buf(),
                index_file: out,
            })
        }
    }
}

struct IndexerRun {
    index_file: PathBuf,
    duration_ms: u64,
}

/// Run an indexer under a deadline, with bounded output capture.
fn run_indexer(
    language: Language,
    binary: &Path,
    tree: &Path,
    scratch: &Path,
    deadline_secs: u64,
) -> Result<IndexerRun, CoreError> {
    let invocation = invocation(language, binary, tree, scratch)?;
    let started = Instant::now();
    let mut child = Command::new(&invocation.program)
        .args(&invocation.args)
        .current_dir(&invocation.cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| CoreError::IndexerFailed {
            language: language.name().to_string(),
            detail: format!("cannot spawn {}: {error}", invocation.program.display()),
        })?;
    let stdout_thread = child.stdout.take().map(drain);
    let stderr_thread = child.stderr.take().map(drain);
    let deadline = Duration::from_secs(deadline_secs.max(1));
    let status = wait_bounded(&mut child, deadline);
    let stdout_tail = stdout_thread
        .and_then(|t| t.join().ok())
        .unwrap_or_default();
    let stderr_tail = stderr_thread
        .and_then(|t| t.join().ok())
        .unwrap_or_default();
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let fail = |detail: String| CoreError::IndexerFailed {
        language: language.name().to_string(),
        detail,
    };
    match status {
        WaitOutcome::Exited(status) if status.success() => {
            if invocation.index_file.exists() {
                Ok(IndexerRun {
                    index_file: invocation.index_file,
                    duration_ms,
                })
            } else {
                Err(fail(format!(
                    "indexer exited 0 but produced no index at {} (stderr tail: {})",
                    invocation.index_file.display(),
                    tail_text(&stderr_tail)
                )))
            }
        }
        WaitOutcome::Exited(status) => Err(fail(format!(
            "indexer exited {status} (stdout tail: {}; stderr tail: {})",
            tail_text(&stdout_tail),
            tail_text(&stderr_tail)
        ))),
        WaitOutcome::TimedOut => Err(fail(format!(
            "indexer exceeded its {deadline_secs}-second deadline and was killed"
        ))),
        WaitOutcome::WaitFailed(error) => Err(fail(format!("waiting on indexer: {error}"))),
    }
}

enum WaitOutcome {
    Exited(std::process::ExitStatus),
    TimedOut,
    WaitFailed(std::io::Error),
}

/// Poll a child to a deadline; kill and reap on expiry. The child
/// is reaped on every path — no zombies, ever.
fn wait_bounded(child: &mut Child, deadline: Duration) -> WaitOutcome {
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return WaitOutcome::Exited(status),
            Ok(None) => {
                if started.elapsed() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return WaitOutcome::TimedOut;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => return WaitOutcome::WaitFailed(error),
        }
    }
}

/// Drain a pipe on a thread, keeping only the last
/// [`INDEXER_OUTPUT_BYTES_MAX`] bytes.
fn drain(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut kept: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    kept.extend_from_slice(&chunk[..read]);
                    if kept.len() > INDEXER_OUTPUT_BYTES_MAX {
                        let excess = kept.len() - INDEXER_OUTPUT_BYTES_MAX;
                        kept.drain(..excess);
                    }
                }
            }
        }
        kept
    })
}

/// The last 300 characters of captured output, for error details.
fn tail_text(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let tail: String = text
        .chars()
        .rev()
        .take(300)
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

/// Add `.scip/` to the tree's `.git/info/exclude` when the tree is
/// a git repo and the line is absent. That file is local-only
/// metadata — no tracked path is written. Returns whether this
/// call added the line.
fn ensure_git_exclude(tree: &Path) -> bool {
    let git_dir = tree.join(".git");
    if !git_dir.is_dir() {
        return false;
    }
    let exclude = git_dir.join("info").join("exclude");
    let existing = std::fs::read_to_string(&exclude).unwrap_or_default();
    if existing
        .lines()
        .any(|line| line.trim() == ".scip/" || line.trim() == ".scip")
    {
        return false;
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(".scip/\n");
    if let Some(parent) = exclude.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(&exclude, updated).is_ok()
}

/// Whether the tree's tracked `.gitignore` already names the store.
fn gitignore_mentions_store(tree: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(tree.join(".gitignore")) else {
        return false;
    };
    text.lines()
        .any(|line| line.trim().trim_end_matches('/') == ".scip")
}

/// The default per-indexer deadline callers get when they do not
/// name one.
pub fn default_deadline_secs() -> u64 {
    INDEXER_DEADLINE_SECS_DEFAULT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ok_language_names_round_trip() {
        for language in Language::ALL {
            assert_eq!(Language::from_name(language.name()), Some(language));
        }
        assert_eq!(Language::from_name("c++"), Some(Language::Clang));
        assert_eq!(Language::from_name("cobol"), None);
    }

    #[test]
    fn adv_lua_without_lua_subtree_is_unattemptable() {
        let dir =
            std::env::temp_dir().join(format!("scip-core-lua-invocation-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir tree");
        let error = match invocation(
            Language::Lua,
            Path::new("/nonexistent/scip-lua"),
            &dir,
            &dir,
        ) {
            Ok(_) => panic!("no lua/ subtree means no invocation"),
            Err(error) => error,
        };
        let CoreError::IndexerFailed { detail, .. } = error else {
            panic!("expected IndexerFailed, got {error:?}");
        };
        assert!(detail.contains("no lua/ directory"), "{detail}");
        // With the subtree present, the invocation is built.
        std::fs::create_dir(dir.join("lua")).expect("mkdir lua");
        assert!(
            invocation(
                Language::Lua,
                Path::new("/nonexistent/scip-lua"),
                &dir,
                &dir,
            )
            .is_ok()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ok_language_from_extension() {
        assert_eq!(
            Language::from_path(Path::new("a/b.lua")),
            Some(Language::Lua)
        );
        assert_eq!(Language::from_path(Path::new("a/b.rs")), None);
    }
}
