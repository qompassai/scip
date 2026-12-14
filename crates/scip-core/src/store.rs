//! The per-tree index store: `<tree>/.scip/` holding one
//! `index-<language>.scip` per indexed language plus
//! `index-meta.json`, the build record queries check freshness
//! against. The store is the only place indexing writes inside a
//! tree; see `indexer::index_tree` for the gitignore discipline
//! that keeps it out of commits.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::indexer::Language;
use crate::{WALK_DEPTH_MAX, WALK_FILES_MAX};

/// The store directory's name inside an indexed tree.
pub const STORE_DIR_NAME: &str = ".scip";
/// The metadata file's name inside the store.
pub const META_FILE_NAME: &str = "index-meta.json";
/// Metadata schema version written by this build.
pub const META_VERSION: u32 = 1;

/// A tree's shape at a moment in time. Two fingerprints are equal
/// only when the walk saw the same files with the same sizes, the
/// same newest mtime, and the same git HEAD — the freshness test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fingerprint {
    /// Files the walk visited (the store and `.git` excluded).
    pub file_count: u64,
    /// Sum of file sizes in bytes.
    pub total_bytes: u64,
    /// Newest file mtime, unix seconds (0 when the tree is empty).
    pub max_mtime_unix: u64,
    /// `git rev-parse HEAD` at the tree root, when it is a repo.
    pub git_head: Option<String>,
}

/// Per-language census counts gathered during a walk.
pub type LanguageCensus = BTreeMap<Language, u64>;

/// One language's build record inside the metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanguageBuild {
    /// The language this record describes.
    pub language: Language,
    /// The indexer binary that ran (path as invoked).
    pub indexer: String,
    /// The store-relative index file it produced.
    pub index_file: String,
    /// Documents in the produced index.
    pub documents: usize,
    /// Distinct symbols in the produced index.
    pub symbols: usize,
    /// Definition sites in the produced index.
    pub definitions: usize,
    /// Occurrences in the produced index.
    pub occurrences: usize,
    /// Wall time of the indexer run, milliseconds.
    pub duration_ms: u64,
}

/// The store's metadata: what was built, with what, and the shape
/// of the tree at build time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexMeta {
    /// Metadata schema version.
    pub version: u32,
    /// When the build finished, unix seconds.
    pub built_at_unix: u64,
    /// The building tool's name (`scip`).
    pub tool_name: String,
    /// The building tool's version.
    pub tool_version: String,
    /// One record per successfully indexed language, in language
    /// order.
    pub languages: Vec<LanguageBuild>,
    /// The tree's fingerprint at build time.
    pub fingerprint: Fingerprint,
}

/// What `index_status` reports about a tree.
#[derive(Debug, Clone, Serialize)]
pub struct IndexStatus {
    /// The tree the status describes (as supplied, canonicalized).
    pub tree: String,
    /// Whether a store with metadata exists.
    pub indexed: bool,
    /// The build metadata, when present and parseable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<IndexMeta>,
    /// Whether the current tree still matches the build
    /// fingerprint. Absent when there is no build to compare.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fresh: Option<bool>,
    /// The tree's fingerprint right now, when it could be walked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_fingerprint: Option<Fingerprint>,
}

/// The store directory for a tree.
pub fn store_dir(tree: &Path) -> PathBuf {
    tree.join(STORE_DIR_NAME)
}

/// The metadata path for a tree.
pub fn meta_path(tree: &Path) -> PathBuf {
    store_dir(tree).join(META_FILE_NAME)
}

/// The index file path for one language in a tree's store.
pub fn index_file_path(tree: &Path, language: Language) -> PathBuf {
    store_dir(tree).join(format!("index-{}.scip", language.name()))
}

/// Canonicalize a caller-supplied tree path and prove it is a
/// directory. Every public entry point starts here: paths are
/// requests, not authorization, and all later work is relative to
/// the canonical root.
pub fn canonical_tree(tree: &Path) -> Result<PathBuf, CoreError> {
    let canonical = tree
        .canonicalize()
        .map_err(|error| CoreError::io(tree, error))?;
    if !canonical.is_dir() {
        return Err(CoreError::NotADirectory(canonical));
    }
    Ok(canonical)
}

/// Read and parse a tree's metadata, when a store exists.
pub fn read_meta(tree: &Path) -> Result<Option<IndexMeta>, CoreError> {
    let path = meta_path(tree);
    if !path.exists() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&path).map_err(|error| CoreError::io(&path, error))?;
    let meta: IndexMeta = serde_json::from_str(&text).map_err(|error| CoreError::Decode {
        path: path.clone(),
        detail: format!("metadata: {error}"),
    })?;
    Ok(Some(meta))
}

/// Write metadata atomically: a temp file in the same directory,
/// then rename over the destination.
pub fn write_meta(tree: &Path, meta: &IndexMeta) -> Result<(), CoreError> {
    let dir = store_dir(tree);
    std::fs::create_dir_all(&dir).map_err(|error| CoreError::io(&dir, error))?;
    let text = serde_json::to_string_pretty(meta).expect("meta serializes");
    let temp = dir.join(".index-meta.json.tmp");
    std::fs::write(&temp, text).map_err(|error| CoreError::io(&temp, error))?;
    let dest = meta_path(tree);
    std::fs::rename(&temp, &dest).map_err(|error| CoreError::io(&dest, error))
}

/// Walk a tree once and compute its fingerprint plus a
/// per-language file census. Bounded by [`WALK_FILES_MAX`] files
/// and [`WALK_DEPTH_MAX`] depth; skips `.git` and the store itself.
/// Symlinks are not followed (a symlinked directory contributes
/// nothing), so a hostile tree cannot walk the walker off a cliff.
pub fn walk_tree(tree: &Path) -> Result<(Fingerprint, LanguageCensus), CoreError> {
    let mut census = LanguageCensus::new();
    let mut fingerprint = Fingerprint {
        file_count: 0,
        total_bytes: 0,
        max_mtime_unix: 0,
        git_head: git_head(tree),
    };
    let store = store_dir(tree);
    let mut stack: Vec<(PathBuf, usize)> = vec![(tree.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > WALK_DEPTH_MAX {
            continue;
        }
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
        paths.sort();
        for path in paths {
            if path == store {
                continue;
            }
            let Ok(file_type) = path.symlink_metadata().map(|meta| meta.file_type()) else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                if path.file_name().is_some_and(|name| name == ".git") {
                    continue;
                }
                stack.push((path, depth + 1));
                continue;
            }
            if !file_type.is_file() {
                continue;
            }
            if fingerprint.file_count >= WALK_FILES_MAX as u64 {
                break;
            }
            fingerprint.file_count += 1;
            if let Ok(metadata) = std::fs::metadata(&path) {
                fingerprint.total_bytes += metadata.len();
                if let Ok(mtime) = metadata.modified() {
                    let secs = mtime
                        .duration_since(UNIX_EPOCH)
                        .map(|duration| duration.as_secs())
                        .unwrap_or(0);
                    fingerprint.max_mtime_unix = fingerprint.max_mtime_unix.max(secs);
                }
            }
            if let Some(language) = Language::from_path(&path) {
                *census.entry(language).or_insert(0) += 1;
            }
        }
    }
    Ok((fingerprint, census))
}

/// `git rev-parse HEAD` at the tree root, bounded and silent: any
/// failure (no git, no repo, no HEAD) yields `None`.
fn git_head(tree: &Path) -> Option<String> {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(tree)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.len() == 40 && text.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(text)
    } else {
        None
    }
}

/// Current time as unix seconds (0 if the clock is before the
/// epoch — asserted impossible on a sane host, degraded to 0
/// rather than failing the build).
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// The freshness status of a tree's index: metadata, the build
/// fingerprint, the current fingerprint, and their comparison.
pub fn index_status(tree: &Path) -> Result<IndexStatus, CoreError> {
    let canonical = canonical_tree(tree)?;
    let meta = read_meta(&canonical)?;
    let (fresh, current) = match &meta {
        Some(meta) => {
            let (fingerprint, _) = walk_tree(&canonical)?;
            let fresh = fingerprint == meta.fingerprint;
            (Some(fresh), Some(fingerprint))
        }
        None => (None, None),
    };
    Ok(IndexStatus {
        tree: canonical.display().to_string(),
        indexed: meta.is_some(),
        meta,
        fresh,
        current_fingerprint: current,
    })
}

/// Load every index a tree's metadata names into one queryable
/// [`crate::TreeIndex`]. A metadata entry whose file vanished is a
/// decode-class failure — the store is corrupt, and saying so
/// beats silently answering from a partial index.
pub fn load_tree_index(tree: &Path) -> Result<crate::TreeIndex, CoreError> {
    let canonical = canonical_tree(tree)?;
    let meta = read_meta(&canonical)?.ok_or_else(|| CoreError::NoIndex(canonical.clone()))?;
    let mut index = crate::TreeIndex::empty();
    for build in &meta.languages {
        let path = store_dir(&canonical).join(&build.index_file);
        index.add_file(&path, build.language.name())?;
    }
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ok_meta_round_trips() {
        let meta = IndexMeta {
            version: META_VERSION,
            built_at_unix: 42,
            tool_name: "scip".to_string(),
            tool_version: "0.1.0".to_string(),
            languages: Vec::new(),
            fingerprint: Fingerprint {
                file_count: 3,
                total_bytes: 10,
                max_mtime_unix: 9,
                git_head: None,
            },
        };
        let text = serde_json::to_string(&meta).expect("serialize");
        let back: IndexMeta = serde_json::from_str(&text).expect("parse");
        assert_eq!(meta, back);
    }
}
