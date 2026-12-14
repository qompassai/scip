//! Typed failures for the scip core. Every expected failure mode
//! is one of these variants; internal invariant violations assert
//! instead of flowing through here.

use std::path::PathBuf;

/// One core failure. Carries bounded context (paths, sizes, the
/// indexer's own tail output) — never unbounded payloads.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// A filesystem operation failed.
    #[error("io error at {path}: {source}")]
    Io {
        /// The path the operation named.
        path: PathBuf,
        /// The underlying OS error.
        source: std::io::Error,
    },
    /// The named tree does not exist or is not a directory.
    #[error("not a directory: {0}")]
    NotADirectory(PathBuf),
    /// An index file exceeded the byte bound and was not read.
    #[error("index file {path} is {bytes} bytes, over the {max}-byte bound")]
    IndexTooLarge {
        /// The index file refused.
        path: PathBuf,
        /// Its actual size in bytes.
        bytes: u64,
        /// The bound it exceeded.
        max: u64,
    },
    /// Bytes on disk are not a decodable SCIP index.
    #[error("cannot decode SCIP index at {path}: {detail}")]
    Decode {
        /// The index file that failed to decode.
        path: PathBuf,
        /// The decoder's message.
        detail: String,
    },
    /// The tree has no index store yet (no `.scip/index-meta.json`).
    #[error("no index for tree {0} (run scip_index first)")]
    NoIndex(PathBuf),
    /// A document path was not found in the loaded index.
    #[error("file not in index: {0}")]
    FileNotIndexed(String),
    /// No symbol matched the caller's name or symbol string.
    #[error("no symbol matches {0}")]
    SymbolNotFound(String),
    /// A caller argument failed validation.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// An indexer subprocess failed, timed out, or produced no index.
    #[error("indexer for {language} failed: {detail}")]
    IndexerFailed {
        /// The language whose indexer failed.
        language: String,
        /// Bounded detail (exit status and captured output tail).
        detail: String,
    },
}

impl CoreError {
    /// Build an `Io` error from a path and a raw `io::Error`.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        CoreError::Io {
            path: path.into(),
            source,
        }
    }
}
