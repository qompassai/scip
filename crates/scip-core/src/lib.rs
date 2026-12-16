//! scip-core — the framework-free core of the scip MCP server.
//!
//! One domain: SCIP (Sourcegraph Code Intelligence Protocol) index
//! files as a queryable code-intelligence store. The core loads
//! `.scip` protobuf indexes under explicit byte bounds, answers
//! definition / reference / symbol queries from them, invokes the
//! installed per-language SCIP indexers as bounded subprocesses,
//! and owns the per-tree index store (`.scip/` inside the indexed
//! tree) with its freshness metadata.
//!
//! Nothing here knows about MCP, rmcp, or any transport; the
//! `scip-mcp` surface crate is the only MCP-aware code.

#![forbid(unsafe_code)]

pub mod census;
pub mod config;
pub mod error;
pub mod fresh;
pub mod index;
pub mod indexer;
pub mod model;
pub mod store;
pub mod tscensus;

/// Generated SCIP protobuf types (vendored `proto/scip.proto`).
/// The doc comments are the schema's own and their list
/// indentation is upstream's, so the one doc-style lint they trip
/// is allowed for this generated module only.
#[allow(clippy::doc_overindented_list_items)]
pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/scip.rs"));
}

pub use error::CoreError;
pub use index::{DefinitionHit, OccurrenceHit, SymbolHit, TreeIndex};
pub use indexer::{IndexerPaths, Language, index_tree};
pub use model::{Range, SymbolInfo};
pub use store::{IndexStatus, index_status, load_tree_index};

/// Largest `.scip` index file the core will read into memory.
pub const INDEX_FILE_BYTES_MAX: u64 = 512 * 1024 * 1024;
/// Most files one tree walk (fingerprint / language census) visits.
pub const WALK_FILES_MAX: usize = 200_000;
/// Deepest directory nesting a tree walk descends.
pub const WALK_DEPTH_MAX: usize = 40;
/// Default page size for list-shaped query results.
pub const RESULT_LIMIT_DEFAULT: usize = 100;
/// Largest page size any query will serve.
pub const RESULT_LIMIT_MAX: usize = 500;
/// Default deadline for one indexer subprocess, in seconds.
pub const INDEXER_DEADLINE_SECS_DEFAULT: u64 = 600;
/// Largest deadline a caller may request for one indexer, in seconds.
pub const INDEXER_DEADLINE_SECS_MAX: u64 = 3_600;
/// Most bytes captured from one indexer subprocess stream (stdout or
/// stderr); the tail is kept, the rest is counted and dropped.
pub const INDEXER_OUTPUT_BYTES_MAX: usize = 256 * 1024;
