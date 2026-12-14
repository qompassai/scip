//! Loading SCIP indexes and answering queries from them.
//!
//! A [`TreeIndex`] is every per-language index of one tree, merged
//! for query purposes: symbol information is unioned (first writer
//! wins per symbol string), definitions and occurrences keep the
//! language of the index they came from. All queries are bounded
//! (page size + offset) and deterministic (results sorted by file,
//! then range, then symbol) — counts are computed here, in code,
//! never by the caller.

use std::collections::BTreeMap;
use std::path::Path;

use prost::Message;
use serde::Serialize;

use crate::error::CoreError;
use crate::model::{ROLE_DEFINITION, Range, SymbolInfo, role_names};
use crate::proto;
use crate::{INDEX_FILE_BYTES_MAX, RESULT_LIMIT_MAX};

/// One definition site of a symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DefinitionHit {
    /// The symbol's canonical SCIP string.
    pub symbol: String,
    /// Its display name.
    pub display_name: String,
    /// Its kind name.
    pub kind: String,
    /// Tree-relative path of the defining file.
    pub file: String,
    /// Where in the file it is defined.
    pub range: Range,
    /// The language of the index the definition came from.
    pub language: String,
}

/// One occurrence (use) of a symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OccurrenceHit {
    /// The symbol's canonical SCIP string.
    pub symbol: String,
    /// Tree-relative path of the file holding the occurrence.
    pub file: String,
    /// Where in the file the occurrence sits.
    pub range: Range,
    /// Role names for the occurrence (`definition`, `read`, ...).
    pub roles: Vec<&'static str>,
    /// The language of the index the occurrence came from.
    pub language: String,
}

/// One symbol matched by a name search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SymbolHit {
    /// The symbol's canonical SCIP string.
    pub symbol: String,
    /// Its display name.
    pub display_name: String,
    /// Its kind name.
    pub kind: String,
    /// How many definition sites the loaded indexes hold for it.
    pub definition_count: usize,
    /// How many occurrences (all roles) reference it.
    pub occurrence_count: usize,
}

/// One loaded per-language index, distilled to query structures.
struct LoadedIndex {
    documents: Vec<String>,
    definitions: Vec<DefinitionHit>,
    occurrences: Vec<OccurrenceHit>,
}

/// Every loaded index of one tree, plus the unioned symbol table.
pub struct TreeIndex {
    parts: Vec<LoadedIndex>,
    symbols: BTreeMap<String, SymbolInfo>,
}

impl TreeIndex {
    /// An empty index (a tree whose store names no languages).
    pub fn empty() -> TreeIndex {
        TreeIndex {
            parts: Vec::new(),
            symbols: BTreeMap::new(),
        }
    }

    /// Load one `.scip` file. The file's byte size is checked
    /// against [`INDEX_FILE_BYTES_MAX`] before anything is read.
    pub fn load_file(path: &Path, language: &str) -> Result<TreeIndex, CoreError> {
        let bytes = read_bounded(path)?;
        let mut index = TreeIndex::empty();
        index.add_bytes(path, language, &bytes)?;
        Ok(index)
    }

    /// Merge another index file into this one.
    pub fn add_file(&mut self, path: &Path, language: &str) -> Result<(), CoreError> {
        let bytes = read_bounded(path)?;
        self.add_bytes(path, language, &bytes)
    }

    fn add_bytes(&mut self, path: &Path, language: &str, bytes: &[u8]) -> Result<(), CoreError> {
        let decoded = proto::Index::decode(bytes).map_err(|error| CoreError::Decode {
            path: path.to_path_buf(),
            detail: error.to_string(),
        })?;
        let mut part = LoadedIndex {
            documents: Vec::new(),
            definitions: Vec::new(),
            occurrences: Vec::new(),
        };
        for info in &decoded.external_symbols {
            self.symbols
                .entry(info.symbol.clone())
                .or_insert_with(|| SymbolInfo::from(info));
        }
        for document in &decoded.documents {
            part.documents.push(document.relative_path.clone());
            for info in &document.symbols {
                self.symbols
                    .entry(info.symbol.clone())
                    .or_insert_with(|| SymbolInfo::from(info));
            }
            for occurrence in &document.occurrences {
                let Some(range) = Range::from_occurrence(occurrence) else {
                    continue;
                };
                let hit = OccurrenceHit {
                    symbol: occurrence.symbol.clone(),
                    file: document.relative_path.clone(),
                    range,
                    roles: role_names(occurrence.symbol_roles),
                    language: language.to_string(),
                };
                if occurrence.symbol_roles & ROLE_DEFINITION != 0 {
                    let info = self.symbols.get(&occurrence.symbol);
                    part.definitions.push(DefinitionHit {
                        symbol: occurrence.symbol.clone(),
                        display_name: info.map(|info| info.display_name.clone()).unwrap_or_else(
                            || crate::model::display_name_from_symbol(&occurrence.symbol),
                        ),
                        kind: info
                            .map(|info| info.kind.clone())
                            .unwrap_or_else(|| "UnspecifiedKind".to_string()),
                        file: document.relative_path.clone(),
                        range,
                        language: language.to_string(),
                    });
                }
                part.occurrences.push(hit);
            }
        }
        self.parts.push(part);
        Ok(())
    }

    /// Total documents across all loaded language indexes.
    pub fn document_count(&self) -> usize {
        self.parts.iter().map(|part| part.documents.len()).sum()
    }

    /// Total distinct symbols in the unioned symbol table.
    pub fn symbol_count(&self) -> usize {
        self.symbols.len()
    }

    /// Total definition sites across all loaded indexes.
    pub fn definition_count(&self) -> usize {
        self.parts.iter().map(|part| part.definitions.len()).sum()
    }

    /// Total occurrences across all loaded indexes.
    pub fn occurrence_count(&self) -> usize {
        self.parts.iter().map(|part| part.occurrences.len()).sum()
    }

    /// The symbol table entry for one canonical symbol string.
    pub fn symbol_info(&self, symbol: &str) -> Option<&SymbolInfo> {
        self.symbols.get(symbol)
    }

    /// Resolve a caller-supplied name to canonical symbol strings:
    /// exact display-name matches first; if none, case-insensitive
    /// substring matches. Deterministic order (by symbol string).
    pub fn resolve_name(&self, name: &str) -> Vec<String> {
        let exact: Vec<String> = self
            .symbols
            .values()
            .filter(|info| info.display_name == name)
            .map(|info| info.symbol.clone())
            .collect();
        if !exact.is_empty() {
            return exact;
        }
        let needle = name.to_lowercase();
        self.symbols
            .values()
            .filter(|info| info.display_name.to_lowercase().contains(&needle))
            .map(|info| info.symbol.clone())
            .collect()
    }

    /// Search symbols by name substring (case-insensitive), or by
    /// canonical-string substring when the display name misses.
    /// Returns `(total, page)`; the page is sorted by display name.
    pub fn search_symbols(
        &self,
        query: &str,
        limit: usize,
        offset: usize,
    ) -> (usize, Vec<SymbolHit>) {
        let needle = query.to_lowercase();
        let mut hits: Vec<SymbolHit> = self
            .symbols
            .values()
            .filter(|info| {
                info.display_name.to_lowercase().contains(&needle)
                    || info.symbol.to_lowercase().contains(&needle)
            })
            .map(|info| SymbolHit {
                symbol: info.symbol.clone(),
                display_name: info.display_name.clone(),
                kind: info.kind.clone(),
                definition_count: self
                    .parts
                    .iter()
                    .flat_map(|part| &part.definitions)
                    .filter(|def| def.symbol == info.symbol)
                    .count(),
                occurrence_count: self
                    .parts
                    .iter()
                    .flat_map(|part| &part.occurrences)
                    .filter(|occ| occ.symbol == info.symbol)
                    .count(),
            })
            .collect();
        hits.sort_by(|a, b| {
            a.display_name
                .cmp(&b.display_name)
                .then_with(|| a.symbol.cmp(&b.symbol))
        });
        page(&mut hits, limit, offset)
    }

    /// Definition sites for the given canonical symbols, sorted by
    /// file then range. `file_hint` (a tree-relative path) keeps
    /// only definitions in that file when it matches any.
    pub fn find_definitions(
        &self,
        symbols: &[String],
        file_hint: Option<&str>,
    ) -> Vec<DefinitionHit> {
        let mut hits: Vec<DefinitionHit> = self
            .parts
            .iter()
            .flat_map(|part| &part.definitions)
            .filter(|def| symbols.iter().any(|symbol| symbol == &def.symbol))
            .cloned()
            .collect();
        if let Some(hint) = file_hint {
            let narrowed: Vec<DefinitionHit> = hits
                .iter()
                .filter(|def| def.file == hint)
                .cloned()
                .collect();
            if !narrowed.is_empty() {
                hits = narrowed;
            }
        }
        sort_hits(&mut hits);
        hits
    }

    /// Occurrences of one canonical symbol. Definitions are
    /// excluded unless `include_definitions` is set. Returns
    /// `(total, page)` sorted by file then range.
    pub fn find_references(
        &self,
        symbol: &str,
        include_definitions: bool,
        limit: usize,
        offset: usize,
    ) -> (usize, Vec<OccurrenceHit>) {
        let mut hits: Vec<OccurrenceHit> = self
            .parts
            .iter()
            .flat_map(|part| &part.occurrences)
            .filter(|occ| occ.symbol == symbol)
            .filter(|occ| include_definitions || !occ.roles.contains(&"definition"))
            .cloned()
            .collect();
        hits.sort_by(|a, b| {
            a.file
                .cmp(&b.file)
                .then_with(|| a.range.start_line.cmp(&b.range.start_line))
                .then_with(|| a.range.start_character.cmp(&b.range.start_character))
        });
        let total = hits.len();
        let page = hits
            .into_iter()
            .skip(offset)
            .take(limit.min(RESULT_LIMIT_MAX))
            .collect();
        (total, page)
    }

    /// Definition sites inside one file, in source order — the
    /// document outline. Each hit is joined with its symbol-table
    /// entry by the caller when it needs documentation.
    pub fn definitions_in_file(&self, file: &str) -> Vec<DefinitionHit> {
        let mut hits: Vec<DefinitionHit> = self
            .parts
            .iter()
            .flat_map(|part| &part.definitions)
            .filter(|def| def.file == file)
            .cloned()
            .collect();
        sort_hits(&mut hits);
        hits
    }

    /// Whether any loaded document has this tree-relative path.
    pub fn has_document(&self, file: &str) -> bool {
        self.parts
            .iter()
            .any(|part| part.documents.iter().any(|doc| doc == file))
    }

    /// All indexed document paths, sorted, deduplicated.
    pub fn documents(&self) -> Vec<String> {
        let mut docs: Vec<String> = self
            .parts
            .iter()
            .flat_map(|part| part.documents.iter().cloned())
            .collect();
        docs.sort();
        docs.dedup();
        docs
    }
}

fn sort_hits(hits: &mut [DefinitionHit]) {
    hits.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.range.start_line.cmp(&b.range.start_line))
            .then_with(|| a.range.start_character.cmp(&b.range.start_character))
            .then_with(|| a.symbol.cmp(&b.symbol))
    });
}

fn page<T>(items: &mut Vec<T>, limit: usize, offset: usize) -> (usize, Vec<T>) {
    let total = items.len();
    let page = items
        .drain(..)
        .skip(offset)
        .take(limit.min(RESULT_LIMIT_MAX))
        .collect();
    (total, page)
}

/// Read a file only after its size passes the index byte bound.
fn read_bounded(path: &Path) -> Result<Vec<u8>, CoreError> {
    let metadata = std::fs::metadata(path).map_err(|error| CoreError::io(path, error))?;
    if metadata.len() > INDEX_FILE_BYTES_MAX {
        return Err(CoreError::IndexTooLarge {
            path: path.to_path_buf(),
            bytes: metadata.len(),
            max: INDEX_FILE_BYTES_MAX,
        });
    }
    std::fs::read(path).map_err(|error| CoreError::io(path, error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{Document, Index, Metadata, Occurrence, SymbolInformation, ToolInfo};

    fn fixture_bytes() -> Vec<u8> {
        let greet = "scip-lua . . . greet().";
        let index = Index {
            metadata: Some(Metadata {
                version: 0,
                tool_info: Some(ToolInfo {
                    name: "fixture".to_string(),
                    version: "0".to_string(),
                    arguments: Vec::new(),
                }),
                project_root: String::new(),
                text_document_encoding: 0,
            }),
            documents: vec![
                Document {
                    language: "lua".to_string(),
                    relative_path: "lib.lua".to_string(),
                    occurrences: vec![Occurrence {
                        typed_range: Some(crate::proto::occurrence::TypedRange::SingleLineRange(
                            crate::proto::SingleLineRange {
                                line: 1,
                                start_character: 9,
                                end_character: 14,
                            },
                        )),
                        symbol: greet.to_string(),
                        symbol_roles: ROLE_DEFINITION,
                        ..Default::default()
                    }],
                    symbols: vec![SymbolInformation {
                        symbol: greet.to_string(),
                        display_name: "greet".to_string(),
                        kind: 17,
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                Document {
                    language: "lua".to_string(),
                    relative_path: "main.lua".to_string(),
                    occurrences: vec![Occurrence {
                        typed_range: Some(crate::proto::occurrence::TypedRange::SingleLineRange(
                            crate::proto::SingleLineRange {
                                line: 0,
                                start_character: 12,
                                end_character: 17,
                            },
                        )),
                        symbol: greet.to_string(),
                        symbol_roles: crate::model::ROLE_READ_ACCESS,
                        ..Default::default()
                    }],
                    symbols: Vec::new(),
                    ..Default::default()
                },
            ],
            external_symbols: Vec::new(),
        };
        index.encode_to_vec()
    }

    fn loaded() -> TreeIndex {
        let mut index = TreeIndex::empty();
        index
            .add_bytes(Path::new("fixture.scip"), "lua", &fixture_bytes())
            .expect("fixture decodes");
        index
    }

    #[test]
    fn ok_fixture_queries() {
        let index = loaded();
        assert_eq!(index.document_count(), 2);
        assert_eq!(index.symbol_count(), 1);
        let (total, hits) = index.search_symbols("gree", 10, 0);
        assert_eq!(total, 1);
        assert_eq!(hits[0].display_name, "greet");
        assert_eq!(hits[0].kind, "Function");
        assert_eq!(hits[0].definition_count, 1);
        assert_eq!(hits[0].occurrence_count, 2);
        let symbols = index.resolve_name("greet");
        assert_eq!(symbols.len(), 1);
        let defs = index.find_definitions(&symbols, None);
        assert_eq!(defs.len(), 1);
        assert_eq!(defs[0].file, "lib.lua");
        assert_eq!(defs[0].range.start_line, 1);
        let (total, refs) = index.find_references(&symbols[0], false, 10, 0);
        assert_eq!(total, 1);
        assert_eq!(refs[0].file, "main.lua");
        let outline = index.definitions_in_file("lib.lua");
        assert_eq!(outline.len(), 1);
        assert!(index.has_document("main.lua"));
    }

    #[test]
    fn adv_garbage_bytes_do_not_decode() {
        let mut index = TreeIndex::empty();
        let result = index.add_bytes(Path::new("bad.scip"), "lua", &[0xff, 0xff, 0xff]);
        assert!(matches!(result, Err(CoreError::Decode { .. })));
    }
}
