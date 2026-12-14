//! The core's own model of SCIP data: small, owned, serializable
//! shapes distilled from the protobuf types. Positions are 0-based
//! (line, character), exactly as SCIP encodes them; ranges are
//! end-exclusive.

use serde::Serialize;

use crate::proto;

/// SCIP `SymbolRole` bit: the occurrence defines the symbol.
pub const ROLE_DEFINITION: i32 = 0x1;
/// SCIP `SymbolRole` bit: the occurrence imports the symbol.
pub const ROLE_IMPORT: i32 = 0x2;
/// SCIP `SymbolRole` bit: the occurrence writes the symbol.
pub const ROLE_WRITE_ACCESS: i32 = 0x4;
/// SCIP `SymbolRole` bit: the occurrence reads the symbol.
pub const ROLE_READ_ACCESS: i32 = 0x8;

/// A source range, 0-based and end-exclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Range {
    /// First line (0-based).
    pub start_line: u32,
    /// First character on the start line (0-based).
    pub start_character: u32,
    /// Last line (0-based).
    pub end_line: u32,
    /// Character after the last covered character (0-based).
    pub end_character: u32,
}

impl Range {
    /// Decode SCIP's packed range encoding: `[line, start, end]`
    /// for a single-line range, `[line, start, end_line, end]` for
    /// a multi-line one. Returns `None` for any other shape — an
    /// indexer emitting it produced data outside the protocol.
    pub fn from_scip(range: &[i32]) -> Option<Range> {
        match range {
            [line, start, end] => Some(Range {
                start_line: non_negative(*line)?,
                start_character: non_negative(*start)?,
                end_line: non_negative(*line)?,
                end_character: non_negative(*end)?,
            }),
            [start_line, start, end_line, end] => Some(Range {
                start_line: non_negative(*start_line)?,
                start_character: non_negative(*start)?,
                end_line: non_negative(*end_line)?,
                end_character: non_negative(*end)?,
            }),
            _ => None,
        }
    }

    /// The range of one protobuf `Occurrence`. The typed encoding
    /// (`typed_range`) wins when the producer set it — the protocol
    /// gives it precedence — and the deprecated packed `range`
    /// field is the fallback, because indexers in the field still
    /// emit it. The legacy read is quarantined in this one function
    /// so the deprecation has exactly one home.
    pub fn from_occurrence(occurrence: &proto::Occurrence) -> Option<Range> {
        match &occurrence.typed_range {
            Some(proto::occurrence::TypedRange::SingleLineRange(range)) => Some(Range {
                start_line: non_negative(range.line)?,
                start_character: non_negative(range.start_character)?,
                end_line: non_negative(range.line)?,
                end_character: non_negative(range.end_character)?,
            }),
            Some(proto::occurrence::TypedRange::MultiLineRange(range)) => Some(Range {
                start_line: non_negative(range.start_line)?,
                start_character: non_negative(range.start_character)?,
                end_line: non_negative(range.end_line)?,
                end_character: non_negative(range.end_character)?,
            }),
            None =>
            {
                #[allow(deprecated)]
                Range::from_scip(&occurrence.range)
            }
        }
    }
}

fn non_negative(value: i32) -> Option<u32> {
    u32::try_from(value).ok()
}

/// What the index knows about one symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SymbolInfo {
    /// The canonical SCIP symbol string.
    pub symbol: String,
    /// Human-readable name (indexer-provided, or derived from the
    /// symbol string's final descriptor).
    pub display_name: String,
    /// The symbol kind's name (`Function`, `Method`, ...), or
    /// `UnspecifiedKind`.
    pub kind: String,
    /// Documentation strings the indexer attached, if any.
    pub documentation: Vec<String>,
    /// The enclosing symbol's canonical string, if any.
    pub enclosing_symbol: Option<String>,
}

impl From<&proto::SymbolInformation> for SymbolInfo {
    fn from(info: &proto::SymbolInformation) -> Self {
        let kind = proto::symbol_information::Kind::try_from(info.kind)
            .map(|kind| format!("{kind:?}"))
            .unwrap_or_else(|_| "UnspecifiedKind".to_string());
        let display_name = if info.display_name.is_empty() {
            display_name_from_symbol(&info.symbol)
        } else {
            info.display_name.clone()
        };
        SymbolInfo {
            symbol: info.symbol.clone(),
            display_name,
            kind,
            documentation: info.documentation.clone(),
            enclosing_symbol: if info.enclosing_symbol.is_empty() {
                None
            } else {
                Some(info.enclosing_symbol.clone())
            },
        }
    }
}

/// Derive a display name from a SCIP symbol string: the name of the
/// final descriptor, with its suffix sigil stripped and backtick
/// quoting removed. Symbols are `scip-<lang> <manager> <package>
/// <version> <descriptor...>`; descriptor forms are `name/` (a
/// namespace), `name#` (a type), `name().` / `name().` (methods and
/// terms), `` `name`. `` for quoted names. Anything unrecognized
/// yields the whole descriptor text — a degraded label, never a
/// failure.
pub fn display_name_from_symbol(symbol: &str) -> String {
    let mut parts = symbol.splitn(5, ' ');
    let descriptor_text = parts.nth(4).unwrap_or(symbol);
    let last = last_descriptor(descriptor_text);
    let stripped = last
        .trim_end_matches("().")
        .trim_end_matches('.')
        .trim_end_matches('#')
        .trim_end_matches('/')
        .trim_matches('`');
    if stripped.is_empty() {
        last.to_string()
    } else {
        stripped.to_string()
    }
}

/// The final descriptor of a descriptor sequence: the text after
/// the last space that is not inside a backtick-quoted name (a
/// quoted name may itself contain spaces, so a naive split on
/// spaces would cut it in half).
fn last_descriptor(descriptor_text: &str) -> &str {
    let mut quoted = false;
    let mut start = 0;
    for (index, ch) in descriptor_text.char_indices() {
        match ch {
            '`' => quoted = !quoted,
            ' ' if !quoted => start = index + 1,
            _ => {}
        }
    }
    &descriptor_text[start..]
}

/// Human-readable names for the role bits set on an occurrence, in
/// bit order. Empty when no known role is set.
pub fn role_names(roles: i32) -> Vec<&'static str> {
    let mut names = Vec::new();
    if roles & ROLE_DEFINITION != 0 {
        names.push("definition");
    }
    if roles & ROLE_IMPORT != 0 {
        names.push("import");
    }
    if roles & ROLE_WRITE_ACCESS != 0 {
        names.push("write");
    }
    if roles & ROLE_READ_ACCESS != 0 {
        names.push("read");
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ok_range_decodes_both_shapes() {
        assert_eq!(
            Range::from_scip(&[3, 4, 9]),
            Some(Range {
                start_line: 3,
                start_character: 4,
                end_line: 3,
                end_character: 9
            })
        );
        assert_eq!(
            Range::from_scip(&[3, 4, 5, 9]),
            Some(Range {
                start_line: 3,
                start_character: 4,
                end_line: 5,
                end_character: 9
            })
        );
    }

    #[test]
    fn ok_range_from_occurrence_typed_shapes() {
        let single = proto::Occurrence {
            typed_range: Some(proto::occurrence::TypedRange::SingleLineRange(
                proto::SingleLineRange {
                    line: 2,
                    start_character: 3,
                    end_character: 8,
                },
            )),
            ..Default::default()
        };
        assert_eq!(
            Range::from_occurrence(&single),
            Some(Range {
                start_line: 2,
                start_character: 3,
                end_line: 2,
                end_character: 8
            })
        );
        let multi = proto::Occurrence {
            typed_range: Some(proto::occurrence::TypedRange::MultiLineRange(
                proto::MultiLineRange {
                    start_line: 2,
                    start_character: 3,
                    end_line: 5,
                    end_character: 8,
                },
            )),
            ..Default::default()
        };
        assert_eq!(
            Range::from_occurrence(&multi),
            Some(Range {
                start_line: 2,
                start_character: 3,
                end_line: 5,
                end_character: 8
            })
        );
    }

    #[test]
    #[allow(deprecated)]
    fn ok_range_from_occurrence_legacy_fallback_and_precedence() {
        // No typed range: the packed legacy field is read.
        let legacy = proto::Occurrence {
            range: vec![4, 1, 6],
            ..Default::default()
        };
        assert_eq!(
            Range::from_occurrence(&legacy),
            Some(Range {
                start_line: 4,
                start_character: 1,
                end_line: 4,
                end_character: 6
            })
        );
        // Both encodings present: the typed one wins, by protocol
        // rule, even when the two disagree.
        let both = proto::Occurrence {
            range: vec![9, 9, 9],
            typed_range: Some(proto::occurrence::TypedRange::SingleLineRange(
                proto::SingleLineRange {
                    line: 1,
                    start_character: 2,
                    end_character: 3,
                },
            )),
            ..Default::default()
        };
        assert_eq!(
            Range::from_occurrence(&both),
            Some(Range {
                start_line: 1,
                start_character: 2,
                end_line: 1,
                end_character: 3
            })
        );
        // Neither encoding: no range, never a panic.
        assert_eq!(Range::from_occurrence(&proto::Occurrence::default()), None);
    }

    #[test]
    fn adv_range_rejects_bad_shapes() {
        assert_eq!(Range::from_scip(&[]), None);
        assert_eq!(Range::from_scip(&[1, 2]), None);
        assert_eq!(Range::from_scip(&[1, 2, 3, 4, 5]), None);
        assert_eq!(Range::from_scip(&[-1, 0, 3]), None);
    }

    #[test]
    fn ok_display_name_from_descriptors() {
        assert_eq!(display_name_from_symbol("scip-lua . . . greet()."), "greet");
        assert_eq!(
            display_name_from_symbol("scip-go gomod example.com 1.0 pkg/ Widget#"),
            "Widget"
        );
        assert_eq!(
            display_name_from_symbol("scip-lua . . . `weird name`."),
            "weird name"
        );
    }
}
