//! Generates Rust types for `proto/scip.proto` (the SCIP protocol
//! schema, vendored from the scip-code/scip project, Apache-2.0)
//! into `OUT_DIR/scip.rs`. The proto file is self-contained (no
//! imports), so a single `compile_protos` call is the whole step.
//! Afterwards the generated file's doc comments are retagged (see
//! `retag_doc_fences`); the vendored schema itself is never
//! edited.

use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let proto_dir = manifest_dir.join("proto");
    let proto = proto_dir.join("scip.proto");
    println!("cargo:rerun-if-changed={}", proto.display());
    prost_build::compile_protos(&[proto], &[proto_dir])?;
    let generated = PathBuf::from(std::env::var("OUT_DIR")?).join("scip.rs");
    let source = std::fs::read_to_string(&generated)?;
    std::fs::write(&generated, retag_doc_fences(&source))?;
    Ok(())
}

/// The schema's doc comments use bare code fences for symbol
/// examples; rustdoc would compile those as Rust doctests of the
/// generated module and fail them (the examples are SCIP symbol
/// strings, not Rust). Retag every opening bare fence in the
/// GENERATED file as a `text` fence. Closing fences and
/// language-tagged fences are left exactly as written.
fn retag_doc_fences(source: &str) -> String {
    let mut rewritten = String::with_capacity(source.len());
    let mut in_fence = false;
    for line in source.lines() {
        let fence_info = line
            .trim_start()
            .strip_prefix("///")
            .and_then(|rest| rest.trim_start().strip_prefix("```"));
        match fence_info {
            Some(info) if !in_fence => {
                in_fence = true;
                if info.trim().is_empty() {
                    rewritten.push_str(line.trim_end());
                    rewritten.push_str("text\n");
                } else {
                    rewritten.push_str(line);
                    rewritten.push('\n');
                }
            }
            Some(info) if info.trim().is_empty() => {
                in_fence = false;
                rewritten.push_str(line);
                rewritten.push('\n');
            }
            _ => {
                rewritten.push_str(line);
                rewritten.push('\n');
            }
        }
    }
    rewritten
}
