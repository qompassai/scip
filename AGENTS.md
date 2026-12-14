# scip — agent notes

- Read `README.md` first: it is the program document (domain, tool
  contracts, bounds, store discipline).
- Rust in the Owner's Tiger Style; the toolchain is pinned in
  `rust-toolchain.toml` (nightly-2026-10-30). `cargo fmt`,
  `cargo clippy -- -D warnings`, and `cargo test` are the gate.
- The served tool surface is data: `crates/scip-mcp/src/tools.json`.
  Changing it changes the agent card's tool list too —
  `tests/manifest_agreement.rs` fails until they agree again.
- Never edit `crates/scip-core/proto/scip.proto` by hand; it is the
  vendored SCIP schema (scip-code/scip, Apache-2.0).
