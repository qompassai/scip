# scip — SCIP code intelligence as an MCP server

`ai.qompass/scip` · version 0.1.0 · Apache-2.0

An MCP stdio server (Rust, rmcp, modern protocol era **2026-07-28**
only) that turns the estate's SCIP indexers into an agent surface:
index a source tree once, then query the stored index for
definitions, references, symbols, and outlines — whole-tree,
offline, deterministic.

**Domain.** SCIP (Sourcegraph Code Intelligence Protocol) index
files: building them, tracking their freshness, and answering
code-intelligence queries from them. One domain, **7 tools** (the
fleet soft budget is 25). scip complements
[theodolite](https://github.com/qompassai/theodolite), the fleet's
live LSP bridge — it does not replace it:

| | scip (this server) | theodolite |
|---|---|---|
| Source of answers | a stored `.scip` index | live language servers |
| Scope | whole tree, as indexed | open files / project session |
| Freshness | as of the last `scip_index` (check `scip_index_status`) | live |
| Cost per query | milliseconds, no servers running | a language-server session |

## Tools

Indexing group:

| Tool | Contract |
|---|---|
| `scip_index` | Index a tree with the installed indexers. Writes `.scip/index-<language>.scip` + `.scip/index-meta.json` inside the tree (the store; see below). Per-indexer deadline `deadline_secs` (default 600, max 3600). Reports per-language documents/symbols/definitions/occurrences, durations, and failures — a language that fails never fails the others. |
| `scip_index_status` | The build record plus freshness: the tree's current fingerprint (file count, bytes, newest mtime, git HEAD) compared with the build's. Read-only. |

Query group (all read-only, all answer from the stored index):

| Tool | Contract |
|---|---|
| `scip_find_definition` | Definition sites for an exact SCIP symbol string or a display name (exact name matches win; optional file hint). |
| `scip_find_references` | Occurrences of one symbol, definitions excluded unless asked. An ambiguous name returns its candidate symbols instead. Paged (`limit` default 100, max 500; `total` always reported; `truncated` names a partial page). |
| `scip_search_symbols` | Case-insensitive substring search over display names and symbol strings; returns the canonical symbol strings the other tools accept. Paged like references. |
| `scip_symbols_in_file` | Symbols defined in one file, source order, with documentation. |
| `scip_document_outline` | One file's definitions as a flat outline: kind, name, range, enclosing symbol's name. |

Positions are 0-based (line, character), ranges end-exclusive —
exactly as SCIP encodes them.

Tool calls execute **one at a time, in arrival order**: the
tools compose sequentially (a query issued after a `scip_index`
call in the same session sees that call's store), so dispatch is
serialized even though the transport accepts pipelined requests.

## The store, and what indexing writes

Indexing writes exactly one new directory into the tree:
`<tree>/.scip/`, holding `index-<language>.scip` per language and
`index-meta.json`. Nothing else in the tree is written. When the
tree is a git repository, `scip_index` also adds `.scip/` to
`.git/info/exclude` (local-only git metadata — no tracked file is
touched) and reports that act plus whether the tracked `.gitignore`
already names the store, in its result. Deleting `.scip/` deletes
the index; re-running `scip_index` rebuilds it.

## Indexers

| Language | Binary (default) | Override env | Notes |
|---|---|---|---|
| Lua | `/opt/lua-scip/bin/scip-lua` | `SCIP_LUA_BIN` | The estate's scip-lua (Rust build). Its corpus convention indexes the tree's `lua/` subtree; a tree with no `lua/` directory is reported unattemptable, with that reason. |
| Go | `~/.local/bin/scip-go` | `SCIP_GO_BIN` | Indexes the module at the tree root. |
| Ruby | `~/.local/bin/scip-ruby` | `SCIP_RUBY_BIN` | Expects a Bundler project at the root. |
| C/C++ | `~/.local/bin/scip-clang` | `SCIP_CLANG_BIN` | Requires `compile_commands.json` at the root or in `build/`; without one the language is reported unattemptable, not failed silently. |
| Java | `~/.local/bin/scip-java` | `SCIP_JAVA_BIN` | Requires `pom.xml` or `build.gradle*` at the root; drives the project's build tool. |

Indexers run as bounded subprocesses: argv only (never a shell),
stdout/stderr drained into bounded buffers, a hard deadline with
kill on expiry, the child always reaped.

## Bounds (the contract, in one place)

- Index file read bound: 512 MiB per `.scip` file.
- Tree walk: at most 200,000 files, depth 40; symlinks not
  followed; `.git` and the store itself excluded.
- Query pages: `limit` clamped to 1..=500.
- Client frames: 4 MiB per line (era guard).
- Indexer output capture: last 256 KiB per stream.

## Protocol era

Modern era only (fleet D-113): sessions open with
`server/discover`; requests carry their protocol version in
`params._meta`. A legacy `initialize` is refused at the byte-level
era guard (`src/guard.rs`) with the fleet's −32022
unsupported-version error. Tool failures of valid calls return
`isError` results — never protocol errors.

## Layout

- `crates/scip-core` — framework-free core: SCIP protobuf loading
  (vendored `proto/scip.proto`, prost), the query engine, indexer
  invocation, the store and its freshness metadata.
- `crates/scip-mcp` — the rmcp surface: era guard, the raw-tools
  handler (`src/tools.json` is the served surface, as data), the
  binary.
- `server.json` + `.well-known/agent-card.json` — the provisioning
  pair (D-1605/D-1607); `crates/scip-mcp/tests/manifest_agreement.rs`
  holds the join invariant by test.
- `EFLO.md` — the per-release evidence record.

## Build and test

```sh
cargo build --release        # pinned nightly-2026-10-30
cargo test                   # unit + stdio era tests + manifest agreement
cargo clippy -- -D warnings
cargo fmt --check
```

The end-to-end test (`crates/scip-mcp/tests/e2e.rs`) indexes a
two-file Lua fixture with the real scip-lua and asserts its known
symbols are found; it skips, loudly, when no scip-lua binary is
available.
