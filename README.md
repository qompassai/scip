# scip — SCIP code intelligence as an MCP server

`ai.qompass/scip` · version 0.2.0 · Apache-2.0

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
| `scip_index_status` | The build record plus freshness: the tree's current fingerprint (file count, bytes, newest mtime, git HEAD) compared with the build's, extended (0.2.0) with the content-addressed store's tree-hash verdict — `indexed_tree_hash` vs the current HEAD tree hash, `freshness_verdict` FRESH/STALE/NONE, `index_age_secs`. Read-only. Every query response also carries an `index_freshness` block with the same verdict: a stale index is never presented as current. |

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

## Freshness: the content-addressed store (0.2.0)

Phase B adds the freshness machinery (`scip_core::fresh` + the
`scip-fresh` CLI). A central store (default
`~/.local/share/scip-index-store`, override `SCIP_INDEX_STORE`)
holds, per repo, one entry per git tree hash:
`<owner>/<repo>/<tree-hash>/` with `index-<indexer>.scip` per
indexer, the primary index as `index.scip`, and `manifest.json`
(remote URL, mirror path, tree + commit hashes, generation
time, per-indexer binary/version/sha256/bytes, recipe version).
Generation is keyed by `git rev-parse HEAD^{tree}`: an entry
that already exists and verifies is reported `current` and
never regenerated; only a new tree generates.

`scip-fresh` commands (all print one JSON document):
`ensure` (generate-if-stale; broker-aware — a busy broker or a
merge-tier off-main hook defers with a pending marker instead
of contending), `status` (current vs indexed tree hash,
FRESH/STALE/NONE verdict, index age, per-indexer coverage),
`install-hooks` / `uninstall-hooks` (idempotent, marker-delimited
blocks in post-commit / post-merge / post-checkout; the hooks
detach and can never fail or delay a git operation), `sweep`
(the reconcile pass: registry + store population + mirror
trees), and `indexers` (the registry and a repo's coverage).
On each generation the entry is registered in bloch via
`bloch editrecord` (id `scip-index-<owner>-<repo>-<tree12>`).
A systemd user timer (`deploy/systemd/scip-index-reconcile.*`,
hourly, mirroring bloch's reconcile) runs the sweep under the
primo heavy broker via `deploy/scip-index-sweep.sh`.

Tiered policy (defaults in code, overridable in
`<store-root>/policy.json`): per-commit indexing only for small
workspaces — workspace member count ≤ 8 OR total `.rs` LOC
≤ 50k; larger repos are merge-tier (hooks defer off-main,
the sweep applies merge-tier to all).

Indexer coverage mirrors diver's set and is configuration,
not code, wherever an indexer shares the emit-`index.scip`
pattern: the registry (built-ins, overridable by
`<store-root>/indexers.json` or `SCIP_FRESH_INDEXERS`) routes
by extension — lua/go/ruby/clang/java delegate to the wired
`index_tree` machinery; Rust, TypeScript/JavaScript and
Python are generic argv-template entries
(`rust-analyzer scip {tree} --output {out}`, or `scip-rust`
via `SCIP_RUST_BIN`; `scip-typescript index --output {out}`;
`scip-python index --output {out}`; `scip_dart --output
{out}`; `scip-dotnet index {project} --output {out}` —
the TS/Python routes adopted 2026-12-15 on the Phase E
census flag, Dart under the same day's widened adoption
ruling, .NET once the runner learned the `{project}`
placeholder: the solution/project path dotnet's `index`
requires is discovered in the tree at generation time); the Apex route
(`scip-apex index . --output {out}`, a community indexer
with no licence stated upstream) joined under the
2026-12-15 coverage-completion ruling.
scip-php is installed on primo but deliberately
unregistered (its release pins an advisory-blocked
protobuf range — see the 2026-12-15 adoption record).
Adding another generic indexer is a registry edit; only a
family whose CLI cannot emit `index.scip` through an argv
template would need code.

## Indexers

| Language | Binary (default) | Override env | Notes |
|---|---|---|---|
| Lua | `/opt/lua-scip/bin/scip-lua` | `SCIP_LUA_BIN` | The estate's scip-lua (Rust build). Its corpus convention indexes the tree's `lua/` subtree; a tree with no `lua/` directory is reported unattemptable, with that reason. |
| Go | `~/.local/bin/scip-go` | `SCIP_GO_BIN` | Indexes the module at the tree root. |
| Ruby | `~/.local/bin/scip-ruby` | `SCIP_RUBY_BIN` | Expects a Bundler project at the root. |
| C/C++ | `~/.local/bin/scip-clang` | `SCIP_CLANG_BIN` | Requires `compile_commands.json` at the root or in `build/`; without one the language is reported unattemptable, not failed silently. |
| Java | `~/.local/bin/scip-java` | `SCIP_JAVA_BIN` | Requires `pom.xml` or `build.gradle*` at the root; drives the project's build tool. |
| Rust | `rust-analyzer` (PATH) | `SCIP_RUST_BIN` | Freshness-store generation only (0.2.0): a generic registry entry running `rust-analyzer scip`; point `SCIP_RUST_BIN` at `scip-rust` where that is the installed route. Not part of the per-tree `scip_index` language set. |
| TypeScript/JavaScript | `scip-typescript` (PATH) | `SCIP_TYPESCRIPT_BIN` | Freshness-store generation only (0.2.1): a generic registry entry running `scip-typescript index --output {out}` (@sourcegraph/scip-typescript 0.6.2, Apache-2.0, npm). Indexes the tsconfig projects at the tree root; also serves JS and Svelte files. Not part of the per-tree `scip_index` language set. |
| Python | `scip-python` (PATH) | `SCIP_PYTHON_BIN` | Freshness-store generation only (0.2.1): a generic registry entry running `scip-python index --output {out}` (@sourcegraph/scip-python 0.6.8, Apache-2.0, npm; Pyright-based). Cross-references resolve best with the project's environment installed. Not part of the per-tree `scip_index` language set. |
| Dart | `scip_dart` (PATH) | `SCIP_DART_BIN` | Freshness-store generation only (0.2.2): a generic registry entry running `scip_dart --output {out}` (scip_dart 1.7.0, Apache-2.0, pub global). The pub binstub needs a working `dart` on PATH (the estate SDK at `/opt/dart-sdk/bin`); pub-cache's bin dir must be on PATH or `SCIP_DART_BIN` set. Not part of the per-tree `scip_index` language set. |
| .NET (C#) | `scip-dotnet` (PATH) | `SCIP_DOTNET_BIN` | Freshness-store generation only (0.2.3): a generic registry entry running `scip-dotnet index {project} --output {out}` (scip-dotnet 0.2.16, Apache-2.0, NuGet tool; targets net8.0 — MSBuild is located from the installed SDK 8.0 alongside SDK 11). `{project}` is discovered in the tree at generation time (solutions outrank project files; shallowest, then lexicographic; bounded walk skipping VCS/build-output dirs). Not part of the per-tree `scip_index` language set. |
| Apex | `scip-apex` (PATH) | `SCIP_APEX_BIN` | Freshness-store generation only (0.2.5): a generic registry entry running `scip-apex index . --output {out}` (scip-apex v0.4.0, community indexer by octoberswimmer; no licence stated upstream, recorded as such). Indexes `.cls`/`.trigger` from the tree root (the SFDX shape). The binary offers no version flag, so no version probe is attempted; the emitted index self-reports the tool version. `.cls` also matches LaTeX class files, on which the indexer emits an empty (0-document) index, recorded as such. Not part of the per-tree `scip_index` language set. |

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
  `scip` binary, and the `scip-fresh` freshness CLI.
- `crates/scip-core/src/fresh.rs` — the content-addressed index
  store, indexer registry, tier policy, hooks, and sweep core.
- `deploy/` — the sweep script and the systemd user units for
  the hourly freshness reconcile.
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
