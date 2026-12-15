# EFLO — probe evidence per release

Probe evidence for each installed release of the `scip` binary:
the era-shape handshake (`server/discover`), the served tool
list, and the legacy-era refusal, all against the installed
artefact at its install path.

## 0.1.0 — 2026-12-14

- Installed artefact: `/home/phaedrus/.local/share/scip/bin/scip`
  (sha256 `85f97da83c63db7f1bd84d55ceba0a493c2c2e294920b64ae8dba6e42f8b49ef`,
  byte-identical to the release build in this tree,
  `target/release/scip`).
- Startup line: `scip 0.1.0 (indexers: lua=/opt/lua-scip/bin/scip-lua, go=/home/phaedrus/.local/bin/scip-go, ruby=/home/phaedrus/.local/bin/scip-ruby, clang=/home/phaedrus/.local/bin/scip-clang, java=/home/phaedrus/.local/bin/scip-java)`.
- `server/discover` → result: `resultType: complete`;
  `supportedVersions`: 2024-11-05, 2025-03-26, 2025-06-18,
  2025-11-25, 2026-07-28; `capabilities: {tools: {}}`;
  `_meta` serverInfo `{name: scip, title: Scip, version: 0.1.0}`;
  instructions present.
- `tools/list` → **7 tools**: `scip_index`, `scip_index_status`,
  `scip_find_definition`, `scip_find_references`,
  `scip_symbols_in_file`, `scip_search_symbols`,
  `scip_document_outline`.
- Legacy `initialize` (protocolVersion 2025-03-26) → refused:
  error `-32022` "Unsupported protocol version",
  `data.supported: [2026-07-28]`.
- Verdict: **PROBE PASS**.

## 0.2.0 — 2026-12-15

- Installed artefacts: `/opt/scip/bin/scip` (sha256
  `401bbc266b1858d19b667988da5a746a118e912323294c0ead83962b987b80ff`)
  and `/opt/scip/bin/scip-fresh` (sha256
  `e93e10654983aa5b6c8cf71733c8d81f185d8f4c50316b37bc2016adee4c6f9f`),
  byte-identical to the release build from landed main
  (`708654d`) in a clean worktree; the same pair is installed at
  the agent card's invocation path
  (`/home/phaedrus/.local/share/scip/bin/`). Previous binary kept
  as `scip.bak-20261215-pre-freshness` in both homes.
- Startup line: `scip 0.2.0 (indexers: lua=/opt/lua-scip/bin/scip-lua, go=/home/phaedrus/.local/bin/scip-go, ruby=/home/phaedrus/.local/bin/scip-ruby, clang=/home/phaedrus/.local/bin/scip-clang, java=/home/phaedrus/.local/bin/scip-java)`.
- `server/discover` → `resultType: complete`;
  `_meta` serverInfo `{name: scip, title: Scip, version: 0.2.0}`.
- `tools/list` → **7 tools** (surface unchanged): `scip_index`,
  `scip_index_status`, `scip_find_definition`,
  `scip_find_references`, `scip_symbols_in_file`,
  `scip_search_symbols`, `scip_document_outline`.
  `scip_index_status` is extended in place with
  `freshness_verdict` / `indexed_tree_hash` /
  `current_tree_hash` / `index_age_secs`; a live probe against a
  one-commit-behind tree returned `freshness_verdict: STALE`
  with the indexed and current tree hashes named.
- Legacy `initialize` (protocolVersion 2025-03-26) → refused:
  error `-32022` "Unsupported protocol version",
  `data.supported: [2026-07-28]`.
- Verdict: **PROBE PASS**.
- Correction (same day): the `scip-fresh` sha256 above
  (`e93e1065…`) is superseded by
  `eb39eb6ba2e08526dd7d81b7551de03e440e857d608f27ffa007925e7e33c913`
  after the sweep exit-semantics cure (main `46e6b7d`). The
  `scip` binary is byte-identical (`401bbc26…`); its probe
  results above stand unchanged.

## 0.2.1 — 2026-12-15

- Installed artefacts (kept as `scip.bak-20261215-pre-dart-adoption`
  / `scip-fresh.bak-20261215-pre-dart-adoption` in both install
  homes): `/opt/scip/bin/scip` (sha256
  `588ef0c8ae8dd3aab3c1bac582a247bdc60f7cfe4accc10e2ec0f3c30fa85223`)
  and `/opt/scip/bin/scip-fresh` (sha256
  `6d48ee2ba510f02672c3c8c5cc36ceec1af72ae78566800b3646178605d63f3b`).
- `server/discover` → `resultType: complete`;
  `_meta` serverInfo `{name: scip, title: Scip, version: 0.2.1}`.
- `tools/list` → **7 tools** (surface unchanged).
- `scip-fresh indexers` → 8 indexers: the built-in five plus
  rust, typescript, python (the TS/Python adoption).
- Verdict: **PROBE PASS** (probe re-run 2026-12-15 against the
  kept backup binary, after the 0.2.3 landing).

## 0.2.2 — 2026-12-15

- Installed artefacts (kept as `scip.bak-20261215-pre-rg-census`
  in `/opt/scip/bin`): `scip` (sha256
  `2c3e9d2515bdfd041827c9edb9ac0776f3f371fed53b8d07b52ec41f070dd205`)
  and `scip-fresh` (sha256
  `adadba6bab3dc6a46fe1ff5bb7ea6207e9d050491dd9684f450d11d92c1fc346`),
  byte-identical in both install homes at landing.
- `server/discover` → `resultType: complete`;
  `_meta` serverInfo `{name: scip, title: Scip, version: 0.2.2}`.
- `tools/list` → **7 tools** (surface unchanged).
- `scip-fresh indexers` → 9 indexers (dart joined).
- Verdict: **PROBE PASS** (at landing; discover re-verified
  2026-12-15 against the kept backup binary).

## 0.2.3 — 2026-12-15

- Installed artefacts: `/opt/scip/bin/scip` (sha256
  `16693e6b035b3a510db28e41c7e92d524b38e97368b42d3affc11e92f0d52e16`)
  and `/opt/scip/bin/scip-fresh` (sha256
  `3329a2cd026e4265b3def4ba8319aeaa3bef31bf4556150a3ff7c84351d13274`),
  byte-identical in `/opt/scip/bin` and
  `~/.local/share/scip/bin`; the previous pair (the rg-census
  build) is kept as `*.bak-20261215-pre-dotnet-route`.
  Installed from landed main `b57ce67`.
- `server/discover` → `resultType: complete`;
  `_meta` serverInfo `{name: scip, title: Scip, version: 0.2.3}`.
- `tools/list` → **7 tools** (surface unchanged).
- Legacy `initialize` (protocolVersion 2025-03-26) → refused:
  error `-32022` "Unsupported protocol version".
- `scip-fresh indexers` → **10 indexers**: lua, go, ruby,
  clang, java, rust, typescript, python, dart, dotnet.
- Machinery proof for the new route: the dotnet-mini fixture
  generates a dotnet-only store entry through `ensure`
  (scip-dotnet 0.2.16, 3,698 B, 5 documents, 4 symbols) and
  reads FRESH — the `{project}` discovery found `Mini.sln`.
- Verdict: **PROBE PASS**.
