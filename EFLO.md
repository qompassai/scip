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
