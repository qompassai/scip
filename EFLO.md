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
