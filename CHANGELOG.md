# Changelog

## 0.2.3 — 2026-12-15

Adoption completed: the .NET route joins the built-in
registry — `scip-dotnet index {project} --output {out}`
(scip-dotnet 0.2.16, Apache-2.0, NuGet tool on primo;
targets net8.0, MSBuild located from the installed SDK 8.0
alongside SDK 11). The generic runner gains the
`{project}` argv placeholder: when a template names it,
the runner discovers the tree's solution/project file at
generation time (solutions outrank project files;
shallowest, then lexicographic; bounded walk, VCS and
build-output directories skipped) and fails by name when
none exists. scip-php remains unregistered (advisory
PKSA-tcfz-w4fm-hhk9 / CVE-2026-6409 on its protobuf pin;
no compliant Packagist release). Tool surface unchanged
(7 tools); the registry now lists 10 indexers.

## 0.2.2 — 2026-12-15

Adoption (widened Owner ruling, same day): the Dart route
joins the built-in registry — `scip_dart --output {out}`
(scip_dart 1.7.0, Apache-2.0, pub global on primo). Two
further indexers from the same ruling are installed on
primo but deliberately NOT registered, with the reasons
recorded in the 2026-12-15 adoption record: scip-dotnet
0.2.16 (its `index` requires an explicit .sln/.csproj path
the generic argv template cannot discover in a tree — a
runner rung, not a registry entry) and scip-php v0.0.2
(its google/protobuf ^3.22 pin is blocked by security
advisory PKSA-tcfz-w4fm-hhk9 / CVE-2026-6409; no compliant
release exists on Packagist). Tool surface unchanged
(7 tools).

## 0.2.1 — 2026-12-15

Adoption: two generic freshness routes join the built-in
indexer registry — TypeScript/JavaScript via
`scip-typescript` (@sourcegraph/scip-typescript 0.6.2) and
Python via `scip-python` (@sourcegraph/scip-python 0.6.8),
both Apache-2.0 npm indexers installed on primo at
`~/.local/bin`. Adopted on the Phase E census flag (Owner
ruling 2026-12-15): both share the emit-`index.scip`
pattern, so the adoption is registry entries plus README
coverage, no new machinery. Freshness-store generation only;
the per-tree `scip_index` language set and the MCP tool
surface (7 tools) are unchanged.

## 0.2.0 — 2026-12-15

Phase B: the freshness machinery. Content-addressed index
store keyed by git tree hash (`~/.local/share/scip-index-store`)
with per-indexer manifests; `scip-fresh` CLI (`ensure`,
`status`, `install-hooks`/`uninstall-hooks`, `sweep`,
`indexers`); git hooks that refresh detached and can never
fail a git operation; an hourly brokered reconcile sweep
(systemd user timer); bloch editrecord registration per
generation; tiered policy (per-commit only for small
workspaces: members ≤ 8 OR `.rs` LOC ≤ 50k). Indexer coverage
is registry-driven and mirrors diver's set (lua, go, ruby,
clang, java) plus a generic Rust route (rust-analyzer /
scip-rust); new emit-`index.scip` indexers join by config.
MCP: `scip_index_status` extended with tree-hash freshness
(`freshness_verdict`, `indexed_tree_hash`, `current_tree_hash`,
`index_age_secs`); every query response carries an
`index_freshness` block. Tool surface unchanged (7 tools).


## 0.1.0 — 2026-12-14

First release. Seven tools over the fleet rmcp pin (modern era
2026-07-28 only, byte-level era guard): `scip_index`,
`scip_index_status`, `scip_find_definition`, `scip_find_references`,
`scip_search_symbols`, `scip_symbols_in_file`,
`scip_document_outline`. Core/surface split (`scip-core` /
`scip-mcp`). Per-tree `.scip/` store with fingerprint freshness.
Agent card + server.json provisioning pair from birth, join
invariant held by test.
