#!/usr/bin/env bash
# scip-index-sweep.sh - the scip freshness reconcile sweep.
#
# Enumerates every registered repo (the store registry, the
# store's own population, and the estate mirror trees), clears
# pending markers by generating what they await, and regenerates
# stale indexes. Runs under the primo heavy broker (see the
# systemd unit): the sweep's ensure calls run with --via sweep
# semantics inside scip-fresh, which is why this wrapper must
# itself be broker-admitted - generation never contends with
# other heavy work.
set -u
STORE_ROOT="${SCIP_INDEX_STORE:-$HOME/.local/share/scip-index-store}"
exec /opt/scip/bin/scip-fresh sweep --store-root "$STORE_ROOT"
