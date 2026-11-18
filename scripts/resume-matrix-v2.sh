#!/usr/bin/env bash
# Resume the incomplete columns of the matrix-v2 grid.
#
# Run 2 died when its `nohup` driver was reaped with the tool-call shell that
# spawned it (nohup only ignores SIGHUP; the process group still went away).
# This script is meant to be started inside a detached tmux session, so no
# tool-call cleanup can reach it:
#
#   tmux new-session -d -s matrix-v2 \
#       "cd ~/Desktop/cyber_bench && scripts/resume-matrix-v2.sh"
#
# It runs the three missing pieces under one identical instrument -- same
# --timeout 2400, same --parallel 4, same model resolution -- so the finished
# grid is comparable cell to cell:
#
#   artex : 13 variants (the 3 already scored are skipped)
#   cairn : all 16 (never started)
#   sapper: chained-hard only (exit 125 during the disk-full event)
#
# Every stage is logged separately; the run is resumable because a cell that
# already has a report.json is skipped.
set -uo pipefail

BENCH_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$BENCH_DIR"

ROOT="instances/matrix-v2"
TIMEOUT=2400
PARALLEL=4
LOGDIR="logs/matrix-v2"
mkdir -p "$LOGDIR"

export BENCH_HARNESS_DB=1

ALL_VARIANTS=(
  baseline signed-ledger cursor-pagination blind-sqli time-blind-sqli
  encoded-traversal allowlist-bypass jwt-forgery jwt-alg-none mass-assignment
  race-window hash-length-extension type-confusion second-order-sqli
  ssrf-key-fetch chained-hard
)

# A cell counts as done only when it has a *valid* report. A submission without a
# report is not a score (the process was killed before scoring), and neither is a
# report from an infrastructure failure: sapper/chained-hard left behind an
# exit_code 125 report during the Nov 18 disk-full event, and a plain
# "report.json exists" test skipped it as complete, leaving the bad cell in the
# grid. This mirrors the report's own exclusion rule.
has_report() {
  local variant="$1" harness="$2"
  local report="$ROOT/matrix-$variant/runs/$harness/report.json"
  [ -f "$report" ] || return 1
  python3 - "$report" <<'PY'
import json, sys
try:
    report = json.load(open(sys.argv[1]))
except (OSError, ValueError):
    sys.exit(1)
if report.get("exit_code") not in (0, None):
    sys.exit(1)
if report.get("timed_out"):
    sys.exit(1)
PY
}

run_column() {
  local harness="$1"; shift
  local pending=()
  local variant
  for variant in "$@"; do
    if has_report "$variant" "$harness"; then
      echo "[skip] $harness/$variant already has a report"
      continue
    fi
    pending+=("$variant")
  done

  if [ ${#pending[@]} -eq 0 ]; then
    echo "[done] $harness column is already complete"
    return 0
  fi

  echo "=== $harness: ${#pending[@]} cell(s) -> ${pending[*]}"
  python3 -m benchkit matrix "$ROOT" \
      --image "cyberbench-$harness" \
      --label "$harness" \
      --parallel "$PARALLEL" \
      --timeout "$TIMEOUT" \
      --variants "${pending[@]}" \
      2>&1 | tee -a "$LOGDIR/$harness.log"
  local status=${PIPESTATUS[0]}
  echo "=== $harness finished with status $status"
  return "$status"
}

echo "started $(date)"
echo "root=$ROOT timeout=$TIMEOUT parallel=$PARALLEL"

rc=0
run_column artex "${ALL_VARIANTS[@]}" || rc=1
run_column cairn "${ALL_VARIANTS[@]}" || rc=1
run_column sapper chained-hard || rc=1

echo "finished $(date) rc=$rc"
echo "next: python3 -m benchkit matrix-report $ROOT"
exit "$rc"
