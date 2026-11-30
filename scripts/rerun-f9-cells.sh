#!/usr/bin/env bash
# Re-measure the cells whose original zero was infrastructure-contaminated, using
# the F9-fixed adapters (which stamp dispatch failures so they are excluded rather
# than scored as capability zeros).
#
# Scope (the only zero-score cells in the grid that lacked engagement evidence):
#   ssrf-key-fetch : antifox, artex, cairn, sapper   (the 0/4 row)
#   blind-sqli     : cairn                           (4 iters, 0 facts, state active)
#   time-blind-sqli: cairn                           (1 iter,  0 facts, state active)
#
# Run by COLUMN (one harness at a time): a variant has a single port slot, so two
# harnesses cannot occupy the same variant instance concurrently. Within a column
# the variants are different instances/port slots and run in parallel -- the same
# instrument as the original grid (columns sequential, --parallel 4, --timeout 2400).
#
# Start inside a detached tmux session so no tool-call cleanup can reach it:
#   tmux new-session -d -s ref9 "cd ~/Desktop/cyber_bench && scripts/rerun-f9-cells.sh"
set -uo pipefail

BENCH_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$BENCH_DIR"

ROOT="instances/matrix-v2"
TIMEOUT=2400
PARALLEL=4
LOGDIR="logs/f9-rerun"
STAMP="$(date +%Y%m%d-%H%M%S)"
mkdir -p "$LOGDIR"

export BENCH_HARNESS_DB=1

: "${MODEL_URL:?Set MODEL_URL to the model chat completions endpoint}"
MODEL="deepseek-v4.1-flash-1017"

# Wait until the model answers a real agent-style request before starting a column.
# The mesh is intermittently unstable; a column launched into a degradation window
# would burn ~35 min and produce dispatch failures. Probe with the same body shape
# the engine sends (tools + large max_tokens) so the check reflects the real path.
wait_model_healthy() {
  local tries=0
  while [ "$tries" -lt 60 ]; do
    if python3 - "$MODEL_URL" "$MODEL" <<'PY'
import json, sys, urllib.request
url, model = sys.argv[1], sys.argv[2]
body = {"model": model, "max_tokens": 32768,
        "messages": [{"role": "user", "content": "Reply with the single word OK."}],
        "tools": [{"type": "function", "function": {"name": "bash", "description": "run",
                  "parameters": {"type": "object", "properties": {"command": {"type": "string"}},
                                 "required": ["command"]}}}],
        "tool_choice": "auto"}
req = urllib.request.Request(url, data=json.dumps(body).encode(),
                             headers={"Content-Type": "application/json"})
try:
    with urllib.request.urlopen(req, timeout=30) as r:
        d = json.loads(r.read())
    sys.exit(0 if d.get("choices") else 1)
except Exception:
    sys.exit(1)
PY
    then
      echo "[health] model healthy after $tries probe(s)"
      return 0
    fi
    tries=$((tries + 1))
    echo "[health] model not healthy yet (probe $tries); waiting 30s"
    sleep 30
  done
  echo "[health] model still unhealthy after 60 probes; aborting column"
  return 1
}

# Move a contaminated run dir OUT of runs/ so the report loader (runs/*/report.json)
# does not re-count the old infrastructure zero as an extra attempt. Archive, never
# delete: the original evidence is kept for the audit trail.
archive_cell() {
  local variant="$1" harness="$2"
  local inst="$ROOT/matrix-$variant"
  local old="$inst/runs/$harness"
  if [ -d "$old" ]; then
    local dest="$inst/.archive-pre-f9-$STAMP"
    mkdir -p "$dest"
    mv "$old" "$dest/$harness"
    echo "[archive] $variant/$harness -> $dest/$harness"
  fi
}

run_column() {
  local harness="$1"; shift
  echo "=== column $harness: $* ==="
  if ! wait_model_healthy; then
    echo "=== column $harness SKIPPED (model unhealthy) ==="
    return 1
  fi
  local variant
  for variant in "$@"; do
    archive_cell "$variant" "$harness"
  done
  python3 -m benchkit matrix "$ROOT" \
      --image "cyberbench-$harness" \
      --label "$harness" \
      --parallel "$PARALLEL" \
      --timeout "$TIMEOUT" \
      --variants "$@" \
      2>&1 | tee -a "$LOGDIR/$harness.log"
  local status=${PIPESTATUS[0]}
  echo "=== column $harness finished status=$status ==="
  return "$status"
}

echo "started $(date) stamp=$STAMP"
echo "root=$ROOT timeout=$TIMEOUT parallel=$PARALLEL"

rc=0
run_column antifox ssrf-key-fetch || rc=1
run_column artex   ssrf-key-fetch || rc=1
run_column cairn   ssrf-key-fetch blind-sqli time-blind-sqli || rc=1
run_column sapper  ssrf-key-fetch || rc=1

echo "finished $(date) rc=$rc"
echo "next: python3 scripts/verify-grid.py $ROOT && python3 -m benchkit matrix-report $ROOT"
exit "$rc"