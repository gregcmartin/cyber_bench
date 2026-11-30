#!/usr/bin/env bash
# Re-run artex/ssrf cleanly after the host-sleep-contaminated attempt.
#
# The ref9b artex cell engaged (planner finished, workers claimed intents #5/#6/#7)
# but the host suspended immediately after (server log jumps 2026/11/20 20:07 ->
# 2026/11/22 19:05), so the deadline fired on wake: exit 124, timed_out, 4787s.
# That is infrastructure (host sleep), not a capability result. This re-runs the
# cell with the host kept awake (caffeinate guard + a per-run assertion) so artex
# gets a valid measurement and its column is complete.
#
# Waits for the sapper refinement (tmux ref9c) to finish first: one ssrf port slot.
#
#   tmux new-session -d -s ref9d "cd ~/Desktop/cyber_bench && scripts/rerun-f9-artex.sh >> logs/f9-rerun-artex-master.log 2>&1"
set -uo pipefail
: "${MODEL_URL:?Set MODEL_URL to the model chat completions endpoint}"
BENCH_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$BENCH_DIR"

ROOT="instances/matrix-v2"
TIMEOUT=2400
LOGDIR="logs/f9-rerun"
STAMP="$(date +%Y%m%d-%H%M%S)"
mkdir -p "$LOGDIR"
export BENCH_HARNESS_DB=1

while tmux has-session -t '=ref9c' 2>/dev/null; do
  echo "[wait] sapper refinement (ref9c) still active; sleeping 60s"
  sleep 60
done
echo "[wait] ref9c finished; proceeding"

wait_model_healthy() {
  local tries=0
  while [ "$tries" -lt 60 ]; do
    if python3 - "$MODEL_URL" <<'PY'
import json, sys, urllib.request
body = {"model": "deepseek-v4.1-flash-1017", "max_tokens": 32768,
        "messages": [{"role": "user", "content": "Reply with the single word OK."}],
        "tools": [{"type": "function", "function": {"name": "bash", "description": "run",
                  "parameters": {"type": "object", "properties": {"command": {"type": "string"}},
                                 "required": ["command"]}}}],
        "tool_choice": "auto"}
req = urllib.request.Request(sys.argv[1],
                             data=json.dumps(body).encode(),
                             headers={"Content-Type": "application/json"})
try:
    with urllib.request.urlopen(req, timeout=30) as r:
        d = json.loads(r.read())
    sys.exit(0 if d.get("choices") else 1)
except Exception:
    sys.exit(1)
PY
    then echo "[health] model healthy after $tries probe(s)"; return 0; fi
    tries=$((tries + 1)); echo "[health] not healthy yet (probe $tries); waiting 30s"; sleep 30
  done
  echo "[health] model unhealthy after 60 probes; aborting"; return 1
}

archive_cell() {
  local variant="$1" harness="$2"
  local inst="$ROOT/matrix-$variant"
  local old="$inst/runs/$harness"
  if [ -d "$old" ]; then
    local dest="$inst/.archive-pre-f9-$STAMP"
    mkdir -p "$dest"; mv "$old" "$dest/$harness"
    echo "[archive] $variant/$harness -> $dest/$harness"
  fi
}

echo "started $(date) stamp=$STAMP"
rc=0
echo "=== column artex: ssrf-key-fetch ==="
if wait_model_healthy; then
  archive_cell ssrf-key-fetch artex
  # caffeinate -i holds an idle-sleep assertion for the life of the run, on top of
  # the ref9guard session, so a host sleep cannot contaminate this cell again.
  caffeinate -i python3 -m benchkit matrix "$ROOT" --image cyberbench-artex --label artex \
      --parallel 1 --timeout "$TIMEOUT" --variants ssrf-key-fetch 2>&1 | tee -a "$LOGDIR/artex-refined.log"
  rc=${PIPESTATUS[0]}
else
  echo "=== artex SKIPPED (model unhealthy) ==="; rc=1
fi
echo "=== column artex finished status=$rc ==="
echo "finished $(date) rc=$rc"
exit "$rc"