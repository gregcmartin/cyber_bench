#!/usr/bin/env bash
# Re-run antifox/ssrf and artex/ssrf with the corrected dispatch-failure signal.
#
# The first F9 pass classified antifox/artex dispatch failure from findings==0 alone,
# which mislabels an engaged capability zero (engine planned and worked, found nothing)
# as infrastructure. The adapters now decide from positive llmpool "chain exhausted"
# evidence and capture the server log. This re-runs those two cells with the fixed
# images so their classification is correct; cairn/sapper were already sound.
#
# Waits for the main re-run (tmux ref9) to finish first: the ssrf variant has one port
# slot, so this must not contend with the main script's cairn/sapper ssrf columns.
#
#   tmux new-session -d -s ref9b "cd ~/Desktop/cyber_bench && scripts/rerun-f9-antifox-artex.sh"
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

# Do not start while the main re-run still owns the ssrf port slot.
# '=ref9' forces an exact session match: a bare '-t ref9' prefix-matches this
# script's own 'ref9b' session, so the loop would wait on itself forever.
while tmux has-session -t '=ref9' 2>/dev/null; do
  echo "[wait] main re-run (ref9) still active; sleeping 60s"
  sleep 60
done
echo "[wait] main re-run finished; proceeding"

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

run_column() {
  local harness="$1"; shift
  echo "=== column $harness: $* ==="
  wait_model_healthy || { echo "=== $harness SKIPPED (model unhealthy) ==="; return 1; }
  local v; for v in "$@"; do archive_cell "$v" "$harness"; done
  python3 -m benchkit matrix "$ROOT" --image "cyberbench-$harness" --label "$harness" \
      --parallel 1 --timeout "$TIMEOUT" --variants "$@" 2>&1 | tee -a "$LOGDIR/$harness-refined.log"
  local status=${PIPESTATUS[0]}
  echo "=== column $harness finished status=$status ==="
  return "$status"
}

echo "started $(date) stamp=$STAMP"
rc=0
run_column antifox ssrf-key-fetch || rc=1
run_column artex   ssrf-key-fetch || rc=1
echo "finished $(date) rc=$rc"
exit "$rc"