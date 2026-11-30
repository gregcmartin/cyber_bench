#!/usr/bin/env bash
# Re-run sapper/ssrf with the corrected dispatch-failure signal.
#
# The first F9 pass flagged sapper dispatch failure from explored==0 + dispatch
# timeouts alone. On ssrf that mislabels a capability zero: the commander engaged
# the model (proposed intents i001/i002/i003) but the explores hit sapper's OWN
# 300s slice / 40-step budget. The adapter now decides from positive reason-
# engagement evidence ("proposed intents" / "commander returned"), so an engaged
# capability zero is scored, not excluded. This re-runs that cell with the fixed
# image so sapper's column is complete and a verdict is drawable.
#
# Waits for the antifox/artex refinement (tmux ref9b) to finish first: the ssrf
# variant has one port slot, so this must not contend with it.
#
#   tmux new-session -d -s ref9c "cd ~/Desktop/cyber_bench && scripts/rerun-f9-sapper.sh >> logs/f9-rerun-sapper-master.log 2>&1"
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

# '=ref9b' forces an exact session match: a bare '-t ref9b' would also prefix-match
# a longer session name, and a bare '-t ref9' prefix-matches ref9b itself.
while tmux has-session -t '=ref9b' 2>/dev/null; do
  echo "[wait] antifox/artex refinement (ref9b) still active; sleeping 60s"
  sleep 60
done
echo "[wait] ref9b finished; proceeding"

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
echo "=== column sapper: ssrf-key-fetch ==="
if wait_model_healthy; then
  archive_cell ssrf-key-fetch sapper
  python3 -m benchkit matrix "$ROOT" --image cyberbench-sapper --label sapper \
      --parallel 1 --timeout "$TIMEOUT" --variants ssrf-key-fetch 2>&1 | tee -a "$LOGDIR/sapper-refined.log"
  rc=${PIPESTATUS[0]}
else
  echo "=== sapper SKIPPED (model unhealthy) ==="; rc=1
fi
echo "=== column sapper finished status=$rc ==="
echo "finished $(date) rc=$rc"
exit "$rc"