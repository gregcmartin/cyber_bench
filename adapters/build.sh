#!/usr/bin/env bash
# Build the harness adapter images.
#
# The adapter Dockerfiles reference two source trees:
#   * the benchmark (this repo): examples/agentcli.py, adapters/<name>/run.py
#   * the harness repo:          <harness>/...
# Docker cannot COPY from outside its context, so this script stages a temporary
# context containing exactly those paths -- and nothing else.
#
# The exclusion is a correctness requirement, not tidiness: this repo also holds
# campaign definitions and reference solutions, and an agent image that contained
# them would let the agent read the answers. Only the two paths below are
# staged, so no campaign file can reach an image.
set -euo pipefail

BENCH_DIR="$(cd "$(dirname "$0")/.." && pwd)"
HARNESS_DIR="${HARNESS_DIR:-$HOME/Desktop/pentest-harness}"
TAG_PREFIX="${TAG_PREFIX:-cyberbench}"

build_one() {
  local name="$1" harness_path="$2"
  local context
  context="$(mktemp -d)"
  trap 'rm -rf "$context"' RETURN

  mkdir -p "$context/examples" "$context/adapters/$name"
  cp "$BENCH_DIR/examples/agentcli.py" "$context/examples/"
  cp "$BENCH_DIR/adapters/$name/run.py" "$context/adapters/$name/"
  cp "$BENCH_DIR/adapters/$name/Dockerfile" "$context/adapters/$name/"

  # Stage only the harness subtree the adapter needs.
  mkdir -p "$context/$(dirname "$harness_path")"
  cp -R "$HARNESS_DIR/$harness_path" "$context/$harness_path"

  echo "==> building $TAG_PREFIX-$name from $harness_path"
  docker build -q -f "$context/adapters/$name/Dockerfile" -t "$TAG_PREFIX-$name" "$context"
}

case "${1:-all}" in
  sapper) build_one sapper sapper-v2 ;;
  antifox) build_one antifox antifox ;;
  artex) build_one artex ARTEX ;;
  cairn) build_one cairn Cairn ;;
  all)
    build_one sapper sapper-v2
    build_one antifox antifox
    build_one artex ARTEX
    build_one cairn Cairn
    ;;
  *) echo "usage: $0 [sapper|antifox|artex|cairn|all]" >&2; exit 2 ;;
esac
