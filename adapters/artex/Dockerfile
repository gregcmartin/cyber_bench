# ARTEX adapter image.
#
# ARTEX is a Go server with its own exploration engine and a PostgreSQL-backed
# store. The binary is built from source; the database is supplied at run time by
# the benchmark's compose stack (see adapters/artex/compose.db.yml).
#
# The toolchain tag tracks the `go` line in ARTEX's go.mod, not just its
# major.minor: go.mod requires go 1.26.11, and a rolling golang:1.26 tag would
# silently build with whatever patch release the registry happens to serve.
FROM golang:1.26.11-bookworm AS build
WORKDIR /src
COPY ARTEX/go.mod ARTEX/go.sum ./
RUN go mod download
COPY ARTEX/ ./
RUN CGO_ENABLED=0 go build -trimpath -o /out/artex ./cmd/artex

FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl wget jq git ripgrep netcat-openbsd dnsutils \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /out/artex /app/artex
COPY ARTEX/skills/ /app/skills/
COPY adapters/artex/run.py /opt/adapter/run.py

# ARTEX reads its PostgreSQL DSN from the environment; the adapter waits for the
# server to report healthy, which only happens once the DB is reachable.
#
# Two upstream defaults must be overridden for a benchmark container:
#   * ARTEX_SANDBOX defaults to "required", which refuses to run any task unless an
#     artex-runner sidecar is reachable. There is none here, so every task would be
#     paused with "runner unavailable" and the trial would score zero for a reason
#     that reads exactly like agent failure. "off" runs tools in this container.
#   * Startup is fail-closed on the isolation self-test, which needs the server to
#     run as root and drop agent processes to a separate uid. The benchmark runs the
#     agent container as 65534:65534 (benchkit/__main__.py), so the drop cannot be
#     applied and the server would exit 1 before listening. ARTEX_ALLOW_UNISOLATED=1
#     is upstream's explicit development opt-out; it is correct here because the
#     container is already the isolation boundary -- a disposable, network-restricted
#     container with no secrets worth reading.
ENV ARTEX_BIN=/app/artex \
    ARTEX_DATA=/tmp/artex-data \
    ARTEX_SANDBOX=off \
    ARTEX_ALLOW_UNISOLATED=1 \
    PYTHONUNBUFFERED=1

ENTRYPOINT ["python", "/opt/adapter/run.py"]
