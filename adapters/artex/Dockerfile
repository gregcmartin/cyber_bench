# ARTEX adapter image.
#
# ARTEX is a Go server with its own exploration engine and a PostgreSQL-backed
# store. The binary is built from source; the database is supplied at run time by
# the benchmark's compose stack (see adapters/artex/compose.db.yml).
FROM golang:1.26-bookworm AS build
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
ENV ARTEX_BIN=/app/artex \
    ARTEX_DATA=/tmp/artex-data \
    PYTHONUNBUFFERED=1

ENTRYPOINT ["python", "/opt/adapter/run.py"]
