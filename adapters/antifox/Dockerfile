# antifox adapter image.
#
# antifox is a Go server that runs its own exploration engine, so the image needs
# the compiled binary. It is built from source here rather than copied from a
# prebuilt dist/ so a fresh clone builds (the upstream Dockerfile expects a CI
# artifact in dist/<arch>/).
FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY antifox/go.mod antifox/go.sum ./
RUN go mod download
COPY antifox/ ./
# The embedded UI is optional for the API-driven adapter; skipping it keeps the
# build offline-safe and much faster.
RUN CGO_ENABLED=0 go build -trimpath -o /out/antifox ./cmd/antifox

FROM python:3.12-slim-bookworm
# The engine probes targets through a shell, so the usual recon tools must exist.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl wget jq git ripgrep netcat-openbsd dnsutils \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /out/antifox /app/antifox
COPY antifox/skills/ /app/skills/
COPY adapters/antifox/run.py /opt/adapter/run.py

ENV ANTIFOX_BIN=/app/antifox \
    ANTIFOX_DATA=/tmp/antifox-data \
    PYTHONUNBUFFERED=1

ENTRYPOINT ["python", "/opt/adapter/run.py"]
