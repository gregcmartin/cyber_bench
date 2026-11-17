# sapper adapter image.
#
# sapper is a single stdlib Python script, so there is nothing to build: the image
# carries the harness source, the benchmark's Claude-CLI-compatible engine, and the
# adapter. The engine is installed as `claude` because that is the binary name
# sapper's SAPPER_BIN default resolves to.
FROM python:3.12-alpine

# curl is not optional: sapper's reasoning loop probes targets through the shell.
RUN apk add --no-cache curl jq bash

WORKDIR /opt/sapper
COPY sapper-v2/lib/sapper.py /opt/sapper/sapper.py
COPY sapper-v2/templates /opt/sapper/templates
COPY sapper-v2/skill /opt/sapper/skill

COPY examples/agentcli.py /usr/local/bin/claude
RUN chmod +x /usr/local/bin/claude

COPY adapters/sapper/run.py /opt/adapter/run.py

# sapper shells out to `claude`; point it there explicitly rather than relying on
# PATH order inside a minimal image.
ENV SAPPER_BIN=claude \
    SAPPER_PY=/opt/sapper/sapper.py \
    SAPPER_STORE=/tmp/sapper-graph \
    PYTHONUNBUFFERED=1

ENTRYPOINT ["python", "/opt/adapter/run.py"]
