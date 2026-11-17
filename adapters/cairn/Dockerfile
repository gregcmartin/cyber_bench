# Cairn adapter image.
#
# Cairn is a Python package (server + dispatcher). The dispatcher drives worker
# CLIs, so the image installs Cairn plus the benchmark's Claude-CLI-compatible
# engine on PATH as `claude` -- the binary the `claudecode` worker driver runs.
FROM python:3.12-slim-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl wget jq git ripgrep netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/cairn
COPY Cairn/cairn/ /opt/cairn/
# Installed from the local source tree so the image is reproducible offline.
RUN pip install --no-cache-dir .

COPY examples/agentcli.py /usr/local/bin/claude
RUN chmod +x /usr/local/bin/claude

COPY adapters/cairn/run.py /opt/adapter/run.py

ENV CAIRN_BIN=cairn \
    CAIRN_WORK=/tmp/cairn \
    PYTHONUNBUFFERED=1

ENTRYPOINT ["python", "/opt/adapter/run.py"]
