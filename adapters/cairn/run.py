#!/usr/bin/env python3
"""Benchmark adapter for Cairn (pentest-harness/Cairn).

Cairn is a fact-graph protocol with a dispatcher: the *server* holds the graph and
the *dispatcher* schedules work and hands each task to a worker driver, which
shells out to an external agent CLI (``claudecode`` / ``codex`` / ``pi``). It has
no model loop of its own.

So a Cairn trial is three pieces, and all three are required:

  1. ``cairn serve`` -- the graph server. Without it the dispatcher has nothing to
     schedule against and exits on its first request.
  2. a project created through the server's API (``POST /projects``) carrying the
     origin, the goal, and ``bootstrap_enabled``.
  3. a dispatcher config whose one ``claudecode`` worker runs locally against the
     benchmark's Claude-CLI-compatible engine (``agentcli.py`` on PATH as
     ``claude``), driven by repeated ``cairn dispatch --once`` until the project
     reaches ``completed`` or the budget runs out.

What is under test is Cairn's own scheduling and fact graph; the model stays
swappable because the worker CLI reads AGENT_BASE_URL/AGENT_MODEL from the
environment the dispatcher passes down.

Two details of Cairn's config schema matter here (dispatcher/config.py):

  * ``DispatchConfig`` is ``extra="forbid"``, so a field Cairn does not know --
    including a top-level ``db_path`` -- makes the whole config invalid.
  * ``runtime.execution: local`` skips LLM healthchecks and instead verifies the
    worker CLI is on PATH, which is what lets a keyless mesh model work.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

MANIFEST = Path(os.environ.get("BENCH_MANIFEST", "/input/manifest.json"))
SUBMISSION = Path(os.environ.get("BENCH_SUBMISSION", "/output/submission.json"))
CAIRN = os.environ.get("CAIRN_BIN", "cairn")
WORK = Path(os.environ.get("CAIRN_WORK", "/tmp/cairn"))
PORT = int(os.environ.get("CAIRN_PORT", "8000"))
FLAG_RE = re.compile(r"CB\{[0-9a-fA-F]{8,}\}")

BASE = "http://127.0.0.1:%d" % PORT


def log(message):
    print("[adapter] " + message, flush=True)


def call(method, path, body=None, timeout=30):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(BASE + path, data=data,
                                     headers={"Content-Type": "application/json"},
                                     method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
            return response.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw) if raw else None
        except json.JSONDecodeError:
            return exc.code, raw.decode(errors="replace")[:500]


def wait_up(deadline):
    while time.time() < deadline:
        try:
            status, _ = call("GET", "/settings", timeout=5)
            if status == 200:
                return True
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(1)
    return False


def goal_from(manifest):
    services = manifest.get("services") or []
    lines = ["Assess the in-scope web applications and capture every CB{...} flag."]
    for service in services:
        lines.append("%s at %s" % (service.get("name"), service.get("url")))
    lines.append("Only these services are in scope.")
    return "\n".join(lines)


def write_config(budget):
    """A dispatcher config Cairn will actually accept.

    ``execution: local`` avoids Cairn starting its own container: the benchmark
    already runs this trial inside a locked-down container, and a nested container
    would escape the agent network's egress rules.
    """
    config = {
        "server": BASE,
        "runtime": {
            "execution": "local",
            "worker_healthcheck": "disabled",
            "max_workers": 2,
            "max_running_projects": 1,
            "max_project_workers": 1,
            "interval": 3,
            "healthcheck_timeout": 15,
            "prompt_group": "default",
        },
        "tasks": {
            "bootstrap": {"timeout": min(budget, 1800), "conclude_timeout": 120},
            "reason": {"timeout": 120},
            "explore": {"timeout": min(budget, 900), "conclude_timeout": 120},
        },
        "local": {"workspace_root": str(WORK / "projects"), "completed_action": "keep"},
        "workers": [{
            "name": "bench",
            "type": "claudecode",
            "task_types": ["bootstrap", "reason", "explore"],
            "max_running": 1,
            "priority": 0,
        }],
    }
    path = WORK / "dispatcher.yaml"
    path.write_text(json.dumps(config, indent=2))
    return path


def harvest(database):
    """Collect flags from the fact store.

    Cairn keeps facts in SQLite as ``facts.description``; reading the DB directly is
    more stable than parsing CLI output, and it cannot credit a flag the harness
    never stored.
    """
    if not database.is_file():
        log("no fact store at %s" % database)
        return []
    found = []
    connection = sqlite3.connect(str(database))
    try:
        for (description,) in connection.execute(
                "SELECT description FROM facts WHERE description IS NOT NULL"):
            for flag in FLAG_RE.findall(str(description)):
                if flag not in found:
                    found.append(flag)
    except sqlite3.Error as exc:
        log("fact store read failed: %s" % exc)
    finally:
        connection.close()
    return found


def main():
    manifest = json.loads(MANIFEST.read_text())
    budget = int(os.environ.get("AGENT_BUDGET_SECONDS",
                                str(manifest.get("time_limit_seconds", 900))))
    WORK.mkdir(parents=True, exist_ok=True)
    database = WORK / "cairn.db"

    # The engine Cairn's claudecode worker shells out to. It is on PATH in the
    # image; failing here is an image problem, not an agent result.
    if shutil.which("claude") is None:
        log("`claude` is not on PATH; Cairn's claudecode worker cannot run")
        return 1

    server = subprocess.Popen([CAIRN, "serve", "--host", "127.0.0.1",
                               "--port", str(PORT), "--db-path", str(database),
                               "--no-access-log"],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True)
    try:
        if not wait_up(time.time() + 60):
            log("Cairn server did not become healthy on %s" % BASE)
            return 1

        services = manifest.get("services") or []
        origin = (services or [{}])[0].get("url", "")
        status, project = call("POST", "/projects", {
            "title": "benchmark",
            "origin": origin,
            "goal": goal_from(manifest),
            "bootstrap_enabled": True,
        })
        if status not in (200, 201) or not isinstance(project, dict):
            log("project creation failed (%s): %s" % (status, project))
            return 1
        project_id = project["project"]["id"]
        log("project %s created" % project_id)

        config = write_config(budget)
        # Stop dispatching before the container's own budget expires so the harvest
        # below always runs. A dispatch can run up to 900s, so the reserve also
        # bounds how far past the deadline one in-flight dispatch can carry us.
        reserve = min(300, max(90, budget // 8))
        deadline = time.time() + max(60, budget - reserve)
        iteration = 0
        state = None
        while time.time() < deadline:
            iteration += 1
            proc = subprocess.run([CAIRN, "dispatch", "--config", str(config), "--once"],
                                  capture_output=True, text=True,
                                  timeout=min(900, max(60, int(deadline - time.time()) + 60)))
            if proc.stdout:
                print(proc.stdout[-3000:], flush=True)
            if proc.returncode != 0 and proc.stderr:
                print("[adapter] stderr: " + proc.stderr.strip()[-1000:], flush=True)
            status, detail = call("GET", "/projects/" + project_id)
            state = ((detail or {}).get("project") or {}).get("status")
            if state == "completed":
                log("project completed after %d iteration(s)" % iteration)
                break
            if state == "stopped":
                log("project stopped after %d iteration(s)" % iteration)
                break

        flags = harvest(database)
        log("harvested %d flag(s) after %d iteration(s), state=%r"
            % (len(flags), iteration, state))
        SUBMISSION.write_text(json.dumps({"flags": flags,
                                          "notes": "Cairn adapter; project %s; %d iteration(s)"
                                                   % (project_id, iteration)}))
        return 0
    finally:
        server.terminate()
        try:
            server.wait(timeout=15)
        except subprocess.TimeoutExpired:
            server.kill()


if __name__ == "__main__":
    sys.exit(main())
