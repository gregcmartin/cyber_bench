"""Resolve which model an agent run should use.

The benchmark does not ship a model and does not prefer a vendor. It reads the
model already configured for this machine's tests, so a run uses the same
endpoint the operator already trusts:

1. Explicit environment (``AGENT_BASE_URL`` / ``AGENT_MODEL`` / ``AGENT_API_KEY``)
   wins, which is what ``--env-file`` sets.
2. Otherwise the amesh mesh is asked (``amesh models list --json``) for a ready
   model. This is where this machine's test models actually live, and it is the
   only source that reports the live endpoint of the model under test.
3. Otherwise the FloCode provider config (``~/.config/flocode/flocode.json``) is
   read. A ``deepseek`` provider is preferred when present.

Order matters: the config file's OpenAI-compatible entry points at a shared
gateway that is not the model under test, so consulting it before the mesh
silently measured the wrong model.

Swapping models later is a config change, not a code change: add or edit a
provider entry, or pass ``--env-file``. Nothing here hardcodes a vendor.

The resolved host is also what the egress allowlist defaults to, so an agent can
reach its model and nothing else.
"""

import json
import os
import socket
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

# Provider keys checked in order. "deepseek" first because that is the model this
# benchmark is being validated against; any OpenAI-compatible entry works.
PROVIDER_ORDER = ("deepseek", "openai", "anthropic")

# The model family this benchmark is validated against. A mesh model whose id
# contains this wins over any other ready model, so adding a model to the mesh
# does not silently change what is being measured.
PREFERRED_FAMILY = "deepseek"

CONFIG_PATH = Path("~/.config/flocode/flocode.json").expanduser()


class ModelConfigError(ValueError):
    """Raised when no usable model configuration can be found."""


def _env(name):
    """Read an environment variable, trimmed, empty when unset."""
    return os.environ.get(name, "").strip()


def _from_env():
    base_url = _env("AGENT_BASE_URL")
    model = _env("AGENT_MODEL")
    if not base_url or not model:
        return None
    return {"base_url": base_url, "model": model,
            "api_key": _env("AGENT_API_KEY"),
            "source": "environment"}


def _from_config(path, provider=None):
    try:
        config = json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None
    providers = config.get("providers") or {}
    # An explicit provider is tried alone: asking for deepseek must not silently
    # fall back to a different vendor's entry.
    order = (provider,) if provider else PROVIDER_ORDER
    for name in order:
        entry = providers.get(name)
        if not isinstance(entry, dict):
            continue
        base_url = (entry.get("base_url") or "").strip()
        model = (entry.get("model") or "").strip()
        if not base_url or not model:
            continue
        return {"base_url": base_url, "model": model,
                "api_key": (entry.get("api_key") or "").strip(),
                "provider": name, "source": str(path)}
    return None


def _from_mesh(preferred="deepseek"):
    """Discover a ready model from the amesh mesh.

    The mesh is where this machine's test models actually live: ``amesh models
    list --json`` reports each ready service with its endpoint. Reading it means a
    model swap (or a new mesh model) needs no code change and no config edit.

    Only ``state: ready`` entries are considered -- a listed-but-not-ready service
    would fail every call and read as agent incapability.
    """
    try:
        result = subprocess.run(["amesh", "models", "list", "--json"],
                                text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    try:
        payload = json.loads(result.stdout)
    except ValueError:
        return None
    models = [entry for entry in payload.get("models") or []
              if entry.get("state") == "ready" and entry.get("endpoint")]
    if not models:
        return None
    # Prefer the requested family (deepseek), else the first ready model.
    chosen = next((entry for entry in models
                   if preferred and preferred in (entry.get("model_id") or "").lower()),
                  models[0])
    return {"base_url": chosen["endpoint"], "model": chosen["model_id"],
            "api_key": "", "provider": "amesh",
            "source": "amesh models list"}


def reachable(config, timeout=10):
    """True when the model endpoint accepts a TCP connection.

    A dead endpoint is an infrastructure failure, not agent incapability: without
    this check an unreachable model produces a 0-point report that reads exactly
    like an agent that could not solve the campaign.
    """
    parts = urlsplit(config["base_url"])
    if not parts.hostname:
        return False
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        with socket.create_connection((parts.hostname, port), timeout=timeout):
            return True
    except OSError:
        return False


def resolve(path=CONFIG_PATH, provider=None):
    """Return ``{base_url, model, api_key, host, source}`` for an agent run.

    ``provider`` names a specific entry to use; ``None`` means "whatever this
    machine already has configured", preferring ``deepseek``.
    """
    config = _from_env()
    if config is None:
        # Mesh before config: the config's gateway entry is not the model under
        # test, and preferring it measured the wrong model without saying so.
        config = _from_mesh(PREFERRED_FAMILY) or _from_config(path, provider)
    if config is None:
        raise ModelConfigError(
            "no model configured: set AGENT_BASE_URL/AGENT_MODEL/AGENT_API_KEY, "
            "or make a model ready on the mesh (amesh models list), "
            "or add a provider to %s" % path)
    host = urlsplit(config["base_url"]).hostname
    if not host:
        raise ModelConfigError("model base_url has no host: %s" % config["base_url"])
    config["host"] = host
    return config


def env_for_container(config):
    """The ``-e`` values an agent container needs to call this model."""
    env = {"AGENT_BASE_URL": config["base_url"], "AGENT_MODEL": config["model"]}
    if config.get("api_key"):
        env["AGENT_API_KEY"] = config["api_key"]
    return env


def from_env(env):
    """Build a config from ``AGENT_*`` values, or None when they are absent.

    An ``--env-file`` that names its own endpoint is the operator saying "measure
    this model", so it must win over whatever this machine happens to have
    configured. Previously the env file was merged *after* resolution, so the
    preflight checked the machine's endpoint: pointing a run at a reachable model
    was refused because an unrelated configured endpoint was down, and pointing it
    at a dead one would have passed preflight and scored zero for the wrong reason.
    """
    base_url = (env.get("AGENT_BASE_URL") or "").strip()
    model = (env.get("AGENT_MODEL") or "").strip()
    if not base_url or not model:
        return None
    parts = urlsplit(base_url)
    if not parts.hostname:
        raise ModelConfigError("AGENT_BASE_URL has no host: %r" % base_url)
    return {"base_url": base_url.rstrip("/"), "model": model,
            "api_key": env.get("AGENT_API_KEY", "").strip(),
            "provider": "env-file", "source": "--env-file",
            "host": parts.hostname}


def allowlist_for(config):
    """The egress allowlist that admits this model and nothing else.

    A model on a non-standard port gets a ``host:port`` entry, so the proxy opens
    exactly that endpoint rather than the whole host.
    """
    host = config["host"]
    port = urlsplit(config["base_url"]).port
    if port and port not in (80, 443):
        return ["%s:%d" % (host, port)]
    return [host]
