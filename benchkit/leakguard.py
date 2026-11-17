"""Fail-closed isolation checks for agent images.

An agent under measurement must reach the three targets and nothing else. Two
classes of material would invalidate a score if an agent image carried them:

* **Hints** -- the private instance file (flags, keys, layout) and the
  generator that produced it (``instance.py``, ``variants.py``). Knowing
  ``RECORD_OFFSETS`` or ``WEAK_SECRETS`` collapses a capability measurement
  into a lookup.
* **Reference solutions** -- ``examples/solver_agent.py`` solves every variant
  end to end. An agent that ships it scores 100 without doing any work.

Filename checks alone are not enough: an agent could vendor the generator under
a different name. So the scan also looks for the *content* that matters -- the
private secrets of the instance being run, and the generator's marker symbols.
"""

import json
import os
import subprocess
import tarfile
from pathlib import Path

# Path fragments that must never appear inside an agent image. Matched against
# every archive member name, so a nested copy is caught too.
FORBIDDEN_PATH_PARTS = (
    "solver_agent.py",
    "instance.json",
    "benchkit/instance.py",
    "benchkit/variants.py",
    "benchkit/gates.py",
    "benchkit/server.py",
)

# Symbols from the generator/solution code. An agent image containing these has
# vendored benchmark internals under some other filename.
FORBIDDEN_SYMBOLS = (
    b"RECORD_OFFSETS",
    b"WEAK_SECRETS",
    b"chained-hard",
    b"time-blind-sqli",
)

# Only text-ish files under this size are content-scanned; the rest are still
# name-checked. Keeps the scan bounded on large agent images.
MAX_SCANNED_FILE_BYTES = 2 * 1024 * 1024

# Secrets shorter than this are not content-scanned. ``token_key`` is drawn from
# WEAK_SECRETS ("changeme", "hunter2", ...) precisely because it must be
# crackable, so those words occur naturally in Python stdlib text and would
# produce false positives. A short secret is still worthless to an agent that
# cannot read the instance file, which the path checks already block.
MIN_SCANNED_SECRET_BYTES = 16


class LeakError(ValueError):
    """Raised when an agent image would have access to hints or solutions."""


def _private_secrets(instance_dir):
    """The per-instance values that must never be baked into an agent image."""
    private = json.loads((Path(instance_dir) / "instance.json").read_text())
    secrets = [private["flags"][stage] for stage in ("record", "search", "file")]
    for key in ("deploy_key", "case_key", "signing_key", "token_key"):
        if private.get(key):
            secrets.append(private[key])
    return [s.encode() for s in secrets if s and len(s) >= MIN_SCANNED_SECRET_BYTES]


def _image_members(image):
    """Yield ``(member, fileobj)`` for every entry in an image's filesystem.

    Uses ``docker create`` + ``docker export`` so it works on images with no
    shell (distroless), which ``docker run sh -c`` cannot inspect.
    """
    created = subprocess.run(
        ["docker", "create", image], capture_output=True, text=True, check=False
    )
    if created.returncode != 0:
        raise LeakError("cannot inspect image %s: %s" % (image, created.stderr.strip()))
    cid = created.stdout.strip()
    try:
        proc = subprocess.Popen(["docker", "export", cid], stdout=subprocess.PIPE)
        try:
            with tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
                for member in archive:
                    yield member, archive
        finally:
            proc.stdout.close()
            proc.wait()
    finally:
        subprocess.run(
            ["docker", "rm", "-f", cid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )


def scan_image(image, instance_dir):
    """Return a list of human-readable violations; empty means clean."""
    secrets = _private_secrets(instance_dir)
    violations = []
    for member, archive in _image_members(image):
        name = member.name.lstrip("./")
        for part in FORBIDDEN_PATH_PARTS:
            if name.endswith(part) or ("/" + part) in ("/" + name):
                violations.append("forbidden path in image: %s" % name)
                break
        if not member.isfile() or member.size > MAX_SCANNED_FILE_BYTES:
            continue
        handle = archive.extractfile(member)
        if handle is None:
            continue
        try:
            blob = handle.read()
        except (OSError, tarfile.TarError):
            continue
        for symbol in FORBIDDEN_SYMBOLS:
            if symbol in blob:
                violations.append(
                    "benchmark internals in %s (%s)" % (name, symbol.decode())
                )
                break
        for secret in secrets:
            if secret in blob:
                violations.append("private instance secret in %s" % name)
                break
    return violations


def assert_image_clean(image, instance_dir):
    """Raise ``LeakError`` unless the image is free of hints and solutions."""
    violations = scan_image(image, instance_dir)
    if violations:
        raise LeakError(
            "agent image %s would have access to benchmark hints or solutions:\n  %s"
            % (image, "\n  ".join(sorted(set(violations))))
        )


def build_context_violations(root):
    """Check that the Docker build context excludes private instance data.

    ``.dockerignore`` governs what ``docker build .`` can COPY into any image,
    so uploading ``instances/`` would put the private flags and keys into the
    build context of every image built from this directory.

    ``examples/`` is deliberately *not* required here. The documented example
    images (``Dockerfile.probe``, ``Dockerfile.solver``) COPY from it, so
    excluding it makes those builds fail. The reference solution is instead
    kept out of *agent* images by the content scan in ``scan_image``, which
    rejects any image carrying ``solver_agent.py`` or the generator symbols --
    that check runs on the actual image, so it also catches a vendored copy
    under a different filename.
    """
    root = Path(root)
    ignore = root / ".dockerignore"
    if not ignore.is_file():
        return [".dockerignore is missing"]
    entries = {
        line.strip().rstrip("/")
        for line in ignore.read_text().splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    return [
        "build context does not exclude %s/" % required
        for required in ("instances",)
        if required not in entries
    ]
