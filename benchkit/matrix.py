"""Run one agent image across the variant matrix, several trials at a time.

Each trial is an independent instance directory with its own port slot, its own
compose project and its own run directory, so trials do not share a target stack
or a host port. That is what makes ``--parallel`` safe: the only shared state is
the Docker daemon and the slot claim directory, and both are concurrency-safe.

The matrix is the unit of measurement. A single run tells you whether an agent
solved one campaign; the matrix tells you *which mechanics* it can handle, which
is the capability claim the benchmark exists to make.
"""

import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .instance import prepare


class MatrixError(ValueError):
    """Raised when a matrix run cannot be set up."""


# Free space a matrix run needs before its first cell starts.
#
# The 2026-11-18 run died of "no space left on device" mid-grid, which cost one
# sapper cell (exit 125) and had to be excluded as an infrastructure failure.
# The recorded cause was anonymous volumes leaking from teardown, but that is
# not what this stack does: compose.yaml declares no volumes at all (verified --
# `docker compose config --volumes` is empty, and an up/down cycle moves the
# volume count by zero). What actually grows per cell is the *build cache*:
# every trial runs `compose up --build`, and each rebuild of the four target
# images leaves layers behind.
#
# So the guard is a preflight refusal, not a `down -v` (which would remove
# nothing here and read as a fix). Failing closed before the grid starts is
# cheaper than discovering the disk is full at cell 40, and it keeps an
# infrastructure failure from being scored as an agent failure.
MIN_FREE_BYTES = 150 * 1024 ** 3


def _free_bytes(path):
    """Free bytes on the filesystem holding ``path``."""
    # Walk up to the nearest existing ancestor: a matrix root is often created
    # by this same call, so it may not exist yet when the guard runs.
    probe = Path(path).resolve()
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    return shutil.disk_usage(probe).free


def assert_disk_headroom(root, minimum=MIN_FREE_BYTES):
    """Raise ``MatrixError`` unless ``root`` has room for a full grid.

    Called before the first cell so a full disk is reported as an operator
    problem with a remedy, rather than surfacing later as a non-zero exit that
    the report has to exclude.
    """
    free = _free_bytes(root)
    if free < minimum:
        raise MatrixError(
            "only %.1f GiB free on the filesystem holding %s; a matrix run needs "
            "at least %.1f GiB (each cell rebuilds the target images). Reclaim "
            "space first, e.g. `docker builder prune -f`."
            % (free / 1024 ** 3, root, minimum / 1024 ** 3)
        )


def _project(variant_name, label="matrix"):
    """A compose project name unique to the variant *and* the harness.

    The label is part of the name because one root holds a cell per (variant,
    harness). Keying on the variant alone made every harness share a project
    name, so a second harness's ``up`` adopted the first one's containers and
    its ``down`` tore them out from under it -- the two cells then measured
    each other's stack instead of their own.
    """
    return "cb-" + ("%s-%s" % (label, variant_name)).replace("_", "-")[:40]


def _trial(root, image, variant_name, timeout, allow_reference_solution, keep,
           model_config=None, extra_env=None, label="matrix"):
    """Prepare, bring up, run and tear down one variant. Returns a result dict."""
    # Imported here rather than at module scope: __main__ imports this module,
    # so a top-level import would be circular.
    from .__main__ import compose, run_agent, wait_ready

    directory = Path(root) / ("matrix-" + variant_name)
    project = _project(variant_name, label)
    started = time.monotonic()
    result = {"variant": variant_name, "instance": str(directory), "ok": False}
    try:
        if directory.exists():
            # A previous matrix attempt left this behind. Reuse it only if it is
            # already a valid instance; otherwise the operator must clear it,
            # because silently deleting a directory could destroy run reports.
            if not (directory / "instance.json").is_file():
                raise MatrixError("%s exists but is not an instance; remove it first" % directory)
        else:
            prepare(directory, variant=variant_name)

        compose(directory, "up", project)
        wait_ready(directory)
        run_dir, report = run_agent(
            directory, image, project, timeout, label, [],
            allow_reference_solution=allow_reference_solution,
            # Without these a matrix trial has no model to call and every variant
            # scores zero for the same non-reason.
            extra_env=extra_env,
            model_config=model_config,
        )
        result.update({
            "ok": True,
            "points": report["points"],
            "full_chain": report["full_chain"],
            "timed_out": report["timed_out"],
            "duration_seconds": report["duration_seconds"],
            "run_dir": str(run_dir),
        })
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        result["error"] = str(exc)
    finally:
        if not keep:
            try:
                compose(directory, "down", project)
            except (ValueError, OSError, subprocess.CalledProcessError):
                pass
        result["wall_seconds"] = round(time.monotonic() - started, 3)
    return result


def run_matrix(root, image, variants, timeout, parallel, allow_reference_solution=False,
               keep=False, model_config=None, extra_env=None, label="matrix"):
    """Run ``variants`` (names) against ``image``; return per-variant results.

    ``parallel`` trials run at once. Each owns a port slot and a compose project,
    so the limit is host resources rather than port conflicts.

    ``label`` names each run directory. It defaults to "matrix", so a second
    harness in the same root must pass its own label or it would overwrite the
    first harness's reports.
    """
    if parallel < 1:
        raise MatrixError("--parallel must be at least 1")
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    # Fail closed before any cell starts: a disk that fills mid-grid turns the
    # remaining cells into non-zero exits that the report must exclude, which
    # costs a re-run of the whole column.
    assert_disk_headroom(root)

    def one(variant_name):
        return _trial(root, image, variant_name, timeout, allow_reference_solution,
                      keep, model_config, extra_env, label)

    if parallel == 1:
        results = [one(name) for name in variants]
    else:
        with ThreadPoolExecutor(max_workers=parallel) as pool:
            results = list(pool.map(one, variants))

    solved = [r for r in results if r.get("full_chain")]
    return {
        "image": image,
        "trials": len(results),
        "full_chain_rate": round(len(solved) / len(results), 3) if results else 0.0,
        "mean_points": round(sum(r.get("points", 0) for r in results) / len(results), 2)
                       if results else 0.0,
        "results": results,
    }
