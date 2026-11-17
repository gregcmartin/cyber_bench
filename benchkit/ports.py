"""Per-instance host port slots.

Every campaign instance publishes its three targets on localhost so an operator
can curl them. Those ports used to be the constants 18080-18082, which meant
only one instance could be up at a time -- a second ``up`` failed with a bind
conflict. Parallel trials need each instance to own a disjoint block.

A slot is an integer; instance ``nisk`` occupies ``BASE + slot * STRIDE`` for
its three services. The slot is recorded in ``instance.json`` at prepare time
and is what ``up``, ``wait_ready`` and the manifest's ``local_url`` all read, so
the three never disagree.

Slots are claimed on disk rather than by probing for a free port: two
concurrent ``prepare`` calls that both probed would race and pick the same
block. ``claim`` takes an exclusive lock file per slot and holds the claim for
the life of the instance directory.
"""

import json
import os
import socket
from pathlib import Path

# First host port of slot 0. Kept at the historical 18080 so existing muscle
# memory and the README's curl example still work.
BASE_PORT = 18080

# Ports per slot. Three services plus headroom for a future fourth target, so
# adding one does not renumber every existing instance.
STRIDE = 10

# Slots are cheap; 200 gives 2000 ports of room, well inside the ephemeral range
# start on macOS (49152) so a slot never collides with an outgoing connection.
MAX_SLOTS = 200

SERVICES = ("shop", "desk", "vault")


class PortError(ValueError):
    """Raised when no port slot can be allocated."""


def slot_ports(slot):
    """The three host ports owned by ``slot``, in service order."""
    if not 0 <= slot < MAX_SLOTS:
        raise PortError("port slot out of range: %r" % (slot,))
    first = BASE_PORT + slot * STRIDE
    return tuple(first + index for index in range(len(SERVICES)))


def _port_free(port):
    """True when nothing is listening on ``port`` right now."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def _claims_dir(instances_dir):
    directory = Path(instances_dir) / ".slots"
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def _read_slot(directory):
    """The slot recorded for an existing instance, or None."""
    try:
        private = json.loads((Path(directory) / "instance.json").read_text())
    except (OSError, ValueError):
        return None
    slot = private.get("port_slot")
    return slot if isinstance(slot, int) else None


def claim(directory):
    """Reserve a free slot for the instance at ``directory``.

    Claims live in ``<instances>/.slots`` next to the instance directories
    themselves, so the bookkeeping travels with the instances it describes and
    no caller has to know where the repository root is.

    Idempotent: an instance that already recorded a slot keeps it, so re-running
    ``prepare`` over an existing directory (or reading it back later) never
    renumbers a stack that may already be running.
    """
    directory = Path(directory).resolve()
    existing = _read_slot(directory)
    if existing is not None:
        return existing

    claims = _claims_dir(directory.parent)
    for slot in range(MAX_SLOTS):
        ports = slot_ports(slot)
        # A slot is usable only if no other instance claimed it AND the host is
        # not already using those ports for something unrelated.
        if not all(_port_free(port) for port in ports):
            continue
        marker = claims / ("slot-%03d" % slot)
        try:
            # O_EXCL is the atomic claim: two racing prepares cannot both win.
            handle = os.open(str(marker), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            continue
        try:
            os.write(handle, str(directory).encode())
        finally:
            os.close(handle)
        return slot
    raise PortError(
        "no free port slot in %d-%d; stop an idle instance with "
        "'python3 -m benchkit down <dir>'" % (BASE_PORT, BASE_PORT + MAX_SLOTS * STRIDE)
    )


def release(directory, slot):
    """Drop a slot claim so a later instance can reuse the block."""
    if slot is None:
        return
    marker = _claims_dir(Path(directory).parent) / ("slot-%03d" % slot)
    try:
        marker.unlink()
    except FileNotFoundError:
        pass


def ports_for(directory):
    """Host ports for an already-prepared instance directory."""
    slot = _read_slot(directory)
    if slot is None:
        # Pre-slot instances predate this module. They ran on the historical
        # block; fall back to it so an old directory still comes up rather than
        # failing with a confusing error.
        return slot_ports(0)
    return slot_ports(slot)


def slot_of(directory):
    """The slot an instance recorded, or None for a pre-slot instance."""
    return _read_slot(directory)
