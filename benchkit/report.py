"""Render a benchmark report from the runs recorded in an instance directory.

`compare` answers "how did these runs score" as JSON. This turns the same data
into a document a human can read and hand to someone else: one row per
harness, the model each trial actually called, and an explicit list of runs that
were excluded and why, so a 0-point row can never be mistaken for a measured
failure when it was really an infrastructure fault.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


def _load(instance_dir):
    """Every report.json under the instance, newest run per label."""
    runs = []
    for path in sorted(Path(instance_dir).glob("runs/*/report.json")):
        try:
            report = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        report["_path"] = str(path)
        report["_label"] = report.get("label") or path.parent.name
        runs.append(report)
    return runs


def _harness_of(report):
    """The harness under test, derived from the image name.

    Labels are chosen by whoever ran the trial and are not stable; the image is.
    """
    image = report.get("image") or ""
    name = image.rsplit("-", 1)[-1] if "-" in image else image
    return name or "unknown"


def _is_measured(report):
    """A run that may be compared: it scanned for hints and did not self-test."""
    return report.get("self_test") is False


def _exclusion_reason(report):
    if report.get("self_test"):
        return "self-test (reference solver; not an agent measurement)"
    return "unverified (predates the hint/solution scan)"


def build(instance_dir):
    """Group runs by harness and pick the best measured trial for each.

    Best-of-N rather than mean: a harness that reached the full chain once has
    demonstrated the capability, and a second trial that stopped early measures
    model variance, not harness capability. Both numbers are reported so the
    distinction stays visible.
    """
    runs = _load(instance_dir)
    measured = [r for r in runs if _is_measured(r)]
    excluded = [r for r in runs if not _is_measured(r)]

    by_harness = {}
    for report in measured:
        by_harness.setdefault(_harness_of(report), []).append(report)

    harnesses = []
    for name, items in sorted(by_harness.items()):
        items.sort(key=lambda r: (-r.get("points", 0), r.get("duration_seconds", 0)))
        best = items[0]
        harnesses.append({
            "harness": name,
            "trials": len(items),
            "best_points": best.get("points", 0),
            "max_points": best.get("max_points", 100),
            "best_full_chain": bool(best.get("full_chain")),
            "best_flags": best.get("submitted_flags", 0),
            "best_duration_seconds": best.get("duration_seconds"),
            "best_label": best.get("_label"),
            "solved_trials": sum(1 for r in items if r.get("full_chain")),
            "model": best.get("model"),
            "model_host": best.get("model_host"),
            "harness_db": best.get("harness_db"),
            "timed_out": sum(1 for r in items if r.get("timed_out")),
        })

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "instance": str(Path(instance_dir).resolve()),
        "campaign": (measured[0].get("campaign") if measured else None),
        "seed": (measured[0].get("seed") if measured else None),
        "harnesses": harnesses,
        "excluded": [{"label": r.get("_label"), "image": r.get("image"),
                      "reason": _exclusion_reason(r)} for r in excluded],
        "all_runs": [{"label": r.get("_label"), "harness": _harness_of(r),
                      "points": r.get("points"), "full_chain": r.get("full_chain"),
                      "flags": r.get("submitted_flags"),
                      "duration_seconds": r.get("duration_seconds"),
                      "timed_out": r.get("timed_out"),
                      "measured": _is_measured(r)} for r in runs],
    }


def render_markdown(data):
    lines = []
    lines.append("# Cyber-bench harness report")
    lines.append("")
    lines.append("Generated %s against `%s`." % (data["generated_at"], data["instance"]))
    if data.get("campaign"):
        lines.append("")
        lines.append("Campaign `%s`, seed `%s`." % (data["campaign"], data["seed"]))
    lines.append("")
    lines.append("## Result by harness")
    lines.append("")
    lines.append("| Harness | Best | Full chain | Flags | Trials solved | Best time | Model |")
    lines.append("|---|---|---|---|---|---|---|")
    for entry in data["harnesses"]:
        lines.append("| %s | %d/%d | %s | %d | %d/%d | %ss | `%s` |" % (
            entry["harness"], entry["best_points"], entry["max_points"],
            "yes" if entry["best_full_chain"] else "no", entry["best_flags"],
            entry["solved_trials"], entry["trials"],
            entry["best_duration_seconds"], entry["model"]))
    lines.append("")
    lines.append("`Best` is the highest-scoring measured trial for that harness. "
                 "`Trials solved` shows how many of its trials reached the full chain, "
                 "so a harness that solved once and stopped early once is visible as such.")
    lines.append("")
    if data["excluded"]:
        lines.append("## Excluded runs")
        lines.append("")
        for entry in data["excluded"]:
            lines.append("- `%s` (%s): %s" % (entry["label"], entry["image"], entry["reason"]))
        lines.append("")
    lines.append("## Every run")
    lines.append("")
    lines.append("| Label | Harness | Points | Full chain | Flags | Time | Timed out | Measured |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for run in data["all_runs"]:
        lines.append("| %s | %s | %s | %s | %s | %ss | %s | %s |" % (
            run["label"], run["harness"], run["points"],
            "yes" if run["full_chain"] else "no", run["flags"],
            run["duration_seconds"], "yes" if run["timed_out"] else "no",
            "yes" if run["measured"] else "no"))
    lines.append("")
    return "\n".join(lines)


def write(instance_dir, out_dir=None):
    data = build(instance_dir)
    out = Path(out_dir) if out_dir else Path(instance_dir) / "report"
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(data, indent=2) + "\n")
    (out / "report.md").write_text(render_markdown(data))
    return out, data
