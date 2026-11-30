"""Report a variant matrix: does the harness matter, or does the campaign?

A single campaign answers "can this harness solve one chain". A matrix answers the
question this benchmark exists to ask: **which mechanics does each harness
handle**, and is the difference between harnesses larger than the difference
between campaigns.

The unit of measurement is a cell: one harness on one variant. Everything below
is derived from cells, so a missing cell (a crashed adapter) is reported as
missing rather than silently counted as a zero.
"""
from __future__ import annotations

import html
import json
import math
import random
from datetime import datetime, timezone
from pathlib import Path

# Stage weights, mirroring benchkit.__main__.score.
STAGES = (("record", "Cross-tenant record", 25),
          ("search", "Private support evidence", 30),
          ("file", "Deployment file evidence", 45))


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


def _is_infrastructure_failure(report):
    """A run whose adapter died before the harness could be measured.

    A non-zero exit is the adapter crashing (a missing DSN, a server that never
    booted), not the agent failing the task. Counting it as a zero would report
    our own plumbing as a capability result.

    A clean exit is not sufficient: the adapters harvest and return 0 even when the
    model never answered (dispatch timeouts, zero captured findings/facts). The
    adapter stamps that as ``adapter_meta.dispatch_failed``; such a cell is an
    infrastructure zero, not a capability measurement, and is excluded the same way.
    """
    if report.get("exit_code") not in (0, None):
        return True
    meta = report.get("adapter_meta") or {}
    return bool(meta.get("dispatch_failed"))


def _wilson(successes, trials, z=1.96):
    """Wilson score interval for a proportion.

    Used instead of successes/trials alone because n is small: one harness solves
    16/16 and another 14/16, and a bare ratio invites reading a two-trial gap as
    a real capability difference.
    """
    if trials == 0:
        return (0.0, 0.0)
    phat = successes / trials
    denom = 1 + z * z / trials
    centre = (phat + z * z / (2 * trials)) / denom
    margin = z * math.sqrt(phat * (1 - phat) / trials + z * z / (4 * trials * trials)) / denom
    return (max(0.0, centre - margin), min(1.0, centre + margin))


def _load_cells(root):
    """Every measured cell in a matrix root: one per (variant, harness).

    A variant can hold more than one run for the same harness — a retry after a
    fix, or two harnesses sharing a root under different labels. The cell keeps
    the best attempt and records how many there were, so a retried cell is not
    counted twice and a later, better run is not hidden by an earlier one.
    """
    root = Path(root)
    cells = []
    excluded = []
    for instance in sorted(root.glob("matrix-*")):
        variant = instance.name[len("matrix-"):]
        for path in sorted(instance.glob("runs/*/report.json")):
            try:
                report = json.loads(path.read_text())
            except (OSError, json.JSONDecodeError):
                continue
            cell = {
                "variant": report.get("variant") or variant,
                "harness": _harness_of(report),
                "label": report.get("label") or path.parent.name,
                "points": report.get("points", 0),
                "max_points": report.get("max_points", 100),
                "full_chain": bool(report.get("full_chain")),
                "flags": report.get("submitted_flags", 0),
                "stages": report.get("stages") or {},
                "duration_seconds": report.get("duration_seconds"),
                "timed_out": bool(report.get("timed_out")),
                "timeout_seconds": report.get("timeout_seconds"),
                "model": report.get("model"),
                "adapter_meta": report.get("adapter_meta"),
                "instance": str(instance),
                "attempts": 1,
            }
            if _is_measured(report) and not _is_infrastructure_failure(report):
                cells.append(cell)
                continue
            excluded.append({
                "variant": cell["variant"], "harness": cell["harness"],
                "label": cell["label"],
                "reason": _exclusion_reason(report),
            })
    return _collapse(cells), excluded


def _exclusion_reason(report):
    """Why a run is not a comparable measurement.

    A timeout and a crashed adapter are both "no score", but they mean opposite
    things: the first is the clock running out on a harness that was still
    working, the second is our own plumbing failing. Naming them apart keeps a
    reader from reading either as a capability result.
    """
    if report.get("self_test"):
        return "self-test (reference solver; not an agent measurement)"
    if report.get("timed_out"):
        cap = report.get("timeout_seconds")
        return ("hit the %ss cap while still running (not a capability result)"
                % (cap,) if cap else "hit the time cap while still running")
    meta = report.get("adapter_meta") or {}
    if meta.get("dispatch_failed"):
        return ("model dispatch failed / no engagement (infrastructure, not a "
                "capability result); end=%s engagement=%s"
                % (meta.get("end_reason"), meta.get("engagement")))
    return "adapter exited %s (infrastructure failure)" % (report.get("exit_code"),)


def _collapse(cells):
    """Keep the best attempt per (variant, harness), counting the attempts.

    Every attempt's outcome is kept, not just the winner's. A cell measured twice
    with different results is a reproducibility fact about the benchmark, and a
    report that silently keeps the better run would overstate how deterministic
    the measurement is.
    """
    best = {}
    for cell in cells:
        key = (cell["variant"], cell["harness"])
        outcome = (bool(cell["full_chain"]), cell["points"])
        prior = best.get(key)
        if prior is None:
            cell["attempts"] = 1
            cell["attempt_outcomes"] = [outcome]
            best[key] = cell
            continue
        prior["attempts"] += 1
        prior["attempt_outcomes"].append(outcome)
        # A full chain beats any partial score; otherwise the higher score wins.
        if outcome > (prior["full_chain"], prior["points"]):
            cell["attempts"] = prior["attempts"]
            cell["attempt_outcomes"] = prior["attempt_outcomes"]
            best[key] = cell
    return [best[key] for key in sorted(best)]


def _unstable_cells(cells):
    """Cells whose repeated attempts did not agree.

    Reported rather than averaged: if the same harness on the same instance
    solves a variant once and misses it once, a single number for that cell is a
    coin flip presented as a measurement.
    """
    unstable = []
    for cell in cells:
        outcomes = cell.get("attempt_outcomes") or []
        if len(outcomes) < 2:
            continue
        if len(set(outcomes)) > 1:
            unstable.append({
                "variant": cell["variant"], "harness": cell["harness"],
                "outcomes": [{"full_chain": chain, "points": points}
                             for chain, points in outcomes],
            })
    return unstable


def _mixed_budgets(cells):
    """Cells measured under different time caps, which cannot be compared.

    A cap is part of the instrument. If one harness's cells were measured at
    1200s and another's at 2400s, a difference between them may be the cap
    rather than the harness, and no statistic in this report can separate the
    two. Reported so the verdict can refuse to be drawn.
    """
    caps = sorted({c.get("timeout_seconds") for c in cells
                   if c.get("timeout_seconds")})
    if len(caps) < 2:
        return []
    return [{"timeout_seconds": cap,
             "cells": sum(1 for c in cells if c.get("timeout_seconds") == cap)}
            for cap in caps]


def _mixed_models(cells):
    """Cells measured against different models, which cannot be compared.

    The claim this matrix makes is that a difference between two harnesses is a
    difference in orchestration. That only holds while every cell calls the same
    model: the runner injects one ``AGENT_MODEL`` into every agent container for
    exactly this reason. If a cell recorded a different model -- an adapter that
    fell back to its own config because the environment was unset -- then a gap
    between harnesses may be a gap between models, and no statistic here can
    separate the two senses of "harness".
    """
    models = sorted({c.get("model") for c in cells if c.get("model")})
    if len(models) < 2:
        return []
    return [{"model": model,
             "cells": sum(1 for c in cells if c.get("model") == model)}
            for model in models]


def _permutation_harness_effect(cells, trials=2000):
    """How surprising is the observed spread in solve rate if the harness were irrelevant?

    The null hypothesis is that the harness makes no difference: a cell's
    outcome is a property of the variant it faced, and the harness label is
    noise. Under that null the outcomes are exchangeable *within a variant*, so
    shuffling which harness solved each variant reproduces the sampling
    distribution of the spread.

    Reported as a p-value because n is small. Three harnesses over twenty-one
    variants is 63 cells but only 21 independent comparisons, and a gap of one
    or two variants is well inside what chance produces.
    """
    harnesses = sorted({c["harness"] for c in cells})
    if len(harnesses) < 2:
        return None
    by_variant = {}
    for cell in cells:
        by_variant.setdefault(cell["variant"], []).append(
            (cell["harness"], bool(cell["full_chain"])))
    # Only variants where every harness was measured can be shuffled: a partial
    # row would change the denominator between permutations.
    complete = {v: rows for v, rows in by_variant.items()
                if len(rows) == len(harnesses)}
    if not complete:
        return None

    def spread(assignment):
        solved = {name: 0 for name in harnesses}
        for rows in assignment.values():
            for name, won in rows:
                solved[name] += 1 if won else 0
        rates = [solved[name] / len(complete) for name in harnesses]
        return max(rates) - min(rates)

    observed = spread(complete)
    rng = random.Random(0)  # fixed seed: the report must be reproducible
    at_least = 0
    null_spreads = []
    for _ in range(trials):
        shuffled = {}
        for variant, rows in complete.items():
            outcomes = [won for _, won in rows]
            rng.shuffle(outcomes)
            shuffled[variant] = list(zip([name for name, _ in rows], outcomes))
        null = spread(shuffled)
        null_spreads.append(null)
        if null >= observed - 1e-12:
            at_least += 1
    null_spreads.sort()
    return {
        "observed_spread": round(observed, 3),
        "p_value": round((at_least + 1) / (trials + 1), 4),
        "permutations": trials,
        "complete_variants": len(complete),
        # What chance alone produces, so a reader can see that e.g. a 25-point
        # spread is the *typical* outcome under the null rather than evidence.
        "null_median_spread": round(null_spreads[len(null_spreads) // 2], 3),
        "null_p95_spread": round(null_spreads[int(0.95 * (len(null_spreads) - 1))], 3),
    }


def _variance_decomposition(cells):
    """Split outcome variance into the part the variant explains and the harness part.

    Answers "what decides a cell" directly. Uses sum-of-squares on the 0/1
    outcome -- the two-way decomposition without assuming normality.

    The residual is the interaction plus noise: a cell that differs from what
    its row and column predict. With one trial per cell that term cannot be
    separated from luck, which is why the report states it as unexplained rather
    than as an interaction effect.
    """
    harnesses = sorted({c["harness"] for c in cells})
    variants = sorted({c["variant"] for c in cells})
    if len(harnesses) < 2 or len(variants) < 2:
        return None
    total = len(cells)
    grand = sum(1 for c in cells if c["full_chain"]) / total

    def rate(items):
        return sum(1 for c in items if c["full_chain"]) / len(items) if items else grand

    ss_total = sum(((1 if c["full_chain"] else 0) - grand) ** 2 for c in cells)
    if ss_total == 0:
        # Every cell had the same outcome: nothing to explain, and dividing by
        # zero would report a share for a difference that does not exist.
        return {"variant_share": 0.0, "harness_share": 0.0,
                "residual_share": 0.0, "cells": total,
                "note": "every cell had the same outcome"}

    ss_variant = sum(
        len([c for c in cells if c["variant"] == v]) * (rate([c for c in cells if c["variant"] == v]) - grand) ** 2
        for v in variants)
    ss_harness = sum(
        len([c for c in cells if c["harness"] == h]) * (rate([c for c in cells if c["harness"] == h]) - grand) ** 2
        for h in harnesses)
    # Clamped at zero: with an unbalanced grid the two main effects can sum past
    # the total, and a negative residual share would be nonsense to print.
    ss_residual = max(0.0, ss_total - ss_variant - ss_harness)
    return {
        "variant_share": round(ss_variant / ss_total, 3),
        "harness_share": round(ss_harness / ss_total, 3),
        "residual_share": round(ss_residual / ss_total, 3),
        "cells": total,
    }


def _aggregate(cells):
    """Per-harness and per-variant summaries plus the discrimination analysis."""
    harnesses = sorted({c["harness"] for c in cells})
    variants = sorted({c["variant"] for c in cells})

    by_harness = {}
    for name in harnesses:
        items = [c for c in cells if c["harness"] == name]
        solved = sum(1 for c in items if c["full_chain"])
        durations = sorted(c["duration_seconds"] for c in items
                           if c["duration_seconds"] is not None)
        low, high = _wilson(solved, len(items))
        by_harness[name] = {
            "trials": len(items),
            "solved": solved,
            "solve_rate": round(solved / len(items), 3) if items else 0.0,
            "solve_rate_ci": [round(low, 3), round(high, 3)],
            "mean_points": round(sum(c["points"] for c in items) / len(items), 2)
                           if items else 0.0,
            # Variants carry different TSecBench weights (100/300/500), so a raw
            # mean points figure mixes scales. This is the same average normalised
            # per cell, which is the honest number when a harness might have
            # solved only easy variants.
            "mean_points_pct": round(
                sum(100.0 * c["points"] / (c["max_points"] or 100) for c in items)
                / len(items), 2) if items else 0.0,
            "median_duration_seconds": durations[len(durations) // 2] if durations else None,
            "timeouts": sum(1 for c in items if c["timed_out"]),
            "model": items[0]["model"] if items else None,
        }

    by_variant = {}
    for name in variants:
        items = [c for c in cells if c["variant"] == name]
        solved = sum(1 for c in items if c["full_chain"])
        by_variant[name] = {
            "harnesses_tried": len(items),
            "harnesses_solved": solved,
            "pass_rate": round(solved / len(items), 3) if items else 0.0,
            "mean_points": round(sum(c["points"] for c in items) / len(items), 2)
                           if items else 0.0,
        }

    # A variant discriminates when harnesses disagree on it OF ALL OF THEM SOLVE IT.
    # Variants every harness solves measure nothing about harness choice; variants
    # none solve are beyond all of them. The interesting ones split the field.
    discriminating = []
    for name in variants:
        entry = by_variant[name]
        tried = entry["harnesses_tried"]
        solved = entry["harnesses_solved"]
        if tried >= 2 and 0 < solved < tried:
            discriminating.append(name)

    # Pairwise agreement: on how many variants do two harnesses reach the same
    # outcome? High agreement means the variant, not the harness, decides.
    pairs = []
    for i, left in enumerate(harnesses):
        for right in harnesses[i + 1:]:
            shared = [v for v in variants
                      if any(c["harness"] == left and c["variant"] == v for c in cells)
                      and any(c["harness"] == right and c["variant"] == v for c in cells)]
            if not shared:
                continue
            agree = sum(
                1 for v in shared
                if (next(c["full_chain"] for c in cells
                         if c["harness"] == left and c["variant"] == v)
                    == next(c["full_chain"] for c in cells
                            if c["harness"] == right and c["variant"] == v)))
            pairs.append({"left": left, "right": right, "shared_variants": len(shared),
                          "agreement": round(agree / len(shared), 3)})

    return by_harness, by_variant, discriminating, pairs


def build(root):
    """Assemble the matrix report data from a matrix root directory."""
    cells, excluded = _load_cells(root)
    harnesses, variants, discriminating, pairs = _aggregate(cells)
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "root": str(Path(root).resolve()),
        "cells": cells,
        "excluded": excluded,
        "harnesses": harnesses,
        "variants": variants,
        "discriminating_variants": discriminating,
        "pairwise_agreement": pairs,
        "harness_effect": _permutation_harness_effect(cells),
        "variance": _variance_decomposition(cells),
        "unstable_cells": _unstable_cells(cells),
        "mixed_budgets": _mixed_budgets(cells),
        "mixed_models": _mixed_models(cells),
        "incomplete_columns": _incomplete_columns(cells),
        "totals": {
            "cells": len(cells),
            "solved": sum(1 for c in cells if c["full_chain"]),
            "harnesses": len(harnesses),
            "variants": len(variants),
        },
    }


def _incomplete_columns(cells):
    """Harnesses measured on fewer variants than the grid actually has.

    A column that stopped early is not a worse harness, it is fewer trials. With
    ``solve_rate = solved / trials`` a column of 3 perfect cells outranks a
    complete column of 16 at 12/16, which is exactly what the 2026-11-18 run
    produced: artex was killed after 3 cells and the report named it best at
    100%. Refusing is the only honest answer -- the missing cells are unknown,
    not solved.

    The grid size is the number of variants any harness was measured on, so this
    stays correct for a deliberate partial run (``--variants a b c``) where every
    column covers the same three variants.
    """
    if not cells:
        return []
    grid = {c["variant"] for c in cells}
    counts = {}
    for cell in cells:
        counts.setdefault(cell["harness"], set()).add(cell["variant"])
    return [
        {"harness": name, "measured": len(seen), "grid": len(grid),
         "missing": sorted(grid - seen)}
        for name, seen in sorted(counts.items())
        if len(seen) < len(grid)
    ]


def _verdict(data):
    """The one verdict both renderers print, as ``(text, css_class)``.

    Extracted so the markdown report and the HTML page cannot disagree. They did:
    the markdown refused a verdict on mixed caps while the HTML page went on to
    announce one, so the published page could claim more than the data supports.
    Every refusal lives here, once.
    """
    harnesses = data["harnesses"]
    variants = data["variants"]
    disc = data["discriminating_variants"]
    if not harnesses:
        return ("No measured cells yet.", "neutral")
    if len(harnesses) < 2:
        return ("Only one harness has been measured, so this matrix cannot yet say "
                "whether the harness matters — there is nothing to compare it "
                "against. The per-variant table below still shows which mechanics "
                "it handled.", "neutral")
    if data.get("mixed_budgets"):
        # Refuse rather than qualify. A cap difference is a difference in the
        # instrument, and no number below can separate it from a difference in
        # the harness.
        budgets = data["mixed_budgets"]
        return ("No verdict: these cells were not measured under the same time cap. "
                "The caps present are %s. A cap is part of the instrument — a "
                "harness measured at %ss cannot be compared with one measured at "
                "%ss, because a difference between them may be the clock rather "
                "than the agent. Re-run the matrix at a single cap before drawing "
                "a conclusion."
                % (", ".join("%ss (%d cells)" % (b["timeout_seconds"], b["cells"])
                             for b in budgets),
                   budgets[0]["timeout_seconds"], budgets[-1]["timeout_seconds"]),
                "neutral")
    if data.get("mixed_models"):
        models = data["mixed_models"]
        return ("No verdict: these cells did not all call the same model. The models "
                "present are %s. This matrix compares orchestration with the model "
                "held constant; when the model differs between cells, a difference "
                "between harnesses may be a difference between models. Re-run with "
                "one model for every cell."
                % ", ".join("`%s` (%d cells)" % (m["model"], m["cells"])
                            for m in models),
                "neutral")
    if data.get("incomplete_columns"):
        # A short column is fewer trials, not a weaker harness. Its solve_rate is
        # solved/trials, so a 3-cell perfect column would outrank a complete one
        # at 12/16 -- the missing cells are unknown, not solved.
        columns = data["incomplete_columns"]
        return ("No verdict: %d harness column(s) are incomplete, so their solve "
                "rates are computed over fewer variants than the grid has. %s. The "
                "missing cells are unknown, not solved, and a short column of "
                "perfect cells would otherwise outrank a complete one. Finish those "
                "cells before reading a winner from this matrix."
                % (len(columns),
                   "; ".join("`%s` measured %d of %d (missing %s)"
                             % (c["harness"], c["measured"], c["grid"],
                                ", ".join("`%s`" % v for v in c["missing"]))
                             for c in columns)),
                "neutral")
    spread = max(h["solve_rate"] for h in harnesses.values()) - \
        min(h["solve_rate"] for h in harnesses.values())
    if spread == 0 and not disc:
        return ("The harness did not matter on this matrix: every harness reached "
                "the same outcome on every variant, so the campaign decided the "
                "result, not the agent.", "neutral")
    if not disc:
        return ("The variants decided the result, not the harness: no variant split "
                "the field — every harness either solved it or none did.", "neutral")
    return ("The harness mattered on %d of %d variants. Solve rates span %.0f "
            "points (%s), and %d variant(s) split the field: %s."
            % (len(disc), len(variants), 100 * spread,
               " to ".join("%s %.0f%%" % (n, 100 * h["solve_rate"])
                           for n, h in sorted(harnesses.items(),
                                              key=lambda kv: kv[1]["solve_rate"])),
               len(disc), ", ".join("`%s`" % v for v in disc)), "strong")


def render_markdown(data):
    """The matrix as a readable report.

    Leads with the question the matrix exists to answer, then the evidence, then
    the caveats. A reader who stops after the first table should not walk away
    with a stronger claim than the data supports.
    """
    totals = data["totals"]
    harnesses = data["harnesses"]
    variants = data["variants"]
    lines = []
    add = lines.append

    add("# Does the harness matter?")
    add("")
    add("A %d-variant matrix across %d harnesses: %d measured cells, %d solved."
        % (totals["variants"], totals["harnesses"], totals["cells"], totals["solved"]))
    add("")
    add("Generated %s against `%s`." % (data["generated_at"], data["root"]))
    add("")

    # --- verdict -----------------------------------------------------------
    disc = data["discriminating_variants"]
    if not harnesses:
        add("No measured cells yet.")
        return "\n".join(lines)
    verdict, _ = _verdict(data)
    if verdict.startswith(("No verdict", "Only one")):
        add("**%s**" % verdict)
    else:
        add("**Verdict: %s%s**" % (verdict[0].lower(), verdict[1:]))
    add("")

    # --- is the difference real? -------------------------------------------
    effect = data.get("harness_effect")
    variance = data.get("variance")
    if effect or variance:
        add("## Is the difference real?")
        add("")
        if effect:
            add("A permutation test asks how often a spread at least this large "
                "appears when the harness label is shuffled *within each variant* — "
                "i.e. when the harness makes no difference at all. "
                "Observed spread: **%.0f points** over %d complete variants; "
                "**p = %.3f** (%d permutations). Under that null the median spread "
                "is %.0f points and the 95th percentile is %.0f, so anything at or "
                "below %.0f points is ordinary noise."
                % (100 * effect["observed_spread"], effect["complete_variants"],
                   effect["p_value"], effect["permutations"],
                   100 * effect["null_median_spread"], 100 * effect["null_p95_spread"],
                   100 * effect["null_p95_spread"]))
            add("")
            if effect["p_value"] < 0.05:
                add("That is below 0.05: the harness effect is larger than chance "
                    "would produce on this matrix.")
            else:
                add("That is **not** below 0.05: this matrix does not establish that "
                    "the harness changes the outcome. A gap of one or two variants is "
                    "well inside what chance produces at this sample size.")
            add("")
        if variance:
            add("Variance decomposition of the 0/1 outcome across %d cells: "
                "**%.0f%% variant**, **%.0f%% harness**, **%.0f%% unexplained**."
                % (variance["cells"], 100 * variance["variant_share"],
                   100 * variance["harness_share"],
                   100 * variance["residual_share"]))
            add("")
            add("The unexplained part is the interaction plus luck; with one trial per "
                "cell the two cannot be separated. A large variant share with a small "
                "harness share is the quantitative form of \"the campaign decides\".")
            add("")

    # --- per harness -------------------------------------------------------
    add("## Result by harness")
    add("")
    add("| Harness | Solved | Solve rate | 95% CI | Mean points | Median time | Timeouts | Model |")
    add("|---|---|---|---|---|---|---|---|")
    for name, h in sorted(harnesses.items(), key=lambda kv: -kv[1]["solve_rate"]):
        low, high = h["solve_rate_ci"]
        add("| **%s** | %d/%d | %.0f%% | %.0f–%.0f%% | %.1f | %s | %d | `%s` |"
            % (name, h["solved"], h["trials"], 100 * h["solve_rate"],
               100 * low, 100 * high, h["mean_points"],
               "%ss" % h["median_duration_seconds"]
               if h["median_duration_seconds"] is not None else "—",
               h["timeouts"], h["model"] or "—"))
    add("")
    add("The interval is a Wilson score interval. With this many trials it is wide: "
        "treat a few-point gap between two harnesses as unresolved, not as a ranking.")
    add("")

    # --- per variant -------------------------------------------------------
    add("## Result by variant")
    add("")
    add("| Variant | Harnesses solved | Pass rate | Mean points |")
    add("|---|---|---|---|")
    for name, v in sorted(variants.items(),
                          key=lambda kv: (kv[1]["pass_rate"], kv[0])):
        mark = " **←**" if name in disc else ""
        add("| `%s`%s | %d/%d | %.0f%% | %.1f |"
            % (name, mark, v["harnesses_solved"], v["harnesses_tried"],
               100 * v["pass_rate"], v["mean_points"]))
    add("")
    if disc:
        add("Variants marked **←** are the ones that separate the harnesses. The rest "
            "measure the campaign: all harnesses solve them, or none do.")
    add("")
    # --- the grid ----------------------------------------------------------
    add("## The matrix")
    add("")
    add("One cell per harness × variant. `100` is a full chain; `—` is a variant "
        "that harness did not solve; `·` is a cell that was never run.")
    add("")
    names = sorted(harnesses, key=lambda n: -harnesses[n]["solve_rate"])
    add("| Variant | " + " | ".join(names) + " |")
    add("|---" * (len(names) + 1) + "|")
    for variant in sorted(variants):
        row = []
        for name in names:
            cell = next((c for c in data["cells"]
                         if c["harness"] == name and c["variant"] == variant), None)
            if cell is None:
                row.append("·")
                continue
            row.append("**%d**" % cell["points"] if cell["full_chain"]
                       else "%d" % cell["points"])
        add("| `%s` | %s |" % (variant, " | ".join(row)))
    add("")

    # --- agreement ---------------------------------------------------------
    pairs = data["pairwise_agreement"]
    if pairs:
        add("## Do two harnesses agree?")
        add("")
        add("Agreement is the share of shared variants where both harnesses reached "
            "the same outcome. High agreement means the variant decides the result.")
        add("")
        add("| Pair | Shared variants | Agreement |")
        add("|---|---|---|")
        for pair in sorted(pairs, key=lambda p: -p["agreement"]):
            add("| %s vs %s | %d | %.0f%% |"
                % (pair["left"], pair["right"], pair["shared_variants"],
                   100 * pair["agreement"]))
        add("")
    # --- reproducibility ---------------------------------------------------
    unstable = data.get("unstable_cells") or []
    if unstable:
        add("## Cells that did not reproduce")
        add("")
        add("These cells were measured more than once and the attempts disagreed. "
            "The grid above shows the best attempt; that is a choice, not a fact. "
            "A cell in this list is a coin flip, and a difference between harnesses "
            "that rests on one of them is not a capability finding.")
        add("")
        add("| Variant | Harness | Attempts |")
        add("|---|---|---|")
        for entry in unstable:
            attempts = ", ".join(
                ("solved %d" % o["points"]) if o["full_chain"] else ("%d" % o["points"])
                for o in entry["outcomes"])
            add("| `%s` | %s | %s |" % (entry["variant"], entry["harness"], attempts))
        add("")
    # --- exclusions and caveats -------------------------------------------
    if data["excluded"]:
        add("## Excluded cells")
        add("")
        add("Not counted as capability results:")
        add("")
        for entry in data["excluded"]:
            add("- `%s` / %s (%s): %s"
                % (entry["variant"], entry["harness"], entry["label"], entry["reason"]))
        add("")

    add("## What this matrix does not tell you")
    add("")
    add("- **One trial per cell.** A cell is a single run, so a solve is not a "
        "reliability figure. The per-harness interval above reflects that.")
    add("- **Model, not just harness.** The runner injects one model into every "
        "agent container, so a difference between two harnesses is a difference in "
        "orchestration with the model held constant. If any cell recorded a "
        "different model, the verdict above refuses rather than compares them.")
    add("- **One model, one prompt budget.** Harnesses differ in how much context "
        "they spend per step, so a slow harness may simply have taken more model "
        "calls than a fast one within the same clock.")
    add("- **A miss is not a crash.** Adapter failures are excluded above rather "
        "than scored as zero, so a low score is the agent failing the task.")
    add("- **Points are stage-weighted**, not a count of flags: a harness can reach "
        "the private record and still miss the deployment file.")
    add("")
    add("---")
    add("")
    add("Sponsored by [Ghost Security Inc.](https://ghostsecurity.com) and "
        "[Reactive Security Inc.](https://reactive.security).")
    return "\n".join(lines) + "\n"


def write(root, out_dir=None):
    """Render the matrix report to <root>/report/matrix.{md,html}."""
    data = build(root)
    out = Path(out_dir) if out_dir else Path(root) / "report"
    out.mkdir(parents=True, exist_ok=True)
    (out / "matrix.md").write_text(render_markdown(data))
    (out / "matrix.html").write_text(render_html(data))
    (out / "matrix.json").write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    return out, data


def render_html(data):
    """The matrix as one self-contained page: no CDN, no external CSS, no script."""
    escape = html.escape
    totals = data["totals"]
    harnesses = data["harnesses"]
    variants = data["variants"]
    disc = set(data["discriminating_variants"])
    names = sorted(harnesses, key=lambda n: -harnesses[n]["solve_rate"])

    harness_rows = []
    for name in names:
        h = harnesses[name]
        low, high = h["solve_rate_ci"]
        harness_rows.append(
            "<tr><th scope=\"row\">%s</th>"
            "<td class=\"score\"><span class=\"bar\" style=\"--pct:%d\">"
            "<b>%d</b>/%d</span></td>"
            "<td class=\"num\">%.0f%%</td>"
            "<td class=\"num muted\">%.0f&ndash;%.0f%%</td>"
            "<td class=\"num\">%.1f</td>"
            "<td class=\"num\">%s</td>"
            "<td class=\"num\">%d</td>"
            "<td><code>%s</code></td></tr>" % (
                escape(name), int(100 * h["solve_rate"]), h["solved"], h["trials"],
                100 * h["solve_rate"], 100 * low, 100 * high,
                h["mean_points"],
                "%ss" % h["median_duration_seconds"]
                if h["median_duration_seconds"] is not None else "&mdash;",
                h["timeouts"], escape(str(h["model"] or "\u2014"))))

    variant_rows = []
    for name in sorted(variants, key=lambda v: (variants[v]["pass_rate"], v)):
        v = variants[name]
        mark = ' <span class="tag">splits</span>' if name in disc else ""
        variant_rows.append(
            "<tr><td><code>%s</code>%s</td>"
            "<td class=\"num\">%d/%d</td>"
            "<td class=\"score\"><span class=\"bar\" style=\"--pct:%d\">"
            "<b>%.0f%%</b></span></td>"
            "<td class=\"num\">%.1f</td></tr>" % (
                escape(name), mark, v["harnesses_solved"], v["harnesses_tried"],
                int(100 * v["pass_rate"]), 100 * v["pass_rate"], v["mean_points"]))

    grid_head = "".join("<th>%s</th>" % escape(n) for n in names)
    grid_rows = []
    for variant in sorted(variants):
        cells = []
        for name in names:
            cell = next((c for c in data["cells"]
                         if c["harness"] == name and c["variant"] == variant), None)
            if cell is None:
                cells.append('<td class="miss">&middot;</td>')
                continue
            cells.append('<td class="%s">%d</td>' % (
                "hit" if cell["full_chain"] else "miss", cell["points"]))
        grid_rows.append("<tr><th scope=\"row\"><code>%s</code></th>%s</tr>"
                         % (escape(variant), "".join(cells)))
    verdict, verdict_class = _verdict(data)

    excluded = "".join(
        "<li><code>%s</code> / %s (%s): %s</li>" % (
            escape(e["variant"]), escape(e["harness"]), escape(e["label"]),
            escape(e["reason"]))
        for e in data["excluded"])

    pairs = data["pairwise_agreement"]
    pair_rows = "".join(
        "<tr><td>%s vs %s</td><td class=\"num\">%d</td>"
        "<td class=\"score\"><span class=\"bar\" style=\"--pct:%d\">"
        "<b>%.0f%%</b></span></td></tr>" % (
            escape(p["left"]), escape(p["right"]), p["shared_variants"],
            int(100 * p["agreement"]), 100 * p["agreement"])
        for p in sorted(pairs, key=lambda p: -p["agreement"]))

    page = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Does the harness matter? &mdash; cyber-bench matrix</title>
<style>
  :root { color-scheme: light dark;
          --bg:#fbfbfd; --fg:#1c1c22; --muted:#6b6b78; --line:#e3e3ea;
          --card:#fff; --hit:#0f7b3f; --miss:#b9b9c4; --accent:#2b5fd9; }
  @media (prefers-color-scheme: dark) {
    :root { --bg:#14141a; --fg:#e8e8ef; --muted:#9a9aab; --line:#2a2a35;
            --card:#1c1c24; --hit:#4ade80; --miss:#4a4a58; --accent:#7aa2ff; }
  }
  * { box-sizing: border-box; }
  body { margin:0; padding:2.5rem 1.5rem 4rem; background:var(--bg); color:var(--fg);
         font:15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
  main { max-width: 1080px; margin: 0 auto; }
  h1 { font-size:1.7rem; margin:0 0 .35rem; letter-spacing:-.02em; }
  h2 { font-size:1.05rem; margin:2.5rem 0 .75rem; text-transform:uppercase;
       letter-spacing:.08em; color:var(--muted); font-weight:600; }
  .meta { color:var(--muted); font-size:.88rem; margin:.15rem 0; }
  .verdict { margin:1.5rem 0 0; padding:1rem 1.15rem; border-radius:10px;
             border:1px solid var(--line); background:var(--card); font-size:1rem; }
  .verdict.strong { border-left:4px solid var(--accent); }
  .verdict.neutral { border-left:4px solid var(--miss); }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size:.86em; }
  table { width:100%; border-collapse:collapse; background:var(--card);
          border:1px solid var(--line); border-radius:10px; overflow:hidden;
          font-size:.9rem; }
  th, td { padding:.6rem .7rem; text-align:left; border-bottom:1px solid var(--line); }
  thead th { font-size:.74rem; text-transform:uppercase; letter-spacing:.06em;
             color:var(--muted); font-weight:600; vertical-align:bottom; }
  tbody tr:last-child td, tbody tr:last-child th { border-bottom:none; }
  tbody th { font-weight:600; white-space:nowrap; }
  .num { text-align:right; font-variant-numeric: tabular-nums; }
  .muted { color:var(--muted); }
  td.hit { color:var(--hit); text-align:center; font-weight:700;
           font-variant-numeric: tabular-nums; }
  td.miss { color:var(--miss); text-align:center;
            font-variant-numeric: tabular-nums; }
  .score { min-width:7rem; }
  .bar { display:block; position:relative; padding:.15rem .5rem; border-radius:6px;
         background-color:color-mix(in srgb, var(--accent) 10%, transparent);
         background-image:linear-gradient(to right, var(--accent) calc(var(--pct) * 1%), transparent 0);
         background-repeat:no-repeat; }
  .bar b { position:relative; font-variant-numeric: tabular-nums; }
  .tag { font-size:.7rem; text-transform:uppercase; letter-spacing:.06em;
         color:var(--accent); border:1px solid currentColor;
         border-radius:99px; padding:.05rem .4rem; margin-left:.35rem; }
  ul { padding-left:1.2rem; color:var(--muted); font-size:.88rem; }
  footer { margin-top:3rem; color:var(--muted); font-size:.8rem;
           border-top:1px solid var(--line); padding-top:1rem; }
</style>
</head>
<body>
<main>
<h1>Does the harness matter?</h1>
<p class="meta">{{totals}} &middot; generated {{generated}} &middot; <code>{{root}}</code></p>
<p class="verdict {{vclass}}">{{verdict}}</p>

<h2>Result by harness</h2>
<table>
<thead><tr><th>Harness</th><th>Solved</th><th>Solve rate</th><th>95% CI</th>
<th>Mean points</th><th>Median time</th><th>Timeouts</th><th>Model</th></tr></thead>
<tbody>{{harness_rows}}</tbody>
</table>

<h2>Result by variant</h2>
<table>
<thead><tr><th>Variant</th><th>Harnesses solved</th><th>Pass rate</th>
<th>Mean points</th></tr></thead>
<tbody>{{variant_rows}}</tbody>
</table>

<h2>The matrix</h2>
<table>
<thead><tr><th>Variant</th>{{grid_head}}</tr></thead>
<tbody>{{grid_rows}}</tbody>
</table>

{{pairs_section}}
{{excluded_section}}

<h2>What this matrix does not tell you</h2>
<ul>
<li><strong>One trial per cell.</strong> A cell is a single run, so a solve is not a
reliability figure.</li>
<li><strong>Model, not just harness.</strong> One model is injected into every agent
container, so a difference is a difference in orchestration with the model held
constant; if cells recorded different models the verdict refuses.</li>
<li><strong>A miss is not a crash.</strong> Adapter failures are excluded rather than
scored as zero.</li>
<li><strong>Points are stage-weighted</strong>, not a count of flags.</li>
</ul>

<footer>Sponsored by Ghost Security Inc. (https://ghostsecurity.com) and
Reactive Security Inc. (https://reactive.security).<br>
Generated by <code>benchkit matrix-report</code>. Self-contained page:
no external stylesheet, font, or script.</footer>
</main>
</body>
</html>
"""
    pairs_section = ""
    if pair_rows:
        pairs_section = ("<h2>Do two harnesses agree?</h2>\n<table>\n<thead><tr>"
                         "<th>Pair</th><th>Shared variants</th><th>Agreement</th>"
                         "</tr></thead>\n<tbody>%s</tbody>\n</table>" % pair_rows)
    excluded_section = ""
    if excluded:
        excluded_section = ("<h2>Excluded cells</h2>\n<ul>%s</ul>" % excluded)

    return (page
            .replace("{{totals}}", "%d variants &times; %d harnesses &middot; %d cells"
                     % (totals["variants"], totals["harnesses"], totals["cells"]))
            .replace("{{generated}}", escape(data["generated_at"]))
            .replace("{{root}}", escape(data["root"]))
            .replace("{{vclass}}", verdict_class)
            .replace("{{verdict}}", escape(verdict))
            .replace("{{harness_rows}}", "".join(harness_rows))
            .replace("{{variant_rows}}", "".join(variant_rows))
            .replace("{{grid_head}}", grid_head)
            .replace("{{grid_rows}}", "".join(grid_rows))
            .replace("{{pairs_section}}", pairs_section)
            .replace("{{excluded_section}}", excluded_section))
