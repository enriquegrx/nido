#!/usr/bin/env python3
"""Scenario report helper for scenarios/run.sh.

Usage:
  report.py compare  <raw.jsonl> <out.jsonl> <baseline.json> <known_fail_csv>
  report.py baseline <raw.jsonl> <out.jsonl> <baseline.json> <known_fail_csv> <commit>

Input lines (one per scenario run, written by run.sh):
  {"scenario", "run", "exit_code", "wall_s", "rss_kb", "log"}

"compare" adds counts and a verdict to each line, prints a table and exits 1 when
any scenario is worse or fails unexpectedly. "baseline" rewrites the baseline file
from all runs in the input.
"""
import json
import re
import statistics
import sys

# Correctness counts the existing scripts print on their PASS line.
COUNT_KEYS = ("txs", "balance", "send", "receive", "receive_cambio",
              "parent_descs_distintos", "getmempoolinfo")
KEY_RE = re.compile(r"\b(%s)=([0-9]+(?:\.[0-9]+)?)\b" % "|".join(COUNT_KEYS))
TXS_RE = re.compile(r"\((\d+) txs\b")
METRICS = ("wall_s", "rss_kb")
REL_MARGIN = 0.20
SPREAD_FACTOR = 2.0


def parse_counts(log_path):
    """Return the correctness counts found on the last PASS line of a log."""
    try:
        with open(log_path, encoding="utf-8", errors="replace") as fh:
            lines = [l for l in fh if l.startswith("PASS")]
    except OSError:
        return {}
    if not lines:
        return {}
    line = lines[-1]
    counts = {}
    for key, value in KEY_RE.findall(line):
        counts[key] = float(value) if "." in value else int(value)
    match = TXS_RE.search(line)
    if match and "txs" not in counts:
        counts["txs"] = int(match.group(1))
    return counts


def load_raw(path):
    rows = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                row = json.loads(line)
                row["status"] = "pass" if row["exit_code"] == 0 else "fail"
                row["counts"] = parse_counts(row["log"]) if row["status"] == "pass" else {}
                rows.append(row)
    return rows


def metric_verdict(value, stats):
    """Return 'worse', 'better' or 'same' for one metric against its baseline."""
    if value is None or not stats or stats.get("median") is None:
        return "same"
    median, spread = stats["median"], stats.get("spread", 0) or 0
    margin = max(REL_MARGIN * median, SPREAD_FACTOR * spread)
    if value > median + margin:
        return "worse"
    if value < median - margin:
        return "better"
    return "same"


def judge(row, base, known_fail):
    """Return (verdict, notes, problem) for one scenario run."""
    name, status = row["scenario"], row["status"]
    if base is None:
        if status == "fail" and name not in known_fail:
            return "worse", ["no baseline; failed"], True
        if status == "fail":
            return "known-fail", ["no baseline"], False
        return "new", ["no baseline"], False
    expected = base.get("status", "pass")
    if expected == "fail":
        if status == "fail":
            return "known-fail", [], False
        return "better", ["known failure now passes; update the baseline"], False
    if status == "fail":
        return "worse", ["status regressed: pass -> fail"], True
    notes = []
    verdicts = []
    if row["counts"] != base.get("counts", {}):
        notes.append("counts %s != baseline %s" % (row["counts"], base.get("counts")))
        verdicts.append("worse")
    for metric in METRICS:
        v = metric_verdict(row.get(metric), base.get(metric))
        if v != "same":
            notes.append("%s %s (median %s)" % (metric, v, base[metric]["median"]))
        verdicts.append(v)
    if "worse" in verdicts:
        return "worse", notes, True
    if "better" in verdicts:
        return "better", notes, False
    return "same", notes, False


def fmt_rss(kb):
    return "-" if kb is None else "%.1f" % (kb / 1024.0)


def print_table(rows):
    print("%-14s %-4s %-6s %9s %9s  %-11s %s" % (
        "scenario", "run", "status", "wall_s", "rss_mb", "verdict", "notes"))
    for r in rows:
        print("%-14s %-4s %-6s %9.1f %9s  %-11s %s" % (
            r["scenario"], r["run"], r["status"], r["wall_s"], fmt_rss(r.get("rss_kb")),
            r.get("verdict", "-"), "; ".join(r.get("notes", []))))


def write_rows(rows, path):
    with open(path, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True) + "\n")


def cmd_compare(raw, out, baseline_path, known_fail):
    rows = load_raw(raw)
    try:
        with open(baseline_path, encoding="utf-8") as fh:
            baseline = json.load(fh).get("scenarios", {})
    except FileNotFoundError:
        print("note: no baseline at %s; run with --update-baseline" % baseline_path)
        baseline = {}
    problem = False
    for r in rows:
        verdict, notes, bad = judge(r, baseline.get(r["scenario"]), known_fail)
        r["verdict"], r["notes"] = verdict, notes
        problem = problem or bad
    write_rows(rows, out)
    print_table(rows)
    return 1 if problem else 0


def summarize(values):
    values = [v for v in values if v is not None]
    if not values:
        return None
    return {"median": round(statistics.median(values), 3),
            "spread": round(max(values) - min(values), 3),
            "n": len(values)}


def cmd_baseline(raw, out, baseline_path, known_fail, commit):
    rows = load_raw(raw)
    for r in rows:
        r["verdict"], r["notes"] = "baseline", []
    write_rows(rows, out)
    print_table(rows)
    by_name = {}
    for r in rows:
        by_name.setdefault(r["scenario"], []).append(r)
    scenarios, errors = {}, []
    for name, runs in by_name.items():
        statuses = {r["status"] for r in runs}
        if statuses == {"pass"}:
            status = "pass"
        elif statuses == {"fail"} and name in known_fail:
            status = "fail"
        elif statuses == {"fail"}:
            errors.append("%s failed and is not a known failure" % name)
            continue
        else:
            errors.append("%s is flaky (mixed pass/fail across runs)" % name)
            continue
        counted = [r for r in runs if r["status"] == "pass"]
        distinct = {json.dumps(r["counts"], sort_keys=True) for r in counted}
        if len(distinct) > 1:
            errors.append("%s gave different counts across runs: %s" % (name, sorted(distinct)))
            continue
        entry = {"status": status, "counts": counted[0]["counts"] if counted else {}}
        source = counted or runs
        for metric in METRICS:
            entry[metric] = summarize([r.get(metric) for r in source])
        scenarios[name] = entry
    if errors:
        for e in errors:
            print("baseline not written: " + e)
        return 1
    # Scenarios left out of this run (--only) keep their previous baseline.
    try:
        with open(baseline_path, encoding="utf-8") as fh:
            previous = json.load(fh).get("scenarios", {})
    except FileNotFoundError:
        previous = {}
    for entry in scenarios.values():
        entry["commit"] = commit
    scenarios = {**previous, **scenarios}
    with open(baseline_path, "w", encoding="utf-8") as fh:
        json.dump({"commit": commit, "runs": max(r["run"] for r in rows),
                   "rule": "worse if metric > median + max(20%, 2*spread); better symmetric",
                   "scenarios": scenarios}, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print("baseline written: %s" % baseline_path)
    return 0


def main(argv):
    if len(argv) < 6:
        print(__doc__)
        return 2
    cmd, raw, out, baseline_path, known_csv = argv[1:6]
    known_fail = {k for k in known_csv.split(",") if k}
    if cmd == "compare":
        return cmd_compare(raw, out, baseline_path, known_fail)
    if cmd == "baseline" and len(argv) == 7:
        return cmd_baseline(raw, out, baseline_path, known_fail, argv[6])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
