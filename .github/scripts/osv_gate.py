#!/usr/bin/env python3
"""Release gate over osv-scanner JSON output (python3 stdlib only).

Usage: osv_gate.py RESULTS.json [--config osv-scanner.toml] [--max-waiver-days N]

Policy (C2PA Generator Product Security Requirements, O.3/O.4 Level 1):
  * Any finding rated CRITICAL (CVSS >= 9.0) or HIGH (CVSS >= 7.0) fails the gate.
    MEDIUM and LOW are printed but do not fail it.
  * A finding with no usable rating also fails the gate (new advisories are often
    published before anyone scores them), except an informational "unmaintained"
    notice, which is printed as a warning, as cargo audit and cargo-deny do.
  * Waivers live in osv-scanner.toml. osv-scanner drops a waived finding from its
    results until `ignoreUntil` passes. This script lints the waiver file, because
    osv-scanner treats an entry without `ignoreUntil` as permanent, and fails on an
    expired waiver even when its finding is gone, so the file never keeps stale entries.
  * A rated waiver ends at most N days after detection and cannot be renewed.
    An unrated waiver (reason starts "Unrated." and records "Reviewed YYYY-MM-DD")
    ends at most N days after its review, so a fresh review renews it.

Exit status: 0 pass, 1 gate failed, 2 bad input (missing results, nothing scanned,
or a waiver that breaks policy).
"""
import argparse
import datetime as dt
import json
import math
import os
import re
import sys
import tomllib

CRITICAL_MIN = 9.0
HIGH_MIN = 7.0
# UNKNOWN: no CVSS score and no text rating.
FAILING_LEVELS = ("CRITICAL", "HIGH", "UNKNOWN")
LABEL_RANK = {"UNKNOWN": 0, "LOW": 1, "MODERATE": 2, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
DETECTED_RE = re.compile(r"\bdetected:?\s+(\d{4}-\d{2}-\d{2})\b", re.IGNORECASE)
REVIEWED_RE = re.compile(r"\breviewed:?\s+(\d{4}-\d{2}-\d{2})\b", re.IGNORECASE)


def level_from_score(score):
    if score >= CRITICAL_MIN:
        return "CRITICAL"
    if score >= HIGH_MIN:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def unmaintained(group, vulns_by_id):
    """True when every advisory in the group is an informational "unmaintained" notice."""
    ids = group.get("ids", [])
    return bool(ids) and all(
        any(((a.get("database_specific") or {}).get("informational")) == "unmaintained"
            for a in (vulns_by_id.get(vid) or {}).get("affected") or [])
        for vid in ids
    )


def group_level(group, vulns_by_id):
    """Return (level, score text) for one group of aliased advisories."""
    best = "UNKNOWN"
    shown = ""
    try:
        score = float(group.get("max_severity") or "")
        # osv-scanner writes "0" when it could not compute a score; that, NaN and
        # infinities are unrated, not LOW.
        if math.isfinite(score) and score > 0:
            best, shown = level_from_score(score), f"{score:.1f}"
    except ValueError:
        pass
    # Advisory databases also carry a text rating (GHSA: database_specific.severity).
    # Take the higher of the two so a missing score never lowers a rating.
    for vid in group.get("ids", []):
        label = ((vulns_by_id.get(vid) or {}).get("database_specific") or {}).get("severity")
        label = str(label or "").upper()
        if LABEL_RANK.get(label, 0) > LABEL_RANK[best]:
            best = "MEDIUM" if label == "MODERATE" else label
    return best, shown


def collect(results_path):
    with open(results_path, encoding="utf-8") as fh:
        data = json.load(fh)
    findings, scanned = [], 0
    for result in data.get("results") or []:
        source = (result.get("source") or {}).get("path", "?")
        for pkg in result.get("packages") or []:
            scanned += 1
            info = pkg.get("package") or {}
            vulns_by_id = {v.get("id"): v for v in pkg.get("vulnerabilities") or []}
            for group in pkg.get("groups") or []:
                level, score = group_level(group, vulns_by_id)
                if level == "UNKNOWN" and unmaintained(group, vulns_by_id):
                    level = "UNMAINTAINED"
                findings.append({
                    "level": level,
                    "score": score,
                    "ids": ", ".join(group.get("ids", [])),
                    "package": f'{info.get("name", "?")}@{info.get("version", "?")}',
                    "source": source,
                })
    return findings, scanned


def lint_waivers(config_path, max_days):
    """Return a list of policy violations in the waiver file."""
    if not config_path or not os.path.exists(config_path):
        return []
    with open(config_path, "rb") as fh:
        config = tomllib.load(fh)
    problems = []
    today = dt.date.today()
    # A [[PackageOverrides]] entry that ignores a package or its vulnerabilities has no
    # expiry unless effectiveUntil is set, and `ignore = true` drops the package from the
    # scan entirely. Waivers go in [[IgnoredVulns]] only.
    for entry in config.get("PackageOverrides", []):
        name = entry.get("name", "<no name>")
        if entry.get("ignore") is True or (entry.get("vulnerability") or {}).get("ignore") is True:
            problems.append(f"PackageOverrides for {name}: ignoring a package or its vulnerabilities is not allowed; use a dated [[IgnoredVulns]] waiver")
    for entry in config.get("IgnoredVulns", []):
        vid = entry.get("id", "<no id>")
        until = entry.get("ignoreUntil")
        reason = entry.get("reason", "")
        if not entry.get("id"):
            problems.append("a waiver has no id")
        if isinstance(until, dt.datetime):
            until = until.date()
        if not isinstance(until, dt.date):
            problems.append(f"{vid}: ignoreUntil is missing (osv-scanner would waive it forever)")
            continue
        match = DETECTED_RE.search(reason)
        if not match:
            problems.append(f'{vid}: reason must record the detection date as "Detected YYYY-MM-DD"')
            continue
        detected = dt.date.fromisoformat(match.group(1))
        if detected > today:
            problems.append(f"{vid}: detection date {detected} is in the future")
        # An unrated waiver runs from its latest review; a rated one from detection.
        start, start_name = detected, "detection"
        if reason.startswith("Unrated."):
            reviewed = REVIEWED_RE.search(reason)
            if not reviewed:
                problems.append(f'{vid}: an Unrated waiver must record "Reviewed YYYY-MM-DD"')
                continue
            start, start_name = dt.date.fromisoformat(reviewed.group(1)), "review"
            if start > today:
                problems.append(f"{vid}: review date {start} is in the future")
            if start < detected:
                problems.append(f"{vid}: review date {start} is before detection {detected}")
        # Both bounds: a mistyped year in both dates would otherwise pass the first check.
        if until > today + dt.timedelta(days=max_days):
            problems.append(f"{vid}: ignoreUntil {until} is more than {max_days} days from today")
        if until > start + dt.timedelta(days=max_days):
            problems.append(
                f"{vid}: ignoreUntil {until} is more than {max_days} days after {start_name} {start}"
            )
        if until <= today:
            problems.append(f"{vid}: waiver expired on {until}; fix the dependency or remove the entry")
    return problems


def unrated_waiver_ids(config_path):
    if not config_path or not os.path.exists(config_path):
        return []
    with open(config_path, "rb") as fh:
        config = tomllib.load(fh)
    return [e["id"] for e in config.get("IgnoredVulns", []) if str(e.get("reason", "")).startswith("Unrated.")]


def check_unrated_waivers(config_path, unwaived_path):
    """An Unrated waiver must still match an unrated finding in the scan without waivers.

    osv-scanner drops waived findings from the gated results, so only the second scan
    shows whether an advisory has gained a rating (or a newer alias that carries one).
    """
    ids = unrated_waiver_ids(config_path)
    if not ids:
        return []
    if not os.path.exists(unwaived_path) or os.path.getsize(unwaived_path) == 0:
        return [f"no unwaived scan results at {unwaived_path}; cannot check Unrated waivers"]
    findings, _ = collect(unwaived_path)
    problems = []
    for vid in ids:
        levels = {f["level"] for f in findings if vid in f["ids"].split(", ")}
        rated = levels - {"UNKNOWN", "UNMAINTAINED"}
        if rated:
            problems.append(
                f"{vid}: waived as Unrated but now rated {', '.join(sorted(rated))}; "
                "rewrite the waiver under that rating's rule"
            )
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("results")
    parser.add_argument("--config", default="osv-scanner.toml")
    parser.add_argument("--max-waiver-days", type=int, default=90)
    parser.add_argument(
        "--unwaived",
        help="osv-scanner results from a scan without waivers; checks that every "
        "Unrated waiver still covers an unrated finding",
    )
    args = parser.parse_args()

    problems = lint_waivers(args.config, args.max_waiver_days)
    if args.unwaived and not problems:
        problems = check_unrated_waivers(args.config, args.unwaived)
    for problem in problems:
        print(f"::error file={args.config}::{problem}")
    if problems:
        return 2

    if not os.path.exists(args.results) or os.path.getsize(args.results) == 0:
        print(f"::error::No scan results at {args.results}; the scan itself failed, see the scan step.")
        return 2
    findings, scanned = collect(args.results)
    if scanned == 0:
        print("::error::osv-scanner listed no packages. The lockfile was not parsed, so nothing was checked.")
        return 2

    failing = [f for f in findings if f["level"] in FAILING_LEVELS]
    unrated = [f for f in findings if f["level"] == "UNKNOWN"]
    notices = [f for f in findings if f["level"] == "UNMAINTAINED"]
    order = {"CRITICAL": 0, "HIGH": 1, "UNKNOWN": 2, "MEDIUM": 3, "LOW": 4, "UNMAINTAINED": 5}
    lines = [
        f"Packages scanned: {scanned}. Findings: {len(findings)} "
        f"({len(failing)} failing: CRITICAL, HIGH or unrated; {len(unrated)} unrated; "
        f"{len(notices)} unmaintained notices).",
    ]
    if findings:
        lines += ["", "| Severity | CVSS | Advisories | Package |", "| --- | --- | --- | --- |"]
    for f in sorted(findings, key=lambda f: order[f["level"]]):
        lines.append(f'| {f["level"]} | {f["score"] or "-"} | {f["ids"]} | {f["package"]} |')
    report = "\n".join(lines)
    print(report)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("## Vulnerability gate\n\n" + report + "\n")

    for f in notices:
        print(f'::warning::{f["package"]} {f["ids"]} is unmaintained; plan a replacement.')
    for f in failing:
        if f["level"] == "UNKNOWN":
            print(f'::error::{f["ids"]} in {f["package"]} has no rating: fix it, or add a dated waiver to {args.config}.')
        else:
            print(f'::error::{f["level"]} {f["ids"]} in {f["package"]}: fix it, or add a dated waiver to {args.config}.')
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main())
