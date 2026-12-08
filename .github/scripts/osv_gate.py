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
  * A waiver for a rated finding ends at most N days after detection and cannot be
    renewed. A waiver for an unrated finding (reason starts "Unrated.") ends at most
    7 days after detection and cannot be renewed; past that only a named exception
    ("Exception <short-name> approved YYYY-MM-DD: <issue comment URL>", the owner's
    approval per advisory) is accepted, ending at most 30 days after its approval.
    With --history the earliest detection date ever committed for an advisory governs,
    and the earliest approval date committed for each decision link, so a later date
    renews nothing; an exception is extended only by a new decision (a new link).
  * An advisory is one alias group (RUSTSEC, GHSA, CVE ids of the same issue), as
    osv-scanner matches a waiver against every alias. History, approvals and the
    duplicate check are kept per group, so writing a waiver under another alias
    renews nothing. Groups come from the unwaived scan and, for a waived id it no
    longer reports, from the OSV record (with --history; a failed lookup fails).

Exit status: 0 pass, 1 gate failed, 2 bad input (missing results, nothing scanned,
or a waiver that breaks policy).
"""
import argparse
import datetime as dt
import json
import math
import os
import re
import subprocess
import sys
import tomllib
import urllib.parse
import urllib.request

CRITICAL_MIN = 9.0
HIGH_MIN = 7.0
# UNKNOWN: no CVSS score and no text rating.
FAILING_LEVELS = ("CRITICAL", "HIGH", "UNKNOWN")
LABEL_RANK = {"UNKNOWN": 0, "LOW": 1, "MODERATE": 2, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
DETECTED_RE = re.compile(r"\bdetected:?\s+(\d{4}-\d{2}-\d{2})\b", re.IGNORECASE)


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


UNRATED_DAYS = 7
EXCEPTION_DAYS = 30
# A named exception, approved by the owner per advisory and recorded in a private issue;
# the public file carries only the tag and the bare link to the decision.
EXCEPTION_RE = re.compile(
    r"\bException ([a-z0-9][a-z0-9-]{0,62}) approved (\d{4}-\d{2}-\d{2}): "
    r"(https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/issues/\d+#issuecomment-\d+)(?=[\s.;]|$)"
)


def waiver_kind(reason):
    """"exception", "unrated" or "rated". Exceptions are for unrated advisories only."""
    if reason.startswith("Unrated."):
        return "exception" if EXCEPTION_RE.search(reason) else "unrated"
    return "rated"


def load_waivers(config_path):
    if not config_path or not os.path.exists(config_path):
        return {}
    with open(config_path, "rb") as fh:
        return tomllib.load(fh)


OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{}"
# Bound on OSV lookups per run when following aliases of aliases.
MAX_LOOKUPS = 50


def osv_aliases(vid):
    """Aliases of one advisory from its OSV record (network)."""
    url = OSV_VULN_URL.format(urllib.parse.quote(vid, safe=""))
    try:
        with urllib.request.urlopen(url, timeout=20) as resp:
            record = json.load(resp)
    except (OSError, ValueError) as e:
        raise RuntimeError(f"cannot read the OSV record of {vid}: {e}")
    return [a for a in record.get("aliases") or [] if isinstance(a, str)]


def scan_alias_sets(results_path):
    """One set of ids per finding group in an osv-scanner result, with each
    advisory's own aliases."""
    if not results_path or not os.path.exists(results_path) or os.path.getsize(results_path) == 0:
        return []
    with open(results_path, encoding="utf-8") as fh:
        data = json.load(fh)
    sets = []
    for result in data.get("results") or []:
        for pkg in result.get("packages") or []:
            vulns_by_id = {v.get("id"): v for v in pkg.get("vulnerabilities") or []}
            for group in pkg.get("groups") or []:
                ids = set(group.get("ids") or [])
                for vid in list(ids):
                    ids.update((vulns_by_id.get(vid) or {}).get("aliases") or [])
                sets.append(ids)
    return sets


def alias_key(ids, scan_sets=(), lookup=None):
    """A function giving every id one key per advisory: the smallest id of its alias
    group. `ids` are the waived ids; one the scan sets do not cover is looked up
    with `lookup` (OSV), following aliases of aliases. Ids in no group key to
    themselves."""
    parent = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)

    covered = set()
    for group in scan_sets:
        group = sorted(group)
        covered.update(group)
        for other in group[1:]:
            union(group[0], other)
    if lookup:
        pending = [vid for vid in ids if vid not in covered]
        looked = set()
        while pending:
            vid = pending.pop()
            if vid in looked or vid in covered:
                continue
            if len(looked) >= MAX_LOOKUPS:
                raise RuntimeError(f"more than {MAX_LOOKUPS} OSV lookups following aliases")
            looked.add(vid)
            for alias in lookup(vid):
                union(vid, alias)
                pending.append(alias)
    return find


def same(key):
    return key or (lambda vid: vid)


def history_texts(config_path):
    """Every committed version of the waiver file. Needs the full history
    (checkout fetch-depth 0).

    A waiver cannot be renewed by writing a later date: the earliest detection date
    ever committed for an id governs, and so does the earliest approval date ever
    committed for an exception's decision link.
    """
    try:
        shallow = subprocess.run(
            ["git", "rev-parse", "--is-shallow-repository"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError) as e:
        raise RuntimeError(f"cannot read the history of {config_path}: {e}")
    if shallow != "false":
        # A truncated history would hide earlier dates and let a waiver be renewed.
        raise RuntimeError(
            f"cannot read the history of {config_path}: the clone is shallow "
            "(check out with fetch-depth: 0)"
        )
    try:
        revs = subprocess.run(
            ["git", "log", "--format=%H", "--", config_path],
            capture_output=True, text=True, check=True,
        ).stdout.split()
    except (OSError, subprocess.CalledProcessError) as e:
        raise RuntimeError(f"cannot read the history of {config_path}: {e}")
    texts = []
    for rev in revs:
        shown = subprocess.run(
            ["git", "show", f"{rev}:{config_path}"], capture_output=True, text=True
        )
        if shown.returncode == 0:
            texts.append(shown.stdout)
    return texts


def earliest_detections(texts, key=None):
    """Earliest detection date per advisory (alias group) in committed versions."""
    key = same(key)
    earliest = {}
    for text in texts:
        try:
            config = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            continue
        for entry in config.get("IgnoredVulns", []):
            match = DETECTED_RE.search(str(entry.get("reason", "")))
            vid = entry.get("id")
            if not (vid and match):
                continue
            try:
                d = dt.date.fromisoformat(match.group(1))
            except ValueError:
                continue
            k = key(vid)
            earliest[k] = min(d, earliest.get(k, d))
    return earliest


def earliest_approvals(texts, key=None):
    """Earliest approval date per (advisory, decision link) in committed versions."""
    key = same(key)
    earliest = {}
    for text in texts:
        try:
            config = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            continue
        for entry in config.get("IgnoredVulns", []):
            reason = str(entry.get("reason", ""))
            m = EXCEPTION_RE.search(reason) if reason.startswith("Unrated.") else None
            vid = entry.get("id")
            if not (vid and m):
                continue
            try:
                d = dt.date.fromisoformat(m.group(2))
            except ValueError:
                continue
            k = (key(vid), m.group(3))
            earliest[k] = min(d, earliest.get(k, d))
    return earliest


def lint_waivers(config_path, max_days, history=None, approvals=None, key=None):
    """Return a list of policy violations in the waiver file.

    `history` maps an advisory's key to the earliest detection date committed before;
    `approvals` maps (key, decision link) to the earliest approval date committed before.
    `key` gives every alias of one advisory the same key (see alias_key).
    An exception is extended only by a new decision (a new link), never by a new date.
    """
    config = load_waivers(config_path)
    history = history or {}
    approvals = approvals or {}
    key = same(key)
    problems = []
    today = dt.date.today()
    # A [[PackageOverrides]] entry that ignores a package or its vulnerabilities has no
    # expiry unless effectiveUntil is set, and `ignore = true` drops the package from the
    # scan entirely. Waivers go in [[IgnoredVulns]] only.
    for entry in config.get("PackageOverrides", []):
        name = entry.get("name", "<no name>")
        if entry.get("ignore") is True or (entry.get("vulnerability") or {}).get("ignore") is True:
            problems.append(f"PackageOverrides for {name}: ignoring a package or its vulnerabilities is not allowed; use a dated [[IgnoredVulns]] waiver")
    seen = {}
    for entry in config.get("IgnoredVulns", []):
        vid = entry.get("id", "<no id>")
        until = entry.get("ignoreUntil")
        reason = str(entry.get("reason", ""))
        if not entry.get("id"):
            problems.append("a waiver has no id")
        elif not isinstance(entry["id"], str):
            problems.append(f"{vid!r}: the waiver id must be a string")
            continue
        k = key(vid)
        if k in seen:
            first_id = seen[k]
            problems.append(
                f"{vid}: more than one waiver"
                + ("" if first_id == vid else f" (an alias of {first_id})")
            )
        seen.setdefault(k, vid)
        if isinstance(until, dt.datetime):
            until = until.date()
        if not isinstance(until, dt.date):
            problems.append(f"{vid}: ignoreUntil is missing (osv-scanner would waive it forever)")
            continue
        match = DETECTED_RE.search(reason)
        if not match:
            problems.append(f'{vid}: reason must record the detection date as "Detected YYYY-MM-DD"')
            continue
        try:
            detected = dt.date.fromisoformat(match.group(1))
        except ValueError:
            problems.append(f"{vid}: detection date {match.group(1)} is not a real date")
            continue
        if detected > today:
            problems.append(f"{vid}: detection date {detected} is in the future")
        first = min(detected, history.get(k, detected))
        if first < detected:
            problems.append(
                f"{vid}: detected {first} in an earlier version of {config_path}; "
                f"keep that date (a waiver is not renewed by a later one)"
            )
        if until <= today:
            problems.append(f"{vid}: waiver expired on {until}; fix the dependency or remove the entry")
        if until > today + dt.timedelta(days=max_days):
            problems.append(f"{vid}: ignoreUntil {until} is more than {max_days} days from today")
        kind = waiver_kind(reason)
        if kind == "rated" and re.search(r"\bException\b", reason):
            problems.append(f"{vid}: an exception applies only to an Unrated waiver")
        if kind == "unrated" and re.search(r"\bException\b", reason):
            problems.append(
                f'{vid}: malformed exception; use "Exception <short-name> approved YYYY-MM-DD: <issue comment URL>"'
            )
        if kind == "exception":
            m = EXCEPTION_RE.search(reason)
            try:
                approved = dt.date.fromisoformat(m.group(2))
            except ValueError:
                problems.append(f"{vid}: exception approval date {m.group(2)} is not a real date")
                continue
            earlier = approvals.get((k, m.group(3)), approved)
            if earlier < approved:
                problems.append(
                    f"{vid}: this decision was recorded as approved {earlier}; keep that date "
                    "(an exception is extended only by a new decision with its own link)"
                )
                approved = earlier
            if approved > today:
                problems.append(f"{vid}: exception approval date {approved} is in the future")
            if approved < first:
                problems.append(f"{vid}: exception approved {approved}, before detection {first}")
            if until > approved + dt.timedelta(days=EXCEPTION_DAYS):
                problems.append(
                    f"{vid}: ignoreUntil {until} is more than {EXCEPTION_DAYS} days after the exception's approval {approved}"
                )
        elif kind == "unrated":
            if until > first + dt.timedelta(days=UNRATED_DAYS):
                problems.append(
                    f"{vid}: ignoreUntil {until} is more than {UNRATED_DAYS} days after detection {first}; "
                    "fix it, or record a named exception approved by the owner"
                )
        elif until > first + dt.timedelta(days=max_days):
            problems.append(f"{vid}: ignoreUntil {until} is more than {max_days} days after detection {first}")
    return problems


NOT_A_RATING = {"UNKNOWN", "UNMAINTAINED"}


def ratings(levels):
    """The ratings among an advisory's levels. An advisory is rated when any source
    rates it (any level other than UNKNOWN or UNMAINTAINED); it is unrated when it
    has an UNKNOWN finding and no rating."""
    return levels - NOT_A_RATING


def check_waiver_ratings(config_path, unwaived_path, key=None):
    """Every waiver's kind must match its advisory's rating in a scan without waivers.

    osv-scanner drops waived findings from the gated results, so only the scan without
    waivers shows an advisory's rating (or a newer alias's). An Unrated waiver or
    exception fails once its advisory is rated. A waiver not marked Unrated fails while
    its advisory is unrated, so the 7-day rule cannot be skipped by leaving out the
    prefix. A waiver whose advisory the scan no longer reports, or one for a MEDIUM, LOW
    or unmaintained finding (which needs no waiver), is left to the expiry rules.
    """
    config = load_waivers(config_path)
    entries = [
        (e["id"], waiver_kind(str(e.get("reason", ""))))
        for e in config.get("IgnoredVulns", [])
        if isinstance(e.get("id"), str) and e["id"]
    ]
    if not entries:
        return []
    if not unwaived_path or not os.path.exists(unwaived_path) or os.path.getsize(unwaived_path) == 0:
        return [f"no unwaived scan results at {unwaived_path}; cannot check the waivers' ratings"]
    key = same(key)
    findings, _ = collect(unwaived_path)
    problems = []
    for vid, kind in entries:
        levels = {
            f["level"] for f in findings
            if any(key(i) == key(vid) for i in f["ids"].split(", "))
        }
        rated = ratings(levels)
        if kind != "rated":
            if rated:
                problems.append(
                    f"{vid}: waived as unrated but now rated {', '.join(sorted(rated))}; "
                    "rewrite the waiver under that rating's rule"
                )
        elif "UNKNOWN" in levels and not rated:
            problems.append(
                f"{vid}: the advisory is unrated; start the reason with \"Unrated.\" "
                f"(at most {UNRATED_DAYS} days after detection, then only a named exception)"
            )
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("results")
    parser.add_argument("--config", default="osv-scanner.toml")
    parser.add_argument("--max-waiver-days", type=int, default=90)
    parser.add_argument(
        "--history",
        action="store_true",
        help="read every committed version of the waiver file (git, full history) so the "
        "earliest detection date of each advisory governs",
    )
    parser.add_argument(
        "--unwaived",
        help="osv-scanner results from a scan without waivers; checks that every "
        "waiver's kind (Unrated or rated) matches its advisory's rating",
    )
    args = parser.parse_args()

    history, approvals = {}, {}
    # Only string ids are looked up; lint_waivers reports any other id.
    waived = [
        e["id"] for e in load_waivers(args.config).get("IgnoredVulns", [])
        if isinstance(e.get("id"), str) and e["id"]
    ]
    try:
        # One key per advisory, so a waiver under another alias renews nothing.
        key = alias_key(
            waived,
            scan_alias_sets(args.unwaived),
            osv_aliases if args.history and waived else None,
        )
        if args.history:
            texts = history_texts(args.config)
            history = earliest_detections(texts, key)
            approvals = earliest_approvals(texts, key)
    except RuntimeError as e:
        print(f"::error file={args.config}::{e}")
        return 2
    problems = lint_waivers(args.config, args.max_waiver_days, history, approvals, key)
    if args.unwaived and not problems:
        problems = check_waiver_ratings(args.config, args.unwaived, key)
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
