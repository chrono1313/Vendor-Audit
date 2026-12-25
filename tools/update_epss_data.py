#!/usr/bin/env python3
"""Refresh src/vendor_audit/epss.json from FIRST's EPSS.

The Exploit Prediction Scoring System (https://www.first.org/epss/) gives
each published vulnerability the probability that it will be exploited in
the next 30 days. FIRST's EPSS Special Interest Group maintains it, and new
scores come out daily, free, with credit asked for. Vendor Audit never
contacts FIRST while auditing: this keeps the scores of the vulnerabilities
in library_vulns.json and nothing else.

Scores move a little every day. So that a quiet day changes nothing, a
stored score changes only when the day's is 2 percentage points or more away
from it. Reports say "about 36%" for that reason.

Usage (from the repository root, after update_vuln_data.py):

    python3 tools/update_epss_data.py            # today's file, or yesterday's
    python3 tools/update_epss_data.py --source epss_scores-2026-12-24.csv.gz

A maintainer tool, not a runtime dependency. Standard library only.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import json
import re
import sys
import urllib.error
import urllib.request
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "src" / "vendor_audit"
OUT = DATA / "epss.json"
# The official repository of the daily files (README: "the official repository
# for current and historical EPSS Scores").
URL = "https://raw.githubusercontent.com/empiricalsec/epss_scores/main/{day:%Y}/epss_scores-{day:%Y-%m-%d}.csv.gz"
KEEP_WITHIN = 2             # percentage points
MIN_ROWS = 200_000          # a shorter file is damaged


def fetch(today):
    for back in range(3):
        url = URL.format(day=today - timedelta(days=back))
        try:
            with urllib.request.urlopen(url, timeout=60) as r:
                return url, r.read()
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
    raise SystemExit("no EPSS file for the last three days")


def read(raw):
    """({cve: probability}, the model's version, the scores' date)"""
    lines = gzip.decompress(raw).decode("utf-8").splitlines()
    m = re.match(r"#model_version:(\S+?),score_date:(\d{4}-\d\d-\d\d)", lines[0])
    if not m:
        raise SystemExit(f"unexpected first line: {lines[0][:100]}")
    scores = {row["cve"]: float(row["epss"]) for row in csv.DictReader(lines[1:])}
    if len(scores) < MIN_ROWS or not all(0 <= x <= 1 for x in scores.values()):
        raise SystemExit(f"the EPSS file looks damaged ({len(scores):,} rows)")
    return scores, m.group(1), m.group(2)


def keep(scores, wanted, before):
    """{cve: whole percent}: yesterday's number unless the score has moved."""
    out = {}
    for cve in sorted(wanted):
        if cve not in scores:
            continue
        pct, old = scores[cve] * 100, before.get(cve)
        out[cve] = old if old is not None and abs(pct - old) < KEEP_WITHIN else round(pct)
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--source", help="a downloaded epss_scores-*.csv.gz instead of the web")
    args = ap.parse_args(argv)

    libs = json.loads((DATA / "library_vulns.json").read_text("utf-8"))["libraries"]
    wanted = {c for lib in libs.values() for v in lib["vulnerabilities"] for c in v.get("cve") or []}
    if args.source:
        raw = Path(args.source).read_bytes()
    else:
        _url, raw = fetch(datetime.now(timezone.utc).date())
    scores, model, day = read(raw)
    before = json.loads(OUT.read_text("utf-8")) if OUT.exists() else {}
    # A new model moves every score, so it starts afresh.
    old = before.get("scores", {}) if before.get("_model") == model else {}
    kept = keep(scores, wanted, old)
    out = {
        "_comment": ("How likely each library vulnerability is to be exploited in the next 30 days, in percent, "
                     "from FIRST's Exploit Prediction Scoring System (EPSS, https://www.first.org/epss/). A score "
                     "is within 2 points of the day's. Regenerate with tools/update_epss_data.py; do not edit by hand."),
        "_source": "https://github.com/empiricalsec/epss_scores",
        "_model": model,
        "_generated_on": date.today().isoformat(),
        "scores": kept,
    }
    OUT.write_text(json.dumps(out, indent=1) + "\n", "utf-8")
    moved = sum(kept[c] != old.get(c) for c in kept)
    print(f"wrote {OUT} ({len(kept)} of {len(wanted)} vulnerabilities scored on {day}, {moved} changed)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
