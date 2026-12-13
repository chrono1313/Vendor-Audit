#!/usr/bin/env python3
"""Refresh every bundled data file, and keep only the real changes.

Runs each maintainer refresh script in turn (one failing doesn't stop the
others), then compares each data file with the committed copy, ignoring
"_generated_on". A file whose only change is that date is put back, so a day
with nothing new upstream changes nothing. A file whose committed date is
REFRESH_AFTER_DAYS or more old keeps its new date even with no other change,
so the age tests (a data file must be under a year old) keep passing while
upstream is quiet. When anything changed it rewrites the golden test files
(tools/parity.py golden --write): reports show the data (the KEV catalog
version, end-of-life dates), so new data changes their expected output.

    python3 tools/refresh_data.py              # refresh and keep the real changes
    python3 tools/refresh_data.py --only kev   # one source

Used by .github/workflows/data-refresh.yml. When GITHUB_OUTPUT is set it
writes "changed=true|false" and "failed=<sources>" there, and the summary
for the pull request to refresh-summary.md. Standard library only, apart
from what the refresh scripts need (update_eol_data.py needs PyYAML).
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import date

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join("src", "vendor_audit")

# Source name, its refresh script, the data files it writes. The same file
# list is in deploy/vendor-audit-update (DATA_FILES): the VM updates itself
# only when nothing but these files changed (tests/test_4_1_7.py keeps the
# two lists the same).
SOURCES = (
    ("eol", "update_eol_data.py", ("tech_eol.json", "os_eol.json", "library_eol.json")),
    ("kev", "update_kev_data.py", ("kev.json",)),
    ("retirejs", "update_vuln_data.py", ("library_vulns.json",)),
    ("roots", "update_chrome_roots.py", ("chrome_roots.json",)),
    ("caa", "update_caa_data.py", ("caa_identifiers.json",)),
)
DATA_FILES = tuple(os.path.join(DATA_DIR, f) for _n, _s, files in SOURCES for f in files)
# Rewritten with the data, and so also allowed in a data-only update.
GOLDEN_FILES = ("tests/golden/base.json", "tests/golden/cases.jsonl")
REFRESH_AFTER_DAYS = 90


def _git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)


def committed(path):
    """The committed copy of `path` as parsed JSON, or None."""
    out = _git("show", f"HEAD:{path}")
    return json.loads(out.stdout) if out.returncode == 0 else None


def _without_date(d):
    return {k: v for k, v in d.items() if k != "_generated_on"} if isinstance(d, dict) else d


def real_change(old, new, today=None):
    """"changed" when the data differs apart from _generated_on, "dated"
    when only the date differs but the committed date is REFRESH_AFTER_DAYS
    or more old, else None (nothing worth committing)."""
    if old is None:
        return "changed"
    if _without_date(old) != _without_date(new):
        return "changed"
    try:
        then = date.fromisoformat(str(old.get("_generated_on")))
    except ValueError:
        return "dated"
    if ((today or date.today()) - then).days >= REFRESH_AFTER_DAYS and new.get("_generated_on") != old.get("_generated_on"):
        return "dated"
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--only", action="append", choices=[n for n, _s, _f in SOURCES],
                    help="refresh only this source (repeatable)")
    args = ap.parse_args(argv)

    failed, lines = [], []
    for name, script, _files in SOURCES:
        if args.only and name not in args.only:
            continue
        print(f"── {name}: tools/{script}", flush=True)
        run = subprocess.run([sys.executable, os.path.join("tools", script)], cwd=ROOT,
                             capture_output=True, text=True, timeout=1800)
        sys.stdout.write(run.stdout)
        if run.returncode != 0:
            sys.stdout.write(run.stderr)
            failed.append(name)
            lines.append(f"- {name}: refresh failed (exit {run.returncode}); its data is unchanged")
            for f in _files:
                _git("checkout", "--", os.path.join(DATA_DIR, f))

    changed = []
    for path in DATA_FILES:
        try:
            with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
                new = json.load(fh)
        except (OSError, ValueError) as e:
            lines.append(f"- {path}: unreadable after refresh ({e}); put back")
            _git("checkout", "--", path)
            continue
        kind = real_change(committed(path), new)
        if kind is None:
            _git("checkout", "--", path)
        else:
            changed.append(path)
            lines.append(f"- {os.path.basename(path)}: "
                         + ("updated" if kind == "changed" else "no upstream change; date refreshed"))

    if changed:
        run = subprocess.run([sys.executable, os.path.join("tools", "parity.py"), "golden", "--write"],
                             cwd=ROOT, capture_output=True, text=True)
        sys.stdout.write(run.stdout + run.stderr)
        lines.append("- golden test files rewritten for the new data" if run.returncode == 0
                     else f"- golden test files NOT rewritten (exit {run.returncode})")

    summary = "\n".join(lines) or "- no changes"
    print("\n" + summary)
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(f"changed={'true' if changed else 'false'}\n")
            fh.write(f"failed={','.join(failed)}\n")
        with open(os.path.join(ROOT, "refresh-summary.md"), "w", encoding="utf-8") as fh:
            fh.write(summary + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
