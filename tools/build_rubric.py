#!/usr/bin/env python3
"""Write rubric.json from the check declarations (src/vendor_audit/checks/).

The declared checks' outcomes, severities, texts and categories come from
their declarations, and the version from vendor_audit/__init__.py; everything
else in rubric.json is kept as it is. Run it after changing either, and review rubric.json's diff: it shows every
severity and wording change in one place.

    python3 tools/build_rubric.py           # rewrite rubric.json
    python3 tools/build_rubric.py --check   # exit 1 if it's out of date

tests/test_checks.py fails while rubric.json is out of date.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUBRIC = os.path.join(ROOT, "src", "vendor_audit", "rubric.json")


def built():
    """(current file text, the text it should have)."""
    sys.path.insert(0, os.path.join(ROOT, "src"))
    from vendor_audit import __version__, checks
    with open(RUBRIC, encoding="utf-8") as fh:
        text = fh.read()
    return text, json.dumps({**checks.build_rubric(json.loads(text)), "rubric_version": __version__}, indent=2, ensure_ascii=False) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true", help="don't write; exit 1 if rubric.json is out of date")
    args = ap.parse_args(argv)
    text, want = built()
    if text == want:
        print("rubric.json is up to date")
        return 0
    if args.check:
        print("rubric.json is out of date: run python3 tools/build_rubric.py")
        return 1
    with open(RUBRIC, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(want)
    print("rubric.json rewritten")
    return 0


if __name__ == "__main__":
    sys.exit(main())
