#!/usr/bin/env python3
"""Refresh src/vendor_audit/library_vulns.json from retire.js.

Vendor Audit never contacts retire.js while auditing. The data file that
ships with the package lists known vulnerabilities in client-side
JavaScript libraries: for each library, the script-address patterns that
reveal its version, and for each vulnerability the affected version range,
its severity, its CVE numbers and an advisory link.

It is built from retire.js's repository file (jsrepository-v4.json,
https://github.com/RetireJS/retire.js, Apache License 2.0), keeping only
what the audit uses: the "uri" and "filename" extractors (patterns matched
against a script's address), the "filecontent" ones that are quick and
precise (4.1.70: matched inside the site's own files, which a deep audit
reads; see content_patterns) and each vulnerability's range, severity,
identifiers and first link.

Usage (from the repository root):

    python3 tools/update_vuln_data.py            # fetch from GitHub
    python3 tools/update_vuln_data.py --check    # show what would change, write nothing
    python3 tools/update_vuln_data.py --source jsrepository-v4.json

A maintainer tool, not a runtime dependency. Standard library only.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from datetime import date
from pathlib import Path

URL = "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v4.json"
OUT = Path(__file__).resolve().parent.parent / "src" / "vendor_audit" / "library_vulns.json"
SKIP = {"retire-example", "dont check"}
SUMMARY_MAX = 220


VERSION = r"[0-9][0-9.a-z_\-]+"
# Patterns that also match something else, or a copy whose maker still fixes it.
VAGUE = (r'[^a-z.]jquery:[ ]?"',                    # any list of version numbers: {jquery:"1.9.1"}
         "const version = ",                        # any program's own version, taken for PDF.js's
         )
LITERAL_MIN = 6
# lodash.min.js: the same test in a form Python has.
REWRITTEN = (("(§§version§§)(?<=[0-9]{1,2}\\.[0-9]{1,2}\\.[0-9]{1,2})", "([0-9]{1,2}\\.[0-9]{1,2}\\.[0-9]{1,2})"),)


def _literal(pattern):
    """The longest text every match of `pattern` contains, or "". The audit
    looks for it first, and runs the pattern only around where it is."""
    try:
        from re import _parser
    except ImportError:                             # before Python 3.11
        import sre_parse as _parser
    best, run = "", ""

    def walk(items):
        nonlocal best, run
        for op, arg in items:
            name = str(op)
            if name == "LITERAL":
                run += chr(arg)
                best = max(best, run, key=len)
            elif name == "SUBPATTERN":
                walk(arg[3])
            else:
                run = ""
    walk(_parser.parse(pattern))
    return best


def content_patterns(patterns):
    """[[text to look for, pattern]] for the "filecontent" extractors the audit
    can use. Left out: a pattern that could take long on a large file (a
    repeat inside a repeat), one Python can't compile, one with no fixed text
    to look for, and the VAGUE ones."""
    out = []
    for p in patterns or []:
        for theirs, ours in REWRITTEN:
            p = p.replace(theirs, ours)
        if any(v in p for v in VAGUE) or re.search(r"\(\?:[^()]*[*+]?\)[*+]|\(\.\*\\?\n\)[*+]", p):
            continue
        ready = p.replace("§§version§§", VERSION)
        try:
            re.compile(ready)
            literal = _literal(ready)
        except (re.error, ValueError):
            continue
        if len(literal) >= LITERAL_MIN:
            out.append([literal, p])
    return out


def _summary(ids):
    s = " ".join(str(ids.get("summary") or "").split())
    return s if len(s) <= SUMMARY_MAX else s[:SUMMARY_MAX - 1].rstrip() + "…"


def build(repo: dict) -> dict:
    libs = {}
    for name in sorted(repo, key=str.lower):
        if name in SKIP:
            continue
        entry = repo[name]
        ex = entry.get("extractors") or {}
        vulns = []
        for v in entry.get("vulnerabilities") or []:
            if not v.get("below"):
                continue
            ids = v.get("identifiers") or {}
            vulns.append({k: val for k, val in (
                ("atOrAbove", v.get("atOrAbove")),
                ("below", v["below"]),
                ("severity", (v.get("severity") or "medium").lower()),
                ("cve", ids.get("CVE") or []),
                ("id", ids.get("githubID") or (ids.get("CVE") or [None])[0] or ids.get("issue") or ids.get("bug")),
                ("summary", _summary(ids)),
                ("url", (v.get("info") or [None])[0]),
            ) if val not in (None, "", [])})
        if vulns:
            libs[name] = {"uri": ex.get("uri") or [], "filename": ex.get("filename") or [],
                          "content": content_patterns(ex.get("filecontent")), "vulnerabilities": vulns}
    return libs


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--source", help="read jsrepository-v4.json from this file instead of GitHub")
    ap.add_argument("--check", action="store_true", help="show what would change; write nothing")
    args = ap.parse_args(argv)

    if args.source:
        repo = json.loads(Path(args.source).read_text("utf-8"))
    else:
        with urllib.request.urlopen(URL, timeout=30) as r:          # noqa: S310 — fixed https URL
            repo = json.loads(r.read().decode("utf-8"))

    libs = build(repo)
    # Every pattern must compile the way the audit will use it.
    for lib in libs.values():
        for p in lib["uri"] + lib["filename"]:
            re.compile(p.replace("§§version§§", VERSION))

    old = json.loads(OUT.read_text("utf-8")) if OUT.exists() else {"libraries": {}}
    before = {k: len(v["vulnerabilities"]) for k, v in old.get("libraries", {}).items()}
    after = {k: len(v["vulnerabilities"]) for k, v in libs.items()}
    changes = [f"  {k}: {before.get(k, 0)} → {after.get(k, 0)} vulnerabilities"
               for k in sorted(set(before) | set(after), key=str.lower) if before.get(k) != after.get(k)]
    print("\n".join(changes) or "  no change in vulnerability counts")
    if args.check:
        return 0

    out = {
        "_comment": ("Known vulnerabilities in client-side JavaScript libraries, from retire.js "
                     "(https://github.com/RetireJS/retire.js, Apache License 2.0). Regenerate with "
                     "tools/update_vuln_data.py; do not edit by hand. 'uri' and 'filename' are "
                     "retire.js extractors: patterns matched against a script's address, with "
                     "§§version§§ standing for the version; 'content' holds [text, pattern] pairs "
                     "for the inside of a file: the pattern is tried only around the text. A vulnerability applies to versions "
                     "from 'atOrAbove' (when present) up to, not including, 'below'."),
        "_source": URL,
        "_generated_on": date.today().isoformat(),
        "libraries": libs,
    }
    OUT.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", "utf-8")
    print(f"wrote {OUT} ({len(libs)} libraries, {sum(after.values())} vulnerabilities)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
