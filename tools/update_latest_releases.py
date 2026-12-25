#!/usr/bin/env python3
"""Refresh src/vendor_audit/latest_releases.json from endoflife.date.

For each product below, the versions of each release line and the day each
came out. The audit compares the version a site shows with them, and counts
from the first one it's missing. endoflife.date gives only the newest of a
line, so each refresh adds that one and keeps those already here. A version
nobody recorded is never guessed at: the audit then counts from a later one.

"judged" products are the ones whose own makers ship every update, so an
older number means an older program. The others are only shown: Linux
distributions fix flaws in PHP, Apache and nginx without changing the number,
so an old number can be a fully patched server.

Left out on purpose:
  - Exchange and SharePoint: the build they show may not say which security
    updates are installed.
  - Drupal: its pages give only the major version.
  - Roundcube and MediaWiki: distributions package and patch them.

    python3 tools/update_latest_releases.py
    python3 tools/update_latest_releases.py --source ~/src/endoflife.date/products
    python3 tools/update_latest_releases.py --history ~/src/endoflife.date   # also learn from its git history

Requires PyYAML, as update_eol_data.py does. A maintainer tool, not a runtime
dependency.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from update_eol_data import _load_product, _norm_date, _sort_key  # noqa: E402

OUT = Path(__file__).resolve().parent.parent / "src" / "vendor_audit" / "latest_releases.json"
KEEP = 15                   # versions of one release line
# our key: (endoflife.date's product, judged, release lines to skip)
PRODUCTS = {
    "wordpress": ("wordpress", True, ()), "joomla": ("joomla", True, ()), "typo3": ("typo3", True, ()),
    "confluence": ("confluence", True, ()), "jira": ("jira-software", True, ()), "jenkins": ("jenkins", True, ("2",)),
    "grafana": ("grafana", True, ()), "kibana": ("kibana", True, ()),
    "php": ("php", False, ()), "apache": ("apache-http-server", False, ()), "nginx": ("nginx", False, ()),
}


def lines_of(product, skip=()):
    """{release line: [[newest version, the day it came out]]}"""
    out = {}
    for rel in product["releases"]:
        line, latest, day = str(rel.get("releaseCycle", "")).strip(), rel.get("latest"), _norm_date(rel.get("latestReleaseDate"))
        if line and line not in skip and latest and isinstance(day, str):
            out[line] = [[str(latest), day]]
    if not out:
        raise ValueError("no release line has a newest version and its date")
    return out


def _in_order(versions):
    """The longest run of `versions`, newest first, whose days never rise. It starts with the newest."""
    best = []
    for i in range(len(versions) - 1, -1, -1):
        after = max((b for b in best if b[0][1] <= versions[i][1]), key=len, default=[])
        best.append([versions[i], *after])
    return best[-1] if best else []


def merged(now, *earlier):
    """Release lines with the versions of `now` and all `earlier` sources,
    newest first. endoflife.date is edited by hand and has had typos (Joomla
    5.4.112 for 5.4.12), and one kept here would mark every site as behind.
    So a version newer than the newest one listed now is dropped, and so are
    the fewest others that leave the days in order. A newest version
    listed now with a day before an older one's is itself the typo."""
    out = {}
    for line in {x for lines in (now, *earlier) for x in lines}:
        known = {}
        for lines in earlier:
            for version, day in lines.get(line, ()):
                known.setdefault(version, day)
        for version, day in now.get(line, ()):
            if all(day >= d for v, d in known.items() if _sort_key(v) < _sort_key(version)):
                known = {v: d for v, d in known.items() if _sort_key(v) <= _sort_key(version)} | {version: day}
        out[line] = _in_order([[v, known[v]] for v in sorted(known, key=_sort_key, reverse=True)])[:KEEP]
    return dict(sorted(out.items(), key=lambda kv: _sort_key(kv[0]), reverse=True))


def past(repo, slug, skip):
    """What endoflife.date said at each change of a product's page in the last two years."""
    import yaml

    def git(*args):
        return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, check=True).stdout
    for commit in git("log", "--since=2 years ago", "--format=%H", "--", f"products/{slug}.md").split():
        try:
            text = git("show", f"{commit}:products/{slug}.md")
            yield lines_of(yaml.safe_load(text[3:].split("\n---", 1)[0]), skip)
        except (subprocess.CalledProcessError, ValueError, yaml.YAMLError, KeyError, TypeError):
            continue


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--source", metavar="DIR", help="read product files from a local clone's products/ directory")
    ap.add_argument("--history", metavar="DIR", help="a clone of endoflife.date with its history, to learn older versions from")
    args = ap.parse_args(argv)
    before = json.loads(OUT.read_text("utf-8"))["products"] if OUT.exists() else {}
    products = {}
    for key, (slug, judged, skip) in PRODUCTS.items():
        products[key] = {"judged": judged, "source": f"https://endoflife.date/{slug}", "releases": merged(
            lines_of(_load_product(slug, args.source), skip), *(past(args.history, slug, skip) if args.history else ()),
            before.get(key, {}).get("releases", {}))}
    OUT.write_text(json.dumps({
        "_comment": ("The versions of each release line and the day each came out, from endoflife.date. Regenerate with "
                     "tools/update_latest_releases.py; do not edit by hand."),
        "_generated_on": date.today().isoformat(), "products": products}, indent=1) + "\n", "utf-8")
    print(f"wrote {OUT} ({len(products)} products)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
