#!/usr/bin/env python3
"""Refresh src/vendor_audit/hsts_preload.json from Chromium's HSTS preload list.

The list browsers ship is transport_security_state_static.json in the
Chromium source, under Chromium's BSD license, which the data file carries.
This keeps a fingerprint of each entry, not its name: the first 6 bytes of
its SHA-256, in base64. A domain that isn't on the list would match one by
chance about once in 3 billion.

The list changes every day and a domain waits weeks to reach browsers, so the
copy is renewed once a week: a newer one than REFRESH_AFTER_DAYS is left alone.

    python3 tools/update_hsts_preload.py            # renew it when it's a week old
    python3 tools/update_hsts_preload.py --force    # now
    python3 tools/update_hsts_preload.py --source transport_security_state_static.json

A maintainer tool, not a runtime dependency. Standard library only.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import urllib.request
from datetime import date
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "src" / "vendor_audit" / "hsts_preload.json"
RAW = "https://raw.githubusercontent.com/chromium/chromium/main/"
URL, LICENSE_URL = RAW + "net/http/transport_security_state_static.json", RAW + "LICENSE"
REFRESH_AFTER_DAYS = 7
MIN_ENTRIES = 80_000            # a shorter list is damaged


def fingerprint(name):
    return base64.b64encode(hashlib.sha256(name.encode("ascii")).digest()[:6]).decode("ascii")


def read(text):
    """(fingerprints of the entries that cover their subdomains, of those that don't, how many entries)"""
    entries = json.loads("\n".join(x for x in text.split("\n") if not x.lstrip().startswith("//")))["entries"]
    https = [e for e in entries if e.get("mode") == "force-https"]
    if len(https) < MIN_ENTRIES:
        raise SystemExit(f"the preload list looks damaged ({len(https):,} entries)")
    both = [sorted({fingerprint(e["name"].lower()) for e in https if bool(e.get("include_subdomains")) is covers}) for covers in (True, False)]
    return "".join(both[0]), "".join(both[1]), len(https)


def fetch(url):
    with urllib.request.urlopen(url, timeout=120) as r:
        return r.read().decode("utf-8")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--source", help="a downloaded transport_security_state_static.json instead of the web")
    ap.add_argument("--force", action="store_true", help="renew it whatever its age")
    args = ap.parse_args(argv)

    before = json.loads(OUT.read_text("utf-8")) if OUT.exists() else {}
    if before and not args.force and not args.source:
        age = (date.today() - date.fromisoformat(before["_generated_on"])).days
        if age < REFRESH_AFTER_DAYS:
            print(f"{OUT.name} is {age} days old; renewed after {REFRESH_AFTER_DAYS}")
            return 0
    covers, exact, count = read(Path(args.source).read_text("utf-8") if args.source else fetch(URL))
    lines = [x.removeprefix("//").strip() for x in fetch(LICENSE_URL).strip().split("\n")]
    if "Redistribution and use in source and binary forms" not in " ".join(lines):
        raise SystemExit("Chromium's license isn't the one this file was made under")
    OUT.write_text(json.dumps({
        "_comment": ("The domains on Chromium's HSTS preload list, as fingerprints (see tools/update_hsts_preload.py). "
                     "Regenerate with that tool; do not edit by hand."),
        "_source": "https://chromium.googlesource.com/chromium/src/+/main/net/http/transport_security_state_static.json",
        "_license": lines,
        "_generated_on": date.today().isoformat(),
        "entries": count,
        "with_subdomains": covers,
        "exact": exact,
    }, indent=1) + "\n", "utf-8")
    print(f"wrote {OUT} ({count:,} entries)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
