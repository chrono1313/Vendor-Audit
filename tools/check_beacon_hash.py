#!/usr/bin/env python3
"""Check that the CSP still allows Cloudflare's Web Analytics beacon.

Cloudflare inserts its beacon script into every page at the edge, with an
integrity= hash, and the CSP allows that script by the same hash
(CF_BEACON_HASH in src/vendor_audit/web/app.py). When Cloudflare ships a new
beacon, the hash changes, browsers block the script, and analytics stop
without any error on the site. This reads the live page, compares the hash,
and checks the beacon file itself matches it.

Run it from anywhere that reaches the site (the server, or the dev box):

    python3 tools/check_beacon_hash.py
    python3 tools/check_beacon_hash.py --url https://vendoraudit.org/

Exit status: 0 when the hashes match, 1 when CF_BEACON_HASH needs updating
(the new value is printed), 2 when the page or beacon couldn't be read.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import os
import re
import sys

import httpx

APP = os.path.join(os.path.dirname(__file__), "..", "src", "vendor_audit", "web", "app.py")

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
TAG = re.compile(r'<script[^>]*src="(https://static\.cloudflareinsights\.com/[^"]+)"[^>]*>', re.I)
INTEGRITY = re.compile(r'integrity="([^"]+)"', re.I)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--url", default="https://vendoraudit.org/", help="page to read (default: the live site)")
    args = ap.parse_args(argv)

    # Read from the file, so this runs without the web app's dependencies.
    m = re.search(r"^CF_BEACON_HASH = \"'([^']+)'\"", open(APP).read(), re.M)
    if not m:
        print(f"CF_BEACON_HASH not found in {APP}")
        return 2
    configured = m.group(1)

    try:
        page = httpx.get(args.url, headers={"User-Agent": UA, "Accept": "text/html"}, timeout=10,
                         follow_redirects=True)
    except httpx.HTTPError as e:
        print(f"Couldn't read {args.url}: {e}")
        return 2
    m = TAG.search(page.text)
    if not m:
        print(f"No Cloudflare beacon script on {args.url} (status {page.status_code}).")
        print("Web Analytics may be off, or Cloudflare didn't insert it for this request.")
        return 2
    tag, src = m.group(0), m.group(1)
    im = INTEGRITY.search(tag)
    if not im:
        print(f"The beacon tag has no integrity= attribute: {tag}")
        return 2
    live = im.group(1)

    try:
        body = httpx.get(src, headers={"User-Agent": UA}, timeout=10).content
        algo, _, want = live.partition("-")
        got = base64.b64encode(hashlib.new(algo, body).digest()).decode()
        file_ok = got == want
    except (httpx.HTTPError, ValueError) as e:
        print(f"Couldn't check the beacon file {src}: {e}")
        file_ok = None

    print(f"Beacon:      {src}")
    print(f"Page hash:   {live}")
    print(f"CSP hash:    {configured}")
    if file_ok is False:
        print("Warning: the beacon file doesn't match the page's integrity= hash.")
    if live == configured:
        print("OK: the CSP allows the current beacon.")
        return 0
    print("\nCF_BEACON_HASH is out of date. In src/vendor_audit/web/app.py, set:")
    print(f'CF_BEACON_HASH = "\'{live}\'"')
    return 1


if __name__ == "__main__":
    sys.exit(main())
