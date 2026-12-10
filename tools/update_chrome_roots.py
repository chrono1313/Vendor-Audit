#!/usr/bin/env python3
"""Refresh src/vendor_audit/chrome_roots.json from the Chrome Root Store.

Vendor Audit never contacts Google while auditing. The data file that ships
with the package lists every root in the Chrome Root Store, by its SHA-256
fingerprint, with its Subject Key Identifier and, for the roots Chrome
trusts only for certificates issued up to a date, that date: a certificate
whose earliest Signed Certificate Timestamp (SCT) is after it is blocked.
Chrome phases out old roots this way and distrusts CAs (eMudhra in 2026); a
CA it distrusts completely (Entrust in 2024, Chunghwa Telecom and Netlock in
2025) is removed from the store. The audit finds the root of the site's
certificate chain, or a root that issued one of its CA certificates, here.

The sources are the Chrome Root Store definition and its certificates in
the Chromium repository (fetched here from the GitHub mirror):

    https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/root_store.textproto
    https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/root_store.certs

A root can carry several sets of constraints; Chrome trusts a certificate
that meets any one of them. Only the sets that apply to the newest Chrome
(no max_version_exclusive) count, and one with no date means no date limit.

Usage (from the repository root):

    python3 tools/update_chrome_roots.py                  # download
    python3 tools/update_chrome_roots.py --source root_store.textproto
    python3 tools/update_chrome_roots.py --check          # show changes, write nothing

A maintainer tool, standard library only.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
import urllib.request
from datetime import date, datetime, timezone
from pathlib import Path

_BASE = "https://raw.githubusercontent.com/chromium/chromium/main/net/data/ssl/chrome_root_store/"
URL, CERTS_URL = _BASE + "root_store.textproto", _BASE + "root_store.certs"
SOURCE = ("https://chromium.googlesource.com/chromium/src/+/main/"
          "net/data/ssl/chrome_root_store/root_store.textproto")
OUT = Path(__file__).resolve().parent.parent / "src" / "vendor_audit" / "chrome_roots.json"


def _der(buf, i):
    tag, n = buf[i], buf[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[i:i + k], "big")
        i += k
    return tag, i, i + n


def _children(buf, start, end):
    out, i = [], start
    while i < end:
        t, cs, ce = _der(buf, i)
        out.append((t, cs, ce))
        i = ce
    return out


def subject_key_id(der: bytes):
    """The Subject Key Identifier extension (2.5.29.14) as upper-case hex."""
    _t, cs, ce = _der(der, 0)
    tbs = _children(der, cs, ce)[0]
    for tag, fs, fe in _children(der, tbs[1], tbs[2]):
        if tag != 0xA3:
            continue
        exts = _children(der, fs, fe)[0]
        for _et, xs, xe in _children(der, exts[1], exts[2]):
            parts = _children(der, xs, xe)
            if parts and der[parts[0][1]:parts[0][2]] == bytes.fromhex("551d0e"):
                _vt, vs, _ve = parts[-1]
                _st, ss, se = _der(der, vs)
                return der[ss:se].hex().upper()
    return None


def certificates(pem_text: str) -> dict:
    """{sha256 hex: DER} for each PEM certificate."""
    out = {}
    for b64 in re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", pem_text, re.S):
        der = base64.b64decode("".join(b64.split()))
        out[hashlib.sha256(der).hexdigest()] = der
    return out


def _blocks(text: str):
    """(subject comment, block text) for each trust_anchors { … } entry."""
    lines = text.splitlines()
    i = 0
    subject = None
    while i < len(lines):
        line = lines[i].strip()
        if line.startswith("# CN=") or line.startswith("# OU=") or line.startswith("# O="):
            subject = line[2:].strip()
        if line.startswith("trust_anchors {"):
            depth, body = 0, []
            while i < len(lines):
                body.append(lines[i])
                depth += lines[i].count("{") - lines[i].count("}")
                if depth == 0:
                    break
                i += 1
            yield subject, "\n".join(body)
            subject = None
        i += 1


def build(text: str, pem_text: str) -> dict:
    ders = certificates(pem_text)
    roots = {}
    version = re.search(r"^version_major:\s*(\d+)", text, re.M)
    for subject, body in _blocks(text):
        sha = re.search(r'sha256_hex:\s*"([0-9a-f]{64})"', body)
        if not sha:
            continue
        sets = re.findall(r"constraints:\s*\{(.*?)\}", body, re.S)
        current = [s for s in sets if "max_version_exclusive" not in s]
        if sets and not current:
            continue                    # trusted only by older Chrome versions
        dates = []
        for s in current:
            m = re.search(r"sct_not_after_sec:\s*(\d+)", s)
            if not m:
                dates = []              # one set has no date: no date limit
                break
            dates.append(int(m.group(1)))
        der = ders.get(sha.group(1))
        if der is None:
            raise SystemExit(f"no certificate for {sha.group(1)} in root_store.certs")
        name = subject or sha.group(1)
        cn = re.search(r"CN=([^,]+)", name) or re.search(r"OU=([^,]+)", name) or re.search(r"O=([^,]+)", name)
        entry = {"name": (cn.group(1) if cn else name).strip(), "ski": subject_key_id(der)}
        if dates:
            cutoff = datetime.fromtimestamp(max(dates), tz=timezone.utc)
            entry["sct_not_after"] = cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")
        roots[sha.group(1)] = entry
    return {
        "_comment": ("Every root in the Chrome Root Store, keyed by its SHA-256 fingerprint, with its "
                     "Subject Key Identifier (ski) and, when Chrome trusts it only for certificates "
                     "whose earliest SCT is on or before a date, that date (sct_not_after). Regenerate "
                     "with tools/update_chrome_roots.py; do not edit by hand."),
        "_source": SOURCE,
        "_root_store_version": int(version.group(1)) if version else None,
        "_generated_on": date.today().isoformat(),
        "roots": dict(sorted(roots.items(), key=lambda kv: (kv[1]["name"], kv[0]))),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--source", help="a saved root_store.textproto")
    ap.add_argument("--certs", help="a saved root_store.certs (with --source)")
    ap.add_argument("--check", action="store_true", help="show changes, write nothing")
    args = ap.parse_args()
    if args.source:
        text = Path(args.source).read_text(encoding="utf-8")
        pem = Path(args.certs or Path(args.source).with_name("root_store.certs")).read_text(encoding="utf-8")
    else:
        with urllib.request.urlopen(URL, timeout=60) as r:          # noqa: S310 — fixed https URL
            text = r.read().decode("utf-8")
        with urllib.request.urlopen(CERTS_URL, timeout=60) as r:    # noqa: S310
            pem = r.read().decode("utf-8")
    data = build(text, pem)
    old = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else {"roots": {}}
    added = sorted(set(data["roots"]) - set(old.get("roots", {})))
    removed = sorted(set(old.get("roots", {})) - set(data["roots"]))
    for k in added:
        print(f"+ {data['roots'][k]['name']}: {data['roots'][k].get('sct_not_after') or 'no date'}")
    for k in removed:
        print(f"- {old['roots'][k]['name']}")
    dated = sum(1 for r in data["roots"].values() if r.get("sct_not_after"))
    print(f"{len(data['roots'])} roots, {dated} with a date (Chrome Root Store version {data['_root_store_version']})")
    if not args.check:
        OUT.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
