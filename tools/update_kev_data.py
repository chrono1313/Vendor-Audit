#!/usr/bin/env python3
"""Refresh src/vendor_audit/kev.json from CISA's Known Exploited
Vulnerabilities catalog and the CVE records behind it.

Vendor Audit never contacts CISA or the CVE Program while auditing. The
data file that ships with the package holds:

  - every CVE in the KEV catalog, as [date CISA added it, whether it is
    known to be used in ransomware campaigns] (for the JavaScript
    libraries, whose vulnerability data already carries CVE numbers);
  - for the server software whose version the audit reads and whose vendor
    builds it (so the version shown is the patch level): each KEV entry and
    the affected version ranges from its CVE record, as the vendor (CNA) or
    CISA's added data (ADP) publishes them;
  - how many KEV entries each of those products has, parsed or not, for
    the end-of-life note.

Software that Linux distributions patch without changing the version
(Apache httpd, Tomcat, Exim, BIND, OpenSSL) is left out: a version range
can't tell a patched distribution build from an unpatched one.

Fully automatic: a CVE record whose affected versions can't be read by the
rules below is skipped, and that vulnerability simply isn't detected. The
summary printed at the end says how many were skipped.

Sources (both CC0 / public): https://github.com/cisagov/kev-data and
https://github.com/CVEProject/cvelistV5.

Usage (from the repository root):

    python3 tools/update_kev_data.py            # fetch from GitHub and write
    python3 tools/update_kev_data.py --check    # show what would change, write nothing

A maintainer tool, not a runtime dependency. Standard library only.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
CVE_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}/{cve}.json"
OUT = Path(__file__).resolve().parent.parent / "src" / "vendor_audit" / "kev.json"

# Product key (the audit's tech or library key) → (KEV vendor, KEV product,
# CVE record product): regular expressions, case-insensitive. The record
# product pattern keeps add-ons out ("Questions for Confluence", Jenkins
# plugins): it must match the start of the affected product's name.
PRODUCTS = {
    "exchange":   (r"^microsoft$", r"exchange", r"^(microsoft )?exchange server"),
    "sharepoint": (r"^microsoft$", r"sharepoint", r"^(microsoft )?sharepoint (enterprise )?server"),
    "confluence": (r"^atlassian$", r"^confluence", r"^(atlassian )?confluence"),
    "jira":       (r"^atlassian$", r"^jira", r"^(atlassian )?jira"),
    "jenkins":    (r"^jenkins$", r"^jenkins", r"^jenkins$"),
    "grafana":    (r"^grafana", r"^grafana$", r"^grafana$"),
    "kibana":     (r"^elastic", r"^kibana$", r"^kibana$"),
    "roundcube":  (r"^roundcube$", r"webmail", r"^(roundcube )?webmail$|^roundcube$"),
    "wordpress":  (r"^wordpress$", r"^(wordpress )?core$", r"^wordpress$"),
    "drupal":     (r"^drupal$", r"core", r"^drupal( core)?$|^drupal before"),
    "joomla":     (r"^joomla!?$", r"^joomla!?$", r"^joomla!?( cms)?$"),
    "typo3":      (r"^typo3$", r"^typo3( cms)?$", r"^typo3( cms)?$|^typo3$"),
}
# Which products are libraries (their key is a library_eol key): High, not Critical.
LIBRARY_PRODUCTS = {"wordpress", "drupal", "joomla", "typo3"}

_NUM = re.compile(r"^\d+(?:\.\d+)*$")


def _ver(text):
    """A dotted version as a tuple of ints ("15.01.2242.008" → (15, 1, 2242, 8)), or None."""
    text = str(text or "").strip()
    return tuple(int(x) for x in text.split(".")) if _NUM.match(text) else None


def _fetch(url, tries=3):
    for i in range(tries):
        try:
            with urllib.request.urlopen(url, timeout=30) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            time.sleep(1 + i)
        except OSError:
            time.sleep(1 + i)
    return None


def _cve_record(cve):
    year, num = cve.split("-")[1], cve.split("-")[2]
    raw = _fetch(CVE_URL.format(year=year, bucket=num[:-3] + "xxx", cve=cve))
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        return None


_BEFORE = re.compile(r"(?:(\d+(?:\.\d+)*)\.x\s+)?before\s+(\d+(?:\.\d+)+)", re.I)
_SPAN = re.compile(r"^(\d+(?:\.\d+)*)\s*-\s*(\d+(?:\.\d+)*)$")              # "4.0.0-4.2.7"
_CMP = re.compile(r"^(>=|<=|<|>|=)\s*(\d+(?:\.\d+)*)$")                         # ">= 8.0.0", "< 8.0.7"
_OPEN = ("0", "*", "n/a", "", "unspecified")


def _one(v):
    """The ranges in one versions[] entry, [] when it says nothing usable,
    or None when it can't be read."""
    status = v.get("status")
    start = str(v.get("version") or "").strip()
    upper = v.get("lessThan") or v.get("lessThanOrEqual")
    if upper is not None:
        upper = str(upper).strip()
        if re.match(r"^\d+(?:\.\d+)*\.\*$", upper):     # "2.426.*": the whole 2.426 line
            head = [int(x) for x in upper[:-2].split(".")]
            upper = ".".join(map(str, head[:-1] + [head[-1] + 1]))
        if upper in ("*", "unspecified"):
            return None                  # no upper bound: Atlassian lists these beside the real ranges
        frm = None if start.lower() in _OPEN else _ver(start)
        up = _ver(upper)
        if up is None or (frm is None and start.lower() not in _OPEN):
            return None
        return [{"from": frm, ("below" if v.get("lessThan") else "at_most"): up, "status": status}]
    if _ver(start):
        return [{"exact": _ver(start), "status": status}]
    m = _SPAN.match(start)
    if m:
        return [{"from": _ver(m.group(1)), "at_most": _ver(m.group(2)), "status": status}]
    parts = [x.strip() for x in start.split(",") if x.strip()]
    cmps = [_CMP.match(x) for x in parts]
    if parts and all(cmps):
        r = {"status": status}
        for c in cmps:
            op, val = c.group(1), _ver(c.group(2))
            key = {">=": "from", "<": "below", "<=": "at_most", "=": "exact"}.get(op)
            if key is None:
                return None
            r[key] = val
        if "exact" in r or "below" in r or "at_most" in r:
            return [r]
        return None                      # ">= 8.0.0" alone has no upper bound
    if status == "affected" and _BEFORE.search(start):
        return [{"from": _ver(prefix), "below": _ver(below), "status": "affected"}
                for prefix, below in _BEFORE.findall(start)]      # "8.x before 8.3.9, 8.4.x before 8.4.6"
    return None


def _ranges(versions, default):
    """Ranges from one affected entry's versions list, or None when it can't
    be trusted. An affected entry that can't be read is dropped (that range
    is missed); an unaffected one that can't be read rejects the list when
    everything else counts as affected, since dropping it could flag
    patched versions. Each range: {"from", "below" | "at_most" | "exact",
    "status"}."""
    out = []
    for v in versions or []:
        if v.get("status") not in ("affected", "unaffected"):
            return None
        got = _one(v)
        if got is None:
            if v.get("status") == "unaffected" and default == "affected":
                return None
            continue
        out.extend(got)
    if not out:
        return None
    if not any(r["status"] == "affected" for r in out) and default != "affected":
        return None
    return out


def _edition(product):
    """SharePoint edition named in a CVE record's product, for matching builds."""
    p = product.lower()
    if "subscription" in p:
        return "se"
    for year in ("2019", "2016", "2013", "2010"):
        if year in p:
            return year
    return None


def parse_record(key, rec):
    """[{"product", "edition", "default", "ranges"}] for the record's
    affected entries that name this product, or [] when none can be read."""
    _v, _p, prod_re = PRODUCTS[key]
    blocks = [rec.get("containers", {}).get("cna") or {}] + (rec.get("containers", {}).get("adp") or [])
    found = []
    for blk in blocks:
        for a in blk.get("affected") or []:
            product = str(a.get("product") or "")
            if not re.search(prod_re, product, re.I):
                continue
            ranges = _ranges(a.get("versions"), a.get("defaultStatus"))
            if ranges is None:
                continue
            entry = {"product": product, "default": a.get("defaultStatus") or "unaffected", "ranges": ranges}
            if key == "sharepoint":
                entry["edition"] = _edition(product)
                if not entry["edition"]:
                    continue
            found.append(entry)
        if found:
            return found            # the vendor's own data first; CISA's ADP copy only when it has none
    return found


def _jsonable(o):
    if isinstance(o, tuple):
        return ".".join(map(str, o))
    if isinstance(o, list):
        return [_jsonable(x) for x in o]
    if isinstance(o, dict):
        return {k: _jsonable(v) for k, v in o.items() if v is not None}
    return o


def build(kev):
    vulns = kev.get("vulnerabilities") or []
    all_cves = {v["cveID"]: [v.get("dateAdded"), v.get("knownRansomwareCampaignUse") == "Known"] for v in vulns}
    wanted, counts = [], {k: 0 for k in PRODUCTS}
    for v in vulns:
        for key, (vend, prod, _r) in PRODUCTS.items():
            if re.search(vend, v.get("vendorProject") or "", re.I) and re.search(prod, v.get("product") or "", re.I):
                if "plugin" in (v.get("product") or "").lower():
                    continue
                counts[key] += 1
                wanted.append((key, v))
                break
    with ThreadPoolExecutor(max_workers=8) as ex:
        records = list(ex.map(lambda kv: _cve_record(kv[1]["cveID"]), wanted))
    products, skipped = {k: [] for k in PRODUCTS}, {k: [] for k in PRODUCTS}
    for (key, v), rec in zip(wanted, records):
        entries = parse_record(key, rec) if rec else []
        if not entries:
            skipped[key].append(v["cveID"])
            continue
        products[key].append({"cve": v["cveID"], "name": v.get("vulnerabilityName"), "added": v.get("dateAdded"),
                              "ransomware": v.get("knownRansomwareCampaignUse") == "Known",
                              "affected": _jsonable(entries)})
    data = {
        "_comment": "Generated by tools/update_kev_data.py from CISA's Known Exploited Vulnerabilities catalog "
                    "(CC0) and the CVE records' affected versions (CVE Program). Do not edit by hand.",
        "_source": KEV_URL,
        "_generated_on": date.today().isoformat(),
        "catalog_version": kev.get("catalogVersion"),
        "library_products": sorted(LIBRARY_PRODUCTS),
        "counts": counts,
        "products": {k: sorted(v, key=lambda e: e["cve"]) for k, v in products.items()},
        "cves": dict(sorted(all_cves.items())),
    }
    return data, skipped


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true", help="show what would change, write nothing")
    ap.add_argument("--source", help="a local copy of known_exploited_vulnerabilities.json")
    args = ap.parse_args(argv)
    raw = Path(args.source).read_bytes() if args.source else _fetch(KEV_URL)
    if not raw:
        print("Could not fetch the KEV catalog.", file=sys.stderr)
        return 2
    data, skipped = build(json.loads(raw))
    parsed = sum(len(v) for v in data["products"].values())
    total = sum(data["counts"].values())
    print(f"KEV catalog {data['catalog_version']}: {len(data['cves'])} CVEs; "
          f"{total} for the products the audit versions, {parsed} with readable versions, {total - parsed} skipped")
    for key in PRODUCTS:
        if data["counts"][key]:
            print(f"  {key:11} {len(data['products'][key]):3} of {data['counts'][key]:3}"
                  + (f"   skipped: {', '.join(skipped[key][:6])}{' …' if len(skipped[key]) > 6 else ''}"
                     if skipped[key] else ""))
    old = json.loads(OUT.read_text()) if OUT.exists() else {}
    changed = ({k: v for k, v in old.items() if k != "_generated_on"}
               != {k: v for k, v in data.items() if k != "_generated_on"})
    if args.check or not changed:
        print("Would change" if changed and args.check else "No change")
        return 0
    OUT.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {OUT.relative_to(OUT.parent.parent.parent)} ({OUT.stat().st_size // 1024} KB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
