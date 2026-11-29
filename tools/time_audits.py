#!/usr/bin/env python3
"""Where an audit's time goes.

Runs each domain in default and deep mode the way the web service does
(safe_run_audit), and prints the stages of each audit and its slowest
checks, then every check's median / 90th percentile / max over all runs.
Results are not cached and not shown on the site.

Run it on the server, so it measures the server's own network:

    cd /opt/vendor-audit
    sudo .venv/bin/python tools/time_audits.py --file /tmp/domains.txt --count 30
    sudo .venv/bin/python tools/time_audits.py example.com example.org

A domains file has one domain per line; blank lines and # comments are
skipped. --count picks that many at random, the same ones every time, so
a run before and after a change compares like with like.
"""
from __future__ import annotations

import argparse
import logging
import random
import statistics
import sys
import time

FOLLOW_UP = {"versioned_libs", "mta_sts_policy", "redirect_target_mta_sts_policy",
             "page_signals", "script_domains", "dane", "starttls_mx", "redirect_target_dane"}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("domains", nargs="*", help="domains to audit")
    ap.add_argument("--file", help="a file of domains, one per line")
    ap.add_argument("--count", type=int, default=30, help="how many to sample from --file (default 30)")
    ap.add_argument("--default-only", action="store_true", help="skip the deep runs")
    args = ap.parse_args(argv)

    from vendor_audit import audit, netguard
    for name in ("vendor_audit", "vendor_audit.audit", "vendor_audit.audit_checks"):
        logging.getLogger(name).setLevel(logging.ERROR)
    netguard.install()

    domains = list(args.domains)
    if args.file:
        lines = [x.strip().lower() for x in open(args.file, encoding="utf-8")]
        pool = sorted({x for x in lines if x and not x.startswith("#")})
        random.seed(1)
        domains += random.sample(pool, min(args.count, len(pool)))
    if not domains:
        ap.error("give domains or --file")
    modes = (False,) if args.default_only else (False, True)
    print(f"{len(domains)} domains, {'default' if args.default_only else 'default and deep'} mode\n")

    runs = []
    for d in domains:
        for deep in modes:
            t0 = time.monotonic()
            env = audit.safe_run_audit(d, deep=deep)
            wall = time.monotonic() - t0
            t = dict(((env.get("results") or {}).get("_scan") or {}).get("check_timings") or {})
            mode = "deep" if deep else "dflt"
            if not t:
                print(f"{d:28} {mode}  FAILED: {(env.get('error') or {}).get('message')}")
                continue
            redirect, pool_wall = t.pop("redirect", 0), t.pop("_pool_wall", 0)
            post = max((t[k] for k in FOLLOW_UP if k in t), default=0)
            slow = sorted(((v, k) for k, v in t.items() if k not in FOLLOW_UP), reverse=True)[:4]
            print(f"{d:28} {mode}  total {wall:5.1f}s = redirect {redirect:4.1f} + checks {pool_wall:4.1f}"
                  f" + follow-up {post:4.1f}   slowest: " + ", ".join(f"{k} {v:.1f}" for v, k in slow))
            runs.append((deep, wall, redirect, pool_wall, post, t))

    if not runs:
        return 1
    print("\nPer check over all runs (seconds): median / 90th percentile / max")
    rows = []
    for k in sorted({k for *_, t in runs for k in t}):
        v = sorted(t[k] for *_, t in runs if k in t)
        rows.append((v[int(0.9 * (len(v) - 1))], k, statistics.median(v), v[-1], len(v)))
    for p90, k, med, mx, n in sorted(rows, reverse=True)[:25]:
        print(f"  {k:34} {med:5.2f} / {p90:5.2f} / {mx:5.2f}   ({n} runs)")
    for deep in modes:
        sel = [r for r in runs if r[0] == deep]
        if sel:
            tot = sorted(r[1] for r in sel)
            print(f"\n{'deep' if deep else 'default'}: {len(sel)} runs, total median {statistics.median(tot):.1f}s,"
                  f" 90th percentile {tot[int(0.9 * (len(tot) - 1))]:.1f}s, max {tot[-1]:.1f}s"
                  f" (mean redirect {statistics.mean(r[2] for r in sel):.1f},"
                  f" checks {statistics.mean(r[3] for r in sel):.1f},"
                  f" follow-up {statistics.mean(r[4] for r in sel):.1f})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
