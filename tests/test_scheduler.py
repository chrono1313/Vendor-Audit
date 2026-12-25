"""3.8.0: the declared collectors on one scheduler return the same results
as the old pool for the same answers.

Every network check is replaced by a fake that answers from the scenario;
the steps on results already in (CSP analysis, clock, certificate variant,
end of life, library versions) run for real, with the clock stopped.
Until 3.8.1 each scenario ran on both engines. 3.8.2 removed the old pool,
so tests/golden/scheduler.json holds what it returned, and everything but
the timings must still match: results, the partial-audit banner, which
checks were timed, and what the waiting page was told. When a change to
the results is meant, rewrite the file and review its diff:

    python3 tests/test_scheduler.py --write
"""
import json
import os
import sys
import time
from datetime import datetime, timezone
from contextlib import contextmanager
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))

from vendor_audit import audit, audit_checks                             # noqa: E402
import parity                                                            # noqa: E402

GOLDEN = os.path.join(HERE, "golden", "scheduler.json")
NOW = datetime(2026, 12, 12, 0, 0, 0, tzinfo=timezone.utc)

_failures = []
HTML = (b'<html><head><title>Acme</title><script src="/js/jquery-1.12.4.min.js"></script></head>'
        b'<body><form method="post" action="/login"><input type="password" name="p"></form></body></html>')

FAKED = ["check_spf", "check_dmarc", "check_mta_sts", "check_tls_rpt", "check_bimi", "check_dkim_common",
         "check_mail_srv", "check_mta_sts_policy", "check_dane", "check_starttls_mx", "check_mx_weak_tls",
         "check_private_addresses", "check_ns_health", "check_infra_routing", "check_dangling_cname",
         "check_wildcard_dns", "check_dnssec", "check_tls_legacy", "check_http_version", "check_hsts",
         "check_http_redirect_other", "check_security_txt", "check_change_password", "check_gpc",
         "check_error_page", "check_cors", "check_caa", "check_ns_soa", "check_https_rr",
         "check_www_apex_unification", "check_unregistered_domains", "check_page_security_signals",
         "check_script_domains", "check_site_files", "check_source_maps", "check_cert_covers_variant",
         "check_redirecting_cert", "check_ms_setup", "check_site_names"]


def check(cond, msg):
    if not cond:
        _failures.append(f"FAIL {msg}")


class _Resp:
    def __init__(self, body):
        self._body_chunk = body


class _Progress:
    def __init__(self):
        self.planned, self.started, self.finished, self.phases = set(), set(), set(), []

    def plan(self, keys, phase=None):
        self.planned.update(keys)
        if phase:
            self.phases.append(phase)

    def start(self, key):
        self.started.add(key)

    def done(self, key):
        self.finished.add(key)

    def close(self):
        pass


def _fake(name, sleep=None):
    def f(*args, **kw):
        if sleep and name in sleep:
            time.sleep(sleep[name])
        return {"fake": name, "args": [a if isinstance(a, str) else type(a).__name__ for a in args]}
    return f


@contextmanager
def _world(sc):
    """The scenario's answers in place of the network."""
    target = sc.get("target")
    patches = [mock.patch.object(audit, n, _fake(n, sc.get("sleep"))) for n in FAKED]

    def mx(d):
        hosts = sc.get("mx", {}).get(d, [])
        return {"entries": [{"host": h, "preference": 10} for h in hosts]}

    def redirect(host, body_cap=None):
        if sc.get("sleep", {}).get("redirect"):
            time.sleep(sc["sleep"]["redirect"])
        r = {"redirected": bool(target), "final": target or host, "elapsed_ms": 40.0,
             "first_hop_url": f"https://{target}/" if target else None, "body_truncated": False,
             "body_cap_used": body_cap, "body_looks_like_html": sc.get("body", True)}
        r["_response"] = _Resp(HTML if sc.get("body", True) else b"")
        return r

    def ip_routing(d):
        if sc.get("no_address"):
            return {"v4": {"error": "no A record"}, "v6": {"error": "no AAAA record"}}
        return {"v4": {"address": "192.0.2.10", "prefix": "192.0.2.0/24"}, "v6": {"error": "no AAAA record"}}

    def server_header(d, _cached_response=None):
        return {"server": "Apache/2.2.15 (CentOS)", "x_powered_by": "PHP/5.4.16",
                "csp": "default-src 'self'; script-src 'self' 'unsafe-inline'", "date": "Sat, 12 Dec 2026 00:00:00 GMT"}

    def tls(d):
        return {"version": "TLSv1.3", "cert_san_names": [d, "www." + d]}

    def http_redirect(d):
        return {"status": "https_only", "start_url": f"http://{d}/", "final_url": f"https://{d}/"}

    patches += [mock.patch.object(audit, "check_mx", mx), mock.patch.object(audit, "check_redirect", redirect),
                mock.patch.object(audit, "check_ip_routing", ip_routing),
                mock.patch.object(audit, "check_server_header", server_header),
                mock.patch.object(audit, "check_tls", tls), mock.patch.object(audit, "check_http_redirect", http_redirect),
                mock.patch.object(audit, "auditor_has_ipv6", lambda: True),
                mock.patch.object(audit_checks, "_has_a_or_aaaa",
                                  lambda name: not (sc.get("www_only") and not name.startswith("www.")))]
    if sc.get("deadline"):
        patches.append(mock.patch.object(audit, "AUDIT_WALL_DEADLINE_S", sc["deadline"]))
    for p in patches:
        p.start()
    try:
        audit_checks.set_deep(sc.get("deep", False))
        yield
    finally:
        for p in reversed(patches):
            p.stop()
        audit_checks.set_deep(False)


def _run(sc):
    prog = _Progress()
    with _world(sc), mock.patch.object(audit, "_progress", prog):
        out = audit.run_audit(sc["domain"])
    results = dict(out["results"])
    results.pop("transcript", None)              # 4.1.21: not one of the old pool's results
    scan = results.pop("_scan")
    return out, results, scan, prog


def _plain(x):
    """Lists for tuples and sets, as JSON stores them."""
    return json.loads(json.dumps(x, sort_keys=True, default=lambda v: sorted(v) if isinstance(v, (set, frozenset)) else str(v)))


def _skipped(v):
    return isinstance(v, dict) and str(v.get("error", "")).startswith("Skipped:")


def _record(sc):
    """What one scenario returns, without the timings."""
    with parity.frozen_clock(NOW), parity.pinned_version():
        out, results, scan, prog = _run(sc)
    if isinstance(results.get("clock"), dict):    # measured against the time it ran
        results["clock"] = {**results["clock"], "skew_seconds": None}
    cut = sorted(k for k, v in results.items() if _skipped(v))
    return _plain({"audit_domain": out["audit_domain"], "results": results, "cut": cut,
                   "timed": sorted(scan["check_timings"]), "planned": sorted(prog.planned),
                   "finished": sorted(prog.finished - set(cut))})


SCENARIOS = [
    {"name": "plain", "domain": "acme.example.com", "mx": {"acme.example.com": ["mx1.mailhost.com"]}},
    {"name": "deep", "domain": "acme.example.com", "deep": True, "mx": {"acme.example.com": ["mx1.mailhost.com"]}},
    {"name": "no mail", "domain": "acme.example.com", "deep": True},
    {"name": "redirect, same domain", "domain": "acme.com", "target": "www.acme.com", "deep": True,
     "mx": {"acme.com": ["mx.acme.com"]}},
    {"name": "redirect, another domain", "domain": "acme.com", "target": "acme-corp.net", "deep": True,
     "mx": {"acme.com": ["mx.acme.com"], "acme-corp.net": ["mx.acme-corp.net"]}},
    {"name": "www only", "domain": "acme.com", "www_only": True, "mx": {"acme.com": ["mx.acme.com"]}},
    {"name": "nothing to audit", "domain": "gone.acme.com", "no_address": True, "body": False, "deep": True},
    {"name": "deadlines", "domain": "acme.com", "deep": True, "deadline": 1, "mx": {"acme.com": ["mx.acme.com"]},
     "sleep": {"check_gpc": 2.0, "check_script_domains": 4.5}},
]


def test_same_results_as_the_old_pool():
    with open(GOLDEN, encoding="utf-8") as f:
        want = json.load(f)
    for sc in SCENARIOS:
        name = sc["name"]
        got, old = _record(sc), want[name]
        check(got["audit_domain"] == old["audit_domain"], f"{name}: audit domain")
        # A check cut off by a deadline finishes in the background, whenever it does.
        # On a busy machine a quick check can miss a 1-second deadline, so a key
        # cut in either run is left out; the checks made slow on purpose must be cut.
        cut = set(got["cut"]) | set(old["cut"])
        slow = {k.removeprefix("check_") for k, t in sc.get("sleep", {}).items() if t > sc.get("deadline", 99)}
        for k in sorted(slow):
            check(k in got["cut"], f"{name}: {k} cut off by the deadline")
        for k in sorted((set(got["results"]) | set(old["results"])) - cut):
            a, b = old["results"].get(k), got["results"].get(k)
            if a != b:
                check(False, f"{name}: {k}: {str(a)[:160]} != {str(b)[:160]}")
        # 4.1.20: on a busy machine the follow-ups can start before or after the
        # last check ends, which decides whether that wait is timed and whether
        # the waiting page lists them as still to come. Those that finished in
        # both runs are left out.
        ran = set(got["finished"]) & set(old["finished"])
        for part, either in (("timed", {"_pool_wall"}), ("planned", ran)):
            diff = (set(got[part]) ^ set(old[part])) - either
            check(not diff, f"{name}: {part} {sorted(diff)}")
        diff = (set(got["finished"]) ^ set(old["finished"])) - cut
        check(not diff, f"{name}: waiting page done {sorted(diff)}")


def test_follow_ups_start_early():
    """A follow-up starts as soon as what it needs is in, not after every check."""
    sc = {"name": "early", "domain": "acme.com", "deep": True, "mx": {"acme.com": ["mx.acme.com"]},
          "sleep": {"check_gpc": 1.5}}
    t0 = time.monotonic()
    _out, r, scan, _p = _run(sc)
    took = time.monotonic() - t0
    check(r.get("page_signals", {}).get("fake") == "check_page_security_signals", "page analysis ran")
    check(took < 2.5, f"the follow-ups ran beside the slow check, not after it: {took:.1f}s")


def run():
    for fn in (test_same_results_as_the_old_pool, test_follow_ups_start_early):
        before = len(_failures)
        fn()
        print(f"  {'ok  ' if len(_failures) == before else 'FAIL'} {fn.__name__}")
    if _failures:
        print("\nscheduler FAILURES:\n" + "\n".join(_failures))
        return 1
    print("\nAll scheduler checks passed.")
    return 0


def write():
    data = {sc["name"]: _record(sc) for sc in SCENARIOS}
    with open(GOLDEN, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1, sort_keys=True, ensure_ascii=False)
        f.write("\n")
    print(f"wrote {GOLDEN}")


if __name__ == "__main__":
    sys.exit(write() if "--write" in sys.argv else run())
