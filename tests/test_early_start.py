"""3.5.81: checks that only ask about the typed domain start with the home
page fetch; the domain's mail-server checks start once its MX is in."""
import os
import sys
import threading
import time
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from vendor_audit import audit, audit_checks, progress  # noqa: E402

FETCH_S = 0.4
EARLY = {"spf", "dmarc", "mx", "mta_sts", "tls_rpt", "bimi", "dkim", "private_addrs", "ns_health",
         "infra_routing", "dangling_cname", "wildcard_dns"}
_KEY = {"check_spf": "spf", "check_dmarc": "dmarc", "check_mx": "mx", "check_mta_sts": "mta_sts",
        "check_tls_rpt": "tls_rpt", "check_bimi": "bimi", "check_dkim_common": "dkim",
        "check_private_addresses": "private_addrs", "check_ns_health": "ns_health",
        "check_infra_routing": "infra_routing", "check_dangling_cname": "dangling_cname",
        "check_wildcard_dns": "wildcard_dns", "check_tls": "tls",
        "check_www_apex_unification": "www_apex_unified", "check_starttls_mx": "starttls_mx",
        "check_dane": "dane", "check_mta_sts_policy": "mta_sts_policy"}


def _run(domain="example.com", *, deep=True, slow=None, redirect_to=None, mx=True, fail=None,
         during_fetch=None, **kw):
    """Run an audit with fake checks; returns (envelope, {name: (start, end)})."""
    slow = slow or {}
    seen: dict = {}
    lock = threading.Lock()
    t0 = time.monotonic()

    def make(name):
        def fake(*a, **k):
            start = time.monotonic() - t0
            try:
                if name in (fail or {}):
                    raise fail[name]
                if name == "check_redirect":
                    time.sleep(FETCH_S)
                    if during_fetch:
                        during_fetch()
                    final = redirect_to or a[0]
                    return {"redirected": bool(redirect_to), "final": final, "error": None, "elapsed_ms": 10}
                time.sleep(slow.get(name, 0.01))
                if name == "check_mx" and mx:
                    return {"entries": [{"host": "mx.example.net", "priority": 10}]}
                if name == "check_ip_routing":
                    return {"v4": {"address": "192.0.2.10"}, "v6": {"address": None}}
                return {}
            finally:
                with lock:
                    seen.setdefault(name, []).append((start, time.monotonic() - t0, a))
        return fake

    patches = [mock.patch.object(audit, n, side_effect=make(n)) for n in dir(audit) if n.startswith("check_")]
    patches.append(mock.patch.object(audit_checks, "_has_a_or_aaaa", return_value=True))
    patches += [mock.patch.object(audit, k, v) for k, v in kw.items()]
    for p in patches:
        p.start()
    try:
        env = audit.safe_run_audit(domain, deep=deep, progress_path=os.devnull if during_fetch else None)
    finally:
        for p in patches:
            p.stop()
    return env, seen


def test_early_checks_start_with_the_fetch_3_5_81():
    env, seen = _run()
    assert env["ok"], env.get("error")
    fetch_end = seen["check_redirect"][0][1]
    for name, key in _KEY.items():
        if key in EARLY:
            assert seen[name][0][0] < FETCH_S / 2, f"{key} should start with the home page fetch"
    # Everything that audits the redirect target or contacts the site waits.
    for name in ("check_tls", "check_hsts", "check_server_header", "check_caa", "check_dnssec", "check_ns_soa",
                 "check_ip_routing", "check_security_txt", "check_www_apex_unification", "check_error_page"):
        assert seen[name][0][0] >= fetch_end - 0.01, f"{name} must wait for the home page fetch"
    # The checks that start with the fetch hold none that fetches the website.
    from vendor_audit import scheduler
    early = {c.key for c in scheduler.COLLECTORS if not c.needs}
    assert early >= EARLY and "www_apex_unified" not in early


def test_redirect_target_checks_wait_and_typed_domain_kept_3_5_81():
    env, seen = _run("foo.example", redirect_to="bar.example")
    assert env["ok"], env.get("error")
    fetch_end = seen["check_redirect"][0][1]
    targets = {call[2][0] for call in seen["check_spf"]}
    assert targets == {"foo.example", "bar.example"}
    for start, _end, args in seen["check_spf"]:
        if args[0] == "bar.example":
            assert start >= fetch_end - 0.01, "the redirect target's checks start after the fetch"
        else:
            assert start < fetch_end, "the typed domain's start before it ends"      # 4.1.61: in order, not by the clock
    # Early checks keep asking about the typed domain.
    assert seen["check_ns_health"][0][2][0] == "foo.example"
    assert seen["check_infra_routing"][0][2][0] == "foo.example"


def test_mail_server_checks_start_after_mx_not_after_tls_3_5_81():
    env, seen = _run(slow={"check_tls": 1.0})
    assert env["ok"], env.get("error")
    mx_end = seen["check_mx"][0][1]
    tls_end = seen["check_tls"][0][1]
    for name in ("check_mta_sts_policy", "check_dane", "check_starttls_mx"):
        start = seen[name][0][0]
        assert mx_end - 0.01 <= start < tls_end - 0.5, f"{name} should start once MX is in"
    timings = env["results"]["_scan"]["check_timings"]
    for key in ("mta_sts_policy", "dane", "starttls_mx"):
        assert key in env["results"] and key in timings
    # Default (not deep): only the MTA-STS policy.
    env, seen = _run(deep=False)
    assert "check_mta_sts_policy" in seen
    assert "check_dane" not in seen and "check_starttls_mx" not in seen
    # No MX: none of them.
    env, seen = _run(mx=False)
    assert not {"check_mta_sts_policy", "check_dane", "check_starttls_mx"} & set(seen)


def test_waiting_page_lines_tick_only_when_all_checks_done_3_5_81():
    snaps = []

    def during_fetch():
        time.sleep(0.2)                 # let the early checks finish
        snaps.append(audit._progress.snapshot())

    env, _seen = _run(during_fetch=during_fetch)
    assert env["ok"], env.get("error")
    snap = snaps[0]
    early_done = [k for k in EARLY if k in snap["checks"] and snap["checks"][k][1] is not None]
    assert "ns_health" in early_done and "infra_routing" in early_done
    assert "tls" in snap["planned"] and "redirect" in snap["checks"]
    states = {ln["label"]: ln["state"] for ln in progress.lines(snap, "example.com", True)}
    # Each of these lines mixes early checks with ones that wait for the fetch.
    for label in ("Nameservers, DNSSEC and CAA", "Network routes (RPKI) and IPv6"):
        assert states[label] != "done", f"{label} ticked before all its checks ran"
    assert states["Fetching example.com's home page"] == "running"
    # With no redirect, every email check (the MTA-STS policy too) can
    # finish during the fetch, so that line is rightly done.
    assert "mta_sts_policy" in snap["planned"]
    assert states["Email records: SPF, DMARC, DKIM, MX, MTA-STS"] == "done"


def test_late_checks_count_toward_the_deadline_3_5_81():
    env, seen = _run(slow={"check_starttls_mx": 2.0}, AUDIT_WALL_DEADLINE_S=0.3)
    assert env["ok"], env.get("error")
    r = env["results"]
    assert r["starttls_mx"]["error"].startswith("Skipped: audit deadline")
    assert r["_partial"] and "STARTTLS on MX" in r["_partial_reason"]


def test_mta_sts_policy_error_shape_3_5_81():
    env, _seen = _run(fail={"check_mta_sts_policy": RuntimeError("boom")})
    assert env["ok"], env.get("error")
    assert env["results"]["mta_sts_policy"] == {"fetched": False, "error": "boom"}


def test_fetch_error_stops_the_early_checks_3_5_81():
    env, seen = _run(fail={"check_redirect": RuntimeError("broken fetch")})
    assert not env["ok"]
    assert "check_tls" not in seen, "nothing after the fetch runs"


def test_own_names_safe_while_read_3_5_81():
    audit_checks.set_own_names(["example.com"], reset=True)
    stop = threading.Event()
    errors = []

    def reader():
        while not stop.is_set():
            try:
                audit_checks.outside_audit("mail.example.net")
            except RuntimeError as e:   # "Set changed size during iteration"
                errors.append(e)

    threads = [threading.Thread(target=reader) for _ in range(4)]
    for t in threads:
        t.start()
    for i in range(300):
        audit_checks.set_own_names([f"d{i}.example"])
    stop.set()
    for t in threads:
        t.join()
    audit_checks.set_own_names([], reset=True)
    assert not errors
    assert audit_checks.outside_audit("x.example.net") is False   # nothing set: never outside
