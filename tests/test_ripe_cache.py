"""3.5.78: RIPEstat's RPKI statuses, and the cache the web workers share."""
import multiprocessing
import os
import sqlite3
import sys
import time
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from vendor_audit import audit_checks as ac  # noqa: E402
from vendor_audit.report import Report  # noqa: E402
from test_more_checks import _fake_ripestat  # noqa: E402

DATA = {"data": {"resource": "192.0.2.0/24", "asns": [{"asn": 64500, "holder": "EXAMPLE-NET"}]}}


def test_rpki_statuses():
    assert ac.rpki_status("valid") == ("valid", None)
    assert ac.rpki_status("unknown") == ("not-found", None)
    status, why = ac.rpki_status("invalid_asn")
    assert status == "invalid" and "different network" in why
    status, why = ac.rpki_status("invalid_length")
    assert status == "invalid" and "maximum length" in why
    assert ac.rpki_status("") == ("error", None)
    # Until 3.5.78 an invalid route read as a failed lookup (Info).
    d = {"ip_routing": {"v4": {"address": "192.0.2.10", "prefix": "192.0.2.0/24", "asn": 64500,
                               "rpki_status": "invalid", "rpki_detail": ac._RPKI_DETAIL["invalid_asn"],
                               "irr_in_ris": True, "error": None}, "v6": {}}}
    from test_findings import sample
    r = {**sample(), **d}
    f = next(x for x in ac.assess_results(r) if x["label"] == "IPv4 RPKI")
    assert (f["outcome"], f["severity"]) == ("invalid", "high")
    assert ac._rpki_worst([{"rpki_status": ac.rpki_status("invalid_length")[0]}]) == "invalid"


def _with_server(fn, tmp_path):
    base, seen, stop = _fake_ripestat(lambda n, path: DATA)
    db = str(tmp_path / "ripe.sqlite")
    try:
        with mock.patch.object(ac, "RIPESTAT_BASE", base):
            ac.set_ripe_cache_file(db)
            ac.ripe_cache_clear()
            return fn(seen, db)
    finally:
        ac.set_ripe_cache_file(None)
        ac.ripe_cache_clear()
        stop()


def test_shared_cache(tmp_path):
    def run(seen, db):
        got, sent, cached_at = ac.ripestat_json("prefix-overview", {"resource": "192.0.2.10"}, 3)
        assert got == DATA and sent == 1 and cached_at is None
        ac.ripe_cache_clear()               # another worker: an empty memory cache
        got, sent, cached_at = ac.ripestat_json("prefix-overview", {"resource": "192.0.2.10"}, 3)
        assert got == DATA and sent == 0 and isinstance(cached_at, float) and time.time() - cached_at < 5
        assert len(seen) == 1, "the second worker's answer came from the shared file"
        # fresh=True asks RIPEstat again, and stores the new answer.
        got, sent, cached_at = ac.ripestat_json("prefix-overview", {"resource": "192.0.2.10"}, 3, fresh=True)
        assert sent == 1 and cached_at is None and len(seen) == 2
        # Older than the keep time: asked again.
        con = sqlite3.connect(db)
        con.execute("UPDATE ripe SET fetched_at = fetched_at - ?", (ac.RIPE_CACHE_TTL + 60,))
        con.commit()
        con.close()
        ac.ripe_cache_clear()
        ac._ripe_db_local.__dict__.clear()
        _, sent, cached_at = ac.ripestat_json("prefix-overview", {"resource": "192.0.2.10"}, 3)
        assert sent == 1 and cached_at is None and len(seen) == 3, "an expired answer is fetched again"
    _with_server(run, tmp_path)


def test_broken_cache_file_falls_back(tmp_path):
    def run(seen, db):
        with open(db, "wb") as fh:
            fh.write(b"this is not a database" * 100)
        ac._ripe_db_local.__dict__.clear()
        got, sent, _ = ac.ripestat_json("prefix-overview", {"resource": "192.0.2.11"}, 3)
        assert got == DATA and sent == 1, "a broken file is skipped, and RIPEstat answers"
    _with_server(run, tmp_path)


def test_keep_time_is_four_hours():
    assert ac.RIPE_CACHE_TTL == 4 * 3600


def _hammer(db, n, out):
    ac.set_ripe_cache_file(db)
    ok = 0
    for i in range(n):
        ac._ripe_db_put(f"k{i % 50}", {"i": i}, time.time())
        if ac._ripe_db_get(f"k{(i * 7) % 50}") is not None:
            ok += 1
    out.put(ok)


def test_many_workers_at_once(tmp_path):
    """Several processes reading and writing the file at once, as 16 audits
    would, without errors or long waits."""
    db = str(tmp_path / "ripe.sqlite")
    ctx = multiprocessing.get_context("fork")
    out = ctx.Queue()
    t0 = time.monotonic()
    procs = [ctx.Process(target=_hammer, args=(db, 400, out)) for _ in range(8)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(30)
    took = time.monotonic() - t0
    hits = [out.get(timeout=5) for _ in procs]
    assert all(h > 300 for h in hits), hits
    assert took < 15, f"8 processes x 400 writes and reads took {took:.1f}s"


def test_report_shows_source_and_reason():
    from test_findings import sample
    from test_new_checks import detail
    r = sample()
    r["ip_routing"] = {"v4": {"address": "192.0.2.10", "prefix": "192.0.2.0/24", "asn": 64500, "asn_name": "EX",
                              "rpki_status": "invalid", "rpki_detail": ac._RPKI_DETAIL["invalid_length"],
                              "irr_in_ris": True, "error": None},
                       "v6": {"address": None, "error": "no AAAA record"},
                       "ripe_cached_at": 1796688000.0, "ripe_fresh": False}
    text = " ".join(detail(r).split())
    assert "Routing data: RIPEstat, from cache (looked up 2026-12-08 00:00 UTC)." in text, text[:300]
    assert "RPKI status: invalid: the announced prefix is more specific than the ROA's maximum length allows" in text
    from vendor_audit import audit_records as ar
    import json
    ev = json.dumps(ar.evidence_for("IPv4 RPKI", r))
    assert "invalid: the announced prefix is more specific" in ev and "from cache" in ev
    r["ip_routing"]["ripe_cached_at"] = None
    r["ip_routing"]["ripe_fresh"] = True
    assert "Routing data: RIPEstat, looked up live (re-audit)." in " ".join(detail(r).split())


# ── 3.5.80: other shared-provider lookups ───────────────────────────────────

class _FakeRdata:
    def __init__(self, text):
        self._t = text

    def to_text(self):
        return self._t


class _FakeAnswer(list):
    def __init__(self, name, records, ttl):
        import dns.name
        super().__init__(_FakeRdata(r) for r in records)
        self.canonical_name = dns.name.from_text(name)
        rrset = mock.Mock()
        rrset.ttl = ttl
        self.response = mock.Mock(answer=[rrset])


def _shared(tmp_path, fresh=False):
    ac.set_ripe_cache_file(str(tmp_path / "cache.sqlite"))
    ac._ripe_db_local.__dict__.clear()
    ac.set_own_names(["example.com"], reset=True)
    ac.set_ripe_fresh(fresh)


def _done():
    ac.set_ripe_cache_file(None)
    ac.set_ripe_fresh(False)
    ac.set_own_names([], reset=True)
    ac._ripe_db_local.__dict__.clear()


def test_dns_cache_outside_only(tmp_path):
    _shared(tmp_path)
    try:
        calls = []

        def fake_resolve(name, rtype, raise_on_no_answer=False):
            calls.append((str(name), rtype))
            ttl = 10 if name.startswith("short.") else 3600
            return _FakeAnswer(name, ["v=spf1 ip4:192.0.2.0/24 -all"], ttl)
        resolver = mock.Mock(lifetime=5.0, resolve=fake_resolve)
        with mock.patch.object(ac, "_get_resolver", return_value=resolver):
            canon = []
            first = ac.resolve("_spf.provider.example", "TXT", canonical=canon)
            again = ac.resolve("_spf.provider.example", "TXT", canonical=canon)
            assert first == again == ["v=spf1 ip4:192.0.2.0/24 -all"] and canon == ["_spf.provider.example"] * 2
            assert calls.count(("_spf.provider.example", "TXT")) == 1, "a provider's answer is reused"
            ac.resolve("_dmarc.example.com", "TXT")
            ac.resolve("_dmarc.example.com", "TXT")
            assert calls.count(("_dmarc.example.com", "TXT")) == 2, "the audited domain's own records stay live"
            ac.resolve("short.provider.example", "A")
            ac.resolve("short.provider.example", "A")
            assert calls.count(("short.provider.example", "A")) == 2, "a 10-second TTL isn't kept"
        use = ac.cache_use()
        assert use["dns"]["count"] == 1 and "1 DNS answer for names outside the audited domain" in \
            ac.cache_summary(use)
    finally:
        _done()
    # Without the shared file (the command line), nothing is kept.
    calls = []
    resolver = mock.Mock(lifetime=5.0, resolve=lambda n, t, raise_on_no_answer=False:
                         calls.append(n) or _FakeAnswer(n, ["192.0.2.1"], 3600))
    with mock.patch.object(ac, "_get_resolver", return_value=resolver):
        ac.resolve("mx.provider.example", "A")
        ac.resolve("mx.provider.example", "A")
    assert len(calls) == 2


def test_starttls_cache(tmp_path):
    _shared(tmp_path)
    try:
        good = {"tls_version": "TLSv1.3", "cert_subject": "mx.provider.example", "cert_issuer": "R12",
                "cert_expires": "2027-01-01", "cert_lifetime_days": 90, "error": None, "banner": "220 hi",
                "cert_verified": True, "cert_verify_reason": None, "cert_remaining_pct": 80.0}
        with mock.patch.object(ac, "_run_bounded", return_value={"mx.provider.example": ("mx.provider.example", good)}):
            live = ac.check_starttls_mx([{"priority": 10, "host": "mx.provider.example"}])["results"]
        assert "cached_at" not in live["mx.provider.example"]
        with mock.patch.object(ac, "_bounded_smtp", side_effect=AssertionError("probed again")):
            again = ac.check_starttls_mx([{"priority": 10, "host": "mx.provider.example"}])["results"]
        got = again["mx.provider.example"]
        assert got["tls_version"] == "TLSv1.3" and isinstance(got["cached_at"], float)
        from vendor_audit import audit_records as ar
        import json
        ev = json.dumps(ar.evidence_for("STARTTLS-MX", {"starttls_mx": {"results": again}}))
        assert "from cache (probed " in ev
        # A re-audit probes again; a timed-out probe isn't kept.
        ac.set_ripe_fresh(True)
        with mock.patch.object(ac, "_run_bounded", return_value={}) as rb:
            ac.check_starttls_mx([{"priority": 10, "host": "mx.provider.example"}])
            assert rb.call_args[0][0], "re-audit probed the host"
        ac.set_ripe_fresh(False)
        with mock.patch.object(ac, "_run_bounded", return_value={}):
            r = ac.check_starttls_mx([{"priority": 10, "host": "slow.provider.example"}])["results"]
        assert ac.shared_get("starttls|slow.provider.example") is None and "no answer" in r["slow.provider.example"]["error"]
    finally:
        _done()


def test_nameserver_behaviour_cache(tmp_path):
    import dns.flags
    import dns.message
    import dns.rcode
    _shared(tmp_path)
    sent = {"udp": [], "tcp": []}

    def answer(q):
        r = dns.message.make_response(q)
        name = q.question[0].name.to_text()
        if not name.startswith("cloudflare.com"):
            r.flags |= dns.flags.AA
        if q.edns == 1:
            r.set_rcode(dns.rcode.BADVERS)
        return r

    def udp(q, where, timeout=None, **kw):
        sent["udp"].append(q.question[0].name.to_text())
        return answer(q)

    def tcp(q, where, timeout=None, **kw):
        sent["tcp"].append(q.question[0].name.to_text())
        return answer(q)

    def fake_resolve(name, rtype, lifetime=None, canonical=None):
        return ["192.0.2.53"] if rtype == "A" else []
    try:
        with mock.patch.object(ac, "resolve", side_effect=fake_resolve), \
                mock.patch.object(ac.dns.query, "udp", side_effect=udp), \
                mock.patch.object(ac.dns.query, "tcp", side_effect=tcp), \
                mock.patch.object(ac, "_parent_delegation", return_value={}):
            first = ac.check_ns_health("example.com", ns_list=["ns1.dnsprovider.example"])
            assert first["tcp"] == {"ns1.dnsprovider.example": True} and first["edns"]["ns1.dnsprovider.example"] == "ok"
            assert not first["behaviour_cached"]
            n_tcp = len(sent["tcp"])
            # 4.0.3: counted, not read from the end of the list: the first call's
            # queries run in threads and can finish in any order.
            n_recursion = sent["udp"].count("cloudflare.com.")
            second = ac.check_ns_health("example.com", ns_list=["ns1.dnsprovider.example"])
            assert len(sent["tcp"]) == n_tcp, "TCP not asked again"
            assert sent["udp"].count("cloudflare.com.") == n_recursion, "recursion not asked again"
            assert second["tcp"] == first["tcp"] and second["edns"] == first["edns"]
            assert "ns1.dnsprovider.example" in second["behaviour_cached"]
            # The domain's own nameserver isn't cached.
            ac.check_ns_health("example.com", ns_list=["ns1.example.com"])
            n_tcp = len(sent["tcp"])
            ac.check_ns_health("example.com", ns_list=["ns1.example.com"])
            assert len(sent["tcp"]) == n_tcp + 1
        from vendor_audit import audit_records as ar
        import json
        assert "from cache (checked " in json.dumps(ar.evidence_for("Nameservers over TCP", {"ns_health": second}))
    finally:
        _done()


def test_hstspreload_cache(tmp_path):
    _shared(tmp_path)
    try:
        # 4.1.62: asked only for a domain our copy of the list lacks and whose header asks to be on it.
        resp, page = mock.Mock(), mock.MagicMock()
        resp.json.return_value = {"status": "pending"}
        page.__enter__.return_value.headers.get_list.return_value = ["max-age=31536000; includeSubDomains; preload"]
        with mock.patch.object(ac, "_http_stream", return_value=page), \
                mock.patch.object(ac, "_http_get", return_value=resp) as get:
            first = ac.check_hsts("example.com")
            second = ac.check_hsts("example.com")
            assert get.call_count == 1 and first["preload_status"] == second["preload_status"] == "pending"
            assert "preload_cached_at" not in first and isinstance(second["preload_cached_at"], float)
            ac.set_ripe_fresh(True)
            ac.check_hsts("example.com")
            assert get.call_count == 2, "a re-audit asks hstspreload.org"
    finally:
        _done()


def test_cache_line_in_report():
    from test_findings import sample
    from vendor_audit import audit_txt_report as atr
    r = sample()
    r["_scan"] = {"version": "3.5.80", "deep": True, "check_timings": {},
                  "cache": {"dns": {"count": 12, "oldest": 1796688000.0},
                            "starttls": {"count": 2, "oldest": 1796690000.0}}}
    text = " ".join(atr.render_markdown(Report("example.com", "example.com", r, "2026-12-08T01:00:00Z",
                                                        "3.5.80")).split())
    assert ("From cache: 12 DNS answers for names outside the audited domain; 2 mail server STARTTLS results. "
            "The oldest was looked up 2026-12-08 00:00 UTC.") in text


def test_cache_line_on_web_page():
    from test_findings import sample
    from vendor_audit.web import render_html
    r = sample()
    r["_scan"] = {"version": "3.5.80", "deep": True, "check_timings": {},
                  "cache": {"hstspreload": {"count": 1, "oldest": 1796688000.0}}}
    page = render_html.render_result({"ok": True, "domain": "example.com", "audit_domain": "example.com",
                                      "results": r, "timestamp": "2026-12-08T01:00:00Z", "duration_ms": 900})
    assert 'From cache:</span><span class="timing">1 HSTS preload status (hstspreload.org).' in page
