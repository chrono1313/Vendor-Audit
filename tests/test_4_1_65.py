"""4.1.65: wrong results, corrected."""
import importlib.util
import os
from unittest import mock

import dns.flags
import dns.message
import dns.rcode
import dns.rrset
import httpx
import pytest

from vendor_audit import audit_checks as ac

ROOT = os.path.join(os.path.dirname(__file__), "..")
D = "sample-vendor.example"


# ── WordPress: older release lines get their own fix ─────────────────────────

_WP = {"wordpress": {"judged": True, "releases": {
    "7.1": [["7.1.2", "2026-09-22"], ["7.1.1", "2026-09-17"]],
    "6.8": [["6.8.11", "2026-10-06"], ["6.8.10", "2026-09-22"], ["6.8.9", "2026-09-17"]]}}}


@pytest.mark.parametrize("version, hit", [
    ("7.1.1", True), ("7.1.2", False), ("6.8.9", True), ("6.8.10", False), ("6.8.11", False),
    ("6.0", True), ("4.6.1", False)])
def test_a_patched_older_wordpress_is_not_called_exploited(monkeypatch, version, hit):
    monkeypatch.setattr(ac, "LATEST_RELEASES", _WP)
    ranges = [{"product": "WordPress", "default": "unaffected", "ranges": [{"below": "7.1.2", "status": "affected"}]}]
    assert ac._kev_affected("wordpress", version, ranges, cve="CVE-2026-87902") is hit


def test_every_wordpress_release_since_the_fix_is_clean():
    """With the data that ships: nothing released on or after September 22, 2026 has the flaw fixed that day."""
    flaw = next(e for e in ac.KEV["products"]["wordpress"] if e["cve"] == "CVE-2026-87902")
    seen = 0
    for line in ac.LATEST_RELEASES["wordpress"]["releases"].values():
        for version, day in line:
            hit = ac._kev_affected("wordpress", version, flaw["affected"], cve=flaw["cve"])
            assert not (hit and day >= "2026-09-22"), version
            seen += hit
    assert seen > 100


# ── DMARC records found at a parent ──────────────────────────────────────────

def _dmarc(records, name):
    def look(n, rtype, **_kw):
        return [records[n]] if rtype == "TXT" and n in records else []
    with mock.patch.object(ac, "resolve", side_effect=look):
        return ac.check_dmarc(name)


def _rated(d, **more):
    got = {}
    for f in ac.assess_results({"dmarc": d, **more}):
        got[f["label"]] = f
    return got


GOV = "v=DMARC1; p=reject; sp=none; np=reject; rua=mailto:x@reports.example; psd=y"


def test_the_record_of_a_top_level_domain_is_not_the_domains_own():
    d = _dmarc({"_dmarc.gov": GOV}, "sampletown.gov")
    assert not d["present"] and d["outside"] == {"name": "gov", "record": GOV, "covers": False}
    f = _rated(d)
    assert f["DMARC policy"]["outcome"] == "missing" and [x for x in f if x.startswith("DMARC")] == ["DMARC policy"]
    d = _dmarc({"_dmarc.gov": "v=DMARC1; p=reject"}, "sampletown.gov")
    assert _rated(d)["DMARC policy"]["outcome"] == "outside"
    # a subdomain still gets its own main domain's record
    d = _dmarc({"_dmarc.gov": GOV, "_dmarc.sampletown.gov": "v=DMARC1; p=reject"}, "www.sampletown.gov")
    assert d["inherited_from"] == "sampletown.gov" and _rated(d)["DMARC policy"]["outcome"] == "reject"


def test_a_subdomain_gets_the_parents_sp():
    """RFC 9989 §4.10.1."""
    d = _dmarc({"_dmarc.sample-vendor.com": "v=DMARC1; p=reject; sp=none"}, "app.sample-vendor.com")
    f = _rated(d)
    assert f["DMARC policy"]["outcome"] == "none" and f["DMARC policy"]["severity"] == "high"
    assert "(sp=none at sample-vendor.com)" in f["DMARC policy"]["text"]
    assert "DMARC sp" not in f and not ac.dmarc_enforcing(d)
    d = _dmarc({"_dmarc.sample-vendor.com": "v=DMARC1; p=none; sp=reject"}, "app.sample-vendor.com")
    f = _rated(d)
    assert f["DMARC policy"]["outcome"] == "reject" and "(sp=reject at sample-vendor.com)" in f["DMARC policy"]["text"]
    # the domain itself: p= as before
    d = _dmarc({"_dmarc.sample-vendor.com": "v=DMARC1; p=reject; sp=none"}, "sample-vendor.com")
    f = _rated(d)
    assert f["DMARC policy"]["text"].endswith("(p=reject)") and f["DMARC sp"]["outcome"] == "none"


# ── SPF, DKIM, BIMI ──────────────────────────────────────────────────────────

@pytest.mark.parametrize("term, wide", [("ip6:2001:db8::/32", False), ("ip6:2001:db0::/29", False), ("ip6:2001:d00::/28", True),
                                        ("ip4:10.0.0.0/8", True), ("ip4:10.0.0.0/9", False), ("?ip6:2001::/16", False)])
def test_one_organizations_ipv6_block_is_not_very_wide(term, wide):
    assert bool(ac.spf_wide_ranges(f"v=spf1 {term} -all")) is wide


def test_a_cname_shows_someone_elses_mail_servers():
    def look(n, rtype, canonical=None, **_kw):
        if canonical is not None:
            canonical.append("sample-vendor.com" if n.startswith("webmail") else n)
        return ["10 sample-vendor-com.mail.protection.outlook.com."] if rtype == "MX" else []
    with mock.patch.object(ac, "resolve", side_effect=look):
        alias, own = ac.check_mx("webmail.sample-vendor.com"), ac.check_mx("sample-vendor.com")
    assert alias["alias_of"] == "sample-vendor.com" and "alias_of" not in own
    none = {"found": [], "checked": ["selector1"]}
    assert ac.dkim_selector_outcome(none, alias) == "not_found"
    assert ac.dkim_selector_outcome(none, own) == "provider_missing"


@pytest.mark.parametrize("record, outcome", [
    ("v=BIMI1; l=; a=;", "declined"), ("v=BIMI1; l=; a=; lps=", "declined"), ("v=BIMI1; l=;", "declined"),
    ("v=BIMI1; l=; a=https://x.example/c.pem", "malformed"), ("v=BIMI1;", "malformed")])
def test_bimi_opting_out_is_not_a_mistake(record, outcome):
    with mock.patch.object(ac, "resolve", return_value=[record]):
        bimi = ac.check_bimi(D)
    f = _rated({"present": True, "policy": "reject"}, bimi=bimi, mx={"entries": [{"priority": 1, "host": "mx." + D}]})
    assert f["BIMI"]["outcome"] == outcome


# ── Bot checks ───────────────────────────────────────────────────────────────

IMPERVA = "<html><head><title>Pardon Our Interruption</title></head><body>…</body></html>"
SUCURI = "<html><title>You are being redirected...</title>\n<noscript>Javascript is required.</noscript>"


def _answer(status, text, **headers):
    return httpx.Response(status, headers={k.replace("_", "-"): v for k, v in headers.items()}, text=text)


@pytest.mark.parametrize("resp, who", [
    (_answer(200, IMPERVA, x_iinfo="1-2-3"), "Imperva"),
    (_answer(307, SUCURI, server="Sucuri/Cloudproxy", x_sucuri_id="1"), "Sucuri"),
    (_answer(200, SUCURI, server="nginx"), None),
    (_answer(200, "<title>Welcome</title><script src='/_Incapsula_Resource?x=1'></script>", x_iinfo="1"), None)])
def test_two_more_bot_checks(resp, who):
    assert ac.challenge_provider(resp, resp.text) == who
    assert ac._bot_defence_kind(resp, resp.text) == ("challenge" if who else None)


class _Stream:
    def __init__(self, resp):
        self.resp = resp

    def __enter__(self):
        return self.resp

    def __exit__(self, *a):
        return False


@pytest.mark.parametrize("resp, status", [
    (_answer(403, "<title>Just a moment...</title>", cf_mitigated="challenge", server="cloudflare"), "challenge"),
    (_answer(307, SUCURI, x_sucuri_id="1"), "challenge"),
    (_answer(403, "<title>Access Denied</title>"), "http_error"), (_answer(404, "no"), "http_error")])
def test_port_80_answering_with_a_bot_check(resp, status):
    with mock.patch.object(ac, "_http_stream", return_value=_Stream(resp)):
        assert ac.check_http_redirect(D)["status"] == status


def test_a_refusal_on_port_80_is_not_a_pass_when_https_refuses_too():
    port80 = {"status": "http_error", "status_code": 403}
    for home, outcome in ((403, "refused"), (200, "http_error")):
        r = {"server_header": {"status_code": home}, "http_redirect": port80, "http_redirect_other": port80,
             "ip_routing": {"v4": {"address": "192.0.2.1"}}}
        f = {x["label"]: x for x in ac.assess_results(r)}
        assert f["HTTP→HTTPS redirect"]["outcome"] == f["HTTP→HTTPS on www and apex"]["outcome"] == outcome
        assert f["HTTP→HTTPS redirect"]["severity"] == ("info" if home == 403 else "pass")


# ── Sites that end the audit's HTTP/2 requests ───────────────────────────────

RESET = "<StreamReset stream_id:1, error_code:1, remote_reset:True>"


@pytest.fixture
def no_hosts(monkeypatch):
    monkeypatch.setattr(ac, "_http1_hosts", {})


def _resetting(works_over_http1):
    seen = []

    def once(domain, _cap=None, **_kw):
        seen.append(ac.needs_http1("www." + D))
        if ac.needs_http1("www." + D) and works_over_http1:
            resp = httpx.Response(200, text="<title>Welcome</title>", request=httpx.Request("GET", f"https://www.{D}/"))
            resp._body_chunk = resp.content
            return {"_response": resp, "final_url": str(resp.url)}
        return {"error": "unreachable", "_why": RESET, "_why_host": "www." + D}
    return once, seen


def test_a_reset_stream_is_tried_once_over_http1(no_hosts):
    once, seen = _resetting(True)
    with mock.patch.object(ac, "_check_redirect_once", side_effect=once):
        r = ac.check_redirect(D)
    assert r["http2_refused"] == "stream reset" and seen == [False, True] and ac.needs_http1(D)


def test_a_site_that_resets_both_says_who_did(no_hosts):
    once, seen = _resetting(False)
    with mock.patch.object(ac, "_check_redirect_once", side_effect=once):
        r = ac.check_redirect(D)
    assert r["error"] and seen == [False, True] and not ac.needs_http1(D)
    from vendor_audit.audit_txt_report import home_page_note
    head, lines = home_page_note({"redirect": r, "server_header": {"error": RESET}, "tls": {"version": "TLSv1.3"}}, D)
    assert head == "Home page not fetched" and lines[0].startswith(f"www.{D} ended") and "didn't answer" not in " ".join(lines)


def test_a_reset_stream_is_not_a_dropped_connection():
    assert ac._dropped_why(httpx.RemoteProtocolError(RESET)) is None
    assert ac._dropped_why(httpx.ReadError("[Errno 104] Connection reset by peer")) == "reset"
    assert ac._dropped_why(httpx.ReadTimeout("timed out")) == "no answer"


# ── Nameservers ──────────────────────────────────────────────────────────────

NS = "ns1.dnshost.example"


def _probe(udp, tcp=None):
    """check_ns_health with one nameserver that answers with udp(query, n) and tcp(query)."""
    count = {}

    def ask(q, _where, timeout=None, **_kw):
        key = (dns.rdatatype.to_text(q.question[0].rdtype), q.edns)
        count[key] = count.get(key, 0) + 1
        return udp(q, count[key])

    def look(n, rtype, **_kw):
        return ["203.0.113.1"] if n == NS and rtype == "A" else []
    with mock.patch.object(ac, "resolve", side_effect=look), mock.patch.object(ac.dns.query, "udp", side_effect=ask), \
            mock.patch.object(ac.dns.query, "tcp", side_effect=lambda q, *_a, **_kw: (tcp or _good)(q)), \
            mock.patch.object(ac, "outside_audit", return_value=False):
        return ac.check_ns_health("sample-vendor.com", ns_list=[NS], timeout=0.5)


def _good(q):
    r = dns.message.make_response(q)
    r.flags |= dns.flags.AA
    if q.edns > 0:
        r.set_rcode(dns.rcode.BADVERS)
    kind = dns.rdatatype.to_text(q.question[0].rdtype)
    text = {"NS": NS + ".", "SOA": f"{NS}. h.sample-vendor.com. 7 7200 3600 1209600 3600"}.get(kind)
    if text and "sample-vendor" in q.question[0].name.to_text():
        r.answer.append(dns.rrset.from_text("sample-vendor.com.", 3600, "IN", kind, text))
    return r


def _cut_short(q, _n=0):
    r = dns.message.make_response(q)
    r.use_edns(-1)
    r.flags |= dns.flags.TC | dns.flags.RA
    return r


def test_an_answer_cut_short_is_asked_over_tcp():
    h = _probe(_cut_short)
    assert h["lame_ns"] == [] and h["serials"] == {NS: 7} and h["primaries"] == {NS: NS} and "edns" in h and not h["edns"]
    assert _probe(_cut_short, tcp=lambda q: dns.message.make_response(q))["lame_ns"] == [NS]
    h = _probe(_cut_short, tcp=mock.Mock(side_effect=dns.exception.Timeout))
    assert h["lame_ns"] == [] and h["unprobed"]                              # can't tell


def _with_edns_only(what, until=99):
    """Good answers, except the first `until` EDNS version 0 questions without DNSSEC get `what`."""
    def udp(q, n):
        if q.edns == 0 and not q.ednsflags & dns.flags.DO and dns.rdatatype.to_text(q.question[0].rdtype) == "SOA" and n <= until:
            return what(q)
        return _good(q)
    return udp


def _servfail(q):
    r = _good(q)
    r.set_rcode(dns.rcode.SERVFAIL)
    return r


def _refused(q):
    r = _good(q)
    r.set_rcode(dns.rcode.REFUSED)
    return r


def _silent(_q):
    raise dns.exception.Timeout


def _garbled(_q):
    raise dns.message.TrailingJunk


def _no_opt(q):
    r = _good(q)
    r.use_edns(-1)
    return r


@pytest.mark.parametrize("what, until, outcome", [
    (_servfail, 1, "ok"), (_silent, 2, "ok"), (_no_opt, 1, "ok"),          # once isn't enough
    (_servfail, 99, "error"), (_no_opt, 99, "no_edns"), (_silent, 99, "no_answer"), (_refused, 99, None),
    (_garbled, 1, "ok"), (_garbled, 99, None)])                            # 4.1.66: a reply that can't be read
def test_edns_is_broken_only_when_it_stays_broken(what, until, outcome):
    assert _probe(_with_edns_only(what, until))["edns"].get(NS) == outcome


def test_a_server_that_went_silent_says_nothing_about_edns():
    def udp(q, n):
        if dns.rdatatype.to_text(q.question[0].rdtype) == "NS":
            return _good(q)
        raise dns.exception.Timeout
    assert _probe(udp)["edns"] == {}


def test_a_filter_answering_for_the_server_says_nothing_about_edns():
    """4.1.66: silence to EDNS, and an answer cut short to a plain question."""
    def udp(q, n):
        if q.edns < 0 and dns.rdatatype.to_text(q.question[0].rdtype) == "SOA":
            return _cut_short(q)
        return _with_edns_only(_silent)(q, n)
    assert _probe(udp)["edns"] == {}


def test_only_good_nameserver_results_are_kept(monkeypatch):
    kept = {}
    monkeypatch.setattr(ac, "shared_put", lambda k, v, _s: kept.update({k: v}))
    monkeypatch.setattr(ac, "shared_get", lambda k: None)
    monkeypatch.setattr(ac, "_is_public_ip", lambda _ip: True)

    def run(udp, tcp=_good):
        kept.clear()

        def look(n, rtype, **_kw):
            return ["203.0.113.1"] if n == NS and rtype == "A" else []
        with mock.patch.object(ac, "resolve", side_effect=look), mock.patch.object(ac, "outside_audit", return_value=True), \
                mock.patch.object(ac.dns.query, "udp", side_effect=lambda q, *_a, **_kw: udp(q, 1)), \
                mock.patch.object(ac.dns.query, "tcp", side_effect=lambda q, *_a, **_kw: tcp(q)):
            ac.check_ns_health("sample-vendor.com", ns_list=[NS], timeout=0.5)
        return [k for k in kept if k.startswith("nsbehav")]
    assert run(lambda q, _n: _good(q))
    assert not run(_with_edns_only(_servfail)) and not run(lambda q, _n: _good(q), mock.Mock(side_effect=OSError))


@pytest.mark.parametrize("serials, primaries, outcome", [
    ([5, 5, 5], "aab", "same"), ([5, 5, 1], "aab", "separate"), ([5, 4, 1], "aab", "differ"), ([5, 5, 1], "aaa", "differ"),
    ([5, 5, 1], "", "differ"), ([5], "a", None)])
def test_serials_are_compared_within_one_primary(serials, primaries, outcome):
    h = {"serials": {f"ns{i}": s for i, s in enumerate(serials)}, "primaries": {f"ns{i}": p for i, p in enumerate(primaries)}}
    assert ac.ns_serial_outcome(h) == outcome


# ── The contradiction finder ─────────────────────────────────────────────────

def test_an_spf_macro_is_not_raw_program_text():
    spec = importlib.util.spec_from_file_location("find_contradictions", os.path.join(ROOT, "tools", "find_contradictions.py"))
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    assert not tool._RAW_TEXT.search("exists:%{i}._spf.sample-vendor.example") and tool._RAW_TEXT.search("Your site is {domain}")
