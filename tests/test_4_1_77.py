"""4.1.77: DNS record TTLs, read from the domain's own nameservers; how long a
"does not exist" answer is really saved; a DMARC record with no semicolon
after v=DMARC1; and a log line for each report downloaded."""
import os
import sys
from unittest import mock

import dns.exception
import dns.flags
import dns.message
import dns.rdatatype
import dns.rrset
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

import evidence_fixtures as fx                                           # noqa: E402
from vendor_audit import audit_checks as ac, audit_records, proof  # noqa: E402

D = "sample-vendor.com"
NS = ["ns1.dnshost.example", "ns2.dnshost.example", "ns3.dnshost.example"]


def _probe(zone, domain=D, silent=(), soa_ttl=3600, cut=False):
    """check_ns_health with nameservers that serve `zone`: {(name, type): [(owner, ttl, type, data)…]}."""
    asked = []

    def answer(q, where, timeout=None, over_tcp=False, **_kw):
        name, kind = q.question[0].name.to_text().rstrip("."), dns.rdatatype.to_text(q.question[0].rdtype)
        asked.append((where, name, kind))
        if kind in silent and q.edns < 0 and kind != "NS":
            raise dns.exception.Timeout
        r = dns.message.make_response(q)
        r.flags |= dns.flags.AA
        if cut and not over_tcp and (name, kind) in zone:
            r.flags |= dns.flags.TC
            return r
        rows = zone.get((name, kind), [])
        if (name, kind) == (D, "NS"):
            rows = [(D, 86400, "NS", n + ".") for n in NS]
        if (name, kind) == (D, "SOA"):
            rows = [(D, soa_ttl, "SOA", f"{NS[0]}. h.{D}. 7 7200 3600 1209600 172800")]
        for owner, ttl, t, data in rows:
            r.answer.append(dns.rrset.from_text(owner + ".", ttl, "IN", t, data))
        return r

    def look(n, rtype, **_kw):
        return [f"203.0.113.{NS.index(n) + 1}"] if n in NS and rtype == "A" else []
    with mock.patch.object(ac, "resolve", side_effect=look), mock.patch.object(ac.dns.query, "udp", side_effect=answer), \
            mock.patch.object(ac.dns.query, "tcp", side_effect=lambda q, w, **k: answer(q, w, over_tcp=True)), \
            mock.patch.object(ac, "outside_audit", return_value=False), \
            mock.patch.object(ac, "zone_to_check", return_value=(D, None)):
        return ac.check_ns_health(domain, ns_list=NS, timeout=0.5), asked


ZONE = {(D, "A"): [(D, 300, "A", "192.0.2.1")], (D, "MX"): [(D, 3600, "MX", "10 mx.mailhost.example.")],
        (f"www.{D}", "A"): [(f"www.{D}", 60, "CNAME", "site.cdn.example."), ("site.cdn.example", 0, "A", "192.0.2.9")]}


@pytest.mark.parametrize("cut", [False, True])
def test_ttls_come_from_the_domains_own_records(cut):
    h, asked = _probe(ZONE, cut=cut)
    assert h["ttls"] == [{"name": D, "type": "A", "ttl": 300}, {"name": D, "type": "MX", "ttl": 3600},
                         {"name": f"www.{D}", "type": "CNAME", "ttl": 60}]       # not the 0 at the CDN's name
    assert h["ttls_asked"] and h["soa_ttls"] == dict.fromkeys(NS, 3600)
    assert len({w for w, _n, kind in asked if kind == "MX"}) == 2                # two nameservers, not all three
    assert not {n for _w, n, _k in asked} - {D, f"www.{D}", "cloudflare.com", "version.bind"}


def test_a_name_inside_a_zone_is_not_given_a_www():
    _h, asked = _probe(ZONE, domain=f"shop.{D}")
    names = {n for _w, n, k in asked if k == "AAAA"}
    assert names == {f"shop.{D}"}


def test_silence_is_not_a_finding():
    h, _ = _probe(ZONE, silent=("A", "AAAA", "MX"))
    assert h["ttls"] is None and ac.dns_ttl_outcome(h, None) == "unchecked"
    h, _ = _probe({})
    assert h["ttls"] == [] and ac.dns_ttl_outcome(h, None) is None


@pytest.mark.parametrize("seconds, signed, outcome", [
    ([0, 3600], False, "zero"), ([0, 604800], True, "zero"), ([1], False, "workable"), ([20], True, "short_signed"),
    ([30], True, "short_signed"), ([31], True, "workable"), ([20, 604800], True, "short_signed"), ([20, 604800], False, "long"),
    ([300], False, "workable"), ([86400], False, "workable"), ([86401], False, "long")])
def test_what_is_flagged(seconds, signed, outcome):
    h = {"ttls_asked": True, "ttls": [{"name": D, "type": "A", "ttl": s} for s in seconds]}
    assert ac.dns_ttl_outcome(h, {"domain": {"dnskey": signed}}) == outcome
    assert ac.dns_ttl_outcome({}, None) is None                                  # an audit from before 4.1.77


def test_the_report_shows_each_ttl_and_the_question():
    g = {"ns_health": {"ttls": [{"name": D, "type": "A", "ttl": 300}, {"name": D, "type": "MX", "ttl": 0}]}}
    assert audit_records._ev_ttls(lambda k: g.get(k) or {}) == [
        ("list", "How long your nameservers let others save each answer", [f"{D} A: 300 seconds (5 minutes)", f"{D} MX: 0 seconds"])]
    assert proof.dns_command({"type": f"A, {ac.TTL_NOTE}", "name": D, "server": f"{NS[0]} (203.0.113.1)"}) == \
        f"dig @{NS[0]} +norecurse A {D}"


# ── the SOA's "does not exist" time (RFC 2308 §5) ────────────────────────────

@pytest.mark.parametrize("own, seconds, flagged", [(3600, 3600, False), (604800, 172800, True), (None, None, False)])
def test_the_lower_of_the_two_counts(own, seconds, flagged):
    d = fx.base()
    d["ns_soa"]["soa"]["minimum"] = 172800
    d["ns_health"]["soa_ttls"] = {} if own is None else dict.fromkeys(d["ns_health"]["ns_list"], own)
    assert ac.negative_ttl(d["ns_soa"]["soa"], d["ns_health"]) == seconds
    got = {x["label"]: x["outcome"] for x in ac.assess_results(d)}["SOA timers"]
    assert got == ("outside_guidance" if flagged else "within_guidance")


def test_a_redirects_soa_is_read_with_its_own_nameservers():
    soa = {"nameservers": ["ns1.target.example"]}
    typed, target = {"ns_list": NS, "soa_ttls": {}}, {"ns_list": ["ns1.target.example"]}
    assert ac.soa_ns_health({"ns_soa": soa, "ns_health": typed, "redirect_target_ns_health": target}) is target
    assert ac.soa_ns_health({"ns_soa": soa, "ns_health": typed}) == {}


# ── DMARC with no semicolon ──────────────────────────────────────────────────

@pytest.mark.parametrize("record, outcome", [
    ("v=DMARC1 p=reject", "no_semicolon"), ("v=DMARC1, p=reject", "no_semicolon"), ("v=DMARC10; p=reject", "not_first"),
    ("Value: v=DMARC1; p=none;", "not_first"), ("Value: v=DMARC1 p=none", "not_first")])
def test_the_headline_names_the_mistake(record, outcome):
    d = fx.base()
    d["dmarc"] = {"present": False, "policy": None, "not_first": record, "record": record, "rua": [], "ruf": [], "record_count": 0}
    got = next(x for x in ac.assess_results(d) if x["label"] == "DMARC policy")
    assert (got["outcome"], got["severity"]) == (outcome, "critical")


# ── downloads in the log ─────────────────────────────────────────────────────

def test_each_download_is_one_line():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from vendor_audit.web import app as web
    entry = ("<html><head></head><body></body></html>", "# report", {"Content-Disposition": 'attachment; filename="x.md"'}, 0)

    async def saved(*_a):
        return entry, None

    async def refused(*_a):
        return None, (400, "no", "bad")
    client = TestClient(web.app)
    web.limiter.enabled = False
    try:
        with mock.patch.object(web, "log") as log, mock.patch.object(web, "_client_ip", return_value="203.0.113.7"):
            with mock.patch.object(web, "_cached_or_audit", saved):
                assert client.get("/audit/Example.com.md").status_code == 200
                assert client.get("/audit/example.com.html?deep=1").status_code == 200
            with mock.patch.object(web, "_cached_or_audit", refused):
                client.get("/audit/example.com.md")
    finally:
        web.limiter.enabled = True
    assert [c.args[0] % c.args[1:] for c in log.info.call_args_list] == [
        "audit download (md): domain='example.com' ip=203.0.113.7", "audit download (html): domain='example.com' ip=203.0.113.7 deep=1"]


def test_the_privacy_page_says_downloads_are_logged():
    text = open(os.path.join(HERE, "..", "src", "vendor_audit", "web", "templates", "privacy.html"), encoding="utf-8").read()
    assert "If you download a report, that and its format are logged too." in text
