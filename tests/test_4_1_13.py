"""4.1.13: a lookup that failed never reads as a pass or a missing record,
wrong answers corrected in four checks, and eight new checks.

- SPF: an included record that ends in +all (RFC 7208 §5.2), very wide IPv4
  ranges in included records, and "all" with no qualifier.
- security.txt with no usable Contact (RFC 9116 §2.5.3), and its Policy.
- CSP: a short nonce and 'unsafe-eval' change the rating; the same nonce
  sent twice (CSP Level 3 §7.1).
- Known-vulnerable libraries on a page that was only partly read.
- MTA-STS certificate names (RFC 8461 §4.2), DANE record match (RFC 7672),
  Certificate Transparency, extended master secret (RFC 7627), SHA-1
  handshake signatures (RFC 9155) and Integrity-Policy.
"""
import base64
import hashlib
import os
import sys
from unittest import mock

import httpx
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

import evidence_fixtures as fx                                          # noqa: E402
from test_3_5_90 import _fake_cert, _tlv                                 # noqa: E402
from vendor_audit import audit_checks as ac                              # noqa: E402
from vendor_audit import audit_txt_report, tls_hello                     # noqa: E402
from vendor_audit.checks import REGISTRY                                 # noqa: E402
from vendor_audit.report import Report                                   # noqa: E402
from vendor_audit.web import render_html                                 # noqa: E402

D = "sample-vendor.example"


def _rated(results):
    return {f["label"]: (f["outcome"], f["severity"]) for f in ac.assess_results(results)}


def _with(**blocks):
    d = fx.base()
    for k, v in blocks.items():
        d[k] = {**(d.get(k) or {}), **v}
    return d


def _dns(zone):
    """resolve() answering from {name: [records] or "ERROR:..."} for TXT."""
    ac._spf_cache.clear()

    def resolve(name, rtype, lifetime=None, canonical=None):
        got = zone.get(name.lower().rstrip("."), []) if rtype == "TXT" else []
        return [got] if isinstance(got, str) else list(got)
    return mock.patch.object(ac, "resolve", resolve)


# ── SPF ─────────────────────────────────────────────────────────────────────

def _spf(zone):
    with _dns(zone):
        return ac.check_spf(D)


def test_spf_include_that_lets_everyone_in():
    s = _spf({D: ["v=spf1 include:a.example -all"], "a.example": ["v=spf1 include:b.example ~all"],
              "b.example": ["v=spf1 ip4:192.0.2.1 +all"]})
    assert s["include_pass_all"] == ["a.example", "b.example"], "the way to the record at fault"
    r = _rated({**fx.base(), "spf": s})
    assert r["SPF policy"] == ("include_pass_all", "critical")
    assert "SPF address ranges" not in r, "one cause, one finding"


@pytest.mark.parametrize("record, included, is_open", [
    ("v=spf1 include:a.example -all", "v=spf1 all", True),                 # no qualifier means +
    ("v=spf1 include:a.example -all", "v=spf1 -all", False),
    ("v=spf1 include:a.example -all", "v=spf1 ?all", False),
    ("v=spf1 -include:a.example ~all", "v=spf1 +all", False),              # refuses, doesn't let in
    ("v=spf1 -all include:a.example", "v=spf1 +all", False),               # after all: never tested
    ("v=spf1 include:a.example -all", "v=spf1 -all +all", False),          # the first all decides
])
def test_spf_include_counts_only_when_it_authorizes(record, included, is_open):
    s = _spf({D: [record], "a.example": [included]})
    assert bool(s["include_pass_all"]) is is_open


def test_spf_bare_all_and_redirect():
    assert _spf({D: ["v=spf1 all"]})["status"] == "pass_all_DANGEROUS"
    s = _spf({D: ["v=spf1 redirect=r.example"], "r.example": ["v=spf1 include:a.example -all"],
              "a.example": ["v=spf1 +all"]})
    assert s["include_pass_all"] == ["r.example", "a.example"]
    s = _spf({D: ["v=spf1 redirect=r.example"], "r.example": ["v=spf1 +all"]})
    assert _rated({**fx.base(), "spf": s})["SPF policy"] == ("pass_all_DANGEROUS", "critical")


def test_spf_wide_range_in_an_include():
    s = _spf({D: ["v=spf1 include:a.example -all"], "a.example": ["v=spf1 ip4:10.0.0.0/8 ip6:2001:db8::/32 -all"]})
    assert s["include_wide"] == ["ip4:10.0.0.0/8 (in a.example)"], "a provider's own IPv6 allocation isn't judged"
    assert _rated({**fx.base(), "spf": s})["SPF address ranges"] == ("wide", "high")


def test_spf_failed_include_is_not_a_pass_and_not_kept():
    zone = {D: ["v=spf1 include:a.example -all"], "a.example": ["v=spf1 include:b.example -all"],
            "b.example": "ERROR:timeout"}
    with _dns(zone):
        s = ac.check_spf(D)
        assert s["failed_lookups"] == ["b.example"]
        r = _rated({**fx.base(), "spf": s})
        assert r["SPF lookup count"] == ("unchecked", "info") and r["SPF mechanisms"] == ("unchecked", "info")
        zone["b.example"] = ["v=spf1 ip4:192.0.2.1 -all"]
        assert ac.check_spf(D)["failed_lookups"] == [], "the failure isn't kept in the SPF cache"
    s["lookup_count"] = 11
    assert _rated({**fx.base(), "spf": s})["SPF lookup count"][0] == "exceeds_limit", "over is over"


def test_email_card_names_the_open_include():
    d = _with(spf={"include_pass_all": ["a.example"]})
    env = {"ok": True, "domain": D, "audit_domain": D, "results": d, "timestamp": "2026-12-21T00:00:00Z",
           "duration_ms": 1}
    page = render_html.render_result(env, Report(D, D, d, env["timestamp"]))
    page = str(page)
    assert "Not enforced" in page and "includes a record ending in +all" in page


# ── A lookup that failed ────────────────────────────────────────────────────

def test_every_unchecked_result_is_informational():
    """None of them may count toward the grade, and each says it wasn't
    checked."""
    got = [(c.label, n, o) for c in REGISTRY.values() for n, o in c.outcomes.items() if n == "unchecked"]
    assert len(got) >= 25
    for label, _n, o in got:
        assert o.severity == "info", label
        assert "couldn't be checked" in o.text or "longer than this audit reads" in o.text, label


def test_unchecked_line_replaces_the_sections_own():
    d = _with(private_addrs={"error": "timeout"})
    md = audit_txt_report.markdown_report(Report(D, D, d, "2026-12-21T00:00:00Z"))
    assert "Your website's DNS records point only to public addresses" not in md
    assert "Some of your website's addresses couldn't be checked" in md


def test_private_address_found_despite_a_failed_lookup():
    d = _with(private_addrs={"error": "timeout", "private": [["www." + D, "10.0.0.5"]]})
    assert _rated(d)["Private addresses in DNS"] == ("private", "low")


def test_library_check_on_a_page_cut_short():
    d = _with(redirect={"body_truncated": True})
    assert _rated(d)["Known-vulnerable libraries"] == ("unchecked", "info")
    d["versioned_libs"] = ac.check_versioned_libraries('<script src="/jquery-1.12.4.min.js"></script>')
    assert _rated(d)["Known-vulnerable libraries"][1] in ("low", "medium", "high"), "one that was found still counts"


def test_partial_mail_answers():
    d = fx.base()
    hosts = d["mx"]["mx_hosts"]
    hosts["mx2.mailhost.example"]["ptr"] = [{"address": "198.51.100.26", "name": None, "confirmed": None}]
    assert _rated(d)["MX reverse DNS"][0] == "unchecked"
    hosts["mx1.mailhost.example"]["ptr"] = [{"address": "198.51.100.25", "name": None, "confirmed": False}]
    assert _rated(d)["MX reverse DNS"][0] == "missing", "a host known to have none is reported"
    d = _with(dkim={"found": [], "keys": {}, "worst_strength": None, "failed": ["selector2"]})
    d["mx"]["entries"] = [{"priority": 0, "host": "x.mail.protection.outlook.com"}]
    assert _rated(d)["DKIM (common selectors)"][0] == "unchecked", "not Medium because a lookup timed out"
    d["dkim"]["failed"] = ["google"]
    assert _rated(d)["DKIM (common selectors)"][0] == "provider_missing", "that provider's own selectors were read"


def test_infra_and_dane_collectors_keep_failures_apart():
    def resolve(name, rtype, lifetime=None, canonical=None):
        return {("mx1.example", "TLSA"): ["ERROR:timeout"], ("mx2.example", "TLSA"): ["3 1 1 " + "aa" * 32]}.get(
            (name.replace("_25._tcp.", ""), rtype), [])
    with mock.patch.object(ac, "resolve", resolve), mock.patch.object(ac, "_dnssec_validated", lambda n, t: True):
        d = ac.check_dane(D, [{"host": h} for h in ("mx1.example", "mx2.example", "mx3.example")])
    assert (d["failed"], d["with_tlsa"], d["without_tlsa"]) == (["mx1.example"], ["mx2.example"], ["mx3.example"])
    assert d["secure"] == {"mx2.example": True}


def test_compare_does_not_call_a_failed_lookup_fixed():
    from vendor_audit.compare import compare
    ts = "2026-12-21T00:00:00Z"
    ok, failed = fx.base(), _with(mta_sts={"present": False, "error": "timeout"})
    where = lambda x, y: next(g for g, rows in compare((D, D, x, ts), (D, D, y, ts))["groups"].items()  # noqa: E731
                              if any(r["label"] == "MTA-STS" for r in rows))
    assert where(ok, ok) == "open"
    assert where(ok, failed) == "gone", "not fixed"
    assert where(failed, ok) == "new", "not worse"


# ── security.txt ────────────────────────────────────────────────────────────

@pytest.mark.parametrize("value, ok", [
    ("mailto:security@example.com", True), ("https://example.com/report", True), ("tel:+1-201-555-0123", True),
    ("security@example.com", False), ("http://example.com/report", False), ("mailto:", False), ("", False),
])
def test_security_txt_contact(value, ok):
    assert ac.security_txt_contact_ok(value) is ok


def test_security_txt_without_contact_is_not_missing():
    def handler(request):
        if request.url.path == "/.well-known/security.txt":
            return httpx.Response(200, text="Expires: 2099-01-01T00:00:00Z\nPolicy: https://example.com/policy\n")
        return httpx.Response(404)
    with mock.patch.object(ac, "_get_client", return_value=httpx.Client(transport=httpx.MockTransport(handler))):
        s = ac.check_security_txt("example.com")
    r = _rated({**fx.base(), "security_txt": s})
    assert r["security.txt"] == ("no_contact", "low") and r["security.txt Policy"] == ("present", "pass")
    assert r["security.txt location"][0] == "well_known"
    assert _rated(_with(security_txt={"contact": ["security@a.example", "mailto:s@a.example"]}))["security.txt"][1] == "pass"


# ── CSP ─────────────────────────────────────────────────────────────────────

def _nonce(n):
    return base64.b64encode(os.urandom(n)).decode()


@pytest.mark.parametrize("size, tail, want", [
    (3, "", "short_nonce"), (7, " 'strict-dynamic'", "short_nonce"), (8, "", "nonce_under_128"),
    (15, " 'strict-dynamic'", "nonce_under_128"), (16, "", "nonce_or_hash"), (16, " 'strict-dynamic'", "strict"),
    (16, " 'strict-dynamic' 'unsafe-eval'", "unsafe_eval"), (3, " 'unsafe-eval'", "short_nonce"),
])
def test_csp_nonce_length_and_eval(size, tail, want):
    for nonce in (_nonce(size), _nonce(size).rstrip("=")):
        assert ac.analyze_csp(f"script-src 'nonce-{nonce}'{tail}")["script_src_outcome"] == want


def test_csp_weaker_outcomes_unchanged():
    out = lambda p: ac.analyze_csp(p)["script_src_outcome"]                # noqa: E731
    assert out("script-src 'self' 'unsafe-eval'") == "host_allowlist"
    assert out("script-src 'unsafe-inline' 'unsafe-eval'") == "unsafe_inline"
    assert out("script-src 'none'") == "none"
    h = "'sha256-" + base64.b64encode(b"x" * 32).decode() + "'"
    assert out(f"script-src {h}") == "nonce_or_hash", "a hash has no length to judge"


def test_csp_nonce_reuse():
    def run(second, status=200, first="script-src 'nonce-AAAA'"):
        seen = []

        def handler(request):
            seen.append(str(request.url))
            return httpx.Response(status, headers={"Content-Security-Policy": second} if second else {}, text="x")
        with mock.patch.object(ac, "_get_client", return_value=httpx.Client(transport=httpx.MockTransport(handler))):
            r = ac.check_csp_nonce({"csp": first, "final_url": "https://example.com/", "status_code": 200})
        return r["outcome"], len(seen)
    assert run("script-src 'nonce-AAAA'") == ("reused", 1)
    assert run("script-src 'nonce-aaaa'") == ("fresh", 1), "nonces are compared with their case"
    assert run("script-src 'self'") == (None, 1) and run(None) == (None, 1)
    assert run("script-src 'nonce-AAAA'", status=403) == (None, 1), "a block page isn't the home page"
    assert run("x", first="script-src 'self'") == (None, 0), "no nonce, no request"


# ── TLS ─────────────────────────────────────────────────────────────────────

def _server_hello(exts=b"", cipher=0xC02F, version=0x0303):
    return (version.to_bytes(2, "big") + b"\x01" * 32 + b"\x00" + cipher.to_bytes(2, "big") + b"\x00"
            + len(exts).to_bytes(2, "big") + exts)


def test_extended_master_secret_probe():
    reneg, ems = b"\xff\x01\x00\x01\x00", b"\x00\x17\x00\x00"
    for exts, want in ((reneg + ems, ("secure", "yes")), (reneg, ("secure", "no")), (ems, ("insecure", "yes"))):
        with mock.patch.object(tls_hello, "_exchange", return_value=("reply", "handshake", 2, _server_hello(exts))):
            r = tls_hello.reneg_probe("example.com")
        assert (r["result"], r["ems"]) == want
    with mock.patch.object(tls_hello, "_exchange", return_value=("refused",)):
        assert "ems" not in tls_hello.reneg_probe("example.com"), "no TLS 1.2: not rated"


def test_sha1_signature_probe():
    def ske(hash_alg):
        return b"\x03\x00\x17" + b"\x41" + b"\x04" * 65 + bytes([hash_alg, 1]) + b"\x01\x00" + b"\x05" * 256

    def run(reply):
        with mock.patch.object(tls_hello, "_exchange", return_value=reply):
            r = tls_hello.sha1_sig_probe("example.com")
        return r["result"], r["alg"]
    msgs = lambda h: ("reply", "messages", [(2, _server_hello()), (11, b""), (12, ske(h))])   # noqa: E731
    assert run(msgs(2)) == ("accepted", "SHA-1") and run(msgs(1)) == ("accepted", "MD5")
    assert run(msgs(4)) == ("refused", None), "a server that signs with SHA-256 anyway"
    assert run(("reply", "messages", ("alert", 40))) == ("refused", None)
    assert run(("unreachable",)) == ("unreachable", None)
    assert run(("reply", "messages", [(2, _server_hello()), (14, b"")])) == ("unreachable", None)
    hello = tls_hello.client_hello("example.com", tls_hello.ECDHE_SUITES, sig_algs=tls_hello.WEAK_SIG_ALGS)
    assert b"\x00\x0d\x00\x08\x00\x06\x02\x01\x02\x03\x01\x01" in hello, "offers only SHA-1 and MD5"


def _scts(*logs):
    out = b""
    for log in logs:
        sct = b"\x00" + bytes([log]) * 32 + (1_800_000_000_000).to_bytes(8, "big") + b"\x00\x00\x04\x03\x00\x02\x30\x00"
        out += len(sct).to_bytes(2, "big") + sct
    return _tlv(0x04, len(out).to_bytes(2, "big") + out)


def test_certificate_transparency():
    der = _fake_cert([("1.3.6.1.4.1.11129.2.4.2", _scts(1, 2, 2))])
    assert ac._chrome_root_info([der, der], [])["cert_sct_logs"] == 2, "two timestamps from one log count once"
    assert ac._chrome_root_info([_fake_cert([]), der], [])["cert_sct_logs"] == 0
    ct = lambda n, days: ac.ct_outcome({"cert_sct_logs": n, "cert_lifetime_days": days})      # noqa: E731
    assert ct(2, 90) == ct(2, 180) == ct(3, 199) == "logged"
    assert ct(1, 90) == ct(2, 181) == ct(0, 90) == "too_few"
    assert ac.ct_outcome({}) is None, "a stored audit without the field isn't rated"


# ── Mail servers ────────────────────────────────────────────────────────────

def _san(*names):
    return ("2.5.29.17", _tlv(0x30, b"".join(_tlv(0x82, n.encode()) for n in names)))


def test_certificate_names_and_digests():
    der = _fake_cert([_san("MX1.example.com", "*.mail.example")])
    assert ac._cert_dns_names(der) == ["mx1.example.com", "*.mail.example"]
    assert ac._cert_dns_names(_fake_cert([])) == []
    d = ac._tlsa_digests(der)
    assert d["0"][0] == hashlib.sha256(der).hexdigest()
    # The key the helper builds: SEQUENCE { SEQUENCE { OID, OID }, BIT STRING }.
    start = der.index(_tlv(0x03, b"\x00\x04" + b"\x01" * 96))
    spki = next(der[i:start + 100] for i in range(start, 0, -1)
                if der[i:i + 1] == b"\x30" and der[i + 1] == start + 100 - i - 2)
    assert d["1"][0] == hashlib.sha256(spki).hexdigest(), "the whole public key field, tag and length included"
    key = d["1"][0]
    leaf, other = d, {"0": ["bb" * 32, "bb" * 64], "1": ["cc" * 32, "cc" * 64]}
    m = lambda rec: ac.tlsa_matches(rec, [leaf, other])                    # noqa: E731
    assert m(f"3 1 1 {key.upper()}") and m(f"3 1 0 {spki.hex()}") and m("2 1 1 " + "cc" * 32)
    assert m("3 1 1 " + "cc" * 32) is False, "DANE-EE is the server's own certificate"
    assert m(f"1 1 1 {key}") is None and m("3 1 9 aa") is None, "not a kind senders use"


@pytest.mark.parametrize("name, host, ok", [
    ("*.mail.protection.outlook.com", "a-com.mail.protection.outlook.com", True),
    ("mx1.example.com", "MX1.example.com.", True), ("*.example.com", "a.b.example.com", False),
    ("example.com", "mx1.example.com", False),
])
def test_mail_certificate_name(name, host, ok):
    assert ac.mail_cert_name_hosts({"results": {host: {"cert_names": [name]}}}) == {host: ok}


def test_mta_sts_names_rated_only_under_a_policy():
    d = fx._sts_names("none", "mail.other.example")(fx.base())
    assert "MTA-STS certificate names" not in _rated(d)
    d = fx._sts_names("enforce", "mail.other.example")(fx.base())
    d["mta_sts"] = {"present": False}
    assert "MTA-STS certificate names" not in _rated(d)
    d = fx._sts_names("enforce", "mail.other.example")(fx.base())
    for res in d["starttls_mx"]["results"].values():
        del res["cert_names"]
    assert "MTA-STS certificate names" not in _rated(d), "results kept by an earlier version have no names"


def test_dane_mismatch_needs_a_live_certificate():
    """The website keeps a mail server's result for hours; comparing it with
    a record looked up now would report every certificate change."""
    d = fx._dane(True, "bb")(fx.base())
    assert _rated(d)["DANE record match"] == ("mismatch", "high")
    for res in d["starttls_mx"]["results"].values():
        res["cached_at"] = 1_800_000_000
    assert "DANE record match" not in _rated(d)
    d = fx._dane(True, "aa")(fx.base())
    for res in d["starttls_mx"]["results"].values():
        res["cached_at"] = 1_800_000_000
    assert _rated(d)["DANE record match"] == ("match", "pass")
    assert "DANE record match" not in _rated(fx._dane(None, "bb")(fx.base())), "no DNSSEC answer: not judged"


# ── Integrity-Policy ────────────────────────────────────────────────────────

def test_integrity_policy():
    out = lambda **h: ac.integrity_policy_outcome({"integrity_policy": None, **h})             # noqa: E731
    assert out(integrity_policy="blocked-destinations=(script style), endpoints=(e)") == "enforced"
    assert out(integrity_policy="endpoints=(e)") == "missing", "a header that blocks nothing"
    assert out(integrity_policy_report_only="blocked-destinations=(script)") == "report_only"
    assert out() == "missing" and ac.integrity_policy_outcome({}) is None
