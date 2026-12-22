"""4.1.30: three ratings, the null MX advice, a test for static ECDH, and the
main domain shown for a subdomain."""
import evidence_fixtures as fx
import pytest
from test_more_checks import _server_hello

from vendor_audit import audit_checks as ac
from vendor_audit import audit_records as ar
from vendor_audit import audit_txt_report as txt
from vendor_audit import checks, tls_hello
from vendor_audit.report import Report
from vendor_audit.web import render_html

D = "sample-vendor.example"


@pytest.mark.parametrize("label, outcome, severity", [
    ("DHE key exchange", "strong", "low"),
    ("DHE key exchange", "weak", "medium"),
    ("DHE key exchange", "very_weak", "high"),
    ("STARTTLS-MX", "tls_1_2", "medium"),
    ("Null MX on no-mail domain", "missing", "medium"),
    ("Null MX on no-mail domain", "missing_subdomain", "info"),
    ("Forward secrecy", "static_ecdh", "medium"),
])
def test_ratings(label, outcome, severity):
    assert checks.REGISTRY[label].outcomes[outcome].severity == severity


@pytest.mark.parametrize("name, outcome", [
    (D, "missing"), ("app.example.com", "missing_subdomain"), (None, "missing"),
    ("co.sample.or.us", "missing"), ("vpn.co.sample.or.us", "missing_subdomain"), ("co.sampleor.us", "missing_subdomain"),
])
def test_null_mx_is_optional_only_below_the_main_domain(name, outcome):
    assert ac.null_mx_outcome({"entries": [], "null_mx": False}, {"domain": name}, None) == outcome


def test_null_mx_advice_does_not_rely_on_a_wildcard():
    """RFC 4592 §2.2.1: a wildcard doesn't apply to a name that exists."""
    for outcome in ("missing", "missing_subdomain"):
        text = checks.REGISTRY["Null MX on no-mail domain"].outcomes[outcome].text
        _what, why, fix = ar.explanation_for("Null MX on no-mail domain", outcome)
        assert "*." not in fix and "only to names that don't exist" in fix
        assert "web server" not in text + why


@pytest.mark.parametrize("legacy, outcome", [
    ({"static_rsa": "refused", "static_ecdh": "accepted", "null_cipher": "refused"}, "static_ecdh"),
    ({"static_rsa": "accepted", "static_ecdh": "accepted", "null_cipher": "refused"}, "static_rsa"),
    ({"static_rsa": "refused", "static_ecdh": "refused", "null_cipher": "refused"}, "required"),
    ({"static_rsa": "refused", "static_ecdh": "unreachable", "null_cipher": "refused"}, "required"),
    ({"static_rsa": "refused", "null_cipher": "refused"}, "required"),          # a result from before 4.1.30
])
def test_static_ecdh(legacy, outcome):
    assert ac._forward_secrecy_outcome(legacy) == outcome


def test_the_probe_offers_only_static_ecdh_and_reads_the_answer(monkeypatch):
    assert all("_ECDH_" in tls_hello.SUITE_NAMES[s] for s in tls_hello.STATIC_ECDH_SUITES)
    hello = _server_hello(0xC031)
    body = hello[9:]                                        # after the record and handshake headers
    monkeypatch.setattr(tls_hello, "_exchange", lambda *a, **k: ("ok", "handshake", 2, body))
    r = tls_hello.cipher_probe(D, tls_hello.STATIC_ECDH_SUITES)
    assert (r["result"], r["suite"]) == ("accepted", "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256")


def test_texts_cite_what_replaced_the_old_rfcs():
    assert "RFC 9846" in checks.REGISTRY["Extended master secret"].standard
    assert "RFC 10015" in checks.REGISTRY["DHE key exchange"].standard
    assert "only in TLS 1.3" in ar.explanation_for("Post-quantum key exchange", "not_offered")[2]
    assert "2031" in ar.explanation_for("TLS 1.3", "tls_1_2")[1]


@pytest.mark.parametrize("name, main", [
    ("example.com", None), ("app.example.com", "example.com"), ("co.sampleor.us", "sampleor.us"), ("co.sample.or.us", None),
    ("vpn.co.sample.or.us", "co.sample.or.us"),
])
def test_the_report_names_the_main_domain_of_a_subdomain(name, main):
    results = fx.base()
    md = txt.markdown_report(Report(name, name, results, "2026-12-22T00:00:00Z"))
    page = render_html.render_result({"ok": True, "duration_ms": 1200, "domain": name, "audit_domain": name, "results": results,
                                      "timestamp": "2026-12-22T00:00:00Z"})
    if main:
        assert f"Main domain: {main}\n" in md and f"Main domain: <strong>{main}</strong>" in page
    else:
        assert "Main domain:" not in md and "Main domain:" not in page
