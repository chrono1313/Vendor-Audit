"""4.1.14:

- No SPF record is Medium, not Critical, when a DKIM key and a DMARC policy
  that applies to all mail still block spoofed email (RFC 9989 §4.4.1, §4.5).
- An email address can be typed: its domain is audited, and the rest of the
  address isn't logged, reported or put in a link.
- The downloaded report names the domain, not the web address it was typed as.
"""
import os
import sys
import types
from unittest import mock

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

import evidence_fixtures as fx                                          # noqa: E402
from vendor_audit import audit, audit_checks as ac                       # noqa: E402
from vendor_audit.report import Report                                   # noqa: E402
from vendor_audit.web import render_html                                 # noqa: E402
from vendor_audit.web.validate import ValidationError, validate_domain_input  # noqa: E402

D = "sample-vendor.example"


@pytest.fixture
def client():
    from fastapi.testclient import TestClient
    from vendor_audit.web import app as web
    web.limiter.enabled = False
    yield TestClient(web.app, base_url="http://localhost")
    web.limiter.enabled = True


# ── SPF ─────────────────────────────────────────────────────────────────────

def _spf(domain=D, mx=True, dkim=None, **dmarc):
    d = fx.base()
    d["spf"] = {"status": "missing", "record": None, "lookup_count": None, "redirect_target": None,
                "record_count": 0, "domain": domain}
    d["dmarc"] = {**d["dmarc"], "sp": None, **dmarc}
    if dkim is not None:
        d["dkim"]["keys"]["selector1"].update(dkim)
    if not mx:
        d["mx"] = {"entries": [], "null_mx": False, "mx_targets_ip": [], "mx_targets_cname": []}
    return d


def _rating(d):
    return next((f["outcome"], f["severity"]) for f in ac.assess_results(d) if f["label"] == "SPF policy")


@pytest.mark.parametrize("kw", [
    {"policy": "reject"}, {"policy": "quarantine"}, {"policy": "reject", "pct": 100},
    {"policy": "reject", "mx": False}, {"policy": "none", "sp": "reject", "inherited_from": "example.com"},
])
def test_missing_spf_backed_by_dkim_and_dmarc(kw):
    assert _rating(_spf(**kw)) == ("missing_dkim_dmarc", "medium")


@pytest.mark.parametrize("kw", [
    {"policy": "none"}, {"policy": "reject", "pct": 10}, {"policy": "reject", "testing": True},
    {"policy": "reject", "sp": "none", "inherited_from": "example.com"},
    {"policy": "reject", "record_count": 2}, {"policy": "reject", "present": False},
    {"policy": "reject", "dkim": {"strength": "revoked"}}, {"policy": "reject", "dkim": {"strength": "broken"}},
    {"policy": "reject", "dkim": {"testing": True}},
])
def test_missing_spf_with_nothing_behind_it(kw):
    assert _rating(_spf(**kw)) == ("missing", "critical")


def test_missing_spf_without_a_dkim_key_and_on_a_covered_subdomain():
    d = _spf(policy="reject")
    d["dkim"].update(found=[], keys={}, worst_strength=None)
    assert _rating(d) == ("missing", "critical")
    d = _spf(domain="news.example.com", mx=False, policy="reject", inherited_from="example.com")
    assert _rating(d) == ("missing_covered", "info"), "unchanged"


def test_email_card_and_evidence():
    d = _spf(policy="reject")
    env = {"ok": True, "domain": D, "audit_domain": D, "results": d, "timestamp": "2026-12-21T00:00:00Z",
           "duration_ms": 1}
    page = render_html.render_result(env)
    assert "Mostly enforced" in page and "Not enforced" not in page and "SPF not published" in page
    assert "DKIM key at selector1, and DMARC at reject" in page


# ── Email addresses ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("typed, domain", [
    ("sam.spade@example.com", "example.com"), ("  Sam.Spade@Example.COM. ", "example.com"),
    ("sam+tag@mail.example.co.uk", "mail.example.co.uk"), ("sam@www.example.com", "example.com"),
    ("mailto:sam@example.com?subject=Hi%20there", "example.com"), ("MAILTO:sam@example.com", "example.com"),
    ("Sam Spade <sam.spade@example.com>", "example.com"), ('"Spade, Sam" <sam@example.com>;', "example.com"),
    ("<sam@example.com>", "example.com"), ("sam@example.com,", "example.com"), ("@example.com", "example.com"),
    ("sales/west@example.com", "example.com"), ("sam@例え.jp", "xn--r8jz45g.jp"),
    # Not email addresses.
    ("example.com", "example.com"), ("https://www.example.com/a@b", "example.com"),
    ("example.com/@sam", "example.com"), ("example.com/?to=sam@other.example", "example.com"),
])
def test_domain_from_what_is_typed(typed, domain):
    assert audit.normalize_domain(typed) == domain
    assert validate_domain_input(typed, dns_check=False).domain == domain


@pytest.mark.parametrize("typed", ["sam@", "@", "sam@localhost", "sam@[192.0.2.1]", "sam@192.0.2.1", "mailto:"])
def test_email_without_a_usable_domain_is_refused(typed):
    with pytest.raises(ValidationError):
        validate_domain_input(typed, dns_check=False)


@pytest.mark.parametrize("typed", ["a@one.example, b@two.example", "a@one.example b@two.example",
                                   "a@one.example <b@two.example>"])
def test_several_addresses_do_not_pick_one(typed, client):
    assert audit.normalize_domain(typed) not in ("one.example", "two.example")
    # Refused at once. Passed on with its @, it would redirect to itself forever.
    r = client.get("/audit", params={"domain": typed}, follow_redirects=False)
    assert r.status_code == 400 and "one domain or one email address" in r.text
    r = client.get("/audit/result", params={"domain": typed}, follow_redirects=True)
    assert r.status_code == 400


def test_a_web_address_with_a_user_name(client):
    for typed in ("https://sam@example.com/", "https://sam:secret@example.com:8443/x"):
        r = client.get("/audit", params={"domain": typed}, follow_redirects=False)
        assert r.headers["location"] == "/audit?domain=example.com"


def test_the_address_is_not_kept():
    with mock.patch("vendor_audit.web.validate._resolve_all", return_value=["93.184.216.34"]):
        for typed in ("sam.spade@example.com", "Sam <sam.spade@example.com>"):
            v = validate_domain_input(typed)
            assert (v.domain, v.original) == ("example.com", "example.com"), "original goes to the service's log"
        assert validate_domain_input("https://www.example.com/").original == "https://www.example.com/", "as before"


# ── The website ─────────────────────────────────────────────────────────────

def test_email_address_leaves_the_address_bar(client):
    r = client.get("/audit", params={"domain": "sam.spade@example.com", "deep": 1}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/audit?domain=example.com&deep=1"
    page = client.get("/audit", params={"domain": "sam.spade@example.com"})
    assert page.status_code == 200 and "example.com" in page.text and "sam.spade" not in page.text
    r = client.get("/audit", params={"domain": "sam.spade@example.com", "from": "example.com"}, follow_redirects=False)
    assert r.headers["location"] == "/audit?domain=example.com&fresh=1", "the same domain is audited again"
    r = client.get("/audit/result", params={"domain": "sam.spade@nocache.example"}, follow_redirects=False)
    assert r.headers["location"] == "/audit?domain=nocache.example"
    bad = client.get("/audit", params={"domain": "sam.spade@localhost"})
    assert bad.status_code == 400 and "sam.spade" not in bad.text


def test_waiting_page_and_download_name_the_domain(client):
    page = client.get("/audit", params={"domain": "https://news.example.com/"}).text
    assert "https://news.example.com/" not in page and "news.example.com" in page
    from vendor_audit.web import app as web
    d = _spf(domain="news.example.com", mx=False, policy="quarantine", pct=10, inherited_from="example.com")
    env = {"results": d, "audit_domain": "news.example.com", "timestamp": "2026-12-22T01:12:11Z"}
    md, headers = web._render_report(types.SimpleNamespace(original="https://news.example.com/",
                                                           domain="news.example.com"), env)
    assert md.startswith("# Vendor Audit — news.example.com\n") and "https://news.example.com" not in md
    assert "on news.example.com if it receives no mail" in md
    assert 'filename="news.example.com_' in headers["Content-Disposition"]


def test_report_line():
    from vendor_audit import audit_txt_report
    md = audit_txt_report.markdown_report(Report(D, D, _spf(policy="reject"), "2026-12-21T00:00:00Z"))
    assert "- **MEDIUM** No SPF record — DKIM and DMARC still block email" in md
