"""4.1.59: more in Full details: details that audits saved and didn't show,
and three they received and threw away."""
import copy
import ssl
from unittest import mock

import evidence_fixtures as fx
import pytest
from test_4_1_24 import BAD, _presented, _run
from test_4_1_54 import OTHER, _redirecting
from test_4_1_58 import _later

from vendor_audit import audit_checks as ac
from vendor_audit import profile, services
from vendor_audit.report import Report

D, TS = "sample-vendor.example", "2026-12-23T16:00:00Z"
SHA = "AB" * 32


def _plain(cell):
    if isinstance(cell, list):
        return "".join(_plain(c) for c in cell if c)
    return cell.text if isinstance(cell, profile.Cell) else str(cell or "")


def _build(d, typed=D):
    return Report(typed, D, d, TS).profile


def _part(d, sid, caption, **kw):
    s = next((s for s in _build(d, **kw).sections if s.id == sid), None)
    return next((p for p in s.parts if p.caption.startswith(caption)), None) if s else None


def _table(d, sid, caption, **kw):
    t = _part(d, sid, caption, **kw)
    return [[_plain(c) for c in row] for row in t.rows] if t else None


def _mail(**change):
    d = copy.deepcopy(fx.base())
    d["starttls_mx"]["results"]["mx1.mailhost.example"].update(change)
    return d


# ── Mail servers ─────────────────────────────────────────────────────────────

def test_mail_server_certificates():
    d = _mail(cert_names=["*.mail.example", "mail.example", "mx.example"], cert_verified=False, cert_verify_reason="self_signed", cert_lifetime_days=365)
    assert _table(d, "email", "Certificates on the mail")[0] == [
        "mx1.mailhost.example", "Example CA R3", "*.mail.example, mail.example and 1 more", "No, self-signed",
        f"{_later(d['starttls_mx']['results']['mx1.mailhost.example']['cert_expires'], 0)} (365 days in all)", "RSA 2048-bit, sha256WithRSAEncryption"]
    assert _table(_mail(cert_verified=None), "email", "Certificates on the mail")[0][3] == ""
    assert _table(_mail(cert_verified=False, cert_verify_reason=None), "email", "Certificates on the mail")[0][3] == "No, it didn't validate"


def test_how_a_mail_server_encrypts():
    assert _table(fx.base(), "email", "Encryption on the mail")[0] == ["mx1.mailhost.example", "TLS 1.3", "TLS_AES_256_GCM_SHA384", "Refused", "Not offered", "None"]
    assert _table(_mail(auth_before_tls=["LOGIN", "NTLM"]), "email", "Encryption on the mail")[0][-1] == "LOGIN, NTLM"
    row = _part(_mail(auth_before_tls=["LOGIN"]), "email", "Encryption on the mail").rows[0]
    assert row[-1].check == "Mail server password login"
    # A way in that doesn't send the password is shown, and isn't a finding.
    assert _part(_mail(auth_before_tls=["NTLM"]), "email", "Encryption on the mail").rows[0][-1] == "NTLM"


def test_no_encryption_offered_is_not_no_answer():
    said = _table(_mail(error="Server does not advertise STARTTLS", tls_version=None), "email", "Encryption on the mail")
    assert said[0][1] == "Not offered"
    assert _table(_mail(error="timed out"), "email", "Encryption on the mail")[0][1] == "No answer"


def test_one_certificate_in_two_places():
    d = _mail(cert_sha256=SHA)
    d["tls"]["cert_sha256"] = SHA
    assert dict(_table(d, "certificate", ""))["Also used by"] == "mx1.mailhost.example, which needs the same private key"
    assert "The website and mx1.mailhost.example use the same certificate, so a stolen key would let someone pose as both" in map(_plain, _build(d).stands_out)
    d["tls"]["cert_sha256"] = None
    assert "Also used by" not in dict(_table(d, "certificate", ""))
    both = _mail()
    for s in both["starttls_mx"]["results"].values():
        s["cert_sha256"] = SHA
    both["tls"]["cert_sha256"] = SHA
    assert any(_plain(x).startswith("The website and 2 mail servers use") for x in _build(both).stands_out)


# ── Certificates on other addresses ──────────────────────────────────────────

def test_a_good_certificate_says_who_issued_it():
    ps = _presented(names=[f"www.{D}"])
    tls = ps[1].new.wrap_socket.return_value.__enter__.return_value
    cert = {"subjectAltName": [("DNS", f"www.{D}")], "issuer": ((("organizationName", "Example CA"),), (("commonName", "Example R1"),)),
            "notAfter": "Mar  1 12:00:00 2027 GMT"}
    tls.getpeercert.side_effect = lambda binary_form=False: b"der" if binary_form else cert
    with mock.patch.object(ac, "_cert_key_info", return_value={"cert_sha256": SHA}):
        for p in ps:
            p.start()
        try:
            r = ac.check_cert_covers_variant(D)
        finally:
            for p in ps:
                p.stop()
    assert (r["outcome"], r["issuer"], r["not_after"], r["sha256"]) == ("covers", "Example R1", "2027-03-01T12:00:00Z", SHA)


def test_a_certificate_that_cannot_be_read_further_is_still_rated():
    r = _run(ac.check_cert_covers_variant, D, names=[f"www.{D}"])
    assert r["outcome"] == "covers" and r["issuer"] is None and r["not_after"] is None
    assert _run(ac.check_redirecting_cert, "old.example", raises=ssl.SSLError("x"))["sha256"] is None
    assert _run(ac.check_redirecting_cert, "old.example", raises=BAD)["issuer"] == "Example CA"


@pytest.mark.parametrize("change, expected", [
    ({"sha256": SHA}, "The website's own"), ({"sha256": "CD" * 32}, "One of its own"), ({"sha256": None}, "Covers this name"),
    ({"outcome": "expired"}, "Expired"), ({"outcome": "missing_variant"}, "Doesn't cover this name")])
def test_the_other_address(change, expected):
    d = copy.deepcopy(fx.base())
    d["tls"]["cert_sha256"] = SHA
    d["cert_variant"].update({"host": f"www.{D}", "outcome": "covers", "issuer": "R12", "not_after": "2027-03-01T12:00:00Z", **change})
    row = _table(d, "certificate", "Certificates on the vendor's")[0]
    assert row[1] == expected and row[3] == "March 1, 2027"
    dates = [r[2] for r in _table(d, "dates", "")]
    assert (f"Certificate on www.{D} ends" in dates) is (change.get("sha256") != SHA), "the website's own is listed once"


def test_an_address_that_was_not_reached_is_left_out():
    d = copy.deepcopy(fx.base())
    d["cert_variant"] = {"outcome": None, "host": f"www.{D}", "error": "timed out"}
    assert _table(d, "certificate", "Certificates on the vendor's") is None


# ── Networks, DMARC, MTA-STS ─────────────────────────────────────────────────

def test_networks_have_names():
    d = copy.deepcopy(fx.base())
    d["ip_routing"]["v4"]["asn"] = 13335
    d["infra_routing"]["mx"]["lookups"][0]["asn"] = 8075
    rows = _table(d, "network", "")
    assert rows[0][3] == "AS13335, Cloudflare" and rows[2][3] == "AS8075, Microsoft"
    assert profile._as(None) == "" and profile._as(64500) == "AS64500" and profile._as("13335") == "AS13335, Cloudflare"
    assert _table(d, "email", "Mail servers")[0][-1] == "AS8075, Microsoft"
    assert dict(_table_at(d, 1))["Networks in total"] == "7"
    assert all(services.company(x) for x in services.NETWORKS.values())


def _table_at(d, i):
    return [[_plain(c) for c in row] for row in next(s for s in _build(d).sections if s.id == "network").parts[i].rows]


def test_a_dmarc_record_from_the_parent():
    d = copy.deepcopy(fx.base())
    assert _table(d, "email", "")[0]
    d["dmarc"]["inherited_from"] = "parent.example"
    s = next(s for s in _build(d).sections if s.id == "email")
    rows = next([[_plain(c) for c in r] for r in t.rows] for t in s.parts if getattr(t, "heads", ())[:1] == ("Setting",))
    assert rows[0] == ["Record found at", "parent.example", "A parent domain's record covers this name too"]


@pytest.mark.parametrize("stamp, day", [
    ("20240115000000Z", "January 15, 2024"), ("2024011501", "January 15, 2024"), ("2024-01-15", "January 15, 2024"), ("20240115T093000", "January 15, 2024"),
    ("20241399", None), ("20300101", None), ("20150101", None), ("1705276800", None), ("1", None), ("abc20240115", None), (None, None)])
def test_when_mta_sts_last_changed(stamp, day):
    d = copy.deepcopy(fx.base())
    d["mta_sts"] = {"present": True, "record": f"v=STSv1; id={stamp}", "id": stamp}
    got = [r for r in _table(d, "dates", "") if r[2].startswith("MTA-STS")]
    assert [r[0] for r in got] == ([day] if day else [])
    assert not day or got[0][3] == f"Its ID, {stamp}, looks like a date"


# ── The page ─────────────────────────────────────────────────────────────────

PAGE = f"""<html><head><meta name="google-site-verification" content="abc"><meta name="msvalidate.01" content="">
<meta name="apple-itunes-app" content="app-id=1"><meta property="fb:app_id" content="1">
<link rel="preconnect" href="https://fonts.example.net" crossorigin><link rel="dns-prefetch" href="//cdn.example.org">
<link rel="preconnect dns-prefetch" href="https://cdn.example.org/"><link rel="preconnect" href="https://static.{D}">
<link rel="preload" href="https://not.example.com/x"><link rel="preconnect" href="https://[bad">
<script src="https://cdn.example.org/a.js"></script></head><body>
<img src="https://img.example.com/1.png" alt=""><img src="//img.example.com/2.png" alt=""><img src="/own.png" alt="">
<img src="data:image/gif;base64,xx" alt=""><img src="https://cdn.{D}/x.png" alt=""><img alt="">
<noscript><img src="https://pixel.example.com/tr" alt=""></noscript></body></html>"""


def _page():
    d = copy.deepcopy(fx.base())
    d["page_signals"] = ac.check_page_security_signals(PAGE, f"https://www.{D}/", D)
    return d


def test_what_the_page_reader_keeps():
    seen = _page()["page_signals"]["seen"]
    assert [t[2] for t in seen["tags"]] == ["google-site-verification", "apple-itunes-app"], "an empty tag names nothing"
    assert seen["early_sites"] == ["cdn.example.org", "fonts.example.net"]
    assert seen["image_sites"] == [["img.example.com", 2]], "not the vendor's, not inline, not for visitors without scripts"


def test_what_the_page_shows_of_it():
    d = _page()
    assert _table(d, "page", "Accounts and apps")[0] == ["Google", "Search Console and other Google tools", "google-site-verification"]
    assert _table(d, "page", "Sites the page tells") == [
        ["cdn.example.org", "A file or an image"], ["fonts.example.net", "Nothing in the HTML. A script or style sheet may use it"]]
    assert _table(d, "page", "Images from other") == [["img.example.com", "2 images"]]


def test_an_older_audit_has_none_of_it():
    d = _page()
    for key in ("tags", "early_sites", "image_sites"):
        del d["page_signals"]["seen"][key]
    assert _table(d, "page", "Images from other") is None and _table(d, "page", "Sites the page tells") is None


# ── What other answers add ───────────────────────────────────────────────────

def _answers(*entries):
    d = copy.deepcopy(fx.base())
    d["transcript"] = {"http": [{"url": u, "method": "GET", "status": s, "version": "HTTP/1.1", "headers": [list(h) for h in hs], **more}
                                for u, s, hs, more in entries]}
    return d


def test_only_what_is_new_is_shown():
    home = d_home = f"https://{D}/"
    d = _answers((home, 200, [("server", "cloudflare"), ("x-a", "1")], {}),
                 (f"http://{D}/", 301, [("Server", "cloudflare"), ("location", d_home), ("date", "x")], {}),
                 (f"https://{D}/vendor-audit-probe-1", 404, [("server", "Apache/2.4"), ("x-a", "1")], {}),
                 (home, 200, [("x-cors", "1")], {"sent": {"Origin": "x"}}),
                 ("https://elsewhere.example/", 200, [("server", "nginx")], {}))
    d["server_header"]["final_url"] = home
    raw = _part(d, "headers", "What the site's other answers")
    assert raw.text == f"https://{D}/vendor-audit-probe-1   (an address that doesn't exist)\n  HTTP/1.1 404\n  server: Apache/2.4"
    assert raw.fold and not raw.in_text


def test_nothing_new_shows_nothing():
    d = _answers((f"https://{D}/", 200, [("server", "x")], {}), (f"http://{D}/", 301, [("server", "x"), ("location", "y")], {}))
    d["server_header"]["final_url"] = f"https://{D}/"
    assert _part(d, "headers", "What the site's other answers") is None


def test_two_domains():
    d = _redirecting()
    d["redirecting_cert"] = {"outcome": "no_match", "host": OTHER, "names": ["x.example"], "issuer": "R1", "not_after": "2027-01-05T00:00:00Z"}
    assert [OTHER, "Doesn't cover this name"] in [r[:2] for r in _table(d, "certificate", "Certificates on the vendor's", typed=OTHER)]
    assert f"Certificate on {OTHER} ends" in [r[2] for r in _table(d, "dates", "", typed=OTHER)]
