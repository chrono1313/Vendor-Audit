"""4.1.5: two checks from the OWASP cheat sheets.

- Session cookie name (Info): a cookie uses a framework's default session
  name, such as PHPSESSID (OWASP Session Management Cheat Sheet).
- Obsolete CSP headers (Info): X-Content-Security-Policy or X-WebKit-CSP is
  sent (OWASP Content Security Policy Cheat Sheet).
"""
import os
import sys

import httpx

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

import evidence_fixtures as fx                                         # noqa: E402
from vendor_audit import audit_checks as ac                              # noqa: E402
from vendor_audit import audit_records                                   # noqa: E402
from vendor_audit import audit_txt_report                                # noqa: E402


def _rated(results):
    return {f["label"]: (f["outcome"], f["severity"]) for f in ac.assess_results(results)}


def _cookie(name, infra=False):
    return {"name": name, "secure": True, "httponly": True, "samesite": "Lax", "path": "/", "domain": None,
            "infra": infra, "issues": []}


def _with_cookies(*cookies, **extra):
    d = fx.base()
    d["server_header"] = {**d["server_header"], "cookies": list(cookies), **extra}
    return d


def test_session_cookie_software():
    s = ac.session_cookie_software
    assert s("PHPSESSID") == "PHP" and s("phpsessid") == "PHP"
    assert s("JSESSIONID") == "Java"
    assert s("ASP.NET_SessionId") == "ASP.NET"
    assert s(".AspNetCore.Session") == "ASP.NET Core"
    assert s("connect.sid") == "Express (Node.js)"
    assert s("laravel_session") == "Laravel"
    assert s("CFID") == s("CFTOKEN") == "ColdFusion"
    assert s("SESS" + "0123456789abcdef" * 2) == "Drupal"
    assert s("SSESS" + "0123456789abcdef" * 2) == "Drupal"
    assert s("ASPSESSIONIDQASRBCTD") == "Classic ASP"
    for generic in ("id", "session", "sessionid", "SESSabc", "ASPSESSIONID", "__Host-id", "", None):
        assert s(generic) is None, generic


def test_session_cookie_name_rating():
    assert _rated(_with_cookies(_cookie("PHPSESSID")))["Session cookie name"] == ("default_name", "info")
    assert _rated(_with_cookies(_cookie("id"), _cookie("JSESSIONID")))["Session cookie name"][0] == "default_name"
    assert _rated(_with_cookies(_cookie("__Host-id")))["Session cookie name"] == ("generic", "pass")
    # A CDN or firewall cookie isn't the site's; with no other cookie, nothing is rated.
    assert "Session cookie name" not in _rated(_with_cookies(_cookie("JSESSIONID", infra=True)))
    assert "Session cookie name" not in _rated(_with_cookies())


def test_obsolete_csp_rating():
    d = _with_cookies(obsolete_csp_headers={"X-WebKit-CSP": "default-src 'self'"})
    assert _rated(d)["Obsolete CSP headers"] == ("present", "info")
    assert _rated(_with_cookies(obsolete_csp_headers={}))["Obsolete CSP headers"] == ("none", "pass")
    d = _with_cookies()
    d["server_header"].pop("obsolete_csp_headers", None)
    assert "Obsolete CSP headers" not in _rated(d), "a scan without the field isn't rated"


def test_obsolete_csp_collected():
    def resp(headers):
        return httpx.Response(200, headers=headers, content=b"<html><body>x</body></html>",
                              request=httpx.Request("GET", "https://example.com/"))
    got = ac.check_server_header("example.com", _cached_response=resp(
        {"X-Content-Security-Policy": "default-src 'self'", "Content-Security-Policy": "default-src 'self'"}))
    assert got["obsolete_csp_headers"] == {"X-Content-Security-Policy": "default-src 'self'"}
    got = ac.check_server_header("example.com", _cached_response=resp({}))
    assert got["obsolete_csp_headers"] == {}


def test_evidence_and_report():
    d = _with_cookies(_cookie("PHPSESSID"), _cookie("theme"),
                      obsolete_csp_headers={"X-Content-Security-Policy": "default-src 'self'"})
    ev = dict(audit_records.evidence_for("Session cookie name", d)[0][1])
    assert ev["PHPSESSID"] == "PHP's default session cookie name"
    assert ev["theme"] == "not a framework default"
    ev = dict(audit_records.evidence_for("Obsolete CSP headers", d)[0][1])
    assert ev == {"X-Content-Security-Policy": "default-src 'self'", "X-WebKit-CSP": "not sent"}
    from vendor_audit.report import Report
    md = audit_txt_report.markdown_report(Report("sample-vendor.example", "sample-vendor.example", d,
                                                 "2026-12-12T00:00:00Z"))
    assert "PHPSESSID: PHP's default" in md
    assert "X-Content-Security-Policy: default-src 'self'" in md
