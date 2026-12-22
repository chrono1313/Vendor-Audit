"""4.1.3: rating fixes from the corpus hunt.

- HSTS: max-age=0 switches HSTS off (RFC 6797 §6.1.1), so it rates as no
  header; max-age passes at two years (OWASP), is Low from one year (the
  preload list's minimum) and Medium under that. It was 180 days.
- Default error page: rated only on a 404 or 410 answer; a 401, 403 or 429
  is a block page, not the site's error page.
- Change-password: a redirect to the home page is missing; a redirect with
  no answer for the made-up address isn't rated.
- www and apex unified: not rated on a bot challenge.
- security.txt: missing only on 404 or 410; a refused request isn't rated.
"""
import copy
import os
import sys
from unittest import mock

import httpx

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

import evidence_fixtures as fx                                         # noqa: E402
from vendor_audit import audit_checks as ac                              # noqa: E402


def _rated(results):
    return {f["label"]: (f["outcome"], f["severity"]) for f in ac.assess_results(results)}


def _hsts(max_age):
    d = fx.base()
    d["hsts"] = {**d["hsts"], "present": True, "max_age": max_age, "header": f"max-age={max_age}"}
    return _rated(d)


def test_hsts_max_age():
    assert _hsts(0)["HSTS"][0] in ("missing", "missing_login")
    assert "HSTS max-age" not in _hsts(0)
    # 4.1.4: one year passes (Cloudflare's longest setting is 12 months).
    assert _hsts(63072000)["HSTS max-age"] == ("long", "pass")
    assert _hsts(31536000)["HSTS max-age"] == ("long", "pass")
    assert _hsts(31535999)["HSTS max-age"] == ("six_months", "low")
    assert _hsts(15552000)["HSTS max-age"] == ("six_months", "low")
    assert _hsts(15551999)["HSTS max-age"] == ("short", "medium")
    assert _hsts(300)["HSTS max-age"] == ("short", "medium")


def _client(handler):
    return mock.patch.object(ac, "_get_client", return_value=httpx.Client(transport=httpx.MockTransport(handler)))


def test_error_page_needs_a_not_found():
    for code, want in ((403, "blocked"), (401, "blocked"), (429, "blocked"), (404, "custom_404"), (410, "custom_404")):
        with _client(lambda r, c=code: httpx.Response(c, text="<html><body>Nope</body></html>")):
            assert ac.check_error_page("example.com")["outcome"] == want, code
    nginx = "<html><head><title>403 Forbidden</title></head><body><hr><center>nginx/1.18.0</center></body></html>"
    with _client(lambda r: httpx.Response(403, text=nginx)):
        assert ac.check_error_page("example.com")["outcome"] == "default_with_version", "a default page still counts"
    d = fx.base()
    d["error_page"] = {**d["error_page"], "outcome": "blocked", "status": 403}
    assert _rated(d)["Default error page"][1] == "info"


def test_change_password_home_page_and_no_comparison():
    def run(main, control):
        def handler(request):
            st, loc = main if "change-password" in request.url.path else control
            if st is None:
                raise httpx.ConnectError("refused")
            return httpx.Response(st, headers={"Location": loc} if loc else {})
        with _client(handler):
            return ac.check_change_password("example.com")["outcome"]
    assert run((301, "https://example.com/"), (404, None)) == "missing", "home page"
    assert run((302, "/"), (404, None)) == "missing", "home page, relative"
    assert run((302, "/account/password"), (None, None)) is None, "nothing to compare"
    assert run((302, "/account/password"), (404, None)) == "present"
    assert run((302, "/login?next=/account"), (404, None)) == "present", "a sign-in page first is fine"


def test_www_apex_on_a_challenge():
    d = fx.base()
    d["server_header"] = {**d["server_header"], "bot_challenge": True}
    d["www_apex_unified"] = {**d.get("www_apex_unified", {}), "outcome": "split"}
    got = _rated(d).get("www and apex unified")
    assert got is None or got[1] == "info", got


def test_security_txt_refused():
    def run(codes):
        def handler(request):
            return httpx.Response(codes.get(request.url.path, 404), text="<html>blocked</html>")
        with _client(handler):
            return ac.check_security_txt("example.com")
    r = run({"/.well-known/security.txt": 403, "/security.txt": 403})
    assert not r["present"] and "403" in (r["error"] or ""), r
    r = run({"/.well-known/security.txt": 403, "/security.txt": 200})
    assert r["error"] and "403" in r["error"], "html at the root, the real path refused: not determined"
    r = run({})
    assert not r["present"] and not r["error"], "404 everywhere: missing"
    d = fx.base()
    d["security_txt"] = {**d["security_txt"], "present": False, "error": "the site refused the request (HTTP 403)"}
    # 4.1.13: Informational, rather than left out.
    assert _rated(d)["security.txt"] == ("unchecked", "info")
