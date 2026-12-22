"""4.1.6:

- Google's reCAPTCHA challenge page (one large site answers its home
  page with it, HTTP 200) counts as a bot challenge, so the Website findings
  read from it are Informational, as for Cloudflare's.
- Browser names: check text says "browsers" or "modern browsers" instead of
  naming one. "Certificate trusted by Chrome" is now "Certificate in browser
  root store". The Chrome Root Program stays named only as a citation.
"""
import os
import re
import sys

import httpx

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

import evidence_fixtures as fx                                         # noqa: E402
from vendor_audit import audit_checks as ac                              # noqa: E402

RECAPTCHA = ("<html><head><title>Checking your browser - reCAPTCHA</title></head><body>"
             '<script src="/recaptcha/challengepage/_/js/x.js"></script></body></html>')


def _resp(status, body, headers=None):
    return httpx.Response(status, headers=headers or {"Server": "ESF"}, content=body.encode(),
                          request=httpx.Request("GET", "https://example.com/"))


def test_recaptcha_challenge_recognized():
    got = ac.check_server_header("example.com", _cached_response=_resp(200, RECAPTCHA))
    assert got["bot_challenge"] is True and got["bot_challenge_kind"] == "challenge"
    assert ac.challenge_provider(_resp(200, RECAPTCHA), RECAPTCHA) == "Google reCAPTCHA"
    cf = _resp(403, "<html></html>", {"cf-mitigated": "challenge", "Server": "cloudflare"})
    assert ac.challenge_provider(cf, "<html></html>") == "Cloudflare"


def test_site_using_recaptcha_is_not_a_challenge():
    page = ('<html><head><title>Contact us</title>'
            '<script src="https://www.google.com/recaptcha/api.js"></script></head><body>x</body></html>')
    got = ac.check_server_header("example.com", _cached_response=_resp(200, page))
    assert got["bot_challenge"] is False
    assert ac.challenge_provider(_resp(200, page), page) is None


def test_website_findings_informational_on_recaptcha():
    d = fx.base()
    d["server_header"] = {**d["server_header"], "bot_challenge": True, "bot_challenge_kind": "challenge",
                          "referrer_policy": None}
    rated = {f["label"]: f["severity"] for f in ac.assess_results(d)}
    assert rated["Referrer-Policy"] == "info"


def test_no_browser_named_in_check_text():
    rubric = ac.RUBRIC
    assert "Certificate in browser root store" in rubric["findings"]
    assert "Certificate trusted by Chrome" not in rubric["findings"]
    for label, outcomes in rubric["findings"].items():
        for outcome, (_sev, text) in outcomes.items():
            assert not re.search(r"\bChrome\b", text), (label, outcome, text)
    from vendor_audit.checks import REGISTRY
    for label, decl in REGISTRY.items():
        texts = list(decl.explanation or ())
        for o in decl.outcomes.values():
            texts += [getattr(o, k, None) or "" for k in ("text", "what", "why", "fix")]
        for text in texts:
            text = (text or "").replace("(the Chrome Root Store)", "")
            assert not re.search(r"\bChrome\b", text), (label, text)
