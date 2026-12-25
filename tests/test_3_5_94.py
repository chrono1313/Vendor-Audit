"""3.5.94: a bot check answering port 80 isn't the site served over plain
HTTP, and a plain-HTTP finding says when the domain is HSTS-preloaded."""
import contextlib
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from vendor_audit import audit_checks as ac, audit_records as ar, audit_txt_report as atr  # noqa: E402
from vendor_audit.report import Report  # noqa: E402
from vendor_audit.web import example                                                    # noqa: E402

_failures = []

# The start of what a large site returned over http:// on 2026-12-12, to Vendor
# Audit and to a browser alike.
RECAPTCHA = ('<!doctype html><html lang="en-US" dir="ltr"><head><base href="http://www.google.com/recaptcha/'
             'challengepage/"><title>Checking your browser - reCAPTCHA</title></head><body><div class="fBEGtb">'
             'Checking your browser before accessing sample-vendor.example ...</div></body></html>')


def check(cond, msg):
    if not cond:
        _failures.append(f"FAIL {msg}")


def found(results, label):
    return next(((f["severity"], f["outcome"]) for f in ac.assess_results(results) if f["label"] == label), None)


class _Resp:
    def __init__(self, code, headers, body):
        self.status_code, self.headers, self.body = code, headers, body


def _fake_port80(code, headers, body):
    @contextlib.contextmanager
    def stream(url, **kw):
        yield _Resp(code, headers, body)
    return stream


def _probe(code, headers, body):
    real = ac._http_stream, ac._read_capped
    ac._http_stream = _fake_port80(code, headers, body)
    ac._read_capped = lambda resp, n, budget_s=None: (resp.body.encode()[:n], False)
    try:
        return ac.check_http_redirect("sample-vendor.example")
    finally:
        ac._http_stream, ac._read_capped = real


def test_challenge():
    r = _probe(200, {"server": "ESF"}, RECAPTCHA)
    check(r["status"] == "challenge" and r["challenge"] == "Google reCAPTCHA", f"{r}")
    check(r["page_title"] == "Checking your browser - reCAPTCHA", f"title: {r.get('page_title')}")
    cf = '<html><head><title>Just a moment...</title></head><body>/cdn-cgi/challenge-platform/</body></html>'
    r = _probe(200, {"cf-mitigated": "challenge", "server": "cloudflare"}, cf)
    check(r["status"] == "challenge" and r["challenge"] == "Cloudflare", f"Cloudflare: {r}")
    r = _probe(200, {"server": "nginx"}, "<html><head><title>Acme</title></head><body>Hello</body></html>")
    check(r["status"] == "http_available", f"a real page: {r}")
    r = _probe(403, {"server": "ESF"}, RECAPTCHA)
    check(r["status"] == "challenge", "a bot check marked 403 is still a bot check (4.1.65)")

    d = example.results()
    d["http_redirect"] = _probe(200, {"server": "ESF"}, RECAPTCHA)
    check(found(d, "HTTP→HTTPS redirect") == ("info", "challenge"), f"{found(d, 'HTTP→HTTPS redirect')}")
    data = Report("sample-vendor.example", "sample-vendor.example", d, "2026-12-12T00:00:00Z", "3.5.94")
    text = re.sub(r"\s+", " ", atr.strip_tags(atr.render_detail_sections(data)))
    check("INFO Not checked — http:// answered with a bot check, not your site" in text and "Google reCAPTCHA" in text,
          "report line")
    check("Page title: Checking your browser - reCAPTCHA" in text, "names the page")
    ev = dict(ar.evidence_for("HTTP→HTTPS redirect", d)[0][1])
    check(ev.get("Bot check") == "Google reCAPTCHA", f"evidence: {ev}")


def test_preload_note():
    d = example.results()
    d["http_redirect"] = {"status": "http_available", "final_url": "http://sample-vendor.example",
                          "status_code": 200, "detail": "Page is accessible over plain HTTP"}
    d["hsts"]["preload_status"] = "preloaded"
    check(found(d, "HTTP→HTTPS redirect") == ("high", "http_available"), "rating unchanged")
    data = Report("sample-vendor.example", "sample-vendor.example", d, "2026-12-12T00:00:00Z", "3.5.94")
    text = re.sub(r"\s+", " ", atr.strip_tags(atr.render_detail_sections(data)))
    check("HSTS preload list: yes — browsers that ship the list never ask for http://" in text, "preload note")
    ev = dict(ar.evidence_for("HTTP→HTTPS redirect", d)[0][1])
    check(ev.get("HSTS preload list", "").startswith("yes"), f"evidence: {ev}")
    d["hsts"]["preload_status"] = "unknown"
    data = Report("sample-vendor.example", "sample-vendor.example", d, "2026-12-12T00:00:00Z", "3.5.94")
    check("browsers that ship the list never ask" not in atr.strip_tags(atr.render_detail_sections(data)), "no note when not preloaded")


def run():
    for fn in (test_challenge, test_preload_note):
        before = len(_failures)
        fn()
        print(f"  {'ok  ' if len(_failures) == before else 'FAIL'} {fn.__name__}")
    if _failures:
        print("\n3.5.94 FAILURES:\n" + "\n".join(_failures))
        return 1
    print("\nAll 3.5.94 checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(run())
