"""3.5.89: one line at the top of the report when the website answered
nothing at all during the audit."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from vendor_audit import audit_txt_report as atr  # noqa: E402
from vendor_audit.report import Report  # noqa: E402
from vendor_audit.web import render_html            # noqa: E402
from test_findings import sample                    # noqa: E402

_failures = []
HEAD = "Website not reachable:"


def check(cond, msg):
    if not cond:
        _failures.append(f"FAIL {msg}")


def _down():
    """douglasor.myseniorcenter.net on 2026-12-10: nothing answered."""
    d = sample()
    d["tls"] = {"error": "TLS connect timeout after 5s", "tls_cert_error": False,
                "host": "down.example:443", "retried": True}
    d["www_apex_unified"] = {"apex_host": "down.example", "www_host": "www.down.example",
                             "apex_resolves": True, "www_resolves": True, "outcome": None,
                             "apex_final": None, "www_final": None, "apex_error": "timed out",
                             "www_error": "timed out"}
    d["redirect"] = {"redirected": False, "original": "down.example", "final": "down.example",
                     "final_url": None, "error": "unreachable"}
    d["http_redirect"] = {"status": "unreachable", "detail": "HTTP port 80 not reachable"}
    return d


def _md(d):
    data = Report("down.example", "down.example", d, "2026-12-10T00:00:00Z", "3.5.89")
    return atr.render_markdown(data)


def test_site_down_note():
    d = _down()
    md = _md(d)
    check(f"**{HEAD}** your website didn't answer on port 443 (HTTPS) or port 80 (HTTP) during this audit" in md,
          "note in the report")
    check(md.index(HEAD) < md.index("## Findings"), "at the top")
    check(md.count(HEAD) == 1, "once")
    page = render_html.render_result({"ok": True, "domain": "down.example", "audit_domain": "down.example",
                                      "results": d, "timestamp": "2026-12-10T00:00:00Z", "duration_ms": 5000})
    check(f"<strong>{HEAD}</strong> your website didn&#x27;t answer" in page
          or f"<strong>{HEAD}</strong> your website didn't answer" in page, "note on the results page")
    # Port 80 serves something: the site isn't down.
    d["http_redirect"] = {"status": "https_only"}
    check(HEAD not in _md(d), "port 80 answered")
    # The other form works, or another request got through: not down.
    d = _down()
    d["www_apex_unified"].update(www_final="www.down.example", www_final_https=True)
    check(HEAD not in _md(d), "www works")
    d = _down()
    d["redirect"].update(final_url="https://down.example/", error=None)
    check(HEAD not in _md(d), "home page fetched")
    # A certificate error isn't the site being down.
    d = _down()
    d["tls"]["tls_cert_error"] = True
    check(HEAD not in _md(d), "certificate error")
    # A working site.
    check(HEAD not in _md(sample()), "working site")


def run():
    before = len(_failures)
    test_site_down_note()
    print(f"  {'ok  ' if len(_failures) == before else 'FAIL'} test_site_down_note")
    if _failures:
        print("\n3.5.89 FAILURES:\n" + "\n".join(_failures))
        return 1
    print("\nAll 3.5.89 checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(run())
