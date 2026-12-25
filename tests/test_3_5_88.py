"""3.5.88: HTTPS that fails on both tries while another request gets
through, www checks on subdomains, and the ROA detail line."""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from vendor_audit import audit_checks as ac, audit_records as ar, audit_txt_report as atr  # noqa: E402
from vendor_audit.report import Report  # noqa: E402
from test_findings import sample                                                    # noqa: E402

_failures = []


def check(cond, msg):
    if not cond:
        _failures.append(f"FAIL {msg}")


def detail(results):
    data = Report("badssl.example", "badssl.example", results, "2026-12-10T00:00:00Z", "3.5.88")
    return re.sub(r"\s+", " ", atr.strip_tags(atr.render_detail_sections(data)))


def found(results, label):
    return next(((f["severity"], f["outcome"]) for f in ac.assess_results(results) if f["label"] == label), None)


def _badssl():
    """badssl.com on 2026-12-10: both TLS tries reset; www redirects to the
    bare name, and that request (and the home page fetch) got through."""
    d = sample()
    d["tls"] = {"error": "[Errno 104] Connection reset by peer", "tls_cert_error": False,
                "host": "badssl.example:443", "address": "192.0.2.5", "retried": True}
    d["www_apex_unified"] = {"apex_host": "badssl.example", "www_host": "www.badssl.example",
                             "apex_resolves": True, "www_resolves": True, "outcome": "unified",
                             "apex_final": "badssl.example", "www_final": "badssl.example",
                             "apex_final_https": True, "www_final_https": True}
    d["redirect"] = {"redirected": False, "original": "badssl.example", "final": "badssl.example",
                     "final_url": "https://badssl.example/", "error": None}
    return d


def test_intermittent():
    d = _badssl()
    check(ac.other_form_works(d) is None, "www landing on the failing name doesn't count as working")
    check(ac.https_got_through(d) == "the home page fetch (https://badssl.example/)", f"{ac.https_got_through(d)}")
    check(found(d, "TLS connection") == ("high", "intermittent"), f"{found(d, 'TLS connection')}")
    text = detail(d)
    check("HIGH HTTPS to your site failed on both tries, but another connection during this audit got through"
          in text, "report line")
    check("Got through over HTTPS: the home page fetch (https://badssl.example/)" in text, "says which")
    ev = dict(ar.evidence_for("TLS connection", d)[0][1])
    check(ev.get("Got through over HTTPS") == "the home page fetch (https://badssl.example/)", f"evidence: {ev}")
    # Only the www/apex check got through: named instead.
    d["redirect"] = {"redirected": False, "final": "badssl.example", "error": "unreachable"}
    check(ac.https_got_through(d) == "https://badssl.example", f"the apex check: {ac.https_got_through(d)}")
    d["www_apex_unified"]["apex_final"] = None
    check(ac.https_got_through(d) == "https://www.badssl.example (ends at badssl.example)",
          f"{ac.https_got_through(d)}")
    # Nothing got through: the plain failure, as before.
    d["www_apex_unified"].update(www_final=None, www_final_https=None)
    check(found(d, "TLS connection")[1] in ("no_tls_no_http", "handshake_refused"), f"{found(d, 'TLS connection')}")
    # The other form ending somewhere else still works (3.5.85).
    d["www_apex_unified"].update(www_final="www.badssl.example", www_final_https=True)
    check(found(d, "TLS connection") == ("high", "other_form_works"), "other form works")


def test_www_on_subdomains():
    d = sample()
    d["www_apex_unified"] = {"apex_host": "support.example.com", "www_host": "www.support.example.com",
                             "apex_resolves": True, "www_resolves": False, "outcome": "half_missing",
                             "missing_side": "www"}
    check(found(d, "www and apex resolve") is None, "no www needed for support.example.com")
    d["www_apex_unified"].update(apex_host="example.com", www_host="www.example.com")
    check(found(d, "www and apex resolve") is not None, "a registered domain still needs its www form")
    d["www_apex_unified"].update(apex_host="shop.example.co.uk", www_host="www.shop.example.co.uk")
    check(found(d, "www and apex resolve") is None, "subdomain under a two-level suffix")
    check(ac.www_expected({"apex_host": "shop.sample-vendor.example", "www_resolves": True}),
          "a subdomain whose www form exists is still checked")


def run():
    for fn in (test_intermittent, test_www_on_subdomains):
        before = len(_failures)
        fn()
        print(f"  {'ok  ' if len(_failures) == before else 'FAIL'} {fn.__name__}")
    if _failures:
        print("\n3.5.88 FAILURES:\n" + "\n".join(_failures))
        return 1
    print("\nAll 3.5.88 checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(run())
