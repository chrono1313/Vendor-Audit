"""4.1.15: when the DNS lookup for the website's address fails, HTTPS was
never tried, so "TLS connection" is Informational, not Critical."""
import json
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, HERE)

import evidence_fixtures as fx                                   # noqa: E402
from vendor_audit import audit_checks as ac, audit_render, audit_txt_report, compare  # noqa: E402
from vendor_audit.report import Report                           # noqa: E402
from vendor_audit.web import render_html                         # noqa: E402

D = "sample-vendor.example"
AGAIN = "[Errno -3] Temporary failure in name resolution"
FAILED4, FAILED6 = "A record lookup failed: timeout", "AAAA record lookup failed: timeout"


def _audit(error, v4=None, v6=None, others_work=False, **tls):
    d = fx.FIXTURES[("TLS connection", "no_tls")](fx.base())
    d["tls"].update(error=error, address=None, **tls)
    for af, err in (("v4", v4), ("v6", v6)):
        if err:
            d["ip_routing"][af].update(address=None, error=err)
    d["http_redirect"] = {"status": "unreachable", "detail": "HTTP port 80 not reachable"}
    if others_work:
        d["www_apex_unified"].update(www_final=f"www.{D}", www_final_https=True, www_error=None)
        d["redirect"] = {**d["redirect"], "final_url": f"https://{D}/", "error": None}
    return d


def _rating(d):
    return next(((f["outcome"], f["severity"]) for f in ac.assess_results(d) if f["label"] == "TLS connection"), None)


@pytest.mark.parametrize("error, v4, v6", [
    (AGAIN, FAILED4, FAILED6), (AGAIN, None, None),
    ("[Errno -2] Name or service not known", FAILED4, "no AAAA record"),
    ("[Errno -5] No address associated with hostname", "no A record", FAILED6),
    ("[Errno 8] nodename nor servname provided, or not known", FAILED4, FAILED6),
    ("TLS connect timeout after 5s", FAILED4, FAILED6), ("timed out", FAILED4, "no AAAA record"),
])
def test_failed_lookup_is_not_a_finding(error, v4, v6):
    assert _rating(_audit(error, v4, v6)) == ("unchecked", "info")
    assert _rating(_audit(error, v4, v6, others_work=True)) == ("unchecked", "info"), "HTTPS didn't fail here either"


@pytest.mark.parametrize("error, v4, v6", [
    ("TLS connect timeout after 5s", None, None),           # the address was found; the site didn't answer
    ("TLS connect timeout after 5s", None, FAILED6),
    ("[Errno 111] Connection refused", FAILED4, FAILED6),   # something answered
    ("[Errno 104] Connection reset by peer", FAILED4, FAILED6),
    (f"[Errno -2] {D} resolves only to non-public addresses; not connecting", None, "no AAAA record"),
])
def test_a_connection_that_failed_is_still_rated_when_http_answers(error, v4, v6):
    d = _audit(error, v4, v6)
    d["http_redirect"] = {"status": "http_available"}
    assert _rating(d) == ("no_tls", "critical")


def test_a_connection_that_reached_an_address_was_tried():
    d = _audit("timed out", FAILED4, FAILED6)
    d["tls"]["address"] = "192.0.2.80"
    assert _rating(d) == ("no_answer", "info")              # 4.1.67: http:// didn't answer either


def test_a_name_with_no_address_is_still_skipped():
    assert _rating(_audit("[Errno -2] Name or service not known", "no A record", "no AAAA record")) is None


def test_reports_say_it_was_not_checked():
    d = _audit(AGAIN, FAILED4, FAILED6)
    md = audit_txt_report.markdown_report(Report(D, D, d, "2026-12-21T00:00:00Z"))
    page = render_html.render_result({"ok": True, "domain": D, "audit_domain": D, "results": d,
                                      "timestamp": "2026-12-21T00:00:00Z", "duration_ms": 1})
    for text in (md, page.replace("&#x27;", "'").replace("&#39;", "'")):
        assert "The HTTPS connection to your site couldn't be checked — the DNS lookup failed or timed out" in text
        assert "Website not checked" in text and "Website not reachable" not in text
        assert "No HTTPS — the TLS" not in text
        assert "Couldn't connect on port 443" not in text and "didn't answer on port 443" not in text
    assert "The DNS lookup for this name failed or timed out." in page, "the evidence explains the error"
    note = audit_txt_report.site_down_note(_audit("[Errno 111] Connection refused"))
    assert note[0] == "Website not reachable", "unchanged when the site was tried"


def test_csv_row():
    def status(d):
        return audit_render.results_to_csv_row(Report(D, D, d, "2026-12-21T00:00:00Z"))["tls_status"]
    assert status(_audit(AGAIN, FAILED4, FAILED6)) == "error"
    assert status(_audit("[Errno 111] Connection refused")) == "no_tls"
    assert status(fx.base()) == "tls13"


def test_no_golden_case_is_an_error():
    """`parity.py golden --write` stores whatever the code produces, an
    exception included."""
    with open(os.path.join(HERE, "golden", "cases.jsonl"), encoding="utf-8") as f:
        assert [c for c in map(json.loads, f) if c.get("error")] == []


def test_compare_does_not_call_it_fixed():
    assert "unchecked" in compare._NO_ANSWER


def test_no_private_address_in_the_deploy_docs():
    folder = os.path.join(ROOT, "deploy")
    for name in os.listdir(folder):
        if not os.path.isfile(os.path.join(folder, name)):
            continue
        with open(os.path.join(folder, name), encoding="utf-8") as f:
            found = re.findall(r"\b(?:10\.\d+|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d+\.\d+\b", f.read())
        assert not found, f"{name} names a private address; write <address>"
