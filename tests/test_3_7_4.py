"""3.7.4: the TLS, HTTP and HSTS sections print the line for the outcome the
rating reached.

The case that differed: a site that answers only HTTP/1.0. The rating rates
any version but HTTP/2 and HTTP/3 as http1 (Medium), but the section only
had a line for HTTP/1.1, so the report's HTTP section said nothing about a
finding its summary listed."""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "tools"))

import evidence_fixtures as fx                                    # noqa: E402
import parity                                                     # noqa: E402
from vendor_audit import audit_txt_report as atr                  # noqa: E402
from vendor_audit.report import Report                            # noqa: E402

_failures = []


def check(cond, msg):
    if not cond:
        _failures.append(f"FAIL {msg}")


def test_http_1_0_has_its_line():
    with parity.frozen_clock(parity.GOLDEN_NOW):
        r = fx.base()
        r["server_header"] = {**r["server_header"], "http3_advertised": False}
        r["http_version"] = {**(r.get("http_version") or {}), "version": "HTTP/1.0", "error": None}
        rep = Report("sample-vendor.example", "sample-vendor.example", r, "2026-12-12T00:00:00Z")
        seen = []
        text = re.sub(r"\s+", " ", atr.strip_tags(atr.render_detail_sections(rep, seen)))
    hv = next((f for f in rep.findings if f["label"] == "HTTP version"), None)
    check(hv and hv["outcome"] == "http1", f"rated http1: {hv}")
    check("MEDIUM HTTP/1.0 only — slower for visitors" in text, "the HTTP section has the finding's line")
    check(not seen, f"no line contradicts its rating: {seen}")


def run():
    for fn in (test_http_1_0_has_its_line,):
        before = len(_failures)
        fn()
        print(f"  {'ok  ' if len(_failures) == before else 'FAIL'} {fn.__name__}")
    if _failures:
        print("\n3.7.4 FAILURES:\n" + "\n".join(_failures))
        return 1
    print("\nAll 3.7.4 checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(run())
