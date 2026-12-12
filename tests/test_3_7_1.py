"""3.7.1: no report line contradicts its check's rating.

audit_txt_report.render_detail_sections collects every status line whose
reading disagrees with the rating of the check it reports on: a passing
line for a check rated as an issue, or a problem line for a check that
passed. Every test case must render without one. From 3.7.6 the list also
holds every issue that no detail line mentions. The lines fixed here:
Referrer-Policy no-referrer-when-downgrade (rated Low, shown as PASS), the
SSL Labs grade A- (Low, shown as PASS), an unusable rua= address, the
CSP presence line, and the "every host answers" lines beside a host under
a domain that doesn't exist."""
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
TS = "2026-12-12T00:00:00Z"


def check(cond, msg):
    if not cond:
        _failures.append(f"FAIL {msg}")


def _render(results):
    seen = []
    with parity.frozen_clock(parity.GOLDEN_NOW):
        text = atr.render_detail_sections(Report("sample-vendor.example", "sample-vendor.example", results, TS), seen)
    return re.sub(r"\s+", " ", atr.strip_tags(text)), seen


def test_no_test_case_contradicts_its_rating():
    for key, fix in sorted(fx.FIXTURES.items()):
        with parity.frozen_clock(parity.GOLDEN_NOW):
            results = fix(fx.base())
        _, seen = _render(results)
        check(not seen, f"{key}: lines contradict their rating: {sorted(set(seen))}")


def test_detector_catches_a_contradiction():
    seen = []
    token = atr._CHECK_SEVERITIES.set({"SPF policy": "critical"})
    dtoken = atr._DISAGREEMENTS.set(seen)
    try:
        atr._status("pass", "SPF is fine", check="SPF policy")
        atr._status("pass", "one address is fine", check="SPF policy", item=True)
    finally:
        atr._DISAGREEMENTS.reset(dtoken)
        atr._CHECK_SEVERITIES.reset(token)
    check(seen == [("SPF policy", "pass", "critical")], f"one contradiction, the item line exempt: {seen}")


def test_lines_follow_the_rating():
    r = fx.base()
    r["server_header"] = {**r["server_header"], "referrer_policy": "no-referrer-when-downgrade"}
    text, _ = _render(r)
    check("LOW Referrer-Policy: no-referrer-when-downgrade — the full addresses of your pages can leak" in text,
          "no-referrer-when-downgrade reads as the Low the rating gives it")
    with parity.frozen_clock(parity.GOLDEN_NOW):
        r = fx.FIXTURES[("SSL Labs grade", "A-")](fx.base())
    text, _ = _render(r)
    check("LOW Grade: A-" in text, "an A- reads as Low")
    with parity.frozen_clock(parity.GOLDEN_NOW):
        r = fx.FIXTURES[("DMARC rua reporting", "unusable")](fx.base())
    text, _ = _render(r)
    check("LOW Your rua= address isn't a valid mailto: address" in text and "PASS rua= reports go to" not in text,
          "an unusable rua= address isn't a pass")


def run():
    for fn in (test_no_test_case_contradicts_its_rating, test_detector_catches_a_contradiction,
               test_lines_follow_the_rating):
        before = len(_failures)
        fn()
        print(f"  {'ok  ' if len(_failures) == before else 'FAIL'} {fn.__name__}")
    if _failures:
        print("\n3.7.1 FAILURES:\n" + "\n".join(_failures))
        return 1
    print("\nAll 3.7.1 checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(run())
