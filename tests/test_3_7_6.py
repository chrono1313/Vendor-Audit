"""3.7.6: every issue the summary lists has a line in the detail sections.

Where no section line names a finding (cookie flags shown only in the
per-cookie list, the STARTTLS host table, a check skipped behind a bot
challenge), the section adds the finding's own text with its rating, and
anything no section places lands under OTHER FINDINGS. test_3_7_1 fails on
any test case where an issue has no line."""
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


def _md(results):
    with parity.frozen_clock(parity.GOLDEN_NOW):
        return atr.markdown_report(Report("sample-vendor.example", "sample-vendor.example", results,
                                          "2026-12-12T00:00:00Z"))


def test_findings_get_their_line():
    with parity.frozen_clock(parity.GOLDEN_NOW):
        md = _md(fx.FIXTURES[("STARTTLS-MX", "no_starttls")](fx.base()))
    check("- **HIGH** An MX host doesn't offer STARTTLS — email sent to it travels unencrypted" in md,
          "the STARTTLS finding heads its host table")
    check("- **LOW** Some cookies have no usable SameSite attribute" in md, "the cookie finding is in the cookie list")
    check("OTHER FINDINGS" not in md, "every finding has a place in its section")


def test_unplaced_finding_goes_under_other_findings():
    real = atr._render_detail_sections.__globals__["_render_page_analysis_section"]
    atr._render_page_analysis_section = lambda data: ""          # drop the section that places it
    try:
        with parity.frozen_clock(parity.GOLDEN_NOW):
            r = fx.FIXTURES[("Script source domains", "missing")](fx.base())
            seen = []
            text = atr.render_detail_sections(Report("sample-vendor.example", "sample-vendor.example", r,
                                                     "2026-12-12T00:00:00Z"), seen)
    finally:
        atr._render_page_analysis_section = real
    text = re.sub(r"\s+", " ", atr.strip_tags(text))
    check("OTHER FINDINGS" in text and "Script source domains" not in [s[0] for s in seen],
          f"the finding lands under OTHER FINDINGS: {seen}")


def run():
    for fn in (test_findings_get_their_line, test_unplaced_finding_goes_under_other_findings):
        before = len(_failures)
        fn()
        print(f"  {'ok  ' if len(_failures) == before else 'FAIL'} {fn.__name__}")
    if _failures:
        print("\n3.7.6 FAILURES:\n" + "\n".join(_failures))
        return 1
    print("\nAll 3.7.6 checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(run())
