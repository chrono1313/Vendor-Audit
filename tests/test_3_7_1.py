"""No report line contradicts its check's rating.

3.7.1 collected every status line whose reading disagreed with the rating.
Since 4.1.27 a check's line is the rating's own word and sentence, so what's
left to test is that each rated check has exactly one, in every test case,
and that nothing else in the detail carries a severity word. The lines fixed
in 3.7.1: Referrer-Policy no-referrer-when-downgrade (rated Low, shown as
PASS), the SSL Labs grade A- (Low, shown as PASS), an unusable rua= address."""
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
    """The detail sections on one line, and the finding lines in them."""
    with parity.frozen_clock(parity.GOLDEN_NOW):
        rep = Report("sample-vendor.example", "sample-vendor.example", results, TS)
        text = atr.render_detail_sections(rep)
    kinds = [atr.split_tag(ln)[0] for ln in text.split("\n")]
    words = [k[2:] for k in kinds if k.startswith("S:") and k not in ("S:none", "S:note")]
    return re.sub(r"\s+", " ", atr.strip_tags(text)), words, rep


def test_every_rated_check_has_one_line():
    for key, fix in sorted(fx.FIXTURES.items()):
        with parity.frozen_clock(parity.GOLDEN_NOW):
            results = fix(fx.base())
        text, words, rep = _render(results)
        check(sorted(words) == sorted(r["severity"] for r in rep.finding_rows),
              f"{key}: {len(words)} finding lines for {len(rep.finding_rows)} rated checks")
        for r in rep.finding_rows:
            line = re.sub(r"\s+", " ", f"{r['severity'].upper()} {r['display']}")
            check(line in text, f"{key}: no line for {r['label']}: {line}")


def test_lines_follow_the_rating():
    r = fx.base()
    r["server_header"] = {**r["server_header"], "referrer_policy": "no-referrer-when-downgrade"}
    text, _, _ = _render(r)
    check("LOW Referrer-Policy uses a weak value — the full addresses of your pages can leak" in text
          and "no-referrer-when-downgrade" in text, "no-referrer-when-downgrade reads as the Low the rating gives it")
    with parity.frozen_clock(parity.GOLDEN_NOW):
        r = fx.FIXTURES[("SSL Labs grade", "A-")](fx.base())
    text, _, _ = _render(r)
    check("LOW SSL Labs grade: A-" in text, "an A- reads as Low")
    with parity.frozen_clock(parity.GOLDEN_NOW):
        r = fx.FIXTURES[("DMARC rua reporting", "unusable")](fx.base())
    text, _, _ = _render(r)
    check("LOW Your rua= address isn't a valid mailto: address" in text and "PASS You get DMARC reports" not in text,
          "an unusable rua= address isn't a pass")


def run():
    for fn in (test_every_rated_check_has_one_line, test_lines_follow_the_rating):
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
