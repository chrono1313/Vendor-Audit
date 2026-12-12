"""3.7.2: the Email section prints the line for the outcome the rating
reached, instead of deciding again from the raw results.

The case that differed: an SPF include under a domain that doesn't exist.
The rating leaves it to "Unregistered domains in records" and rates the
SPF mechanisms on the rest, but the section still said "SPF includes a
domain with no SPF record" — printed under the rating's PASS."""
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


def test_unregistered_include_not_rated_twice():
    with parity.frozen_clock(parity.GOLDEN_NOW):
        r = fx.base()
        r["spf"] = {**r["spf"], "missing_includes": ["lapsed-mail.example"], "void_lookups": 1}
        r["unregistered_domains"] = {**(r.get("unregistered_domains") or {}),
                                     "missing": {"spf": ["lapsed-mail.example"]}}
        rep = Report("sample-vendor.example", "sample-vendor.example", r, "2026-12-12T00:00:00Z")
        seen = []
        text = re.sub(r"\s+", " ", atr.strip_tags(atr.render_detail_sections(rep, seen)))
    mech = next((f for f in rep.findings if f["label"] == "SPF mechanisms"), None)
    check(mech and mech["outcome"] == "clean", f"rated on the rest of the record: {mech}")
    check("SPF includes a domain with no SPF record" not in text, "the SPF section doesn't fail it as well")
    check("PASS SPF has 1 lookup(s) that return nothing — within the limit of 2" in text, "the line for 'clean'")
    check(not seen, f"no line contradicts its rating: {seen}")


def run():
    for fn in (test_unregistered_include_not_rated_twice,):
        before = len(_failures)
        fn()
        print(f"  {'ok  ' if len(_failures) == before else 'FAIL'} {fn.__name__}")
    if _failures:
        print("\n3.7.2 FAILURES:\n" + "\n".join(_failures))
        return 1
    print("\nAll 3.7.2 checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(run())
