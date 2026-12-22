"""3.5.93: a Content-Security-Policy header with several policies, Trusted
Types, and a missing or weak script-src rated Medium."""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from vendor_audit import audit_checks as ac, audit_records as ar, audit_txt_report as atr  # noqa: E402
from vendor_audit.report import Report  # noqa: E402
from vendor_audit.web import example                                                    # noqa: E402

_failures = []

# accounts.google.com, 2026-12-10: two CSP headers, joined by the HTTP library.
GMAIL = ("require-trusted-types-for 'script';report-uri /v3/signin/_/AccountsSignInUi/cspreport, "
         "script-src 'report-sample' 'nonce-wovAV7DG1Wbcmz-4eyf1jQ' 'unsafe-inline';object-src 'none';"
         "base-uri 'self';report-uri /v3/signin/_/AccountsSignInUi/cspreport;worker-src 'self'")


def check(cond, msg):
    if not cond:
        _failures.append(f"FAIL {msg}")


def found(results, label):
    return next(((f["severity"], f["outcome"]) for f in ac.assess_results(results) if f["label"] == label), None)


def test_several_policies():
    a = ac.analyze_csp(GMAIL)
    check(a["policies"] == 2, "two policies")
    check(a["script_src_outcome"] == "nonce_or_hash", f"script-src: {a['script_src_outcome']}")
    check(a["object_src_outcome"] == "none_or_self" and a["base_uri_outcome"] == "set", "object-src, base-uri")
    check(a["form_action_outcome"] == "missing", "neither policy sets form-action")
    check(a["trusted_types_outcome"] == "set", "Trusted Types")
    check(not any("No script-src" in f[1] for f in a["findings"]), f"no stale note: {a['findings']}")
    # 'unsafe-inline' beside a nonce is ignored by browsers that know nonces.
    check(ac.analyze_csp("script-src 'nonce-abcdefghijklmnopqrstuv' 'unsafe-inline'")["script_src_outcome"] == "nonce_or_hash",
          "unsafe-inline with a nonce")
    # The strictest policy wins; a note about the weaker one goes.
    b = ac.analyze_csp("script-src *, script-src 'nonce-abcdefghijklmnopqrstuv' 'strict-dynamic'; base-uri 'none'")
    check(b["script_src_outcome"] == "strict" and not any("'*'" in f[1] for f in b["findings"]), f"{b}")
    c = ac.analyze_csp("frame-ancestors 'none', upgrade-insecure-requests")
    check(c["script_src_outcome"] == "missing" and c["frame_ancestors_outcome"] == "set", "nothing restricts scripts")
    check(ac.analyze_csp("script-src 'self'")["trusted_types_outcome"] == "missing", "no Trusted Types")
    check("policies" not in ac.analyze_csp("script-src 'self'"), "one policy")


def test_report():
    d = example.results()
    d["server_header"]["csp"] = GMAIL
    d["csp_analysis"] = ac.analyze_csp(GMAIL)
    check(found(d, "CSP script-src safety") == ("pass", "nonce_or_hash"), f"{found(d, 'CSP script-src safety')}")
    check(found(d, "CSP Trusted Types") == ("pass", "set"), "Trusted Types pass")
    data = Report("sample-vendor.example", "sample-vendor.example", d, "2026-12-10T00:00:00Z", "3.5.93")
    text = re.sub(r"\s+", " ", atr.strip_tags(atr.render_detail_sections(data)))
    check("2 policies in the Content-Security-Policy header" in text, "says there are two")
    check("PASS Your CSP requires Trusted Types" in text, "Trusted Types line")
    ev = dict(ar.evidence_for("CSP script-src safety", d)[0][1])
    check(ev.get("Policies", "").startswith("2,") and ev.get("Trusted Types") == "required", f"evidence: {ev}")


def test_medium():
    d = example.results()
    check(found(d, "CSP script-src safety") == ("medium", "missing"), f"{found(d, 'CSP script-src safety')}")
    for o in ("missing", "unsafe_inline", "wildcard_or_scheme", "report_only"):
        check(ac.RUBRIC["findings"]["CSP script-src safety"][o][0] == "medium", f"{o} is Medium")
    check(ac.RUBRIC["findings"]["CSP script-src safety"]["host_allowlist"][0] == "low", "allow-list stays Low")


def run():
    for fn in (test_several_policies, test_report, test_medium):
        before = len(_failures)
        fn()
        print(f"  {'ok  ' if len(_failures) == before else 'FAIL'} {fn.__name__}")
    if _failures:
        print("\n3.5.93 FAILURES:\n" + "\n".join(_failures))
        return 1
    print("\nAll 3.5.93 checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(run())
