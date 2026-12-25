"""4.1.27: the text report prints each check's own sentence, with the facts
the results page shows, instead of wording its lines itself. That every
rated check has exactly one line, in the rating's words, is in test_3_7_1."""
import ast
import inspect
import os
import re
import sys

import evidence_fixtures as fx

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))

import parity                                                     # noqa: E402

from vendor_audit import audit_records as ar                      # noqa: E402
from vendor_audit import audit_txt_report as atr                  # noqa: E402
from vendor_audit import checks                                   # noqa: E402
from vendor_audit.report import Report                            # noqa: E402

D = "sample-vendor.example"
TS = "2026-12-12T00:00:00Z"


def _results(key=None):
    with parity.frozen_clock(parity.GOLDEN_NOW):
        d = fx.base()
        return (fx.FIXTURES[key](d) or d) if key else d


def _md(results):
    audited = "target.example" if (results.get("redirect") or {}).get("redirected") else D
    with parity.frozen_clock(parity.GOLDEN_NOW):
        md = atr.render_markdown(Report(D, audited, results, TS))
    return md[md.index("\n## Email"):]


def _finding(md, sentence):
    """A finding's line in the detail, with the notes under it."""
    m = re.search(rf"^- \*\*\w+\*\* {re.escape(sentence)}.*\n(?:    .*\n)*", md, re.M)
    assert m, f"no line: {sentence}"
    return m[0]


def _values(item):
    kind = item[0]
    if kind in ("note", "code"):
        return [item[-1]]
    return [str(v) for v in item[2]] if kind == "list" else [str(v) for _k, v in item[1]]


def test_every_fact_behind_a_finding_is_in_the_report():
    """Word by word: a section can show a fact its own way (the MX table)."""
    missing = set()
    for key in (None, *fx.FIXTURES):
        results = _results(key)
        words = set(re.sub(r"[\\`()|]", " ", _md(results).replace("\\*", "*")).split())
        with parity.frozen_clock(parity.GOLDEN_NOW):
            for row in Report(D, D, results, TS).finding_rows:
                for item in ar.facts_for(row["label"], results, row["outcome"]):
                    for v in _values(item):
                        gone = {w for w in re.sub(r"[\\`()|]", " ", v).split()
                                if not words & {w, w + ";", w + ".", w + ","}}
                        if gone:
                            missing.add((key, row["label"], v[:120], tuple(sorted(gone))))
    assert not missing, f"{len(missing)} facts missing, such as {sorted(missing, key=str)[:8]}"


def test_an_issue_shows_its_own_facts_a_pass_leaves_out_repeats():
    md = _md(_results())
    assert "DNS lookups: 6 of 10 allowed" in _finding(md, "SPF ends in ~all, and DMARC")
    assert _finding(md, "SPF lookup count within limit").count("\n") == 1
    # Both DMARC findings show the policy, though the first already did.
    assert "Subdomain policy: sp=none" in _finding(md, "DMARC sends email")
    assert "Subdomain policy: sp=none" in _finding(md, "DMARC doesn't protect your subdomains")
    findings = md[:md.index("## Full details")]           # 4.1.35: the profile shows the record too
    assert findings.count("v=DMARC1; p=quarantine; sp=none; rua=mailto:dmarc@sample-vendor.example\n") == 1


def test_an_issue_has_its_own_why_fix_and_standard():
    md = _md(_results())
    own = _finding(md, "Your site accepts CBC cipher suites")
    assert "\n    - Why: " in own and "\n    - Fix: " in own and "\n    - Standard: RFC 9325" in own
    # One that uses its topic's text, which is under the heading, doesn't repeat it.
    topic = _finding(md, "DNSSEC is off")
    assert "Why: " not in topic and "Standard: RFC 4033" in topic
    assert "OMB M-08-23" in topic, "the deadline is under it all the same"
    # A deadline that Why ends with isn't said twice.
    old_tls = _finding(_md(_results(("Legacy TLS disabled", "tls1_0_accepted"))), "Your site still accepts TLS 1.0")
    assert old_tls.count("June 30, 2018") == 1
    assert "Standard: " not in _finding(md, "Your site supports TLS 1.3")


def test_software_age_is_under_its_finding():
    assert "This points to OpenSSL 3.4 (end of life October 22, 2026) or older" in _finding(
        _md(_results()), "No post-quantum key exchange")


def test_the_terminal_leaves_out_why_and_fix():
    with parity.frozen_clock(parity.GOLDEN_NOW):
        plain = atr.strip_tags(atr.render_detail_sections(Report(D, D, _results(), TS)))
    assert "· Why: " not in plain and "· Fix: " not in plain
    assert "· CBC ciphers in TLS 1.2: accepted" in plain and "· Standard: RFC 9325 §4.2" in plain


def test_no_section_words_a_check_itself():
    """A section's own lines (_status outside _check_lines) carry no severity:
    the word is "" or "note"."""
    tree = ast.parse(inspect.getsource(atr))
    for fn in (n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name != "_check_lines"):
        for call in ast.walk(fn):
            if isinstance(call, ast.Call) and getattr(call.func, "id", "") == "_status":
                words = [c.value for c in ast.walk(call.args[0]) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
                assert words and set(words) <= {"", "note"}, f"{fn.name}, line {call.lineno}: {words}"


def test_every_topic_has_a_section():
    """A new check lands in its topic's section without being named there."""
    source = inspect.getsource(atr)
    for topic in set(checks.topics().values()):
        assert re.search(rf'_rows\([^)]*"{topic}"', source), f"no section prints the checks of {topic!r}"
    for key in fx.FIXTURES:
        assert "## Other findings" not in _md(_results(key)), key


def test_evidence_is_the_facts_then_the_proof():
    results = _results()
    with parity.frozen_clock(parity.GOLDEN_NOW):
        for row in Report(D, D, results, TS).finding_rows:
            facts = ar.facts_for(row["label"], results, row["outcome"])
            assert ar.evidence_for(row["label"], results, row["outcome"])[:len(facts)] == facts, row["label"]


def test_what_isnt_rated_is_still_said():
    d = _results()
    d["http_redirect"] = {"status": "no_answer", "detail": "x"}
    d["http_version"] = {"error": "timed out"}
    d["hsts"] = {**d["hsts"], "preloaded": None, "preload_error": "HTTP 503"}
    d["tls_legacy"] = {"tls1_0": "unreachable", "tls1_1": "unreachable"}
    md = _md(d)
    for said in ("http:// (port 80) accepted the connection but did not answer in time",
                 "The HTTP version couldn't be checked: timed out", "The preload list couldn't be checked: HTTP 503",
                 "TLS 1.0 and 1.1 not determined — the probe got no answer"):
        assert f"- {said}" in md
    d = _results(("DMARC single record", "multiple"))
    assert "What each record says isn't rated, because email systems discard them all" in _md(d)


def test_a_sites_text_cant_change_the_report_around_it():
    bad = "x\n```\n# Injected\n[a](javascript:alert(1)) <script>\n"

    def spoil(v):
        if isinstance(v, dict):
            return {k: spoil(x) for k, x in v.items()}
        return [spoil(x) for x in v] if isinstance(v, list) else v + bad if isinstance(v, str) else v

    for key in ("spf", "mx", "caa", "server_header", "security_txt", "page_signals", "starttls_mx"):
        d = _results()
        md = _md({**d, key: spoil(d[key])})
        assert "Injected" in md, key
        fence = ""
        for ln in md.split("\n"):
            if fence:
                fence = "" if ln.strip() == fence else fence
            elif re.fullmatch("`{3,}", ln.strip()):
                fence = ln.strip()
            else:
                assert not ln.startswith("# ") and "](javascript" not in ln, f"{key}: {ln[:120]}"
                assert not re.search(r"(?<!`)<script>", ln), f"{key}: {ln[:120]}"
        assert not fence, f"{key}: a code block is never closed"
