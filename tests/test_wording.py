"""3.5.64: the wording rules for everything a reader sees, checked on every
rubric line, check and outcome explanation, and learn-page text:

  - US spelling;
  - no "Technically," label;
  - no unexplained "receivers" (say "email systems");
  - no sentence that starts with an SPF ending (-all, ~all, ?all, +all);
  - nothing said twice in one text.

Quoted text ("..." from an RFC, say) is left alone: a quote keeps its own words.
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from vendor_audit import audit_checks as ac           # noqa: E402
from vendor_audit import audit_records as ar          # noqa: E402
from vendor_audit import audit_txt_report as atr      # noqa: E402

_failures = []


def check(cond, msg):
    if not cond:
        _failures.append("  FAIL " + msg)


_QUOTED = re.compile(r'"[^"]*"|“[^”]*”')

# British spellings, as whole words or with their endings, so "optimistic"
# and HTML's aria-labelledby don't count.
_UK = re.compile(
    r"\b(?:behaviours?|organisations?|organis(?:e|ed|es|ing)|recognis(?:e|ed|es|ing)|analys(?:e|ed|es|ing)|"
    r"colours?|favour(?:s|ed|ite)?|honour|centres?|defences?|catalogues?|programmes?|artefacts?|licences?|"
    r"travell(?:ed|ing)|cancell(?:ed|ing)|modelling|labell(?:ed|ing)|initialis(?:e|ed|ing)|authoris(?:e|ed|ing|ation)|"
    r"prioritis(?:e|ed|ing)|optimis(?:e|ed|es|ing|ation)|minimis(?:e|ed|ing)|maximis(?:e|ed|ing)|summaris(?:e|ed|ing)|"
    r"customis(?:e|ed|ing|ation)|standardis(?:e|ed|ing)|categoris(?:e|ed|ing)|utilis(?:e|ed|ing)|normalis(?:e|ed|ing)|"
    r"serialis(?:e|ed|ing)|grey)\b", re.I)
_RECEIVER = re.compile(r"(?<!webhook )\breceivers?\b", re.I)
_SPF_START = re.compile(r"(?:^|[.!?]\s)[-~?+]all\b")


def _texts():
    for label, outs in ac.RUBRIC["findings"].items():
        for o, (_sev, t) in outs.items():
            yield f"rubric: {label} / {o}", t
    for label, parts in ar._CHECK_TEXT.items():
        for name, t in zip(("what", "why", "fix"), parts):
            yield f"check text: {label} ({name})", t
    for (label, o), parts in ar._OUTCOME_TEXT.items():
        for name, t in zip(("what", "why", "fix"), parts):
            yield f"outcome text: {label} / {o} ({name})", t
    for topic, e in atr.EXPLANATIONS.items():
        for k in ("what", "why", "fix"):
            if isinstance(e.get(k), str):
                yield f"learn page: {topic} ({k})", e[k]
        for d in e.get("details") or []:
            yield f"learn page: {topic} (details)", d if isinstance(d, str) else " ".join(map(str, d))


def test_wording_rules():
    texts = list(_texts())
    check(len(texts) > 900, f"every text is read ({len(texts)})")
    for where, text in texts:
        plain = _QUOTED.sub('""', text)
        m = _UK.search(plain)
        check(m is None, f"{where}: US spelling, not {m.group(0) if m else ''!r}")
        check("Technically," not in plain, f"{where}: no \"Technically,\" label")
        m = _RECEIVER.search(plain)
        check(m is None, f"{where}: say \"email systems\", not {m.group(0) if m else ''!r}")
        check(not _SPF_START.search(plain), f"{where}: no sentence starts with an SPF ending")
        sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+", text) if len(s.strip()) > 25]
        repeated = sorted({s for s in sentences if sentences.count(s) > 1})
        check(not repeated, f"{where}: said twice: {repeated[:1]}")


def test_wording_rules_catch_problems():
    """The rules themselves: each catches what it should and only that."""
    check(_UK.search("the organisation's behaviour"), "UK spelling caught")
    check(not _UK.search("optimistic about aria-labelledby, a license, the center"), "US words and attributes pass")
    check(_RECEIVER.search("Receivers check SPF"), "receivers caught")
    check(not _RECEIVER.search("a webhook receiver"), "a webhook receiver is fine")
    check(_SPF_START.search("It fails. -all does this."), "a sentence starting with -all caught")
    check(not _SPF_START.search("The ending -all says reject it."), "-all mid-sentence is fine")


if __name__ == "__main__":
    test_wording_rules()
    test_wording_rules_catch_problems()
    print("\n".join(_failures) or "ok")
    sys.exit(1 if _failures else 0)
