"""3.6.0: check declarations (src/vendor_audit/checks/).

The declared checks are the only source of their outcomes, texts,
categories, topics, standards, ranks and Deep-only status: rubric.json is
built from them, and the hand-kept tables no longer list them.
"""
import ast
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))

from vendor_audit import audit_checks as ac, audit_records as ar, audit_txt_report as atr, checks  # noqa: E402
import build_rubric  # noqa: E402

SRC = os.path.join(HERE, "..", "src", "vendor_audit")
_failures = []


def check(cond, msg):
    if not cond:
        _failures.append(f"FAIL {msg}")


def test_rubric_built_from_declarations():
    text, want = build_rubric.built()
    check(text == want, "rubric.json is out of date: run python3 tools/build_rubric.py and review its diff")
    for label, c in checks.REGISTRY.items():
        check({k: [o.severity, o.text] for k, o in c.outcomes.items()} == ac.RUBRIC["findings"].get(label),
              f"{label}: rubric.json's outcomes are its declaration's")
        check(label in ac.RUBRIC["categories"][c.category], f"{label}: listed under {c.category}")


DECLARED = ("Email", "DNS", "Routing", "TLS", "HTTP")      # categories whose checks are all declared


def test_categories_fully_declared():
    for cat in DECLARED:
        check([c.label for c in checks.REGISTRY.values() if c.category == cat] == ac.RUBRIC["categories"][cat],
              f"every {cat} check is declared, in rubric order")
    check({c.category for c in checks.REGISTRY.values()} == set(DECLARED), "no other category is declared yet")


def test_tables_read_declarations():
    for label, c in checks.REGISTRY.items():
        check(ar._TOPIC.get(label) == c.topic and c.topic in ar.TOPIC_TITLES, f"{label}: topic {c.topic}")
        check(ar._STANDARD.get(label) == c.standard and c.standard, f"{label}: standard")
        check(ar._CHECK_TEXT.get(label) == c.explanation, f"{label}: explanation")
        check(atr._CRITICALITY_RANK_TABLE.get(label) == c.rank, f"{label}: rank")
        check((label in ac.DEEP_ONLY_CHECKS) == c.deep_only, f"{label}: Deep only")
        check(label in ar._EVIDENCE, f"{label}: has an evidence builder")
        for name, o in c.outcomes.items():
            check(ar._OUTCOME_TEXT.get((label, name)) == o.explanation, f"{label}/{name}: outcome explanation")


def _literal_keys(path, names):
    tree = ast.parse(open(path, encoding="utf-8").read())
    keys = set()
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) and node.targets[0].id in names:
            v = node.value
            for k in (v.keys if isinstance(v, ast.Dict) else v.elts):
                if isinstance(k, ast.Constant):
                    keys.add(k.value)
                elif isinstance(k, ast.Tuple) and isinstance(k.elts[0], ast.Constant):
                    keys.add(k.elts[0].value)
    return keys


def test_hand_kept_tables_dont_repeat_declarations():
    declared = set(checks.REGISTRY)
    for path, names in (("audit_records.py", ("_TOPIC", "_STANDARD", "_CHECK_TEXT", "_OUTCOME_TEXT")),
                        ("audit_txt_report.py", ("_CRITICALITY_RANK_TABLE",)),
                        ("audit_checks.py", ("DEEP_ONLY_CHECKS",))):
        both = _literal_keys(os.path.join(SRC, path), names) & declared
        check(not both, f"{path} still lists declared checks: {sorted(both)}")


def test_declarations_are_checked():
    try:
        checks.Low("text", what="only what")
        check(False, "an outcome needs all of what, why and fix, or none")
    except ValueError:
        pass
    try:
        checks.Outcome("severe", "text")
        check(False, "an unknown severity is refused")
    except ValueError:
        pass
    before = dict(checks.REGISTRY)
    try:
        @checks.check("SPF policy", category="Email", topic="spf", standard="RFC 7208", rank=10)
        class Again:
            outcomes = {"x": checks.Pass("x")}
        check(False, "a check declared twice is refused")
    except ValueError:
        pass
    check(checks.REGISTRY == before, "a refused declaration leaves the registry as it was")


def run():
    tests = (test_rubric_built_from_declarations, test_categories_fully_declared, test_tables_read_declarations,
             test_hand_kept_tables_dont_repeat_declarations, test_declarations_are_checked)
    for fn in tests:
        before = len(_failures)
        fn()
        print(f"  {'ok  ' if len(_failures) == before else 'FAIL'} {fn.__name__}")
    if _failures:
        print("\nchecks FAILURES:\n" + "\n".join(_failures))
        return 1
    print("\nAll check-declaration tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(run())
