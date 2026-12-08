"""3.5.74: every rated result in the rubric shows what the audit found.

tests/evidence_fixtures.py holds results that produce each rated result. This
test rates each one and checks that the card's evidence builder (not the raw
fallback) has something to show. A new check or result needs a fixture here,
or this test fails and names it.
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from vendor_audit import audit_checks as ac  # noqa: E402
from vendor_audit import audit_records as ar  # noqa: E402

import evidence_fixtures as fx  # noqa: E402

RUBRIC = json.load(open(os.path.join(os.path.dirname(__file__), "..", "src", "vendor_audit", "rubric.json")))


def _states():
    yield ("example report", fx.base())
    for key, fn in fx.FIXTURES.items():
        yield (key, fn(fx.base()))


def _builder_evidence(label, results):
    builder = ar._EVIDENCE.get(label)
    G = lambda k: results if k == "__all__" else (results.get(k) or {})  # noqa: E731
    return builder(G) if builder else []


def test_every_result_has_a_fixture_and_evidence():
    wanted = {(label, o) for label, outcomes in RUBRIC["findings"].items() for o in outcomes}
    seen, empty = {}, []
    for name, results in _states():
        for f in ac.assess_results(results):
            key = (f["label"], f["outcome"])
            if key not in wanted or key in seen:
                continue
            seen[key] = name
            if not _builder_evidence(f["label"], results):
                empty.append(f"{key} (from {name})")
            assert ar.evidence_for(f["label"], results), f"no evidence at all for {key}"
    missing = sorted(wanted - set(seen))
    assert not missing, f"{len(missing)} rated results have no fixture in evidence_fixtures.py: {missing}"
    assert not empty, f"{len(empty)} cards show nothing for: {empty}"


def test_each_fixture_produces_its_result():
    wrong = []
    for (label, outcome), fn in fx.FIXTURES.items():
        got = {f["outcome"] for f in ac.assess_results(fn(fx.base())) if f["label"] == label}
        if outcome not in got:
            wrong.append(f"{label} / {outcome}: got {sorted(got)}")
    assert not wrong, f"fixtures that don't produce their result: {wrong}"


def test_raw_fallback_shows_the_result():
    """A builder with nothing to show falls back to the check's raw fields."""
    results = {"dane": {"mx_count": None, "note": "checked"}}
    items = ar._raw_evidence(ar._EVIDENCE["DANE TLSA on MX"], lambda k: results.get(k) or {})
    assert items and items[0] == ("note", "The check's raw result:") and ("Note", "checked") in items[1][1]
