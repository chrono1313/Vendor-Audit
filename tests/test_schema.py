"""3.9.0: every result follows its declaration in schema.py.

The example results and every test case set only declared fields, with
values of the declared types; the collectors are all declared; and in
strict mode (the tests run in it, see conftest.py) reading a field that
isn't declared raises, so a check or report line reading a field no
collector returns fails at once."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

import evidence_fixtures as fx                                         # noqa: E402
from vendor_audit import schema, scheduler                               # noqa: E402


def test_every_collector_is_declared():
    keys = {c.key for c in scheduler.COLLECTORS if c.store and not c.key.startswith("_")}
    missing = sorted(k for k in keys | {"redirect", "connection_reliability", "ssl_labs"} if k not in schema.RESULTS)
    assert not missing, f"results with no declaration in schema.py: {missing}"
    assert isinstance(schema.SCHEMA, int)


def test_example_and_test_cases_follow_the_schema():
    bad = [f"example: {p}" for p in schema.problems(fx.base())]
    for (label, outcome), fix in sorted(fx.FIXTURES.items()):
        bad += [f"{label} | {outcome}: {p}" for p in schema.problems(fix(fx.base()))]
    assert not bad, "\n".join(bad[:60])


def test_strict_reads():
    os.environ["VENDOR_AUDIT_STRICT"] = "1"
    r = schema.strict({"spf": {"record": "v=spf1 -all"}, "_scan": {"x": 1}})
    assert r["spf"].get("record") == "v=spf1 -all"
    assert r["spf"].get("lookup_count") is None, "a declared field that's absent reads as absent"
    for read in (lambda: r["spf"].get("recrod"), lambda: r["spf"]["recrod"], lambda: "recrod" in r["spf"],
                 lambda: r.get("spff")):
        try:
            read()
        except schema.UndeclaredField:
            continue
        raise AssertionError("an undeclared read didn't raise")
    assert r["_scan"] == {"x": 1}, "the audit's own notes aren't declared"
    assert schema.strict(r) is r


def test_validate():
    assert schema.validate("spf", {"record": "v=spf1 -all", "lookup_count": 3}) == []
    assert schema.validate("spf", {"lookup_count": "3"}) == ["spf.lookup_count: a str, declared int"]
    assert schema.validate("spf", {"recrod": ""}) == ["spf.recrod: not declared"]
    assert schema.validate("_partial", True) == []
    assert schema.validate("nonsense", {}) == ["nonsense: not a declared result"]


def test_compare_refuses_a_newer_schema(tmp_path):
    from vendor_audit import compare
    newer = tmp_path / "newer.json"
    newer.write_text('{"schema": %d, "timestamp": "2026-12-12T00:00:00Z", "redirect": {"original": "a.example"}}'
                     % (schema.SCHEMA + 1))
    try:
        compare.load_scan(str(newer))
    except compare.CompareError as e:
        assert "newer" in str(e)
    else:
        raise AssertionError("a scan from a newer schema was read")
    same = tmp_path / "same.json"
    same.write_text('{"schema": %d, "timestamp": "2026-12-12T00:00:00Z", "redirect": {"original": "a.example"}}'
                    % schema.SCHEMA)
    assert "schema" not in compare.load_scan(str(same))[2]
