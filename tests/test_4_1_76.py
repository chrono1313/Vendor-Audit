"""4.1.76: a DMARC record that doesn't start with v=DMARC1 is shown word for
word with what's wrong, and report addresses that get nothing are told apart
from a domain whose reports all go nowhere."""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

import evidence_fixtures as fx                                           # noqa: E402
from vendor_audit import audit_checks as ac, audit_records, proof        # noqa: E402
from vendor_audit.web import render_html                                 # noqa: E402

D = "sample-vendor.example"


@pytest.mark.parametrize("record, says", [
    ("Value: v=DMARC1; p=none;", '"Value:" comes before v=DMARC1'),
    ("p=reject; v=DMARC1", '"p=reject;" comes before v=DMARC1'),
    ("\ufeffv=DMARC1; p=none", "An invisible character (U+FEFF) comes before v=DMARC1"),
    ('"v=DMARC1; p=none"', "A quotation mark comes before v=DMARC1, inside the record itself"),
    ("v=DMARC1 p=none", "There's no semicolon after v=DMARC1"), ("v=DMARC1, p=none", "There's no semicolon after v=DMARC1"),
    ("v=DMARC10; p=reject", "The version is DMARC10, not DMARC1"),
    ("x" * 300 + " v=DMARC1; p=none", '"' + "x" * 100 + '…" comes before v=DMARC1')])
def test_what_is_wrong_is_said(monkeypatch, record, says):
    monkeypatch.setattr(ac, "resolve", lambda name, _t, **_k: [record] if name == f"_dmarc.{D}" else [])
    r = ac.check_dmarc(D)
    assert r["not_first"] == record
    assert ac.dmarc_start_problem(record) == says


def test_the_report_shows_the_record_in_quotation_marks_and_does_not_deny_it():
    d = fx.base()
    rec = "Value: v=DMARC1; p=none;"
    d["dmarc"] = {"present": False, "policy": None, "not_first": rec, "record": rec, "rua": [], "ruf": [], "record_count": 0}
    [(kind, rows)] = [i for i in audit_records._ev_dmarc(lambda k: d.get(k) or {}) if i[0] == "kv"]
    assert dict(rows) == {"DMARC record": "Published, but email systems ignore it", "Record found": f'"{rec}"',
                          "What's wrong": '"Value:" comes before v=DMARC1'}
    page = render_html.render_result({"ok": True, "domain": D, "audit_domain": D, "results": d, "timestamp": "2026-12-27T21:00:00Z",
                                      "duration_ms": 1})
    assert "&#34;Value: v=DMARC1; p=none;&#34;" in page or "&quot;Value: v=DMARC1; p=none;&quot;" in page
    assert "DMARC record ignored" in page and "No DMARC record" not in page


OTHER, THIRD = "reports.example", "inbox.example"


@pytest.mark.parametrize("rua, outside, outcome", [
    ([OTHER], {OTHER: False}, "unauthorized_all"), ([D, OTHER], {OTHER: False}, "unauthorized"),
    ([OTHER, THIRD], {OTHER: False, THIRD: False}, "unauthorized_all"), ([OTHER, THIRD], {OTHER: False, THIRD: True}, "unauthorized"),
    ([OTHER, THIRD], {OTHER: False, THIRD: None}, "unauthorized"),       # not known to get nothing
    ([OTHER, "fourth.example"], {OTHER: False}, "unauthorized"),         # past the lookup limit
    ([D], {OTHER: False}, "unauthorized"), ([], {OTHER: False}, "unauthorized"),    # only the ruf= address
    ([OTHER], {OTHER: None}, "unchecked"), ([OTHER], {OTHER: True}, "authorized"), ([D], {}, None)])
def test_some_or_all_reports_go_nowhere(rua, outside, outcome):
    d = {"rua": [f"mailto:r@{h}" for h in rua], "rua_external": [{"domain": h, "authorized": a} for h, a in outside.items()]}
    assert ac.dmarc_external_outcome(d) == outcome


def test_both_are_low():
    for case in ("unauthorized", "unauthorized_all"):
        d = fx.base()
        fx.FIXTURES[("DMARC external reports", case)](d)
        assert [(x["outcome"], x["severity"]) for x in ac.assess_results(d) if x["label"] == "DMARC external reports"] == [(case, "low")]


def test_the_command_is_for_the_record_that_is_missing():
    class T:
        domain = D
        dns_all = [{"type": "TXT", "name": f"{D}._report._dmarc.{h}", "answers": a} for h, a in
                   ((THIRD, ["v=DMARC1"]), (OTHER, []))]

        def dns(self, *_a):
            return []
    dm = {"rua_external": [{"domain": THIRD, "authorized": True}, {"domain": OTHER, "authorized": False}]}
    entries = proof._email("DMARC external reports", T(), {"dmarc": dm}, lambda k: dm if k == "dmarc" else {})
    assert [e["name"].partition("._dmarc.")[2] for e in entries] == [OTHER, THIRD]
    assert OTHER in proof.dns_command(entries[0])
