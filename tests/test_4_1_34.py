"""4.1.34: Permissions-Policy is rated on what browsers make of its value, and
HTTP/3 listed in the HTTPS DNS record counts."""
import time

import evidence_fixtures as fx
import pytest

from vendor_audit import audit_checks as ac
from vendor_audit import audit_records as ar
from vendor_audit import checks


@pytest.mark.parametrize("value, want", [
    (None, "missing"),
    ("", "missing"),
    ("  ", "missing"),
    # Limits something.
    ("camera=(), microphone=()", "set"),
    ("camera=()", "set"),
    ("geolocation=(self)", "set"),
    ("geolocation=self", "set"),
    ('geolocation=(self "https://maps.example.com")', "set"),
    ('geolocation="https://maps.example.com"', "set"),
    ('payment=(self "https://pay.example.com");report-to=main', "set"),
    ("camera=*, microphone=()", "set"),
    ("camera=( ), microphone=( self )", "set"),
    ("camera=(),microphone=()", "set"),
    ("camera=() ,\tmicrophone=()", "set"),
    ("interest-cohort=(), camera=()", "set"),
    # Valid, and limits nothing.
    ("camera=*", "limits_nothing"),
    ("camera=(*), microphone=*", "limits_nothing"),
    ("camera=(self *)", "limits_nothing"),
    ("camera", "limits_nothing"),
    ("camera=none", "limits_nothing"),
    ("camera=?0", "limits_nothing"),
    ("camera=0", "limits_nothing"),
    ("interest-cohort=()", "limits_nothing"),
    # Browsers drop the whole header.
    ("camera 'none'; microphone 'none'", "invalid"),
    ("camera=('self')x", "invalid"),
    ("camera=(), microphone=(),", "invalid"),
    ("camera=(); microphone=()", "invalid"),
    ("Camera=()", "invalid"),
    ("camera=(", "invalid"),
    ("camera=() microphone=()", "invalid"),
    ("camera=(self\"https://a.example\")", "invalid"),
    ("camera=(https://a.example", "invalid"),
    ("=()", "invalid"),
    ("camera=", "invalid"),
])
def test_value(value, want):
    assert ac.permissions_policy_outcome(value) == want


def test_the_last_of_two_entries_counts():
    # RFC 9651 §4.2.2: a repeated key overwrites the earlier one.
    assert ac.permissions_policy_outcome("camera=(), camera=*") == "limits_nothing"


def test_a_long_hostile_value_is_quick():
    t = time.perf_counter()
    for bad in ("camera=(" + " " * 60000, 'a="' + "\\\\" * 30000, "a=(" + "self " * 12000, "a;" * 30000, "a," * 30000):
        ac.permissions_policy_outcome(bad)
    assert time.perf_counter() - t < 1.0


@pytest.mark.parametrize("header, alpn, want", [
    (True, [], True), (False, [], False), (None, [], None), (False, ["h2", "h3"], True), (None, ["h3"], True),
    (False, ["h2"], False), (False, ["h3-29"], False), (True, ["h2"], True),
])
def test_http3_from_either_place(header, alpn, want):
    assert ac.http3_offered({"server_header": {"http3_advertised": header}, "https_rr": {"alpn": alpn}}) is want


def test_http3_without_either_result():
    assert ac.http3_offered({}) is None


def _finding(results, label):
    return next(f for f in ac.assess_results(results) if f["label"] == label)


def test_http3_in_dns_alone_passes_everywhere():
    d = fx.base()
    d["https_rr"] = {**d["https_rr"], "present": True, "alpn": ["h2", "h3"], "records": ['1 . alpn="h2,h3"']}
    f = _finding(d, "HTTP version")
    assert (f["outcome"], f["severity"]) == ("http3", "pass")
    facts = str(ar.facts_for("HTTP version", d, "http3"))
    assert "HTTPS DNS record lists" in facts and "h2, h3" in facts


@pytest.mark.parametrize("value, outcome, words", [
    ("camera 'none'", "invalid", "Browsers ignore your Permissions-Policy"),
    ("camera=*", "limits_nothing", "doesn't limit anything"),
])
def test_the_findings(value, outcome, words):
    d = fx.base()
    d["server_header"] = {**d["server_header"], "permissions_policy": value}
    f = _finding(d, "Permissions-Policy")
    assert (f["outcome"], f["severity"]) == (outcome, "low") and words in f["text"]
    assert value in str(ar.facts_for("Permissions-Policy", d, outcome))


def test_no_text_says_an_embedded_page_can_ask():
    """A page from another site in a frame needs allow="camera" too (Permissions Policy §9.7)."""
    c = checks.REGISTRY["Permissions-Policy"]
    assert not any("embedded frame" in s for o in c.outcomes for s in (c.outcomes[o].text, ar.explanation_for("Permissions-Policy", o)[1]))
