"""4.1.18: an SPF record is read as email systems read it: mechanisms after
"all" and a redirect= beside one are ignored (RFC 7208 §5.1, §6.1), a record
included twice counts twice, the count doesn't depend on earlier audits, and
a domain can't keep an audit following includes for ever."""
import itertools
import json
import os
import sys
import threading
import time
from unittest import mock

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

import evidence_fixtures as fx                      # noqa: E402
from vendor_audit import audit_checks as ac         # noqa: E402

D = "sample-vendor.example"
ZONE = {
    "a.example": "v=spf1 ip4:192.0.2.1 -all", "soft.example": "v=spf1 ip4:192.0.2.1 ~all",
    "open.example": "v=spf1 +all", "none.example": None,
    "big.example": "v=spf1 " + " ".join(f"include:n{i}.example" for i in range(4)) + " -all",
    **{f"n{i}.example": "v=spf1 ip4:192.0.2.1 -all" for i in range(4)},
    "aa.example": "v=spf1 include:big.example -all",
    "loop.example": "v=spf1 include:loop2.example -all", "loop2.example": "v=spf1 include:loop.example -all",
}


def _spf(record, zone=ZONE):
    def resolve(name, rtype, *a, **k):
        name = str(name).lower().rstrip(".")
        if rtype != "TXT":
            return ["192.0.2.1"]
        text = record if name == D else zone.get(name)
        return [text] if text else []
    with mock.patch.object(ac, "resolve", resolve):
        return ac.check_spf(D)


@pytest.mark.parametrize("record, status", [
    ("v=spf1 ip4:192.0.2.1 -all redirect=open.example", "hardfail"),
    ("v=spf1 redirect=open.example ip4:192.0.2.1 ~all", "softfail"),
    ("v=spf1 ip4:192.0.2.1 redirect=soft.example", "softfail"),
    ("v=spf1 redirect=open.example", "pass_all_DANGEROUS"),
    ("v=spf1 +all -all", "pass_all_DANGEROUS"), ("v=spf1 all", "pass_all_DANGEROUS"),
    ("v=spf1 -all +all", "null_sender"), ("v=spf1 -all", "null_sender"), ("V=SPF1 MX -ALL", "hardfail"),
    ("v=spf1 ip4:192.0.2.1 ?all", "neutral"), ("v=spf1 mx", "no_all_mechanism"),
    ("v=spf1 redirect=mx.example", "redirect_target_no_spf"),
])
def test_status(record, status):
    assert _spf(record)["status"] == status


@pytest.mark.parametrize("record, lookups", [
    ("v=spf1 -all include:a.example mx", 0),                        # after all: ignored
    ("v=spf1 mx -all redirect=a.example", 1),
    ("v=spf1 include:aa.example -all", 6),
    ("v=spf1 include:aa.example include:big.example -all", 11),     # big.example twice: 5 each time
    ("v=spf1 include:big.example include:aa.example -all", 11),
    ("v=spf1 a mx ptr exists:%{i}.a.example include:a.example -all", 5),
    ("v=spf1 include:loop.example -all", 3),
])
def test_lookups_count_as_email_systems_count_them(record, lookups):
    assert _spf(record)["lookup_count"] == lookups


def test_the_count_does_not_depend_on_earlier_audits():
    alone = _spf("v=spf1 include:aa.example -all")
    _spf("v=spf1 include:big.example include:aa.example -all")
    assert _spf("v=spf1 include:aa.example -all") == alone


def test_tree_lists_a_repeated_record_once():
    tree = _spf("v=spf1 include:big.example include:big.example -all")["lookup_tree"]
    assert [(n["lookups"], len(n["children"])) for n in tree] == [(5, 4), (5, 0)]
    assert tree[1]["note"] == "included again, and its lookups count again"


def test_open_and_missing_includes_are_still_found():
    r = _spf("v=spf1 include:open.example include:none.example -all")
    assert r["include_pass_all"] == ["open.example"] and r["missing_includes"] == ["none.example"]


def test_endless_includes_end():
    """A name server that answers every name with two more includes. Before,
    the audit had 5,000 threads after three seconds."""
    names, asked, most = itertools.count(), [0], [0]

    def resolve(name, rtype, *a, **k):
        asked[0] += 1
        most[0] = max(most[0], threading.active_count())
        time.sleep(0.002)
        return [f"v=spf1 include:x{next(names)}.example include:x{next(names)}.example a:y{next(names)}.example -all"] \
            if rtype == "TXT" else []
    started, before = time.monotonic(), threading.active_count()
    with mock.patch.object(ac, "resolve", resolve):
        r = ac.check_spf(D)
    assert r["status"] == "hardfail" and r["lookup_count"] > 10
    assert asked[0] <= ac.SPF_MAX_RECORDS + 2 * ac.SPF_MAX_NAMES + 1
    assert most[0] - before <= 11 and time.monotonic() - started < 3
    d = fx.base()
    d["spf"] = r
    assert ("SPF lookup count", "exceeds_limit") in {(f["label"], f["outcome"]) for f in ac.assess_results(d)}


def test_records_that_multiply_stay_small():
    """Ten records, each naming the next 500 times: 500 to the tenth."""
    zone = {f"m{i}.example": "v=spf1 " + f"include:m{i + 1}.example " * 500 + "-all" for i in range(10)}
    started = time.monotonic()
    r = _spf("v=spf1 include:m0.example -all", zone)
    assert r["lookup_count"] == ac.SPF_MAX_COUNT and time.monotonic() - started < 2
    assert len(json.dumps(r["lookup_tree"])) < 100_000


def test_a_domain_cannot_send_the_audit_to_hundreds_of_servers():
    import dns.exception
    import dns.query
    import socket
    many = [{"host": f"mx{i}.other{i}.example", "pref": i} for i in range(300)]
    asked = set()

    def resolve(name, rtype, *a, **k):
        name = str(name).rstrip(".")
        if (name, rtype) == (D, "NS"):
            return [f"ns{i}.other{i}.example." for i in range(300)]
        if rtype == "A" and ".other" in name:
            asked.add(name)
            return ["192.0.2.1"]
        return []

    def connect(address, *a, **k):
        asked.add(address[0])
        raise OSError("refused")

    def timeout(*a, **k):
        raise dns.exception.Timeout()
    with mock.patch.object(ac, "resolve", resolve), mock.patch.object(socket, "create_connection", connect), \
            mock.patch.object(dns.query, "udp", timeout), mock.patch.object(dns.query, "tcp", timeout), \
            mock.patch.object(dns.query, "udp_with_fallback", timeout):
        for run in (lambda: ac.check_ns_health(D), lambda: ac.check_starttls_mx(many), lambda: ac.check_dane(D, many)):
            asked.clear()
            run()
            assert len(asked) <= ac.MAX_SERVERS_ASKED
