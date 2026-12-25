"""4.1.60: known-broken keys, every domain the page uses, the odds that a
library flaw is exploited, and a golden test with its own copy of the data."""
import base64
import copy
import gzip
import json
import os
import re
import sys
from unittest import mock

import evidence_fixtures as fx
import pytest

from vendor_audit import audit_checks as ac
from vendor_audit import audit_records, broken_keys, profile, proof
from vendor_audit.report import Report
from vendor_audit.web import example

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import parity  # noqa: E402
import refresh_data  # noqa: E402
import update_epss_data as epss  # noqa: E402

D, TS = "sample-vendor.example", "2026-12-24T16:00:00Z"
with open(os.path.join(os.path.dirname(__file__), "broken_keys.json"), encoding="utf-8") as fh:
    KEYS = {k: int(v, 16) for k, v in json.load(fh).items() if k != "_source"}


# ── The key tests ────────────────────────────────────────────────────────────

@pytest.mark.parametrize("kind", ["debian", "close_primes", "shared_prime", "small_factor", "roca"])
def test_broken_keys_are_found(kind):
    assert broken_keys.fault(KEYS[kind]) == kind and kind in broken_keys.FAULTS


def test_good_damaged_and_short_keys_are_not():
    assert broken_keys.fault(KEYS["good"]) is None
    assert broken_keys.fault(KEYS["damaged"]) is None            # small factors, but the rest isn't prime
    assert broken_keys.fault(None) is None and broken_keys.fault((1 << 400) + 1) is None


def test_the_debian_list_is_sorted_and_whole():
    data = broken_keys._file("debian_weak_rsa.bin")
    rows = [data[i:i + 8] for i in range(0, len(data), 8)]
    assert len(rows) == 589_824 and all(a < b for a, b in zip(rows, rows[1:]))


def _der(tag, *parts):
    body = b"".join(parts)
    size = len(body)
    head = bytes([size]) if size < 128 else bytes([0x82]) + size.to_bytes(2, "big")
    return bytes([tag]) + head + body


def _spki(n, oid="2a864886f70d010101"):
    key = _der(0x30, _der(2, b"\0" + n.to_bytes(256, "big")), _der(2, b"\1\0\1"))
    return _der(0x30, _der(0x30, _der(6, bytes.fromhex(oid)), _der(5)), _der(3, b"\0", key))


def test_reading_the_modulus():
    n = KEYS["good"]
    assert broken_keys.dkim_modulus(_spki(n)) == n
    assert broken_keys.dkim_modulus(_spki(n, "2b6570")) is None              # not RSA
    raw = n.to_bytes(256, "big")
    assert broken_keys.dnskey_modulus(base64.b64encode(b"\3\1\0\1" + raw).decode()) == n
    assert broken_keys.dnskey_modulus(base64.b64encode(b"\0\0\3\1\0\1" + raw).decode()) == n
    filler = _der(0x30)
    for version in (_der(0xA0, _der(2, b"\2")), b""):
        tbs = _der(0x30, version, _der(2, b"\1"), filler, filler, filler, filler, _spki(n))
        assert broken_keys.cert_modulus(_der(0x30, tbs, filler, _der(3, b"\0"))) == n


@pytest.mark.parametrize("junk", [b"", b"\x30", b"\x30\x05\x01", b"\x30\x84\xff\xff\xff\xff", None])
def test_a_key_that_cannot_be_read_is_not_broken(junk):
    assert broken_keys.dkim_modulus(junk) is None and broken_keys.cert_modulus(junk) is None


# ── The check ────────────────────────────────────────────────────────────────

LABEL = "Known-broken keys"


def _rated(d):
    return next((f for f in ac.assess_results(d) if f["label"] == LABEL), None)


def _with(*changes):
    d = copy.deepcopy(fx.base())
    for place, kind in changes:
        if place == "dkim":
            d["dkim"]["keys"]["selector1"]["fault"] = kind
        elif place == "web":
            d["tls"]["cert_key_fault"] = kind
        elif place == "mail":
            d["starttls_mx"]["results"]["mx1.mailhost.example"]["cert_key_fault"] = kind
        else:
            d["dnssec"]["domain"]["key_faults"] = [[2048, kind]]
    return d


@pytest.mark.parametrize("changes, outcome, severity", [
    ([], "none", "pass"),
    ([("dkim", "debian")], "dkim", "critical"),
    ([("web", "close_primes")], "web", "critical"),
    ([("mail", "shared_prime")], "mail", "high"),
    ([("web", "roca")], "roca", "high"),
    ([("dnssec", "small_factor")], "dnssec", "medium"),
    ([("dnssec", "roca")], "dnssec", "medium"),
    ([("dnssec", "debian"), ("mail", "debian"), ("dkim", "roca")], "mail", "high"),
    ([("web", "debian"), ("mail", "debian")], "web", "critical"),
])
def test_the_worst_place_counts(changes, outcome, severity):
    got = _rated(_with(*changes))
    assert (got["outcome"], got["severity"]) == (outcome, severity)


def test_an_older_audit_is_not_rated():
    d = copy.deepcopy(fx.base())
    for k in d["dkim"]["keys"].values():
        k.pop("fault", None)
    for r in d["starttls_mx"]["results"].values():
        r.pop("cert_key_fault", None)
    assert broken_keys.outcome(d) is None and _rated(d) is None


def test_the_evidence_names_the_key_and_the_fault():
    d = _with(("dkim", "debian"))
    text = json.dumps(audit_records.evidence_for(LABEL, d, "dkim"))
    assert "selector1._domainkey" in text and "CVE-2008-0166" in text


def test_the_proof_is_a_command_that_tests_the_same_keys():
    r = example.results()
    assert proof.proof_for(LABEL, r, None) == [("kv", [("Check the DKIM key", f"badkeys --all --dkim-dns selector1._domainkey.{example.DOMAIN}")])]
    r["tls"]["cert_key_fault"] = "none"
    assert proof.proof_for(LABEL, r, None)[0][1][1] == (
        "Check the website's key", f"badkeys --all --tls --tls-ports 443 {example.DOMAIN}")


def _cells(d, sid):
    s = next(s for s in Report(D, D, d, TS).profile.sections if s.id == sid)
    out = []
    for p in s.parts:
        for row in getattr(p, "rows", None) or []:
            out.append(" | ".join(c.text if isinstance(c, profile.Cell) else str(c) for c in row))
    return "\n".join(out)


def test_full_details_names_the_fault():
    assert "Known faults in the key" not in _cells(fx.base(), "certificate")            # an EC key
    assert "ROCA" in _cells(_with(("web", "roca")), "certificate")


# ── The domains the page uses ────────────────────────────────────────────────

PAGE = ('<script src="https://a.one-test.com/x.js"></script><form action="https://f.two-test.com/x"></form>'
        '<iframe src="//three-test.com"></iframe><link rel="stylesheet" href="https://four-test.com/a.css">'
        '<img src="https://one-test.com/p.png"><img src="https://six-test.com/p.png"><img src="data:image/png;base64,AA">'
        '<img src="own.png"><form action="/own"></form><form action="mailto:a@seven-test.com"></form>')
CSP = ("default-src 'self' https://*.five-test.com:443/a data: https:; img-src *.corp.local 10.0.0.1 typo.con; "
       "report-uri https://eight-test.com/r; script-src 'nonce-a' 'strict-dynamic' nine-test.com")
USES = {"one-test.com": "script", "two-test.com": "form", "three-test.com": "frame", "four-test.com": "frame",
        "five-test.com": "csp", "six-test.com": "image"}


def test_page_source_domains():
    """Names nobody could register (.local, an address, .con) are left out."""
    assert ac.page_source_domains(PAGE, D, csp=CSP) == USES


@pytest.mark.parametrize("gone, outcome", [
    (set(USES), "missing"), ({"two-test.com", "three-test.com"}, "missing_form"), ({"four-test.com", "five-test.com"}, "missing_frame"),
    ({"five-test.com", "six-test.com"}, "missing_csp"), ({"six-test.com"}, "missing_image"), (set(), "ok")])
def test_the_worst_use_counts(gone, outcome):
    with mock.patch.object(ac, "_domain_exists", side_effect=lambda n: n not in gone):
        sd = ac.check_script_domains(PAGE, D, csp=CSP)
    assert ac.script_domains_outcome(sd) == outcome and sd["uses"] == USES


def test_only_scripts_make_an_untrusted_cdn():
    with mock.patch.object(ac, "_domain_exists", return_value=True):
        assert ac.check_script_domains('<img src="https://polyfill.io/a.png">', D)["untrusted"] == []
        assert ac.check_script_domains('<script src="https://polyfill.io/a.js"></script>', D)["untrusted"] == ["polyfill.io"]


def test_script_domains_come_first_when_there_are_many():
    html = "".join(f'<img src="https://i{i}-test.com/a.png">' for i in range(60)) + '<script src="https://z-test.com/a.js"></script>'
    with mock.patch.object(ac, "_domain_exists", return_value=True):
        checked = ac.check_script_domains(html, D)["checked"]
    assert len(checked) == ac.PAGE_DOMAINS_MAX and checked[0] == "z-test.com"


def test_an_older_audit_read_only_scripts():
    assert ac.script_domains_outcome({"checked": ["a.com"], "missing": ["a.com"], "untrusted": [], "unknown": []}) == "missing"


# ── EPSS ─────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("scores, text", [
    ({}, None), ({"A": 0}, "under 3%"), ({"A": 1}, "under 3%"), ({"A": 2}, "about 2%"), ({"A": 36, "B": 4}, "about 36%"),
    ({"A": 97}, "about 97%"), ({"A": 98}, "over 96%"), ({"A": 100}, "over 96%")])
def test_exploit_chance(scores, text):
    with mock.patch.dict(ac.EPSS, {"scores": scores}):
        assert ac.exploit_chance(["A", "B", "C"]) == text
        assert ac.exploit_chance(None) is None


def test_a_score_is_kept_until_it_moves():
    before = {"A": 36, "B": 36}
    assert epss.keep({"A": 0.3799, "B": 0.3801, "C": 0.004, "Z": 0.9}, {"A", "B", "C", "D"}, before) == {"A": 36, "B": 38, "C": 0}


def _file(rows, first="#model_version:v2026.06.15,score_date:2026-12-24T12:00:00Z"):
    return gzip.compress("\n".join([first, "cve,epss,percentile", *rows]).encode())


def test_a_damaged_epss_file_is_refused():
    rows = [f"CVE-2020-{i},0.5,0.5" for i in range(epss.MIN_ROWS)]
    scores, model, day = epss.read(_file(rows))
    assert (len(scores), model, day) == (epss.MIN_ROWS, "v2026.06.15", "2026-12-24")
    for bad in (_file(rows[:100]), _file(rows, "cve,epss"), _file([*rows, "CVE-2021-1,7,0.5"])):
        with pytest.raises(SystemExit):
            epss.read(bad)


# ── The daily data and the golden test ───────────────────────────────────────

def test_the_golden_test_does_not_read_todays_data():
    """The golden files failed on GitHub when the daily data moved on (4.1.58)."""
    with mock.patch.dict(ac.KEV, {"catalog_version": "2031.01.01"}), mock.patch.dict(ac.EPSS, {"scores": {}}):
        with parity.pinned_data():
            assert ac.KEV.get("catalog_version") != "2031.01.01" and ac.EPSS["scores"]
        assert ac.KEV["catalog_version"] == "2031.01.01" and ac.EPSS["scores"] == {}


def test_the_refresh_leaves_the_golden_files_alone():
    with open(refresh_data.__file__, encoding="utf-8") as fh:
        assert not re.search(r"golden.*--write|GOLDEN_FILES", fh.read())
