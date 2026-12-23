"""4.1.42: the three fact cards are gone; the maturity tiles hold what only they said."""
import evidence_fixtures as fx
import pytest

from vendor_audit import maturity, profile
from vendor_audit.report import Report

D, TS = "sample-vendor.example", "2026-12-22T16:20:00Z"


def _signs(results, area):
    m = profile.build(Report(D, D, results, TS)).maturity
    return {s.text: s.good for a in m.areas if a.name == area for s in a.signs}


def test_the_email_tile_has_spf_dmarc_and_dkim():
    got = _signs(fx.base(), "Email control")
    assert got["SPF: ends in ~all"] and got["DMARC policy: quarantine"] is None and got["DKIM keys: strong"]
    assert not [t for t in _signs(fx.base(), "Key care") if "DKIM" in t]


@pytest.mark.parametrize("status, record, want", [
    ("hardfail", "v=spf1 mx -all", "SPF: ends in -all"), ("softfail", "v=spf1 mx ~all", "SPF: ends in ~all"),
    ("null_sender", "v=spf1 -all", "SPF: ends in -all, sends no mail"),
    ("neutral", "v=spf1 mx ?all", "SPF: doesn't say what to do with unlisted senders")])
def test_spf_shows_its_ending(status, record, want):
    d = fx.base()
    d["spf"] = {**d["spf"], "status": status, "record": record}
    assert want in _signs(d, "Email control")


@pytest.mark.parametrize("seconds, want", [
    (60 * 86400, "Certificate renewal: on time, 60 days left"), (30 * 3600, "Certificate renewal: on time, 30 hours left"),
    (None, "Certificate renewal: on time")])
def test_the_days_left(seconds, want):
    d = fx.base()
    d["tls"] = {**d["tls"], "cert_remaining_seconds": seconds}
    assert want in _signs(d, "Automation")


@pytest.mark.parametrize("change, bad, gone", [
    ({"dmarc": {"record_count": 2}}, "DMARC: broken, more than one record", "DMARC"),
    ({"spf": {"record_count": 2}}, "SPF: broken, more than one record", "SPF"),
    ({"spf": {"missing_includes": ["other-vendor.example"]}}, "SPF: broken, includes a domain with no SPF", "SPF"),
    ({"spf": {"lookup_count": 12}}, "SPF: needs too many lookups", "SPF")])
def test_a_record_that_is_ignored_gets_no_credit(change, bad, gone):
    d = fx.base()
    for key, values in change.items():
        d[key] = {**d[key], **values}
    got = _signs(d, "Email control")
    assert got[bad] is False
    assert not [t for t, good in got.items() if good and t.startswith(gone)]
    m = profile.build(Report(D, D, d, TS)).maturity
    assert {a.name: a.result for a in m.areas}["Email control"] == maturity.WEAK


@pytest.mark.parametrize("outcome, want", [
    ("cert_self_signed", "Certificate: self-signed"), ("cert_untrusted", "Certificate: not trusted")])
def test_a_certificate_browsers_refuse_is_a_bad_sign(outcome, want):
    key = next(k for k in fx.FIXTURES if k == f"TLS connection|{outcome}" or k == ("TLS connection", outcome))
    assert _signs(fx.FIXTURES[key](fx.base()), "Key care")[want] is False
