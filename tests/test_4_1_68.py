"""4.1.68: more results count toward IT maturity, and a hidden software version is said to be good practice."""
import pytest

import evidence_fixtures as fx
from vendor_audit import checks, maturity, profile
from vendor_audit.report import Report

D = "sample-vendor.example"


def _build(d):
    return profile.build(Report(D, D, d, "2026-12-25T00:00:00Z")).maturity


def _signed_with_p384(d):
    d["dnssec"]["domain"].update(dnskey=True, ad_flag=True, algorithms=[14])
    return d


NEW = [("Automation", "Mail server certificates", "renewal_overdue", False), ("Automation", "DNSSEC CDS/CDNSKEY", "published", True),
       ("Key care", "CAA account binding", "bound", True), ("Key care", "DNSSEC algorithm", "modern", True),
       ("Email control", "Mail server legacy TLS", "accepted", False), ("Email control", "DANE TLSA on MX", "all_mx", True),
       ("Current standards", "Password paste allowed", "blocked", False), ("Current standards", "Nameserver networks", "diverse", True),
       ("Follow-through", "Nameserver delegation match", "match", True), ("Follow-through", "MX reverse DNS", "missing", False),
       ("Follow-through", "MX reverse DNS matches", "all_confirmed", True), ("Follow-through", "MX reverse DNS matches", "mismatch", None),
       ("Follow-through", "DMARC external reports", "unauthorized", False), ("Follow-through", "DMARC external reports", "unauthorized_all", False),
       ("Follow-through", "TLS-RPT", "bad_address", False),
       ("Follow-through", "TLS-RPT", "multiple", False), ("Follow-through", "security.txt location", "legacy_path", False),
       ("Follow-through", "security.txt Canonical", "mismatch", False), ("Follow-through", "security.txt Policy", "present", True),
       ("Follow-through", "Change-password URL", "present", True)]


@pytest.mark.parametrize("area, check, outcome, good", NEW)
def test_the_new_signs(area, check, outcome, good):
    severity = checks.REGISTRY[check].outcomes[outcome].severity
    assert severity == ("pass" if good else "low")
    change = _signed_with_p384 if outcome == "modern" else fx.FIXTURES.get((check, outcome))
    m = _build(change(fx.base()) if change else fx.base())
    signs = [s.good for a in m.areas if a.name == area for s in a.signs if s.check == check]
    if change:
        assert good in signs, signs
    else:                                                       # the example site has it already
        assert signs == [good]


def test_encryption_a_provider_can_switch_on_is_not_software_upkeep():
    area = {label: a for a, label, _good, _bad in maturity.SIGNS}
    for label in ("TLS 1.3", "Post-quantum key exchange", "Mail server post-quantum key exchange"):
        assert area[label] == "Current standards"
    assert "Software upkeep" not in area.values()


def _software_area(d):
    return next(a for a in _build(d).areas if a.name == "Software upkeep")


def test_a_site_that_shows_no_version_is_told_that_is_good():
    d = fx.base()
    for k, field in (("tech_eol", "techs"), ("os_eol", "os_findings"), ("versioned_libs", "libraries")):
        d[k] = {**(d.get(k) or {}), field: []}
    d["versioned_libs"]["vulnerable"] = {"libraries": [], "worst": None, "clean": []}
    d["server_header"] = {**d["server_header"], "x_powered_by": None}
    a = _software_area(d)
    assert a.result == maturity.NOT_RATED and a.why == "The site shows no software version, which is good practice"
    d["tech_eol"]["techs"] = [{"tech": "oddware", "name": "Oddware", "version": "1.2", "eol_status": "unknown"}]
    assert _software_area(d).why == "No software version to check"          # shown, only we have no dates for it
    d["tech_eol"]["techs"] = []
    d["server_header"] = {**d["server_header"], "status_code": 403}         # turned away: nothing was read
    assert _software_area(d).why == "No software version to check"
