"""4.1.32, 4.1.45: the P-256 certificate authority finding follows the dates:
Low when the certificate expires before browsers block these chains, High when
it doesn't, Critical from the day they do."""
import evidence_fixtures as fx
import pytest

from vendor_audit import audit_checks as ac
from vendor_audit import audit_records as ar
from vendor_audit import checks

P256 = [{"name": "Test CA", "key": "EC P-256", "curve": "P-256"}, {"name": "Test Root", "key": "EC P-384", "curve": "P-384"}]
P384 = P256[1:]


@pytest.mark.parametrize("day, expires, outcome, severity", [
    ("2026-12-22", "2027-03-10", "p256", "low"),
    ("2027-03-01", "2027-03-14", "p256", "low"),
    ("2026-12-22", "2027-03-15", "p256_outlives", "high"),
    ("2026-12-22", "2027-07-03", "p256_outlives", "high"),
    ("2027-03-14", "2027-07-03", "p256_outlives", "high"),
    ("2027-03-15", "2027-07-03", "p256_blocked", "critical"),
    ("2028-01-01", "2028-02-01", "p256_blocked", "critical"),
])
def test_the_rating_follows_the_dates(day, expires, outcome, severity):
    d = fx.base()
    d["tls"] = {**d["tls"], "ca_keys": P256, "ca_keys_read": day, "cert_expires": expires}
    f = next(f for f in ac.assess_results(d) if f["label"] == "Certificate CA key")
    assert (f["outcome"], f["severity"]) == (outcome, severity)
    shown = str(ar.evidence_for("Certificate CA key", d))
    assert expires in shown and "2027-03-15" in shown


@pytest.mark.parametrize("day", ["2026-12-22", "2027-03-01", "2027-06-01"])
def test_other_keys_pass_on_any_date(day):
    assert ac.ca_key_outcome({"ca_keys": P384}, today=day) == "ok"
    assert ac.ca_key_outcome({"ca_keys": None}, today=day) is None


def test_a_saved_scan_is_judged_on_the_day_it_was_made():
    assert ac.ca_key_outcome({"ca_keys": P256, "ca_keys_read": "2026-12-22"}, today="2027-06-01") == "p256"


def test_the_texts_match_the_date():
    texts = {o: checks.REGISTRY["Certificate CA key"].outcomes[o].text for o in ("p256", "p256_outlives", "p256_blocked")}
    assert ac.P256_CA_BLOCKED == "2027-03-15"
    assert "March 15, 2027, after your certificate expires" in texts["p256"]
    assert "March 15, 2027, before your certificate expires" in texts["p256_outlives"]
    assert texts["p256_blocked"].endswith("browsers block your site")
    _what, _why, fix = ar.explanation_for("Certificate CA key", "p256_blocked")
    assert "now" in fix and "Before March" not in fix


def test_every_major_browser_has_the_same_date():
    """Firefox and Apple announced it on December 10, 2026."""
    for label, outcome in (("Certificate CA key", "p256"), ("Certificate key size", "p256"), ("DNSSEC algorithm", "p256"),
                           ("Post-quantum key exchange", "not_offered_p256")):
        why = ar.explanation_for(label, outcome)[1]
        assert "very major browser" in why and "another browser maker" not in why.lower()


@pytest.mark.parametrize("name, outcome", [
    ("sample.gov", "gov"), ("www.sample.gov", "gov"), ("SAMPLE.GOV.", "gov"), ("sample.or.gov", "gov"),
    ("co.sample.or.us", "in_use"),
    ("sample.gov.uk", None), ("samplegov.com", None), ("sample-gov.us", None), ("sample.gov.example.com", None), ("gov", None),
])
def test_a_gov_domain_passes(name, outcome):
    d = fx.base()
    d["redirect"] = {**d["redirect"], "original": name, "final": name, "redirected": False}
    f = next((f for f in ac.assess_results(d) if f["label"] == "US .gov or locality domain"), None)
    assert (f and f["outcome"]) == outcome
    if outcome == "gov":
        assert f["severity"] == "pass" and "only verified US government organizations" in f["text"]
