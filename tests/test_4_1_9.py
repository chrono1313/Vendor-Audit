"""4.1.9 was the Email authentication card's DKIM line. The card went in
4.1.42; the maturity tiles name a problem with a DKIM key instead."""
import evidence_fixtures as fx
import pytest

from vendor_audit import profile
from vendor_audit.report import Report

D = "sample-vendor.example"


def _key(**change):
    return {"algorithm": "rsa", "bits": 2048, "strength": "good", "testing": False, "hashes": None, **change}


@pytest.mark.parametrize("key, area, want, good", [
    (_key(), "Email control", "DKIM keys: strong", True),
    (_key(bits=1024, strength="weak"), "Email control", "DKIM keys: too short", False),
    (_key(testing=True), "Follow-through", "DKIM: left in test mode", False),
    (_key(hashes=["sha1"]), "Email control", "DKIM: a key allows only SHA-1", False)])
def test_a_problem_with_a_dkim_key_is_a_sign(key, area, want, good):
    d = fx.base()
    d["dkim"] = {"checked": ["selector1"], "found": ["selector1"], "worst_strength": key["strength"], "keys": {"selector1": key}}
    m = profile.build(Report(D, D, d, "2026-12-22T16:20:00Z")).maturity
    assert {s.text: s.good for a in m.areas if a.name == area for s in a.signs}.get(want) is good
