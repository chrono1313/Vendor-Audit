"""4.0.3: security.txt, change-password and Global Privacy Control share one
topic, "Well-known addresses", with one Learn page; the old security.txt
page redirects there. The change-password evidence says what was asked
and what each address answered."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

from vendor_audit import audit_records, checks                           # noqa: E402

WELL_KNOWN = {"security.txt", "security.txt location", "security.txt Canonical", "security.txt Policy",
              "Change-password URL", "Global Privacy Control"}


def test_one_topic():
    reg = checks.REGISTRY.values() if isinstance(checks.REGISTRY, dict) else checks.REGISTRY
    got = {c.label for c in reg if c.topic == "well_known"}
    assert got == WELL_KNOWN, got
    assert audit_records.topic_for("Change-password URL") == "well_known"


def test_old_learn_page_redirects():
    from fastapi.testclient import TestClient
    from vendor_audit.web import app as appmod
    with TestClient(appmod.app) as c:
        r = c.get("/learn/security-txt", follow_redirects=False)
        assert r.status_code == 301 and r.headers["location"] == "/learn/well-known"
        page = c.get("/learn/well-known").text
    for label in WELL_KNOWN:
        assert label in page, label


def test_change_password_evidence():
    results = {"change_password": {"outcome": "present", "status": 302, "url": "https://www.a.example/.well-known/change-password",
                                   "location": "https://www.a.example/account/password",
                                   "control_status": 404, "control_location": None}}
    rows = dict(audit_records.evidence_for("Change-password URL", results)[0][1])
    assert rows == {"Asked for": "https://www.a.example/.well-known/change-password",
                    "Answer": "302, redirects to https://www.a.example/account/password",
                    "Made-up address, for comparison": "404, not found"}, rows
