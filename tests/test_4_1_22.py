"""4.1.22: four rating changes: CORS without credentials, CORS * with
credentials, HSTS without a valid max-age, and CSRF cookies without HttpOnly."""
import httpx
import pytest

import evidence_fixtures as fx
from vendor_audit import audit_checks as ac
from vendor_audit.audit_records import evidence_for
from vendor_audit.audit_render import results_to_csv_row
from vendor_audit.audit_txt_report import markdown_report
from vendor_audit.report import Report

D = "sample-vendor.example"


def _rated(d):
    return {f["label"]: (f["severity"], f["outcome"]) for f in ac.assess_results(d)}


def _report(d):
    return Report(D, D, d, "2026-12-21T00:00:00Z")


def _cors(outcome, credentials, probe):
    d = fx.base()
    d["cors"] = {"outcome": outcome, "details": {probe: credentials}, "error": None}
    return _rated(d)["CORS configuration"]


@pytest.mark.parametrize("credentials, null, echoed", [
    ("true", ("high", "weak_null_origin"), ("high", "weak_reflective")),
    (None, ("low", "null_no_credentials"), ("low", "reflective_no_credentials")),
    ("false", ("low", "null_no_credentials"), ("low", "reflective_no_credentials")),
    ("True", ("low", "null_no_credentials"), ("low", "reflective_no_credentials")),     # browsers want "true"
])
def test_cors_is_high_only_with_credentials(credentials, null, echoed):
    assert _cors("weak_null_origin", credentials, "acac_same_origin_probe") == null
    assert _cors("weak_reflective", credentials, "acac_attacker_probe") == echoed


def test_cors_wildcard_with_credentials_is_low():
    assert _cors("weak_wildcard_with_credentials", "true", "acac_same_origin_probe")[0] == "low"
    assert _cors("public_wildcard", None, "acac_same_origin_probe")[0] == "pass"


@pytest.mark.parametrize("header, counts", [
    ("includeSubDomains; preload", False), ("max-age=", False), ("max-age=one-year", False), ("max-age=-1", False),
    ('max-age="31536000"', True), ("max-age=31536000", True), ("MAX-AGE = 31536000", True),
])
@pytest.mark.parametrize("password", [False, True])
def test_hsts_without_a_valid_max_age_is_no_hsts(header, counts, password):
    d = fx.base()
    d["hsts"] = {"present": True, "header": header, "preloaded": False, "preload_status": "unknown",
                 **ac.hsts_directives(header)}
    d["page_signals"]["a11y"].update(password_forms=[], password_fields=int(password))
    got = _rated(d)
    if counts:
        assert got["HSTS"][0] == "pass" and "HSTS max-age" in got
        return
    assert got["HSTS"] == (("critical", "no_max_age_login") if password else ("high", "no_max_age"))
    # One cause, one finding.
    assert not {"HSTS max-age", "HSTS includeSubDomains", "HSTS preload"} & set(got)
    assert header in str(evidence_for("HSTS", d))
    report = _report(d)
    md = markdown_report(report)
    assert "has no valid max-age, so browsers ignore it" in md and "header not set" not in md
    assert results_to_csv_row(report)["tls_hsts_status"] == "invalid"


def test_hsts_turned_off_is_still_no_hsts():
    d = fx.base()
    d["hsts"] = {**d["hsts"], "max_age": 0, "header": "max-age=0"}
    assert _rated(d)["HSTS"][1] in ("missing", "missing_login")
    assert "max-age=0, which turns HSTS off" in markdown_report(_report(d))


@pytest.mark.parametrize("cookies, expected", [
    (["XSRF-TOKEN"], ("pass", "all_but_csrf")),
    (["csrftoken"], ("pass", "all_but_csrf")),
    (["__Host-XSRF-TOKEN"], ("pass", "all_but_csrf")),
    (["XSRF-TOKEN", "sid"], ("medium", "some_not")),
    (["my_csrftoken_session"], ("medium", "some_not")),
    (["_csrf"], ("medium", "some_not")),              # a secret the server keeps; scripts don't read it
])
def test_csrf_cookies_may_go_without_httponly(cookies, expected):
    r = httpx.Response(200, headers=[("Set-Cookie", f"{n}=1; Path=/; Secure; SameSite=Lax") for n in cookies]
                       + [("Set-Cookie", "session=1; Path=/; Secure; HttpOnly; SameSite=Lax")])
    d = fx.base()
    d["server_header"]["cookies"] = ac._parse_set_cookies(r)
    assert _rated(d)["Cookie HttpOnly"] == expected
    if expected[0] == "pass":
        assert "not counted: a CSRF cookie for your own scripts" in str(evidence_for("Cookie HttpOnly", d))
        assert "missing_httponly" not in markdown_report(_report(d))
