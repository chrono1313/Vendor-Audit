"""4.1.66: results about plain HTTP name http:// and https://, not a mix of ports and protocols."""
from vendor_audit import audit_checks as ac
from vendor_audit.checks import http

CHECKS = (http.HttpHttpsRedirect, http.HttpHttpsOnWwwAndApex)


def test_results_name_the_address_and_not_the_port():
    for c in CHECKS:
        for outcome, o in c.outcomes.items():
            assert "port 80" not in o.text.lower(), outcome
        assert "http://" in c.outcomes["refused"].text and "https://" in c.outcomes["refused"].text


def test_the_panel_says_both_were_asked_and_both_answered():
    for c in CHECKS:
        what = c.outcomes["refused"].what
        assert "http:// (port 80) and https:// (port 443)" in what and "Both answered" in what


def test_both_turned_away_is_still_unrated():
    port80 = {"status": "http_error", "status_code": 403}
    found = {f["label"]: f for f in ac.assess_results({
        "server_header": {"status_code": 403}, "http_redirect": port80, "http_redirect_other": port80,
        "ip_routing": {"v4": {"address": "192.0.2.1"}}})}
    for label in ("HTTP→HTTPS redirect", "HTTP→HTTPS on www and apex"):
        assert found[label]["severity"] == "info" and "turned the audit away" in found[label]["text"]
