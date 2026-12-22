"""4.1.28: a site without TLS 1.3 is a High finding, and the TLS 1.2 and 1.3
texts say why: older software, no post-quantum protection, and defaults that
need hardening."""
import evidence_fixtures as fx

from vendor_audit import audit_checks as ac
from vendor_audit import audit_records as ar
from vendor_audit import checks


def _finding(label, version):
    d = fx.base()
    d["tls"] = {**d["tls"], "version": version}
    return next(f for f in ac.assess_results(d) if f["label"] == label)


def test_no_tls_1_3_is_high():
    f = _finding("TLS 1.3", "TLSv1.2")
    assert (f["severity"], f["outcome"]) == ("high", "tls_1_2")
    assert f["text"].startswith("Your site doesn't support TLS 1.3, which every major browser has had since January 2020")
    assert "older software" in f["text"] and "never get post-quantum protection" in f["text"]
    assert "still secure" not in f["text"]


def test_accepting_tls_1_2_beside_1_3_is_not_a_finding():
    f = _finding("TLS 1.3", "TLSv1.3")
    assert (f["severity"], f["text"]) == ("pass", "Your site supports TLS 1.3")


def test_the_text_says_how_to_keep_tls_1_2():
    _what, why, fix = ar.explanation_for("TLS 1.3", "tls_1_2")
    assert "RFC 9851" in why and "default settings" in why
    assert "You can keep TLS 1.2 on for older clients, but harden it" in fix and "RFC 10015" in fix
    # A version is cited with its end of life.
    assert "1.1.1 reached end of life September 11, 2023" in fix and "supported until October 14, 2031" in fix


def test_static_rsa_cites_the_rfc_that_forbids_it():
    _what, why, fix = ar.explanation_for("Forward secrecy", "static_rsa")
    assert "RFC 10015" in why and "DHE)" not in fix
    assert checks.REGISTRY["Forward secrecy"].outcomes["static_rsa"].severity == "medium"


def test_post_quantum_names_the_federal_date():
    for outcome in ("not_offered", "not_offered_p256", "not_offered_x25519"):
        assert "December 31, 2030" in ar.explanation_for("Post-quantum key exchange", outcome)[1]
    assert "December 31, 2030" not in ar.explanation_for("Post-quantum key exchange", "offered")[1]


def test_mail_servers_keep_their_rating():
    o = checks.REGISTRY["STARTTLS-MX"].outcomes["tls_1_2"]
    assert o.severity == "low" and "never get post-quantum protection" in o.text
