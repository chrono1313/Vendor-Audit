"""4.1.24: a missing intermediate certificate, the certificates on the other
form of the name and on a domain that redirects, servers too old to have been
read right, and what a finding says about software age and deadlines."""
import re
import ssl
from unittest import mock

import pytest

import evidence_fixtures as fx
from vendor_audit import audit_checks as ac
from vendor_audit import audit_records as ar
from vendor_audit import audit_txt_report
from vendor_audit import checks, software_age
from vendor_audit.checks.deadlines import DEADLINES
from vendor_audit.report import Report

D = "sample-vendor.example"


def _rated(d):
    return {f["label"]: (f["severity"], f["outcome"]) for f in ac.assess_results(d)}


# ── A missing intermediate certificate ───────────────────────────────────────

def _chain(scts, *sent, aki="AA", issuer="Example CA R3"):
    """_missing_intermediate for a leaf and the CA certificates sent with it,
    each given as (key identifier, name)."""
    ders = [b"leaf", *(f"ca{i}".encode() for i in range(len(sent)))]
    ca = dict(zip(ders[1:], sent))
    with mock.patch.object(ac, "_cert_scts", return_value=scts), mock.patch.object(ac, "_cert_aki", return_value=aki), \
            mock.patch.object(ac, "_cert_details", return_value={"issuer_cn": issuer}), \
            mock.patch.object(ac, "_cert_ski", side_effect=lambda d: ca[d][0]), \
            mock.patch.object(ac, "_cert_subject_name", side_effect=lambda d: ca[d][1]):
        return ac._missing_intermediate(ders)


def test_only_a_public_cas_missing_certificate_counts():
    logged = [("log", 1)]
    assert _chain(logged) is True
    assert _chain(logged, ("BB", "Something else")) is True
    assert _chain(logged, ("AA", "Example CA R3")) is False         # sent, so its root is the unknown one
    assert _chain([]) is False                                       # a private CA: in no public log
    assert ac._missing_intermediate([]) is False


def test_the_rest_of_the_site_is_read_and_the_chain_rated():
    first = {"error": "x"}
    calls = []

    def once(domain, port=443, ctx=None):
        calls.append(ctx)
        return real(domain, port, ctx)
    real = ac._check_tls_once
    tls = mock.MagicMock()
    tls.version.return_value, tls.getpeercert.return_value = "TLSv1.3", {}
    bad = mock.MagicMock()
    bad.wrap_socket.side_effect = ssl.SSLCertVerificationError("unable to get local issuer certificate")
    good = mock.MagicMock()
    good.wrap_socket.return_value.__enter__.return_value = tls
    failure = {"cert_error_reason": "missing_intermediate", "_leaf": b"leaf",
               "cert_failed_details": {"issuer_cn": "Example CA R3"}}
    with mock.patch.object(ac, "_TLS_CTX", bad), mock.patch.object(ac, "_leaf_trusting_context", return_value=good), \
            mock.patch.object(ac, "_cert_failure", return_value=failure), mock.patch.object(ac, "_cert_scts", return_value=[]), \
            mock.patch.object(ac, "_check_tls_once", side_effect=once), mock.patch.object(ac.socket, "create_connection"):
        first = ac._check_tls_once(D)
    assert calls == [None, good]
    assert first["error"] is None and first["chain_status"] == "incomplete" and first["chain_missing"] == "Example CA R3"
    d = fx.base()
    d["tls"].update(chain_status="incomplete", chain_missing="Example CA R3")
    got = _rated(d)
    assert got["Cert chain completeness"] == ("high", "incomplete") and got["TLS connection"][0] == "pass"
    assert "Example CA R3" in str(ar.evidence_for("Cert chain completeness", d))


def test_the_chain_is_rated_even_when_the_second_pass_fails():
    d = fx.base()
    d["tls"] = {"error": "x", "tls_cert_error": True, "cert_error_reason": "missing_intermediate", "host": f"{D}:443"}
    got = _rated(d)
    assert got["Cert chain completeness"] == ("high", "incomplete") and "TLS connection" not in got


# ── Other names' certificates ────────────────────────────────────────────────

def _presented(names=None, raises=None, reason="untrusted"):
    ctx = mock.MagicMock()
    if raises:
        ctx.wrap_socket.side_effect = raises
    else:
        ctx.wrap_socket.return_value.__enter__.return_value.getpeercert.return_value = {
            "subjectAltName": [("DNS", n) for n in names]}
    return [mock.patch.object(ac, "_has_a_or_aaaa", return_value=True), mock.patch.object(ac, "_TLS_CTX", ctx),
            mock.patch.object(ac.socket, "create_connection"),
            mock.patch.object(ac, "_cert_failure", return_value={"cert_error_reason": reason, "cert_failed_details": {
                "not_after": "2026-01-01T00:00:00Z", "issuer_cn": "Example CA"}})]


def _run(fn, name, **k):
    ps = _presented(**k)
    for p in ps:
        p.start()
    try:
        return fn(name)
    finally:
        for p in ps:
            p.stop()


BAD = ssl.SSLCertVerificationError("certificate verify failed")


@pytest.mark.parametrize("reason, outcome", [
    ("expired", "expired"), ("chain_expired", "expired"), ("self_signed", "untrusted"), ("untrusted", "untrusted"),
    ("not_yet_valid", "untrusted"), ("other", "untrusted"), ("missing_intermediate", None)])
def test_a_certificate_that_fails_on_the_other_form(reason, outcome):
    r = _run(ac.check_cert_covers_variant, D, raises=BAD, reason=reason)
    assert r["outcome"] == outcome and r["host"] == f"www.{D}" and r["issuer"] == "Example CA"
    d = fx.base()
    d["cert_variant"] = r
    assert _rated(d).get("Cert covers www variant") == (("high", outcome) if outcome else None)
    # One cause, one finding: the audited name's certificate fails too.
    d["tls"] = {"error": "x", "tls_cert_error": True, "cert_error_reason": reason, "host": f"{D}:443"}
    assert "Cert covers www variant" not in _rated(d)


@pytest.mark.parametrize("kw, outcome, severity", [
    ({"names": ["old-vendor.example"]}, "valid", "pass"), ({"names": ["host.example"]}, "no_match", "high"),
    ({"raises": BAD, "reason": "expired"}, "expired", "high"), ({"raises": BAD}, "untrusted", "high"),
    ({"raises": ConnectionRefusedError()}, "no_https", "medium"), ({"raises": ssl.SSLError("handshake")}, "no_https", "medium"),
    ({"raises": TimeoutError()}, None, None)])
def test_the_domain_that_redirects(kw, outcome, severity):
    r = _run(ac.check_redirecting_cert, "old-vendor.example", **kw)
    assert r["outcome"] == outcome
    d = fx.base()
    d["redirecting_cert"] = r
    assert _rated(d).get("Redirecting domain certificate") == ((severity, outcome) if outcome else None)


# ── Very old servers ─────────────────────────────────────────────────────────

def test_servers_without_secure_renegotiation_are_connected_to():
    for ctx in (ac.browser_like_context(), ac._TLS_CTX, ac._unverified_context(),
                ac._probe_context(ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2, "kRSA:@SECLEVEL=0")):
        assert ctx.options & ssl.OP_LEGACY_SERVER_CONNECT


@pytest.mark.parametrize("reason, result", [
    ("DH_KEY_TOO_SMALL", "accepted"), ("EE_KEY_TOO_SMALL", "accepted"), ("CA_MD_TOO_WEAK", "accepted"),
    ("TLSV1_ALERT_PROTOCOL_VERSION", "refused"), ("SSLV3_ALERT_HANDSHAKE_FAILURE", "refused")])
def test_a_handshake_this_side_ends_was_accepted(reason, result):
    # OpenSSL 0.9.8 took TLS 1.0 with a 512-bit key exchange, and passed.
    e = ssl.SSLError(1, reason)
    e.reason = reason
    ctx = mock.MagicMock()
    ctx.wrap_socket.side_effect = e
    with mock.patch.object(ac.socket, "create_connection"):
        assert ac._tls_probe(D, 443, ctx) == result


def test_a_site_with_only_old_tls_is_not_called_unconfigured():
    d = fx.FIXTURES[("TLS connection", "old_tls_only")](fx.base())
    assert _rated(d)["TLS connection"] == ("critical", "old_tls_only")
    d["tls_legacy"].update(tls1_0="refused", tls1_1="refused")
    assert _rated(d)["TLS connection"] == ("critical", "handshake_refused")


# ── Software age ─────────────────────────────────────────────────────────────

SHA1 = ("TLS 1.2 SHA-1 signatures", "accepted")


def _with(server=None, cdn=None, version="TLSv1.2", **legacy):
    return {"server_header": {"server": server, "cdn": cdn}, "tls": {"version": version}, "tls_legacy": legacy}


def test_a_version_carries_its_end_of_life_date():
    note = software_age.clue(*SHA1, _with("nginx"))
    assert note == (
        "This points to OpenSSL 1.1.1 (end of life September 11, 2023) or older, if the server uses OpenSSL at its "
        "default settings, as nginx and Apache usually do. OpenSSL 3.0 (released September 2021, end of life September "
        "7, 2026) turned off SHA-1 signatures. Some Linux distributions still patch 1.1.1.")
    assert "Windows" not in note
    assert "OpenSSL 1.0.2 (end of life December 31, 2019) or older" in software_age.clue(
        "Extended master secret", "missing", _with())


def test_what_else_the_server_does_narrows_it_down():
    assert "This server also supports TLS 1.3, so it points to OpenSSL 1.1.1 (end of life September 11, 2023), if" in \
        software_age.clue(*SHA1, _with(version="TLSv1.3"))
    note = software_age.clue("Obsolete ciphers", "3des", _with("Apache", version="TLSv1.3"))
    assert "either someone turned 3DES back on, or the server doesn't use OpenSSL" in note and "points to" not in note
    assert "needs OpenSSL 1.1.1 (end of life September 11, 2023) or newer" in note


def test_the_note_fits_who_answers_the_connection():
    assert "Example CDN answers the connections" in software_age.clue(*SHA1, _with("nginx", cdn="Example CDN"))
    assert software_age.clue(*SHA1, _with("LiteSpeed")) is None         # not OpenSSL
    iis = software_age.clue("TLS 1.3", "tls_1_2", _with("Microsoft-IIS/10.0"))
    assert "Windows Server 2019 (supported until January 9, 2029) or older" in iis and "OpenSSL" not in iis
    both = software_age.clue("TLS 1.3", "tls_1_2", _with())
    assert "OpenSSL 1.1.0" in both and "Windows Server 2019" in both
    assert "isn't the likely cause" in software_age.clue("Secure renegotiation", "insecure", _with("nginx"))


def test_mail_servers_by_their_greeting():
    def note(banner):
        return software_age.clue("STARTTLS-MX", "tls_1_2", {"starttls_mx": {"results": {
            "mx1.sample-vendor.example": {"tls_version": "TLSv1.2", "banner": banner}}}})
    assert "if the mail server uses OpenSSL" in note("220 mx1 ESMTP Postfix") and "nginx" not in note("220 mx1 ESMTP Postfix")
    assert note("220 mx1 Microsoft ESMTP MAIL Service ready").startswith("On Windows, this means Windows Server 2019")
    assert note("220 mx1 ESMTP") is None


def test_the_note_is_shown_and_never_rated():
    d = fx.FIXTURES[SHA1](fx.base())
    d["server_header"].update(server="nginx", cdn=None)
    assert "end of life September 11, 2023" in str(ar.evidence_for(SHA1[0], d, SHA1[1]))
    assert "end of life" not in str(ar.evidence_for(SHA1[0], d))
    # The text report has the same note, once, and the deadline.
    d["hsts"] = {"present": False}
    text = " ".join(audit_txt_report.render_markdown(Report(D, D, d, "2026-12-21T00:00:00+00:00")).split())
    detail = text[:text.find("Questions and answers")]
    assert detail.count("points to OpenSSL 1.1.1 (end of life") == 1
    assert "by December 31, 2016 (OMB M-15-13)" in detail


def test_every_note_can_be_written():
    for (label, outcome) in software_age._CLUES:
        assert outcome in checks.REGISTRY[label].outcomes, (label, outcome)
        d = fx.FIXTURES.get((label, outcome), lambda r: r)(fx.base())
        d["server_header"].update(server=None, cdn=None)
        note = software_age.clue(label, outcome, d)
        assert note is None or (note.endswith(".") and "None" not in note), note


def _texts():
    for c in checks.REGISTRY.values():
        for part in (c.explanation or (), *((o.text, *(o.explanation or ())) for o in c.outcomes.values())):
            yield from part


def test_versions_in_the_texts_have_the_dates_in_the_data():
    data = {"OpenSSL": ac.TECH_EOL["openssl"]["releases"], "Windows Server": ac.OS_EOL["windows-server"]["releases"]}
    seen = 0
    for text in _texts():
        for m in re.finditer(r"(OpenSSL has[^.]*? since|OpenSSL|Windows Server) (\d[\d.]*\d)(.{0,80})", text):
            product = "OpenSSL" if m[1].startswith("OpenSSL") else m[1]
            life = re.search(r"(end of life|supported until) (\w+ \d+, \d{4})", m[3])
            assert life, f"no end-of-life date: {m[0]}"
            eol = data[product][m[2]]["eol"]
            seen += 1
            if life[1] == "end of life":
                assert life[2] == software_age.long_date(eol), m[0]
            else:
                assert eol > ac._eol_today(), f"no longer supported: {m[0]}"
    assert seen >= 4
    # "Every older OpenSSL is past its end of life" (Post-quantum key exchange)
    assert all(r["eol"] < ac._eol_today() for v, r in data["OpenSSL"].items() if ac._vtuple(v) < (3, 5))


# ── Deadlines ────────────────────────────────────────────────────────────────

def test_deadlines_name_real_outcomes_and_their_source():
    for label, rows in DEADLINES.items():
        for d in rows:
            assert d.outcomes and set(d.outcomes) <= set(checks.REGISTRY[label].outcomes), (label, d.outcomes)
            assert d.source.startswith("https://") and re.search(r"\b20\d\d\b", d.text) and d.text.endswith(".")
            assert all(checks.REGISTRY[label].outcomes[o].severity != "pass" for o in d.outcomes), label


def test_a_deadline_ends_why_it_matters():
    why = ar.explanation_for("TLS 1.3", "tls_1_2")[1]
    assert "In December 2026 the NSA told US national security systems to move to TLS 1.3 where possible." in why
    assert why.endswith("only until the end of 2031 (TR-02102-2).")
    assert "January 1, 2024 (SP 800-52 Rev. 2)" in why and "January 2, 2030 (OMB M-26-15)" in why
    assert "January 1, 2024" not in ar.explanation_for("TLS 1.3", "negotiated")[1]
    assert "p=reject by October 16, 2018" in ar.explanation_for("DMARC policy", "none")[1]
    assert "5,000" not in ar.explanation_for("DMARC policy", "none")[1]       # p=none meets that one


