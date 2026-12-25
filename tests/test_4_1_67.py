"""4.1.67: a site that answers at neither https:// nor http:// isn't told that its visitors' data travels unprotected."""
import socket
import threading
from unittest import mock

import httpx
import pytest

import evidence_fixtures as fx
from vendor_audit import audit_checks as ac, audit_txt_report
from vendor_audit.report import Report

D = "sample-vendor.example"
SILENT = ("silent", "no_answer", "no_website")


def _case(outcome):
    return fx.FIXTURES[("TLS connection", outcome)](fx.base())


def _tls(d):
    return next(f for f in ac.assess_results(d) if f["label"] == "TLS connection")


@pytest.mark.parametrize("https, http, status, outcome", [
    ("ignored", "accepted", "no_answer", "silent"), ("accepted", "ignored", "unreachable", "silent"),
    ("accepted", "accepted", "no_answer", "silent"), ("ignored", "ignored", "unreachable", "no_answer"),
    ("refused", "ignored", "unreachable", "no_answer"), ("refused", "refused", "unreachable", "no_website"),
    (None, None, "unreachable", "no_answer"), ("ignored", None, None, "no_answer")])       # the port 80 check never finished
def test_what_the_ports_did_decides(https, http, status, outcome):
    d = _case("no_answer")
    d["tls"].update(error="timed out", port=https)
    d["http_redirect"] = {"status": status, "port": http}
    f = _tls(d)
    assert (f["outcome"], f["severity"]) == (outcome, "info")


@pytest.mark.parametrize("http, outcome, says", [
    ({"status": "http_available", "status_code": 200}, "no_tls", "travel unprotected"),
    ({"status": "https_only", "redirect_codes": [301]}, "no_tls_no_http", "get an error instead of your site"),
    ({"status": "http_error", "status_code": 404}, "no_tls_no_http", "get an error instead of your site"),
    ({"status": "no_answer", "port": "accepted", "redirect_codes": [301]}, "no_tls_no_http", "get an error")])
def test_still_critical_when_http_answers(http, outcome, says):
    d = _case("no_answer")
    d["http_redirect"] = http
    f = _tls(d)
    assert (f["outcome"], f["severity"]) == (outcome, "critical") and says in f["text"]


def test_an_answer_that_is_not_tls_is_still_critical():
    d = _case("no_website")
    d["tls"].update(error="[SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:1081)", port="accepted")
    assert _tls(d)["outcome"] == "no_tls_no_http"


def test_the_other_form_working_is_rated_as_before():
    d = _case("no_answer")
    d["www_apex_unified"].update(www_final=f"www.{D}", www_final_https=True, www_error=None)
    assert (_tls(d)["outcome"], _tls(d)["severity"]) == ("other_form_works", "high")


def test_no_report_warns_about_plain_http_that_is_not_there():
    for outcome in SILENT + ("no_tls_no_http",):
        md = audit_txt_report.markdown_report(Report(D, D, _case(outcome), "2026-12-25T00:00:00Z"))
        section = md[md.index("## TLS"):] if "## TLS" in md else md
        assert "travels readable" not in section.split("## HTTP")[0] and "pages, passwords and cookies travel" not in md, outcome
        if outcome in SILENT:
            assert "No HTTPS — the TLS" not in md and "Website not reachable" in md, outcome
            assert "HTTPS: none" not in md, outcome
        else:
            assert "HTTPS: none" in md


def test_the_evidence_says_what_each_port_did_and_that_the_other_form_answers():
    d = _case("silent")
    d["cert_variant"] = {"outcome": "covers", "host": f"www.{D}", "error": None}
    md = audit_txt_report.markdown_report(Report(D, D, d, "2026-12-25T00:00:00Z"))
    assert "https:// (port 443): no response to the connection" in md
    assert "http:// (port 80): accepted the connection, then sent nothing" in md
    assert f"www.{D}: answers over HTTPS, with a certificate that covers it" in md


# ── Reading it from real connections ─────────────────────────────────────────

@pytest.mark.parametrize("exc, state", [
    (ConnectionRefusedError(111, "Connection refused"), "refused"), (httpx.ConnectError("[Errno 111] Connection refused"), "refused"),
    (httpx.ConnectTimeout("timed out"), "ignored"), (OSError(113, "No route to host"), "ignored"),
    (httpx.ReadTimeout("The read operation timed out"), "accepted"), (httpx.ReadError("[Errno 104] Connection reset by peer"), "accepted"),
    ("TLS connect timeout after 5s", "ignored"), ("_ssl.c:1081: The handshake operation timed out", "accepted"),
    ("[Errno -3] Temporary failure in name resolution", None), (f"[Errno -2] {D} resolves only to non-public addresses", None)])
def test_port_state(exc, state):
    assert ac.port_state(exc) == state


@pytest.fixture
def listener():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    yield s
    s.close()


@pytest.mark.parametrize("what, state", [("silent", "accepted"), ("closed", "refused"), ("timeout", "ignored")])
def test_check_tls_records_the_port(listener, monkeypatch, what, state):
    monkeypatch.setattr(ac, "_http_timeout", 0.4)
    port, real = listener.getsockname()[1], socket.create_connection
    if what == "silent":
        listener.listen()
    elif what == "closed":
        listener.close()
    connect = mock.Mock(side_effect=TimeoutError("timed out")) if what == "timeout" else \
        lambda _where, timeout=None: real(("127.0.0.1", port), timeout=timeout)
    with mock.patch.object(ac.socket, "create_connection", connect):
        r = ac._check_tls_once(D)
    assert r["error"] and r["port"] == state


@pytest.mark.parametrize("what, state", [("silent", "accepted"), ("hangs up", "accepted"), ("closed", "refused")])
def test_check_http_redirect_records_the_port(listener, monkeypatch, what, state):
    monkeypatch.setattr(ac, "_http_timeout", 0.5)
    monkeypatch.setattr(ac, "_tls", threading.local())
    port = listener.getsockname()[1]
    if what == "closed":
        listener.close()
    else:
        listener.listen()
    if what == "hangs up":
        def hang_up():
            c, _ = listener.accept()
            c.recv(4096)
            c.close()
        threading.Thread(target=hang_up, daemon=True).start()
    r = ac.check_http_redirect(f"127.0.0.1:{port}")
    assert r["port"] == state and r["status"] in ("unreachable", "no_answer") and "HTTP port 80" not in r["detail"]
