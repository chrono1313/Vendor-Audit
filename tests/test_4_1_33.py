"""4.1.33: the SHA-1 signature check can be repeated with openssl and shows
what the server signed with, and a security.txt written as ordinary text isn't
called missing."""
import shutil
import socket
import subprocess
import time
from unittest import mock

import evidence_fixtures as fx
import httpx
import pytest

from vendor_audit import audit_checks as ac
from vendor_audit import audit_records as ar
from vendor_audit import proof, tls_hello

TEXT = ("Vulnerability Reporting\nWe welcome responsible disclosure of security vulnerabilities. Please report "
        "issues to: security@sample-vendor.example\nRequired Information:\nSteps to reproduce\n")
RFC = "Contact: mailto:security@sample-vendor.example\nExpires: 2099-01-01T00:00:00Z\n"
WELL_KNOWN = "/.well-known/security.txt"


def _check(answers):
    def get(url, **_kw):
        status, text = answers.get(httpx.URL(url).path, (404, ""))
        return httpx.Response(status, text=text, request=httpx.Request("GET", url))
    with mock.patch.object(ac, "_http_get", side_effect=get):
        return ac.check_security_txt("sample-vendor.example")


def _outcome(sectxt):
    d = fx.base()
    d["security_txt"] = sectxt
    f = next(f for f in ac.assess_results(d) if f["label"] == "security.txt")
    return f["outcome"], f["severity"]


@pytest.mark.parametrize("text, outcome", [
    (TEXT, "not_rfc9116"),
    ('{"ok":true,"msg":"healthy"}\n' + TEXT, "not_rfc9116"),
    ("<!doctype html><html><body>Our security team: security@sample-vendor.example, report a vulnerability</body></html>",
     "missing"),
    ('{"message": "security issue", "contact": "security@sample-vendor.example"}', "missing"),
    ("OK", "missing"), ("", "missing"),
    ("Security issue reports are welcome.", "missing"),                     # names no contact
])
def test_a_security_txt_written_as_text_is_not_called_missing(text, outcome):
    assert _outcome(_check({WELL_KNOWN: (200, text)})) == (outcome, "low")


def test_a_real_security_txt_still_wins():
    assert _check({WELL_KNOWN: (200, TEXT + RFC)})["present"]


def test_the_other_address_refusing_does_not_hide_it():
    s = _check({WELL_KNOWN: (200, TEXT), "/security.txt": (403, "")})
    assert not s["error"] and _outcome(s)[0] == "not_rfc9116"


def test_the_report_shows_what_came_back():
    assert "Please report issues to" in str(ar.facts_for("security.txt", {"security_txt": _check({WELL_KNOWN: (200, TEXT)})},
                                                         "not_rfc9116"))
    page = _check({WELL_KNOWN: (200, "<html>Welcome</html>")})
    assert "Answered with another page" in str(ar.facts_for("security.txt", {"security_txt": page}, "missing"))


@pytest.fixture(scope="module")
def key(tmp_path_factory):
    if not shutil.which("openssl"):
        pytest.skip("openssl isn't installed")
    d = tmp_path_factory.mktemp("key")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", d / "k.pem", "-out", d / "c.pem",
                    "-days", "2", "-subj", "/CN=localhost"], check=True, capture_output=True)
    return d


@pytest.fixture
def server(key):
    """A local TLS 1.2 server that may sign with the algorithms given."""
    running = []

    def start(sigalgs):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        running.append(subprocess.Popen(
            ["openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-cert", key / "c.pem", "-key", key / "k.pem", "-tls1_2",
             "-cipher", "ECDHE:@SECLEVEL=0", "-sigalgs", sigalgs, "-quiet"],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        for _ in range(50):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    return port
            time.sleep(0.1)
        pytest.skip("openssl s_server didn't start")
    yield start
    for p in running:
        p.kill()
        p.wait()


def _by_hand(port):
    """What the command the report suggests prints."""
    option = proof._TLS_PROBES["TLS 1.2 SHA-1 signatures"][1]
    return subprocess.run(["openssl", "s_client", "-connect", f"127.0.0.1:{port}", *option.split()],
                          input="", capture_output=True, text=True, timeout=20)


def test_the_suggested_command_agrees_with_the_check(server):
    port = server("RSA+SHA256:RSA+SHA1")
    r = tls_hello.sha1_sig_probe("127.0.0.1", port, 5)
    assert (r["result"], r["alg"]) == ("accepted", "SHA-1")
    assert r["reply"].endswith("; it signed the handshake with rsa_pkcs1_sha1")
    assert "Peer signing digest: SHA1" in _by_hand(port).stdout

    port = server("RSA+SHA256:RSA+SHA384")
    assert tls_hello.sha1_sig_probe("127.0.0.1", port, 5)["result"] == "refused"
    done = _by_hand(port)
    assert "Peer signing digest" not in done.stdout
    assert "handshake failure" in done.stderr and "no ciphers available" not in done.stderr
