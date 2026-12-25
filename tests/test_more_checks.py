#!/usr/bin/env python3
"""Checks added in 3.5.17.

  - tls_hello.py, the hand-built ClientHello probes: against fake servers
    that send exact replies (a ServerHello choosing RC4 or 3DES, a
    HelloRetryRequest, an alert, a dropped connection, garbage), and
    against a real TLS server run by this Python's OpenSSL
  - obsolete ciphers, CBC suites and post-quantum key exchange, rated
  - mail server certificates, with DANE exempting self-signed ones
  - wildcard DNS, DMARC alignment, Cache-Control on cookie responses
  - known-vulnerable libraries from the retire.js data
  - image alt text, form labels, third-party scripts

Run:  python3 tests/test_more_checks.py
"""
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
from datetime import date
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from vendor_audit import audit_checks as ac           # noqa: E402
from vendor_audit.report import Report  # noqa: E402
from vendor_audit import audit_records                # noqa: E402
from vendor_audit import tls_hello as th              # noqa: E402
from test_new_checks import everything as sample      # noqa: E402 — every check's data

_failures = []


def check(cond, msg):
    if not cond:
        _failures.append("  FAIL " + msg)


def findings(results):
    return {f["label"]: (f["severity"], f.get("outcome")) for f in ac.assess_results(results)}


# ── Fake TLS servers ─────────────────────────────────────────────────────────

def _server_hello(cipher, *, version=th.TLS12, random=None, exts=b""):
    body = (struct.pack("!H", version) + (random or os.urandom(32)) + b"\x00"
            + struct.pack("!H", cipher) + b"\x00" + struct.pack("!H", len(exts)) + exts)
    hs = b"\x02" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


def _hrr(group):
    exts = (struct.pack("!HH", 0x002B, 2) + struct.pack("!H", th.TLS13)
            + struct.pack("!HH", 0x0033, 2) + struct.pack("!H", group))
    return _server_hello(0x1301, random=th.HRR_RANDOM, exts=exts)


ALERT = b"\x15\x03\x03\x00\x02\x02\x28"           # fatal handshake_failure


def fake_server(reply):
    """A one-shot server on 127.0.0.1 that reads the ClientHello and sends
    `reply` (bytes, a callable(hello) → bytes, or None to just close)."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(4)
    got = {}

    def serve():
        try:
            c, _ = s.accept()
            c.settimeout(2)
            hello = c.recv(65536)
            got["hello"] = hello
            data = reply(hello) if callable(reply) else reply
            if data:
                c.sendall(data)
            c.close()
        except OSError:
            pass
        finally:
            s.close()
    threading.Thread(target=serve, daemon=True).start()
    return s.getsockname()[1], got


def _offered_suites(hello):
    """The cipher suites in a ClientHello record."""
    body = hello[9:]
    i = 2 + 32
    i += 1 + body[i]
    n = struct.unpack("!H", body[i:i + 2])[0]
    return [struct.unpack("!H", body[i + 2 + k:i + 4 + k])[0] for k in range(0, n, 2)]


def test_client_hello_shape():
    h = th.client_hello("example.com", th.DES3_SUITES)
    check(h[0] == 22 and h[5] == 1, "a handshake record holding a ClientHello")
    check(struct.unpack("!H", h[3:5])[0] == len(h) - 5, "record length matches")
    check(_offered_suites(h) == th.DES3_SUITES, "offers exactly the suites asked about")
    check(b"example.com" in h, "names the server (SNI)")
    check(b"example.com" not in th.client_hello("192.0.2.1", th.RC4_SUITES) and
          b"192.0.2.1" not in th.client_hello("192.0.2.1", th.RC4_SUITES), "no SNI for an address")
    h13 = th.client_hello("example.com", th.TLS13_SUITES, tls13=True, groups=list(th.PQ_GROUPS))
    check(_offered_suites(h13) == th.TLS13_SUITES, "TLS 1.3 hello offers the TLS 1.3 suites")
    check(struct.pack("!HH", 0x0033, 2) + b"\x00\x00" in h13, "TLS 1.3 hello sends an empty key_share")
    check(struct.pack("!H", 0x11EC) in h13, "TLS 1.3 hello offers X25519MLKEM768")


def test_probe_replies():
    port, got = fake_server(lambda hello: _server_hello(0x000A))
    r = th.cipher_probe("127.0.0.1", th.DES3_SUITES, port)
    check(r.pop("reply") == "ServerHello: TLSv1.2, TLS_RSA_WITH_3DES_EDE_CBC_SHA", "the server's answer")      # 4.1.21
    check(r == {"result": "accepted", "suite": "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "version": "TLSv1.2"},
          f"a ServerHello choosing 3DES is accepted: {r}")
    check(_offered_suites(got.get("hello", b"\x00" * 64)) == th.DES3_SUITES, "the server saw only 3DES suites")

    port, _ = fake_server(_server_hello(0xC011, version=0x0301))
    r = th.cipher_probe("127.0.0.1", th.RC4_SUITES, port)
    check(r["result"] == "accepted" and r["version"] == "TLSv1.0" and "RC4" in r["suite"],
          f"RC4 chosen at TLS 1.0 is accepted: {r}")

    port, _ = fake_server(_server_hello(0x1301))
    check(th.cipher_probe("127.0.0.1", th.RC4_SUITES, port)["result"] == "unreachable",
          "a suite we did not offer is not determined, not accepted")
    port, _ = fake_server(ALERT)
    check(th.cipher_probe("127.0.0.1", th.RC4_SUITES, port)["result"] == "refused", "an alert is refused")
    port, _ = fake_server(None)
    check(th.cipher_probe("127.0.0.1", th.RC4_SUITES, port)["result"] == "refused", "closing is refused")
    port, _ = fake_server(b"HTTP/1.1 400 Bad Request\r\n\r\n")
    check(th.cipher_probe("127.0.0.1", th.RC4_SUITES, port)["result"] == "unreachable",
          "a reply that isn't TLS is not determined")

    # A ServerHello split across two records still parses.
    whole = _server_hello(0xC012)
    split = (b"\x16\x03\x03\x00\x0a" + whole[5:15] + b"\x16\x03\x03"
             + struct.pack("!H", len(whole) - 15) + whole[15:])
    port, _ = fake_server(split)
    check(th.cipher_probe("127.0.0.1", th.DES3_SUITES, port)["result"] == "accepted",
          "a ServerHello split across records")

    port, _ = fake_server(_hrr(0x11EC))
    check(th.pq_probe("127.0.0.1", port) == {
        "result": "offered", "group": "X25519MLKEM768",
        "reply": "HelloRetryRequest: TLSv1.3, TLS_AES_128_GCM_SHA256, key exchange X25519MLKEM768"},
          "a HelloRetryRequest for X25519MLKEM768 is offered")
    port, _ = fake_server(_hrr(0x001D))
    check(th.pq_probe("127.0.0.1", port)["result"] == "not_offered", "a retry for x25519 is not PQ")
    port, _ = fake_server(ALERT)
    check(th.pq_probe("127.0.0.1", port)["result"] == "not_offered", "an alert: not offered")

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    closed = s.getsockname()[1]
    s.close()
    check(th.cipher_probe("127.0.0.1", th.CBC_SUITES, closed)["result"] == "unreachable",
          "nothing listening is not determined")


def _real_server(ctx):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(8)
    stop = threading.Event()

    def serve():
        s.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = s.accept()
            except OSError:
                continue
            try:
                c.settimeout(2)
                with ctx.wrap_socket(c, server_side=True):
                    pass
            except (OSError, ssl.SSLError):
                pass
        s.close()
    threading.Thread(target=serve, daemon=True).start()
    return s.getsockname()[1], stop


def test_against_real_openssl():
    """This Python's OpenSSL as the server: what it accepts is known."""
    with tempfile.TemporaryDirectory() as d:
        key, cert = os.path.join(d, "k.pem"), os.path.join(d, "c.pem")
        try:
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                            "-out", cert, "-days", "1", "-subj", "/CN=localhost"],
                           check=True, capture_output=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            print("       (skipped: no openssl command)")
            return
        default = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        default.load_cert_chain(cert, key)
        aead = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        aead.load_cert_chain(cert, key)
        aead.maximum_version = ssl.TLSVersion.TLSv1_2
        aead.set_ciphers("ECDHE+AESGCM")
        p1, s1 = _real_server(default)
        p2, s2 = _real_server(aead)
        try:
            for suites, what in ((th.RC4_SUITES, "RC4"), (th.DES3_SUITES, "3DES")):
                check(th.cipher_probe("127.0.0.1", suites, p1)["result"] == "refused",
                      f"OpenSSL refuses {what}")
            r = th.cipher_probe("127.0.0.1", th.CBC_SUITES, p1)
            check(r["result"] == "accepted" and "CBC" in (r["suite"] or ""),
                  f"OpenSSL's default list accepts a CBC suite in TLS 1.2: {r}")
            check(th.cipher_probe("127.0.0.1", th.CBC_SUITES, p2)["result"] == "refused",
                  "an AES-GCM-only server refuses CBC")
            pq = th.pq_probe("127.0.0.1", p1)["result"]
            want = "offered" if ssl.OPENSSL_VERSION_INFO[:2] >= (3, 5) else "not_offered"
            check(pq == want, f"{ssl.OPENSSL_VERSION}: post-quantum {pq}, want {want}")
            check(th.pq_probe("127.0.0.1", p2)["result"] == "not_offered", "a TLS 1.2-only server: no PQ")
        finally:
            s1.set()
            s2.set()


def test_cipher_and_pq_ratings():
    base = sample()
    for legacy, label, want in (
            ({"rc4": "accepted", "des3": "accepted"}, "Obsolete ciphers", ("high", "rc4")),
            ({"rc4": "refused", "des3": "accepted"}, "Obsolete ciphers", ("high", "3des")),
            ({"rc4": "refused", "des3": "refused"}, "Obsolete ciphers", ("pass", "refused")),
            ({"rc4": "refused", "des3": "unreachable"}, "Obsolete ciphers", None),
            ({"cbc": "accepted"}, "TLS 1.2 CBC ciphers", ("low", "cbc")),
            ({"cbc": "refused"}, "TLS 1.2 CBC ciphers", ("pass", "aead_only")),
            ({"cbc": "unreachable"}, "TLS 1.2 CBC ciphers", None),
            ({"pq": "offered"}, "Post-quantum key exchange", ("pass", "offered")),
            ({"pq": "not_offered"}, "Post-quantum key exchange", ("low", "not_offered"))):   # 3.5.33: was info
        d = dict(base, tls_legacy={**base.get("tls_legacy", {}), **legacy})
        got = findings(d).get(label)
        check(got == want, f"{label} for {legacy}: {got}, want {want}")


def test_mail_server_certificates():
    def mx(**hosts):
        return {"mx_count": len(hosts), "results": hosts}
    ok = {"tls_version": "TLSv1.3", "cert_verified": True, "cert_remaining_pct": 60.0}
    bad = {"tls_version": "TLSv1.2", "cert_verified": False, "cert_verify_reason": "self_signed"}
    old = {"tls_version": "TLSv1.3", "cert_verified": True, "cert_remaining_pct": 4.0}
    gone = {"tls_version": None, "error": "timed out"}
    o = ac._mail_cert_outcome
    check(o(mx(a=ok, b=ok), {}) == "valid", "all valid")
    check(o(mx(a=ok, b=bad), {}) == "invalid", "one self-signed is invalid")
    check(o(mx(a=ok, b=bad), {"with_tlsa": ["b"]}) == "valid", "self-signed with a TLSA record is fine (RFC 7672)")
    check(o(mx(a=old), {}) == "renewal_overdue", "4% left is overdue")
    check(o(mx(a=gone), {}) is None, "nothing probed: not rated")
    d = dict(sample(), starttls_mx={"mx_count": 1, "results": {"mx.example.com": dict(bad, error=None)}})
    check(findings(d).get("Mail server certificates") == ("high", "invalid"), "rated high")


def test_wildcard_dns():
    def fake(answers):
        return lambda name, rtype, lifetime=None, **_kw: answers.get(rtype, [])
    with mock.patch.object(ac, "resolve", side_effect=fake({"A": ["192.0.2.7"]})):
        r = ac.check_wildcard_dns("example.com")
    check(r["wildcard"] is True and r["addresses"] == ["192.0.2.7"] and r["name"].endswith(".example.com"),
          f"an answer for a random name is a wildcard: {r}")
    with mock.patch.object(ac, "resolve", side_effect=fake({})):
        check(ac.check_wildcard_dns("example.com")["wildcard"] is False, "no answer: no wildcard")
    with mock.patch.object(ac, "resolve", side_effect=fake({"A": ["ERROR:timeout"], "AAAA": ["ERROR:timeout"]})):
        check(ac.check_wildcard_dns("example.com")["wildcard"] is None, "both lookups failed: unknown")
    with mock.patch.object(ac, "resolve", side_effect=fake({})):
        a, b = ac.check_wildcard_dns("example.com")["name"], ac.check_wildcard_dns("example.com")["name"]
    check(a != b, "a different random name each time")
    for w, want in ((True, ("info", "wildcard")), (False, ("pass", "none")), (None, None)):
        d = dict(sample(), wildcard_dns={"wildcard": w, "name": "x", "addresses": []})
        check(findings(d).get("Wildcard DNS") == want, f"wildcard={w}: {findings(d).get('Wildcard DNS')}")


def test_dmarc_alignment():
    p = ac._parse_dmarc_record
    check(p("v=DMARC1; p=reject")["adkim"] == "r" and p("v=DMARC1; p=reject")["aspf"] == "r", "relaxed by default")
    r = p("v=DMARC1; p=reject; adkim=s; ASPF=S")
    check(r["adkim"] == "s" and r["aspf"] == "s", "strict, any case")
    base = sample()
    for tags, want in ((("s", "s"), ("pass", "strict")), (("s", "r"), ("info", "mixed")),
                       (("r", "r"), ("info", "relaxed"))):
        d = dict(base, dmarc={"present": True, "policy": "reject", "pct": 100, "sp": None, "rua": [],
                              "ruf": [], "record": "v=DMARC1; p=reject", "adkim": tags[0], "aspf": tags[1]})
        check(findings(d).get("DMARC alignment") == want, f"alignment {tags}: {findings(d).get('DMARC alignment')}")
    # 3.5.19: a domain that sends no mail (SPF "-all" only, no DKIM key) has nothing to align.
    rec = {"present": True, "policy": "reject", "pct": 100, "sp": None, "rua": [], "ruf": [],
           "record": "v=DMARC1; p=reject", "adkim": "r", "aspf": "r"}
    no_mail = dict(base, dmarc=rec, spf=dict(base["spf"], status="null_sender", record="v=spf1 -all"),
                   dkim=dict(base.get("dkim") or {}, found=[], checked=["selector1"]))
    check("DMARC alignment" not in findings(no_mail), "no mail sent: alignment not listed")
    from vendor_audit import audit_txt_report as atr
    data = Report("example.com", "example.com", no_mail, "2026-11-28T00:00:00Z", "3.5.19")
    check("Relaxed alignment for" not in atr.strip_tags(atr.render_detail_sections(data)),
          "no mail sent: no alignment line in the report")
    signs = dict(no_mail, dkim=dict(no_mail["dkim"], found=["selector1"]))
    check(findings(signs).get("DMARC alignment") == ("info", "relaxed"),
          "SPF -all but DKIM-signed mail (sent through a provider): still listed")


def test_cache_control_on_cookies():
    s = ac._shared_cacheable
    check(not s({"cache_control": "private, max-age=600"}), "private")
    check(not s({"cache_control": "no-store"}), "no-store")
    check(not s({"cache_control": "public, no-cache"}), "no-cache: every reuse revalidates")
    check(s({"cache_control": "public"}), "public")
    check(s({"cache_control": "s-maxage=60"}), "s-maxage")
    check(s({"cache_control": "max-age=300"}), "max-age above 0")
    check(not s({"cache_control": "max-age=0"}), "max-age=0")
    check(not s({}), "no Cache-Control and no Expires: not explicitly cacheable")
    check(s({"expires": "Wed, 01 Jan 2031 00:00:00 GMT", "date": "Fri, 27 Nov 2026 00:00:00 GMT"}),
          "a future Expires")
    check(not s({"expires": "Thu, 19 Nov 1981 08:52:00 GMT", "date": "Fri, 27 Nov 2026 00:00:00 GMT"}),
          "a past Expires (PHP's default)")
    check(not s({"cache_control": "max-age=0", "expires": "Wed, 01 Jan 2031 00:00:00 GMT"}),
          "max-age wins over Expires")
    base = sample()
    srv = dict(base["server_header"], cookies=[{"name": "sid", "secure": True, "httponly": True, "samesite": "Lax",
                                                "path": "/", "domain": None, "infra": False, "issues": []}])
    for cc, want in (("public, max-age=3600", ("low", "shared_cacheable")), ("private", ("pass", "not_shared"))):
        d = dict(base, server_header=dict(srv, cache_control=cc))
        check(findings(d).get("Cache-Control on cookie responses") == want, f"{cc}: {findings(d)}")
    d = dict(base, server_header=dict(srv, cookies=[dict(srv["cookies"][0], infra=True)], cache_control="public"))
    check("Cache-Control on cookie responses" not in findings(d), "only CDN cookies: not rated")


def test_vulnerable_libraries():
    v = ac.check_vulnerable_libraries
    r = v('<script src="https://code.jquery.com/jquery-3.4.1.min.js"></script>')
    libs = {(x["library"], x["version"]): x for x in r["libraries"]}
    check(list(libs) == [("jquery", "3.4.1")], f"jQuery 3.4.1 from its file name, once: {list(libs)}")
    cves = {c for x in libs.get(("jquery", "3.4.1"), {}).get("vulnerabilities", []) for c in x["cve"]}
    check({"CVE-2020-11022", "CVE-2020-11023"} <= cves, f"jQuery 3.4.1's htmlPrefilter XSS CVEs: {cves}")
    check(r["worst"] == "medium", f"worst is medium: {r['worst']}")
    check(v('<script src="https://code.jquery.com/jquery-3.5.0.min.js"></script>')["libraries"] == [],
          "jQuery 3.5.0 fixed them")
    check(v("", [("jquery", "1.9.1")])["libraries"], "versions from the page patterns count too")
    check(v("", [("underscore", "1.12.0")])["libraries"][0]["library"] == "underscore.js", "names mapped to retire.js's")
    check(v("", [("ckeditor", "41.0.0")])["libraries"] == [] or
          v("", [("ckeditor", "41.0.0")])["libraries"][0]["library"] == "ckeditor5", "CKEditor 5 judged as ckeditor5")
    check(v("<p>no scripts</p>") == {"libraries": [], "worst": None, "clean": []}, "nothing found")
    c = ac._version_cmp
    check(c("1.9.0b1", "1.9.0") < 0 and c("3.5", "3.5.0") == 0 and c("3.10.0", "3.9.9") > 0
          and c("2.0.0-rc.1", "2.0.0") < 0, "version order")
    check(ac._clean_version("3.4.1.min") == "3.4.1" and ac._clean_version("3.4.1.slim.min") == "3.4.1",
          "build words dropped")
    full = sample()
    check(findings(full).get("Known-vulnerable libraries", (None,))[0] in ("low", "medium", "high"),
          "the sample's jQuery 1.9.1 is rated")
    d = dict(full, versioned_libs={"libraries": [], "any_eol": False,
                                   "vulnerable": {"libraries": [], "worst": None}})
    check(findings(d).get("Known-vulnerable libraries") == ("pass", "none"), "none found: pass")


def test_vulnerability_data():
    data = ac.LIBRARY_VULNS
    check(len(data) > 50 and "jquery" in data, f"retire.js data loaded ({len(data)} libraries)")
    check(all(x.get("below") for lib in data.values() for x in lib["vulnerabilities"]), "every entry has 'below'")
    check(all(x["severity"] in ("low", "medium", "high", "critical") for lib in data.values()
              for x in lib["vulnerabilities"]), "known severities")
    import json
    meta = json.load(open(ac._LIBRARY_VULNS_PATH, encoding="utf-8"))
    age = (date.today() - date.fromisoformat(meta["_generated_on"])).days
    check(age <= 365, f"library_vulns.json is {age} days old — run: python3 tools/update_vuln_data.py")


def test_page_checks():
    base = sample()
    page = dict(base.get("page_signals") or {"parsed": True})
    for a11y, label, want in (({"images_total": 5, "images_missing_alt": 0}, "Image alt text", ("pass", "all")),
                              ({"images_total": 5, "images_missing_alt": 2}, "Image alt text", ("low", "missing")),
                              ({"images_total": 0, "images_missing_alt": 0}, "Image alt text", None),
                              ({"inputs_total": 3, "inputs_unlabeled": 1}, "Form labels", ("low", "missing")),
                              ({"inputs_total": 0, "inputs_unlabeled": 0}, "Form labels", None)):
        d = dict(base, page_signals=dict(page, a11y={**page.get("a11y", {}), **a11y}))
        check(findings(d).get(label) == want, f"{label} {a11y}: {findings(d).get(label)}")
    html = ('<script src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>'
            '<script src="/js/app.js"></script><script src="https://cdn.example.com/x.js"></script>')
    p = ac.check_page_security_signals(html, "https://example.com/", "example.com")
    check(p["third_party_script_origins"] == ["www.googletagmanager.com"],
          f"other sites' scripts, not the site's own subdomains: {p['third_party_script_origins']}")
    d = dict(base, page_signals=p)
    check(findings(d).get("Third-party scripts") == ("info", "listed"), "listed as info")
    # 3.5.20: what counts as a label.
    a11y = lambda html: ac.check_page_security_signals(html, "https://example.com/", "example.com")["a11y"]  # noqa: E731
    for html, total, unlabeled, what in (
            ('<label><input type="checkbox" name="d"> Deep</label>', 1, 0, "a label wrapped around the field"),
            ('<input id="q" name="q"><label for="q">Search</label>', 1, 0, "a label for= after the field"),
            ('<input name="q" aria-label="Search">', 1, 0, "aria-label"),
            ('<input name="q" title="Search">', 1, 0, "title"),
            ('<input name="q" placeholder="Search">', 1, 1, "a placeholder is not a label"),
            ('<label>Name</label><input name="n">', 1, 1, "a label that wraps nothing labels nothing"),
            ('<textarea name="t"></textarea><select name="s"></select>', 2, 2, "textarea and select count"),
            ('<input type="hidden" name="h"><input type="submit" value="Go">', 0, 0, "hidden and submit need none")):
        got = a11y(html)
        check((got["inputs_total"], got["inputs_unlabeled"]) == (total, unlabeled),
              f"{what}: {got['inputs_total']} fields, {got['inputs_unlabeled']} unlabeled; want {total}, {unlabeled}")
    p2 = ac.check_page_security_signals('<h1>Welcome</h1><script src="/a.js"></script>', "https://example.com/", "example.com")
    check(findings(dict(base, page_signals=p2)).get("Third-party scripts") == ("pass", "none"), "none: pass")


def test_new_checks_documented():
    labels = ["CAA allows current CA", "Obsolete ciphers", "TLS 1.2 CBC ciphers", "Post-quantum key exchange", "Mail server certificates",
              "Wildcard DNS", "DMARC alignment", "Cache-Control on cookie responses", "Known-vulnerable libraries",
              "Image alt text", "Form labels", "Third-party scripts"]
    for lb in labels:
        check(lb in ac.RUBRIC["findings"], f"{lb} in the rubric")
        check(audit_records.topic_for(lb), f"{lb} has a topic")
    deep = {"Mail server certificates", "Third-party scripts", "Image alt text", "Form labels"}
    check(deep <= ac.DEEP_ONLY_CHECKS, "the page and port-25 checks are deep-only")


def test_caa_allows_current_ca():
    """3.5.18: the current certificate's CA against the domain's CAA records."""
    # The Authority Key Identifier, read from a leaf openssl signs with its own CA.
    with tempfile.TemporaryDirectory() as d:
        j = lambda n: os.path.join(d, n)                                          # noqa: E731
        try:
            run = lambda *a: subprocess.run(list(a), check=True, capture_output=True, timeout=30)  # noqa: E731
            run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", j("ca.key"), "-out", j("ca.pem"),
                "-days", "1", "-subj", "/CN=Test CA")
            run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", j("leaf.key"), "-out", j("leaf.csr"),
                "-subj", "/CN=example.com")
            with open(j("ext"), "w") as f:
                f.write("authorityKeyIdentifier=keyid\nsubjectAltName=DNS:example.com\n")
            run("openssl", "x509", "-req", "-in", j("leaf.csr"), "-CA", j("ca.pem"), "-CAkey", j("ca.key"),
                "-CAcreateserial", "-out", j("leaf.pem"), "-days", "1", "-extfile", j("ext"))
            ski = run("openssl", "x509", "-in", j("ca.pem"), "-noout", "-ext", "subjectKeyIdentifier").stdout.decode()
            leaf = ssl.PEM_cert_to_DER_cert(open(j("leaf.pem")).read())
        except (OSError, subprocess.SubprocessError):
            print("       (skipped AKI part: no openssl command)")
            leaf = None
        if leaf:
            want = ski.split("\n", 1)[1].strip().replace(":", "").upper()
            check(ac._cert_aki(leaf) == want, f"AKI {ac._cert_aki(leaf)} should be the CA's SKI {want}")
            ca = ssl.PEM_cert_to_DER_cert(open(j("ca.pem")).read())
            check(ac._cert_aki(ca) in (None, want), "a self-signed CA's AKI is its own key, or absent")

    data = ac.CAA_IDENTIFIERS
    check(len(data["by_ski"]) > 1000, f"CCADB data loaded ({len(data['by_ski'])} CA certificates)")
    le_r12 = "00B529F22D8E6F31E89B4CAD783EFADCE90CD1D2"
    check(ac.ca_caa_names({"cert_aki": le_r12}) == (["letsencrypt.org"], "key"), "Let's Encrypt R12 by its key")
    check(ac.ca_caa_names({"cert_issuer": "WE1"})[0] == ["pki.goog"], "Google's WE1 by name")
    check(ac.ca_caa_names({"cert_issuer": "No Such CA"}) == (None, None), "an unknown CA")
    import json
    age = (date.today() - date.fromisoformat(json.load(open(ac._CAA_IDS_PATH, encoding="utf-8"))["_generated_on"])).days
    check(age <= 365, f"caa_identifiers.json is {age} days old — run: python3 tools/update_caa_data.py")

    o = ac._caa_issuer_outcome
    le = {"cert_aki": le_r12, "error": None, "cert_san_names": ["example.com"]}
    caa = lambda issue, wild=(): {"present": True, "issue": list(issue), "issue_wild": list(wild), "iodef": []}  # noqa: E731
    check(o(caa(['letsencrypt.org']), le) == "allowed", "allowed")
    check(o(caa(['LetsEncrypt.org; validationmethods=dns-01']), le) == "allowed", "parameters and case ignored")
    check(o(caa(['digicert.com']), le) == "not_allowed", "another CA only: not allowed")
    check(o(caa([';']), le) == "not_allowed", "issue \";\" allows no CA")
    check(o(caa([], wild=['digicert.com']), le) == "allowed", "only issuewild: issue is unrestricted")
    wild_le = dict(le, cert_san_names=["*.example.com", "example.com"])
    check(o(caa(['letsencrypt.org'], wild=['digicert.com']), wild_le) == "not_allowed",
          "a wildcard certificate is judged by issuewild")
    check(o(caa(['letsencrypt.org']), wild_le) == "allowed", "no issuewild: issue covers wildcards")
    check(o({"present": False, "issue": []}, le) is None, "no CAA records: not rated")
    check(o(caa(['letsencrypt.org']), {"cert_issuer": "No Such CA", "error": None}) is None, "unknown CA: not rated")
    check(o(caa(['letsencrypt.org']), dict(le, error="timed out")) is None, "no certificate: not rated")
    base = sample()
    d = dict(base, caa=caa(['digicert.com']), tls=dict(base["tls"], cert_aki=le_r12, error=None))
    check(findings(d).get("CAA allows current CA") == ("medium", "not_allowed"), f"rated: {findings(d).get('CAA allows current CA')}")


def test_cert_covers_other_form():
    """3.5.22: a certificate for only www.<domain> (or only the bare name)
    is High, not Critical: some browsers switch to the covered name."""
    o = ac.cert_covers_other_form
    check(o("sample-vendor.example", ["www.sample-vendor.example"]), "bare name, www on the certificate")
    check(o("www.example.com", ["example.com"]), "www name, bare on the certificate")
    check(o("example.com", ["*.example.com"]), "a wildcard covers www")
    check(not o("example.com", ["shop.example.com"]), "another subdomain is not the other form")
    check(not o("example.com", ["www.other.com"]), "another domain")
    base = sample()

    def rated(host, sans):
        d = dict(base, _audit_domain=host,
                 tls=dict(base["tls"], cert_names_match=False, cert_san_names=sans, error=None))
        return d, findings(d).get("Certificate name match")
    d, got = rated("sample-vendor.example", ["www.sample-vendor.example"])
    check(got == ("high", "other_form_only"), f"covers www only: {got}")
    check(rated("sample-vendor.example", ["other.example.net"])[1] == ("critical", "no_match"), "covers neither: critical")
    from vendor_audit import audit_txt_report as atr
    text = " ".join(atr.strip_tags(atr.render_detail_sections(
        Report("sample-vendor.example", "sample-vendor.example", d, "2026-11-28T00:00:00Z", "3.5.22"))).replace("·", " ").split())
    check("Some browsers switch to www.sample-vendor.example" in text, "the report explains the browsers' workaround")
    check("stops at a certificate warning" not in text, "and no longer says browsers warn")
    what, why, fix = audit_records.explanation_for("Certificate name match", "other_form_only")
    check("workaround" in why and "curl" in why, "its own Why it matters")
    ev = dict(audit_records.evidence_for("Certificate name match", d)[0][1])
    check("Some browsers" in (ev.get("Why a browser may look fine") or ""), f"evidence line: {ev}")


def _fake_ripestat(script):
    """A local stand-in for stat.ripe.net. script(n, path) is called for the
    n-th request (from 1) and returns ("stall" | "fail" | dict). Returns
    (base URL, list of requests seen, stop). seen.ports has the client port
    of each request: one port for several requests is one connection."""
    import http.server
    import json as _json

    class _Seen(list):
        pass
    seen, stalls = _Seen(), threading.Event()
    seen.ports = []

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"    # keep-alive, as RIPEstat does (3.5.27)

        def do_GET(self):
            seen.append(self.path)
            seen.ports.append(self.client_address[1])
            what = script(len(seen), self.path)
            if what == "stall":
                stalls.wait(10)          # never answers before the test ends
                self.close_connection = True
                return
            if what == "fail":
                self.send_response(503)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = _json.dumps(what).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def stop():
        stalls.set()
        srv.shutdown()
    return f"http://127.0.0.1:{srv.server_address[1]}/data", seen, stop


def test_ripestat_hedged_and_cached():
    """3.5.24: a RIPEstat request that hasn't answered gets a second copy
    after RIPE_HEDGE_AFTER; a failed one is retried at once; answers are
    reused for RIPE_CACHE_TTL. Measured on the server, the stall this
    replaces cost 4-5 s an audit."""
    import time as _t
    data = {"data": {"resource": "192.0.2.0/24", "asns": [{"asn": 64500, "holder": "TEST"}], "status": "valid"}}
    cases = (
        ("first stalls, second answers", lambda n, p: "stall" if n == 1 else data, 2),
        ("first fails, retried at once", lambda n, p: "fail" if n == 1 else data, 2),
        ("answers at once", lambda n, p: data, 1),
    )
    with mock.patch.object(ac, "RIPE_HEDGE_AFTER", 0.4):
        for what, script, want_sent in cases:
            ac.ripe_cache_clear()
            base, seen, stop = _fake_ripestat(script)
            try:
                with mock.patch.object(ac, "RIPESTAT_BASE", base):
                    t0 = _t.monotonic()
                    got, sent, cached = ac.ripestat_json("prefix-overview", {"resource": "192.0.2.1"}, 3)
                    took = _t.monotonic() - t0
            finally:
                stop()
            check(got == data and sent == want_sent and not cached, f"{what}: sent {sent}, want {want_sent}")
            limit = 1.4 if want_sent == 2 and "stalls" in what else 1.0
            check(took < limit, f"{what}: took {took:.2f}s, should be under {limit}s (not the 3s timeout)")
            check(all("sourceapp=vendoraudit-org" in p for p in seen), "every request names vendoraudit-org")

        # The cache: the same question again reaches nobody; another one does.
        ac.ripe_cache_clear()
        base, seen, stop = _fake_ripestat(lambda n, p: data)
        try:
            with mock.patch.object(ac, "RIPESTAT_BASE", base):
                ac.ripestat_json("prefix-overview", {"resource": "192.0.2.1"}, 3)
                again = ac.ripestat_json("prefix-overview", {"resource": "192.0.2.1"}, 3)
                ac.ripestat_json("prefix-overview", {"resource": "192.0.2.9"}, 3)
                with mock.patch.object(ac, "RIPE_CACHE_TTL", -1):
                    ac.ripe_cache_clear()
                    ac.ripestat_json("rpki-validation", {"resource": "64500", "prefix": "192.0.2.0/24"}, 3)
                    ac.ripestat_json("rpki-validation", {"resource": "64500", "prefix": "192.0.2.0/24"}, 3)
        finally:
            stop()
        check(again[:2] == (data, 0) and isinstance(again[2], float), f"a repeat is answered from the cache: {again[1:]}")
        check(len(seen) == 4, f"requests: {len(seen)} (want 4: first, other address, expired twice)")

        # Both copies fail: an error, within hedge + timeout, not twice the timeout.
        ac.ripe_cache_clear()
        base, seen, stop = _fake_ripestat(lambda n, p: "stall")
        try:
            with mock.patch.object(ac, "RIPESTAT_BASE", base):
                t0 = _t.monotonic()
                try:
                    ac.ripestat_json("prefix-overview", {"resource": "192.0.2.1"}, 1)
                    raised = False
                except Exception:       # noqa: BLE001
                    raised = True
                took = _t.monotonic() - t0
        finally:
            stop()
        check(raised and len(seen) == 2 and took < 1.4 + 0.4,
              f"no answer at all: raised={raised}, {len(seen)} copies, {took:.2f}s")
        check(not ac._ripe_cache, "errors are not cached")

        # The nameserver and mail server lookups go through it too.
        ac.ripe_cache_clear()
        base, seen, stop = _fake_ripestat(lambda n, p: "stall" if n == 1 else data)
        try:
            with mock.patch.object(ac, "RIPESTAT_BASE", base):
                t0 = _t.monotonic()
                r = ac._ripe_prefix_rpki("192.0.2.1")
                took = _t.monotonic() - t0
        finally:
            stop()
        check(r["prefix"] == "192.0.2.0/24" and r["asn"] == 64500 and r["rpki_status"] == "valid",
              f"infra lookup through the hedged path: {r}")
        check(took < 1.5, f"infra lookup with one stalled request took {took:.2f}s")
    ac.ripe_cache_clear()


def test_ripestat_shared_connection():
    """3.5.27, measured on the server: a RIPEstat request on a new
    connection took 0.45 s, on an open one 0.16 s, and every request opened
    its own. Now: one connection the worker keeps (netguard's end-of-audit
    cleanup leaves it open), hedged copies on a new connection of their own,
    and at most RIPE_MAX_IN_FLIGHT requests in flight (RIPEstat allows 8
    from one address), the hedge timed from when a copy went out."""
    import socket as _socket
    import time as _t
    from vendor_audit import netguard
    data = {"data": {"resource": "192.0.2.0/24", "asns": [{"asn": 64500}], "status": "valid"}}

    # One connection for one request after another, and it survives the
    # cleanup after an audit; a connection opened for anything else doesn't.
    ac.ripe_cache_clear()
    base, seen, stop = _fake_ripestat(lambda n, p: data)
    try:
        with mock.patch.object(ac, "RIPESTAT_BASE", base), \
             mock.patch.object(_socket, "create_connection", netguard._tracked_create_connection):
            for i in range(3):
                ac.ripestat_json("prefix-overview", {"resource": f"192.0.2.{i}"}, 3)
            other = _socket.create_connection(("127.0.0.1", int(base.split(":")[2].split("/")[0])))
            netguard.close_leftover_connections()
            ac.ripestat_json("prefix-overview", {"resource": "192.0.2.9"}, 3)
            other_closed = other.recv(1) == b""
            other.close()
    finally:
        stop()
    check(len(seen) == 4 and len(set(seen.ports)) == 1,
          f"4 requests over one connection, kept through the cleanup: ports {seen.ports}")
    # 3.5.29: HTTP/2, one connection per client and one request per client
    # at a time. Over one shared HTTP/2 connection (3.5.27) requests waited
    # on each other and a stalled one outlived its timeout.
    c = ac._ripe_borrow()
    pool = c._transport._pool
    check(pool._http2 and pool._max_connections == 1,
          f"kept connections: HTTP/2, one per client: http2={pool._http2}, max {pool._max_connections}")
    ac._ripe_return(c)

    # Requests at the same time each get a connection of their own; the
    # idle ones are kept up to the limit, and used again.
    with ac._ripe_idle_lock:
        idle_before = list(ac._ripe_idle)
        ac._ripe_idle.clear()
    gate = threading.Barrier(3, timeout=5)

    def together(n, p):
        if n <= 3:
            gate.wait()                     # all three in flight at once
        return data
    ac.ripe_cache_clear()
    base, seen, stop = _fake_ripestat(together)
    try:
        with mock.patch.object(ac, "RIPESTAT_BASE", base), mock.patch.object(ac, "RIPE_MAX_IN_FLIGHT", 2):
            ts = [threading.Thread(target=ac.ripestat_json, args=("prefix-overview", {"resource": f"192.0.2.{i}"}, 3))
                  for i in range(3)]
            for t in ts:
                t.start()
            for t in ts:
                t.join(10)
            kept = len(ac._ripe_idle)
            ac.ripestat_json("prefix-overview", {"resource": "192.0.2.9"}, 3)
    finally:
        stop()
        with ac._ripe_idle_lock:
            for k in ac._ripe_idle:
                k.close()
            ac._ripe_idle[:] = idle_before
    check(len(seen) == 4 and len(set(seen.ports[:3])) == 3,
          f"three at once, three connections: ports {seen.ports}")
    check(kept == 2 and seen.ports[3] in seen.ports[:3],
          f"two kept (the limit), and the next request reuses one: kept {kept}, ports {seen.ports}")
    check(other_closed, "the cleanup still closes every other connection")

    # The hedged copy goes over another kept connection (3.5.30): not the
    # stalled one, and not a new one. Two are opened first, at once.
    ac.ripe_cache_clear()
    warm = threading.Barrier(2, timeout=5)

    def script(n, p):
        if n <= 2:
            warm.wait()
            return data
        return "stall" if n == 3 else data
    base, seen, stop = _fake_ripestat(script)
    try:
        with mock.patch.object(ac, "RIPESTAT_BASE", base), mock.patch.object(ac, "RIPE_HEDGE_AFTER", 0.3):
            ts = [threading.Thread(target=ac.ripestat_json, args=("prefix-overview", {"resource": f"192.0.2.{i}"}, 3))
                  for i in (7, 8)]
            for t in ts:
                t.start()
            for t in ts:
                t.join(10)
            got = ac.ripestat_json("prefix-overview", {"resource": "192.0.2.1"}, 3)
    finally:
        stop()
    warm_ports = set(seen.ports[:2])
    check(got[0] == data and got[1] == 2 and len(warm_ports) == 2 and len(seen.ports) == 4
          and set(seen.ports[2:]) == warm_ports,
          f"the hedged copy answered over the other kept connection: sent {got[1]}, ports {seen.ports}")

    # In flight at once: never over the limit; waiting for a slot is not
    # waiting for an answer, so it sends no hedged copies.
    lock, now, peak = threading.Lock(), [0], [0]

    def slow(n, p):
        with lock:
            now[0] += 1
            peak[0] = max(peak[0], now[0])
        _t.sleep(0.3)
        with lock:
            now[0] -= 1
        return data
    ac.ripe_cache_clear()
    base, seen, stop = _fake_ripestat(slow)
    saved = ac._ripe_slots
    try:
        ac.set_ripe_slots(threading.BoundedSemaphore(2))
        with mock.patch.object(ac, "RIPESTAT_BASE", base), mock.patch.object(ac, "RIPE_HEDGE_AFTER", 0.5):
            out = []
            ts = [threading.Thread(target=lambda i=i: out.append(
                ac.ripestat_json("prefix-overview", {"resource": f"192.0.2.{i}"}, 3))) for i in range(6)]
            for t in ts:
                t.start()
            for t in ts:
                t.join(10)
    finally:
        ac.set_ripe_slots(saved)
        stop()
    check(len(out) == 6 and all(o[0] == data for o in out), f"all six answered: {len(out)}")
    check(peak[0] <= 2, f"at most 2 in flight with a limit of 2: {peak[0]}")
    check(len(seen) == 6, f"no hedged copies for time spent waiting for a slot: {len(seen)} requests")

    # A slot that is never given back (a killed worker) doesn't stop requests.
    ac.ripe_cache_clear()
    base, seen, stop = _fake_ripestat(lambda n, p: data)
    lost = threading.BoundedSemaphore(1)
    lost.acquire()
    try:
        ac.set_ripe_slots(lost)
        with mock.patch.object(ac, "RIPESTAT_BASE", base), mock.patch.object(ac, "RIPE_SLOT_WAIT", 0.2):
            t0 = _t.monotonic()
            got = ac.ripestat_json("prefix-overview", {"resource": "192.0.2.1"}, 3)
            took = _t.monotonic() - t0
    finally:
        ac.set_ripe_slots(saved)
        stop()
    check(got[0] == data and got[1] == 1 and took < 0.8,
          f"no free slot: sent after the wait, not stuck: sent {got[1]}, {took:.2f}s")



def test_infra_routing_one_round():
    """3.5.30: the nameserver and mail server lookups run all at once. 6 at
    a time made a second round on domains with 7-8 address blocks: the
    last ones started at 1.5 s, measured on the server."""
    import time as _t
    ns = [f"ns{i}.example.net." for i in range(4)]
    mx = [f"10 mx{i}.example.net." for i in range(3)]
    addr = {f"ns{i}.example.net": f"198.51.{100 + i}.1" for i in range(4)}
    addr.update({f"mx{i}.example.net": f"203.0.{110 + i}.1" for i in range(3)})
    addr6 = {"ns0.example.net": "2001:db8:1::1"}

    def fake_resolve(name, rtype, lifetime=None, **_kw):
        name = name.rstrip(".")
        if rtype == "NS":
            return ns
        if rtype == "MX":
            return mx
        if rtype == "A":
            return [addr[name]] if name in addr else []
        return [addr6[name]] if name in addr6 else []

    def slow_lookup(ip):
        _t.sleep(0.3)
        return {"address": ip, "prefix": ip + "/24", "asn": 64500, "rpki_status": "valid", "error": None}
    with mock.patch.object(ac, "resolve", side_effect=fake_resolve), \
         mock.patch.object(ac, "_ripe_prefix_rpki", side_effect=slow_lookup):
        t0 = _t.monotonic()
        out = ac.check_infra_routing("example.com")
        took = _t.monotonic() - t0
    looked = out["ns"]["lookups"] + out["mx"]["lookups"]
    check(len(looked) == 8 and all(x["rpki_status"] == "valid" for x in looked),
          f"8 blocks looked up: {len(looked)}")
    check(took < 0.5, f"8 lookups of 0.3 s each in one round: {took:.2f}s (two rounds: 0.6 s)")



def _fake_site(handler_fn):
    """A local web server: handler_fn(handler) answers each GET. Returns
    (host:port, seen paths, stats {"now", "peak"}, stop)."""
    import http.server
    seen, lock, stats = [], threading.Lock(), {"now": 0, "peak": 0}

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            with lock:
                seen.append(self.path)
                stats["now"] += 1
                stats["peak"] = max(stats["peak"], stats["now"])
            try:
                handler_fn(self)
            finally:
                with lock:
                    stats["now"] -= 1

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def stop():
        srv.shutdown()
    return f"127.0.0.1:{srv.server_address[1]}", seen, stats, stop


def _reply(h, code=200, body=b"ok", headers=()):
    h.send_response(code)
    for k, v in headers:
        h.send_header(k, v)
    h.send_header("Content-Length", str(len(body)))
    h.end_headers()
    h.wfile.write(body)


def test_slow_site_limit():
    """3.5.32, measured on the server: one WordPress site's homepage took
    1.6 s alone; the 9 requests the checks then sent it at once nearly all
    timed out, and five checks reported what our own load caused. A site
    named slow gets SLOW_SITE_IN_FLIGHT requests at a time; others don't."""
    import time as _t
    from vendor_audit import audit as audit_mod

    def slow(h):
        _t.sleep(0.3)
        _reply(h)
    host, seen, stats, stop = _fake_site(slow)
    hostname = host.split(":")[0]

    def burst():
        def one(i):
            if i % 2:
                with ac._http_stream(f"http://{host}/s{i}") as r:
                    r.read()
            else:
                ac._http_get(f"http://{host}/g{i}")
        ts = [threading.Thread(target=one, args=(i,)) for i in range(6)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(10)
    try:
        ac.clear_slow_site()
        burst()
        free_peak = stats["peak"]
        stats["peak"] = 0
        ac.set_slow_site({hostname})
        burst()
        slow_peak = stats["peak"]
    finally:
        ac.clear_slow_site()
        stop()
    check(len(seen) == 12, f"every request answered: {len(seen)}")
    check(free_peak > ac.SLOW_SITE_IN_FLIGHT, f"a site not named slow gets them all at once: peak {free_peak}")
    check(slow_peak <= ac.SLOW_SITE_IN_FLIGHT, f"a slow site gets at most {ac.SLOW_SITE_IN_FLIGHT}: peak {slow_peak}")
    check(ac.site_is_slow("x") is False, "cleared: nothing is slow")
    check(audit_mod._site_hosts("Example.com", "www.example.com", "shop.example.net") ==
          {"example.com", "www.example.com", "shop.example.net", "www.shop.example.net"},
          f"the limit covers each host, bare and www: {audit_mod._site_hosts('example.com', 'shop.example.net')}")
    import inspect
    from vendor_audit import scheduler    # 3.8.2: runs every audit
    src = inspect.getsource(scheduler.run_audit)
    check("clear_slow_site()" in src and "SLOW_SITE_AFTER_MS" in src and "set_slow_site(" in src,
          "run_audit clears the limit, then sets it for a slow homepage")


def test_http_redirect_hops():
    """3.5.32: http:// is followed one hop at a time and the check stops at
    the first https:// address without fetching it. A connection with no
    answer is "no_answer", not "not reachable"."""
    import time as _t

    def chain(h):
        if h.path == "/":
            _reply(h, 301, b"", [("Location", "/next")])
        elif h.path == "/next":
            _reply(h, 302, b"", [("Location", "https://127.0.0.1:9/landing")])   # never fetched
        else:
            _reply(h, 200)
    host, seen, _stats, stop = _fake_site(chain)
    try:
        r = ac.check_http_redirect(host)
    finally:
        stop()
    check(r["status"] == "https_only" and r["final_url"] == "https://127.0.0.1:9/landing",
          f"stops at the first https address: {r}")
    check(seen == ["/", "/next"], f"two hops over http, the https page not fetched: {seen}")

    def plain(h):
        _reply(h, 200, b"<html>hi</html>")
    host, seen, _stats, stop = _fake_site(plain)
    try:
        r = ac.check_http_redirect(host)
    finally:
        stop()
    check(r["status"] == "http_available", f"a page over http: {r['status']}")

    def never(h):
        _t.sleep(3)
    host, seen, _stats, stop = _fake_site(never)
    out = {}
    try:
        with mock.patch.object(ac, "_http_timeout", 1):
            t = threading.Thread(target=lambda: out.update(r=ac.check_http_redirect(host)))   # its own client
            t.start()
            t.join(10)
    finally:
        stop()
    check(out.get("r", {}).get("status") == "no_answer", f"connected, no answer: {out.get('r')}")

    import socket as _socket
    s = _socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()                                   # nothing listens there now
    r = ac.check_http_redirect(f"127.0.0.1:{port}")
    check(r["status"] == "unreachable", f"no connection: {r['status']}")

    from vendor_audit import audit_txt_report as atr
    from test_findings import sample
    d = sample()
    d["http_redirect"] = {"status": "no_answer", "detail": "x"}
    txt = atr.strip_tags(atr.render_detail_sections(Report("example.com", "example.com", d,
                                                                    "2026-11-28T00:00:00Z", "3.5.32")))
    check("accepted the connection but did not answer in time" in txt and "not reachable" not in txt,
          "the report says it connected but got no answer")
    check("HTTP→HTTPS redirect" not in {f["label"] for f in ac.assess_results(d)}, "and doesn't rate it")


def test_slow_site_checks():
    """3.5.32: security.txt doesn't fall back to http:// after an https
    timeout; http_version reads the homepage response already fetched."""
    import httpx
    asked = []

    def get(url, **kw):
        asked.append(url)
        raise httpx.ReadTimeout("timed out", request=httpx.Request("GET", url))
    with mock.patch.object(ac, "_http_get", side_effect=get):
        r = ac.check_security_txt("example.com")
    check(all(u.startswith("https://") for u in asked) and len(asked) == 2,
          f"no http:// after an https timeout: {asked}")
    check(r["error"] and not r["present"], f"reported as an error: {r['error']}")

    class Cached:
        url = httpx.URL("https://example.com/")
        http_version = "HTTP/2"
    with mock.patch.object(ac.httpx, "Client", side_effect=AssertionError("no request")):
        v = ac.check_http_version("example.com", _cached_response=Cached())
    check(v == {"version": "HTTP/2", "error": None}, f"version from the homepage response: {v}")

    class OverHttp(Cached):
        url = httpx.URL("http://example.com/")
    with mock.patch.object(ac.httpx, "Client", side_effect=RuntimeError("asked")):
        v = ac.check_http_version("example.com", _cached_response=OverHttp())
    check(v["error"] == "asked", f"a homepage over http:// isn't used: {v}")



def test_info_promoted_to_low():
    """3.5.33: six outcomes rated Info are now Low, and every place they
    show says so: the rubric, the finding, the report line's word, and the
    outcome's own explanation where it has one."""
    import copy
    import re
    from vendor_audit import audit_records as ar
    from vendor_audit import audit_txt_report as atr
    from test_findings import sample
    promoted = {("DANE TLSA on MX", "some_mx"), ("Post-quantum key exchange", "not_offered"),
                ("security.txt", "present_no_expiry"), ("security.txt", "expired"),
                ("security.txt location", "legacy_path"), ("Page language declared", "missing")}
    rub = ac._RUBRIC["findings"] if hasattr(ac, "_RUBRIC") else None
    if rub is None:
        import json, os
        rub = json.load(open(os.path.join(os.path.dirname(ac.__file__), "rubric.json")))["findings"]
    for label, outcome in sorted(promoted):
        check(rub[label][outcome][0] == "low", f"{label} / {outcome} is Low: {rub[label][outcome]}")
    check("optional" not in rub["Post-quantum key exchange"]["not_offered"][1], "post-quantum no longer 'optional'")

    base = sample()
    base["tls_legacy"] = {"tls10": "refused", "tls11": "refused", "static_rsa": "refused", "null": "refused",
                          "rc4": "refused", "des3": "refused", "cbc": "refused", "pq": "not_offered"}
    base["dane"] = {"mx_count": 2, "with_tlsa": ["mx1.example.com"], "without_tlsa": ["mx2.example.com"]}
    base["security_txt"] = {"present": True, "contact": ["mailto:s@example.com"], "expires": None, "expired": None,
                            "found_at": "https://example.com/security.txt", "canonical": []}
    base["page_signals"] = {**(base.get("page_signals") or {}), "a11y": {
        "html_lang_set": False, "html_lang": None, "images_total": 0, "images_missing_alt": 0,
        "inputs_total": 0, "inputs_unlabeled": 0}}
    expired = copy.deepcopy(base)
    expired["security_txt"].update(expires="2020-01-01T00:00:00Z", expired=True,
                                   found_at="https://example.com/.well-known/security.txt")
    seen = {}
    for d in (base, expired):
        for f in ac.assess_results(d):
            seen.setdefault((f["label"], f.get("outcome")), f["severity"])
    for key in sorted(promoted):
        check(seen.get(key) == "low", f"{key} rated low in a report: {seen.get(key)}")

    txt = atr.strip_tags(atr.render_detail_sections(
        Report("example.com", "example.com", base, "2026-11-28T00:00:00Z", "3.5.33")))
    for phrase in ("No post-quantum key exchange", "Your security.txt has no Expires field",
                   "DANE TLSA records on some MX hosts but not all", "Your page doesn't declare its language"):
        check(re.search(rf"^\s+LOW\s+.*{re.escape(phrase)}", txt, re.M) is not None, f"report line says LOW: {phrase}")
    for key in (("DANE TLSA on MX", "some_mx"), ("security.txt", "expired"), ("security.txt", "present_no_expiry")):
        check(ar.outcome_explanation(*key), f"{key} has its own explanation")



def test_no_mail_domain_dmarc():
    """3.5.34: a domain that plainly sends and receives no mail (SPF is
    v=spf1 -all, no DKIM key, null MX or none) gets no "rua= missing"
    finding (M3AAWG: optional for parked domains), and its DMARC lines say
    what to publish."""
    import copy
    from vendor_audit import audit_records as ar
    from vendor_audit import audit_txt_report as atr
    from test_findings import sample
    base = sample()
    base["spf"] = {"present": True, "status": "null_sender", "record": "v=spf1 -all", "lookup_count": 0}
    base["dkim"] = {"checked": ["default"], "found": []}
    base["mx"] = {"entries": [], "null_mx": True, "mx_targets_ip": [], "mx_targets_cname": []}
    base["dmarc"] = {"present": True, "policy": "none", "record": "v=DMARC1; p=none;", "rua": [],
                     "adkim": "r", "aspf": "r", "record_count": 1}

    def labels(d):
        return {f["label"]: f["severity"] for f in ac.assess_results(d)}

    def txt(d):
        return atr.strip_tags(atr.render_detail_sections(
            Report("example.com", "example.com", d, "2026-11-28T00:00:00Z", "3.5.34")))
    check("DMARC rua reporting" not in labels(base), f"no rua finding for a no-mail domain: {labels(base)}")
    check(labels(base).get("DMARC policy") == "high", "p=none is still rated")
    t = txt(base)
    check("publish v=DMARC1; p=reject" in t, "the DMARC section says what to publish")
    check("optional for a domain that sends and receives no mail" in t and "No rua= tag — no aggregate" not in t,
          "the rua line says it's optional")
    ev = ar.evidence_for("DMARC policy", base)
    check(any(i[0] == "note" and "v=DMARC1; p=reject" in i[1] for i in ev), f"the evidence says so too: {ev}")

    no_record = copy.deepcopy(base)
    no_record["dmarc"] = {"present": False}
    check("publish v=DMARC1; p=reject" in txt(no_record), "and when no DMARC record is published")

    # Not plainly no-mail: the finding stays and nothing is suggested.
    for what, change in (("it has mail servers", ("mx", {"entries": [{"priority": 10, "host": "mx.example.com"}],
                                                         "null_mx": False, "mx_targets_ip": [], "mx_targets_cname": []})),
                         ("it has a DKIM key", ("dkim", {"checked": ["default"], "found": ["default"]})),
                         ("its SPF lists senders", ("spf", {"present": True, "status": "pass",
                                                            "record": "v=spf1 include:_spf.example.net -all"})),
                         ("its MX lookup failed", ("mx", {"error": "timeout", "entries": []}))):
        d = copy.deepcopy(base)
        d[change[0]] = change[1]
        check(labels(d).get("DMARC rua reporting") == "low", f"{what}: rua finding kept")
        check("publish v=DMARC1; p=reject" not in txt(d), f"{what}: no no-mail advice")

    reject = copy.deepcopy(base)
    reject["dmarc"]["policy"] = "reject"
    reject["dmarc"]["record"] = "v=DMARC1; p=reject"
    check(not any(i[0] == "note" for i in ar.evidence_for("DMARC policy", reject)),
          "already at p=reject: nothing to suggest")
    check('A domain that sends no mail needs "v=DMARC1; p=reject"' in atr.EXPLANATIONS["dmarc"]["fix"],
          "the general fix text names the record too")



def test_checks_3_5_35():
    """3.5.35: DKIM testing mode and SHA-1-only keys, very wide SPF ranges,
    NSEC3 settings (RFC 9276), forms that send to http://, zoom, title, and
    script domains that no longer exist or belong to the polyfill.io
    operator."""
    import re
    import dns.resolver
    from vendor_audit import audit_records as ar
    from vendor_audit import audit_txt_report as atr
    from test_findings import sample

    def f(d):
        return {x["label"]: (x["severity"], x.get("outcome")) for x in ac.assess_results(d)}

    # DKIM: t= and h= read from the key record.
    key = "v=DKIM1; k=rsa; t=y; h=sha1; p=" + "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA" + "A" * 300
    k = ac._parse_dkim_record(key)
    check(k["testing"] is True and k["hashes"] == ["sha1"], f"t=y and h=sha1 read: {k}")
    k2 = ac._parse_dkim_record("v=DKIM1; t=s; h=sha256:sha1; p=MIIB")
    check(k2["testing"] is False and k2["hashes"] == ["sha256", "sha1"], f"t=s isn't testing: {k2}")
    check(ac._parse_dkim_record("v=DKIM1; p=MIIB")["hashes"] is None, "no h=: any hash")
    d = sample()
    d["dkim"] = {"checked": ["s1", "s2"], "found": ["s1", "s2"], "worst_strength": "good",
                 "keys": {"s1": {"strength": "good", "testing": True, "hashes": ["sha1"]},
                          "s2": {"strength": "good", "testing": False, "hashes": None}}}
    got = f(d)
    check(got.get("DKIM testing mode") == ("medium", "testing"), f"testing mode: {got.get('DKIM testing mode')}")
    check(got.get("DKIM hash algorithm") == ("medium", "sha1_only"), f"SHA-1 only: {got.get('DKIM hash algorithm')}")
    d["dkim"]["keys"]["s1"] = {"strength": "revoked", "testing": True, "hashes": ["sha1"]}
    got = f(d)
    check(got.get("DKIM testing mode") == ("pass", "off") and got.get("DKIM hash algorithm") == ("pass", "sha256"),
          f"a revoked key doesn't count: {got.get('DKIM testing mode')}, {got.get('DKIM hash algorithm')}")
    d["dkim"] = {"checked": ["s1"], "found": [], "worst_strength": None, "keys": {}}
    check("DKIM testing mode" not in f(d), "no key found: not rated")

    # SPF: only authorizing ranges this wide or wider.
    rec = ("v=spf1 ip4:10.0.0.0/8 ip4:192.0.2.0/24 -ip4:0.0.0.0/0 ~ip4:11.0.0.0/8 +ip4:12.0.0.0/7 "
           "ip6:2001:d00::/28 ip6:2001:db8::/32 ip4:198.51.100.7 -all")
    check(ac.spf_wide_ranges(rec) == ["ip4:10.0.0.0/8", "+ip4:12.0.0.0/7", "ip6:2001:d00::/28"],
          f"wide ranges: {ac.spf_wide_ranges(rec)}")
    d = sample()
    d["spf"] = {**d["spf"], "record": rec}
    check(f(d).get("SPF address ranges") == ("high", "wide"), f"wide: {f(d).get('SPF address ranges')}")
    d["spf"]["record"] = "v=spf1 ip4:192.0.2.0/24 include:_spf.example.net -all"
    check(f(d).get("SPF address ranges") == ("pass", "narrow"), "narrow")

    # Page: forms, viewport, title (an <svg><title> isn't the page's).
    html = ('<html><head><meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1">'
            '</head><body><svg><title>icon</title></svg><form action="http://example.com/login"></form>'
            '<form action="/search"></form></body></html>')
    p = ac.check_page_security_signals(html, "https://example.com/", "example.com")
    check(p["forms_total"] == 2 and p["forms_http_action"] == ["http://example.com/login"], f"forms: {p}")
    check(p["a11y"]["viewport_blocks_zoom"] is True and p["a11y"]["title_set"] is False,
          f"zoom blocked, no page title: {p['a11y']}")
    d = sample()
    d["page_signals"] = p
    got = f(d)
    check(got.get("Forms submit over HTTPS") == ("high", "http") and got.get("Page zoom allowed") == ("low", "blocked")
          and got.get("Page title") == ("low", "missing"), f"page findings: {[got.get(x) for x in ('Forms submit over HTTPS', 'Page zoom allowed', 'Page title')]}")
    good = ac.check_page_security_signals(
        '<title> Home </title><meta name=viewport content="width=device-width"><form action="https://x.example/"></form>',
        "https://example.com/", "example.com")
    d["page_signals"] = good
    got = f(d)
    check(got.get("Forms submit over HTTPS") == ("pass", "https") and got.get("Page zoom allowed") == ("pass", "allowed")
          and got.get("Page title") == ("pass", "set") and good["a11y"]["title"] == "Home", f"all fine: {good['a11y']}")
    for content, blocked in (("user-scalable=no", True), ("user-scalable=0", True), ("maximum-scale=1.5", True),
                             ("maximum-scale=2", False), ("maximum-scale=5; user-scalable=yes", False), ("", False)):
        check(ac.viewport_blocks_zoom(content) is blocked, f"viewport {content!r}: blocked={blocked}")
    d["page_signals"] = ac.check_page_security_signals('<form action="http://x/"></form>', "http://example.com/", "example.com")
    check("Forms submit over HTTPS" not in f(d), "a page served over http: forms not rated here")

    # Script domains: polyfill.io's operator, and a domain that doesn't exist.
    page = ('<script src="https://cdn.polyfill.io/v3/polyfill.min.js"></script>'
            '<script src="//static.gone-cdn-test.com/x.js"></script>'
            '<script src="https://cdn.jsdelivr.net/npm/a.js"></script><script src="/own.js"></script>'
            '<script src="https://assets.example.com/b.js"></script>')
    check(ac.script_source_domains(page, "example.com") == ["gone-cdn-test.com", "jsdelivr.net", "polyfill.io"],
          f"other sites' domains: {ac.script_source_domains(page, 'example.com')}")
    with mock.patch.object(ac, "_domain_exists", side_effect=lambda n, lifetime=2.0: n != "gone-cdn-test.com"):
        sd = ac.check_script_domains(page, "example.com")
    check(sd == {"checked": ["gone-cdn-test.com", "jsdelivr.net", "polyfill.io"],
                 "uses": {"gone-cdn-test.com": "script", "jsdelivr.net": "script", "polyfill.io": "script"}, "untrusted": ["polyfill.io"],
                 "missing": ["gone-cdn-test.com"], "unknown": []}, f"script domains: {sd}")
    check(ac.script_domains_outcome(sd) == "untrusted_cdn", "the polyfill operator ranks first")
    check(ac.script_domains_outcome({**sd, "untrusted": []}) == "missing", "then a domain that doesn't exist")
    check(ac.script_domains_outcome({"checked": ["a.com"], "untrusted": [], "missing": [], "unknown": ["a.com"]}) == "unchecked",
          "4.1.13: nothing could be looked up, so it isn't a pass")
    check(ac.script_domains_outcome({"checked": [], "untrusted": [], "missing": [], "unknown": []}) == "ok", "no other sites")

    class R:
        lifetime = 5.0

        def __init__(self, exc):
            self.exc = exc

        def resolve(self, *a, **k):
            if self.exc:
                raise self.exc
    for exc, want in ((dns.resolver.NXDOMAIN(), False), (None, True), (dns.resolver.NoNameservers(), None)):
        with mock.patch.object(ac, "_get_resolver", return_value=R(exc)):
            check(ac._domain_exists("x.com") is want, f"{type(exc).__name__}: exists={want}")
    d = sample()
    d["script_domains"] = sd
    check(f(d).get("Domains the page uses") == ("high", "untrusted_cdn"), f"rated: {f(d).get('Script source domains')}")

    # NSEC3 (RFC 9276), read from NSEC3PARAM.
    def dnssec_with(nsec3param):
        def fake(name, rtype, lifetime=None, **_kw):
            return {"DNSKEY": ["257 3 13 AAAA"], "NSEC3PARAM": nsec3param}.get(rtype, [])
        import dns.flags

        class Validated:                    # a validating resolver's answer
            flags = dns.flags.AD
            answer = []
            rcode = staticmethod(lambda: 0)
        with mock.patch.object(ac, "resolve", side_effect=fake), mock.patch.object(ac, "udp_query", return_value=Validated()):
            return ac.check_dnssec("example.com")
    for param, outcome in (([], "ok"), (["1 0 0 -"], "ok"), (["1 0 0 AB12"], "salt"), (["1 0 10 -"], "iterations"),
                           (["1 0 150 -"], "iterations_insecure"), (["1 0 501 AB"], "iterations_servfail")):
        r = dnssec_with(param)
        check(ac.nsec3_outcome(r) == outcome, f"NSEC3PARAM {param}: {ac.nsec3_outcome(r)}, want {outcome}; {r['domain']}")
    check(ac.nsec3_outcome({"domain": {"dnskey": False, "nsec3": None}}) is None, "unsigned: not rated")
    d = sample()
    d["dnssec"] = {"tld": {"signed": True, "tld": "com"},
                   "domain": {"dnskey": True, "ad_flag": True, "error": None, "nsec3": {"iterations": 150, "salt": ""}}}
    check(f(d).get("NSEC3 parameters") == ("medium", "iterations_insecure"), f"rated: {f(d).get('NSEC3 parameters')}")

    # Every one in the report, with its word, its evidence and a topic.
    d = sample()
    d["spf"] = {**d["spf"], "record": rec}
    d["dkim"] = {"checked": ["s1"], "found": ["s1"], "worst_strength": "good",
                 "keys": {"s1": {"algorithm": "rsa", "bits": 2048, "strength": "good", "testing": True, "hashes": ["sha1"]}}}
    d["dnssec"] = {"tld": {"signed": True, "tld": "com"},
                   "domain": {"dnskey": True, "ad_flag": True, "error": None, "nsec3": {"iterations": 10, "salt": ""}}}
    d["page_signals"] = ac.check_page_security_signals(html, "https://example.com/", "example.com")
    d["script_domains"] = sd
    txt = atr.strip_tags(atr.render_detail_sections(
        Report("example.com", "example.com", d, "2026-11-28T00:00:00Z", "3.5.35")))
    for word, phrase in (("HIGH", "SPF lets millions of addresses send email as you"), ("MEDIUM", "A DKIM key is in testing mode"),
                         ("MEDIUM", "A DKIM key allows only SHA-1"), ("LOW", "NSEC3 uses extra iterations"),
                         ("HIGH", "A form on your page sends what's typed to an http:// address"), ("LOW", "Your page stops people zooming"),
                         ("LOW", "Your page has no <title>"), ("HIGH", "Your page loads scripts from a CDN run by the operator"),
                         ("HIGH", "Your page loads scripts from a ")):
        check(re.search(rf"^\s+{word}\s+.*{re.escape(phrase)}", txt, re.M) is not None, f"report line {word}: {phrase}")
    new = ("SPF address ranges", "DKIM testing mode", "DKIM hash algorithm", "NSEC3 parameters",
           "Forms submit over HTTPS", "Domains the page uses", "Page zoom allowed", "Page title")
    for label in new:
        check(ar.evidence_for(label, d), f"{label}: evidence")
        check(ar.topic_for(label) and ar.check_explanation(label), f"{label}: topic and explanation")
    check({"Forms submit over HTTPS", "Page zoom allowed", "Page title", "Domains the page uses"} <= ac.DEEP_ONLY_CHECKS,
          "the page checks are deep-only")



def test_first_hop_and_downgrade():
    """3.5.36: first-hop hygiene read from the http:// chain, where RFC 6797
    §7.2 applies (sample-vendor.example: http://sample-vendor.example → http://www.sample-vendor.example/
    → https://www..., missed before because it only counted a move to
    another domain); and http:// → https:// that goes back to plain http://,
    the case 3.5.32 stopped seeing, caught from the audit's first request."""
    import re
    from vendor_audit import audit_txt_report as atr
    from test_findings import sample

    def chain(h):
        if h.path == "/":
            _reply(h, 301, b"", [("Location", "/next")])
        else:
            _reply(h, 301, b"", [("Location", "https://127.0.0.1:9/")])
    host, _seen, _stats, stop = _fake_site(chain)
    try:
        r = ac.check_http_redirect(host)
    finally:
        stop()
    check(r["first_hop_url"] == f"http://{host}/next" and r["start_host"] == "127.0.0.1",
          f"first hop recorded: {r.get('first_hop_url')}, {r.get('start_host')}")
    check(ac.HTTP_REDIRECT_MAX_HOPS == 20, "hop limit back to 20, as httpx and browsers")

    def f(d):
        return {x["label"]: (x["severity"], x.get("outcome")) for x in ac.assess_results(d)}

    def txt(d):
        return atr.strip_tags(atr.render_detail_sections(
            Report("sample-vendor.example", "sample-vendor.example", d, "2026-11-28T00:00:00Z", "3.5.36")))
    d = sample()
    d["redirect"] = {"redirected": False, "original": "sample-vendor.example", "final": "sample-vendor.example"}
    d["http_redirect"] = {"status": "https_only", "start_host": "sample-vendor.example",
                          "first_hop_url": "http://www.sample-vendor.example/", "final_url": "https://www.sample-vendor.example/"}
    check(f(d).get("Redirect first-hop hygiene") == ("low", "off_host_first"),
          f"sample-vendor.example's first hop: {f(d).get('Redirect first-hop hygiene')}")
    t = txt(d)
    flat = " ".join(t.split())                  # the text report wraps long lines
    check("LOW Your first redirect from http:// doesn't go to HTTPS on the same host" in flat
          and "First redirect goes to: http://www.sample-vendor.example/ · First hop uses HTTPS: no" in flat,
          "the report says where it went, and why it matters")
    for first, want in (("https://sample-vendor.example/", ("pass", "https_same_host")),
                        ("https://www.sample-vendor.example/", ("low", "off_host_first")),
                        ("http://sample-vendor.example/home", ("low", "off_host_first"))):
        d["http_redirect"]["first_hop_url"] = first
        check(f(d).get("Redirect first-hop hygiene") == want, f"first hop {first}: {f(d).get('Redirect first-hop hygiene')}")
    d["http_redirect"] = {"status": "http_available", "start_host": "sample-vendor.example", "first_hop_url": "http://www.sample-vendor.example/"}
    check("Redirect first-hop hygiene" not in f(d), "no HTTPS at all: that's the other finding, not this one")
    d["http_redirect"] = {"status": "https_only", "start_host": "sample-vendor.example"}
    check("Redirect first-hop hygiene" not in f(d), "http:// didn't redirect: not rated")

    # The downgrade: https://<site> ended on plain http://.
    def results(start, final, hop):
        return {"redirect": {"start_url": start, "final_url": final, "original": "example.com"},
                "http_redirect": {"status": "https_only", "final_url": hop, "detail": "x"}}
    r = results("https://example.com", "http://www.example.com/home", "https://www.example.com/")
    ac.note_https_downgrade(r)
    check(r["http_redirect"]["status"] == "https_downgrade"
          and "http://www.example.com/home" in r["http_redirect"]["detail"], f"downgrade noted: {r['http_redirect']}")
    for what, args in (("the site ends on https", ("https://example.com", "https://www.example.com/", "https://example.com/")),
                       ("the first request fell back to http://", ("http://example.com", "http://example.com/", "https://example.com/")),
                       ("http:// went to another site", ("https://example.com", "http://example.com/", "https://login.other.net/"))):
        r = results(*args)
        ac.note_https_downgrade(r)
        check(r["http_redirect"]["status"] == "https_only", f"{what}: unchanged")
    d = sample()
    d["http_redirect"] = {"status": "https_downgrade", "detail": "http:// redirects to HTTPS, which redirects back to plain HTTP (http://example.com/)"}
    check(f(d).get("HTTP→HTTPS redirect") == ("high", "https_downgrade"), f"rated High: {f(d).get('HTTP→HTTPS redirect')}")
    t = atr.strip_tags(atr.render_detail_sections(Report("example.com", "example.com", d, "2026-11-28T00:00:00Z", "3.5.36")))
    check(re.search(r"^\s+HIGH\s+Your HTTPS address redirects back to plain HTTP", t, re.M) is not None, "the report line says so")
    import inspect
    from vendor_audit import scheduler    # 3.8.2: runs every audit
    check("note_https_downgrade(au.results)" in inspect.getsource(scheduler), "run_audit applies it")



def test_spf_ending_guidance():
    """3.5.38: ~all is the recommended ending for a domain that sends mail
    (M3AAWG), -all beside DMARC is Low (RFC 9989 §7.1: it can reject mail
    before DMARC runs), and a domain that sends no mail needs -all."""
    import re
    from vendor_audit import audit_txt_report as atr
    from test_findings import sample
    sending, none = "v=spf1 include:_spf.example.net ~all", "v=spf1 ~all"
    check(not ac.spf_sends_no_mail(sending) and ac.spf_sends_no_mail(none), "a record that lists senders sends mail")
    for rec, sends in (("v=spf1 ip4:192.0.2.1 -all", True), ("v=spf1 a mx -all", True), ("v=spf1 a:mail.example.com ~all", True),
                       ("v=spf1 redirect=_spf.example.net", True), ("v=spf1 exists:%{i}.x.example ~all", True),
                       ("v=spf1 -ip4:192.0.2.1 ~all", True), ("v=spf1 exp=why.example.com ~all", False), ("v=spf1 -all", False)):
        check(ac.spf_sends_no_mail(rec) is not sends, f"{rec}: sends mail = {sends}")
    dmarc_on = {"present": True, "policy": "reject", "pct": 100, "rua": ["mailto:d@example.com"], "record_count": 1}
    # 3.5.56: the table (audit_checks.spf_policy_outcome), one case per cell.
    #   DMARC not enforcing:          -all pass, ~all Low
    #   DMARC enforcing, DKIM key:    -all Low,  ~all pass
    #   DMARC enforcing, no DKIM key: -all pass, ~all pass
    hard = sending.replace("~all", "-all")
    key = {"checked": ["s1"], "found": ["s1"], "keys": {"s1": {"strength": "good"}}, "worst_strength": "good"}
    nokey = {"checked": ["s1"], "found": [], "keys": {}, "worst_strength": None}
    revoked = {"checked": ["s1"], "found": ["s1"], "keys": {"s1": {"strength": "revoked"}}, "worst_strength": "revoked"}
    none_ = {"present": False}
    pnone = {**dmarc_on, "policy": "none"}
    two = {**dmarc_on, "record_count": 2}
    quar = {**dmarc_on, "policy": "quarantine"}
    cases = []
    for dname, dm in (("no DMARC", none_), ("p=none", pnone), ("two DMARC records", two)):
        for kname, k in (("DKIM", key), ("no DKIM", nokey)):
            cases.append((f"-all, {dname}, {kname}", "hardfail", hard, dm, k, ("pass", "hardfail")))
            cases.append((f"~all, {dname}, {kname}", "softfail", sending, dm, k, ("low", "softfail_no_dmarc")))
    for dname, dm in (("p=reject", dmarc_on), ("p=quarantine", quar)):
        cases.append((f"-all, {dname}, DKIM", "hardfail", hard, dm, key, ("low", "hardfail_with_dmarc")))
        cases.append((f"~all, {dname}, DKIM", "softfail", sending, dm, key, ("pass", "softfail")))
        cases.append((f"-all, {dname}, no DKIM", "hardfail", hard, dm, nokey, ("pass", "hardfail")))
        cases.append((f"-all, {dname}, revoked DKIM only", "hardfail", hard, dm, revoked, ("pass", "hardfail")))
        cases.append((f"~all, {dname}, no DKIM", "softfail", sending, dm, nokey, ("pass", "softfail")))
    cases += [("~all, DMARC lookup failed", "softfail", sending, {"present": False, "error": "timeout"}, key,
               ("pass", "softfail")),
              ("no mail, -all", "null_sender", "v=spf1 -all", dmarc_on, nokey, ("pass", "null_sender")),
              ("no mail, ~all, DMARC reject", "softfail", none, dmarc_on, nokey, ("low", "softfail_no_mail")),
              ("no mail, ~all, no DMARC", "softfail", none, none_, nokey, ("low", "softfail_no_mail"))]
    for what, status, rec, dmarc, dkim, want in cases:
        d = sample()
        d["spf"] = {**d["spf"], "status": status, "record": rec}
        d["dmarc"] = dmarc
        d["dkim"] = dkim
        got = next(((x["severity"], x["outcome"]) for x in ac.assess_results(d) if x["label"] == "SPF policy"), None)
        check(got == want, f"{what}: {got}, want {want}")
        t = atr.strip_tags(atr.render_detail_sections(Report("example.com", "example.com", d,
                                                                      "2026-11-28T00:00:00Z", "3.5.38")))
        word = {"pass": "PASS", "low": "LOW"}[want[0]]
        check(re.search(rf"^\s+{word}\s+(SPF ends in|SPF says the domain sends no mail|Your domain sends no email, but its SPF)", t, re.M) is not None,
              f"{what}: the report line says {word}")
    # 3.5.56 wording, as approved.
    from vendor_audit import audit_records as ar
    f = ac.RUBRIC["findings"]["SPF policy"]
    check(f["hardfail"][1] == "SPF ends in -all" and f["softfail"][1].startswith("SPF ends in ~all, and DMARC at "
          "quarantine or reject blocks"), "plain pass lines")
    check("forwarded email" in f["hardfail_with_dmarc"][1] and "~all still protects you" in f["hardfail_with_dmarc"][1],
          "the -all Low names forwarding and why ~all is safe")
    check("only flagged as suspicious, not rejected; use -all until DMARC enforces" in f["softfail_no_dmarc"][1],
          "the ~all Low says why")
    spf_text = " ".join(v[1] for v in f.values())
    check("~all is recommended" not in spf_text and "the recommended ending" not in spf_text, "no flat recommendation")
    why_hard = ar._OUTCOME_TEXT[("SPF policy", "hardfail_with_dmarc")][1]
    why_soft = ar._OUTCOME_TEXT[("SPF policy", "softfail_no_dmarc")][1]
    check(why_hard.startswith("With DMARC at quarantine or reject, ~all is just as strong as -all.")
          and "your DMARC policy decides what happens to it" in why_hard
          and "M3AAWG recommends ~all as part of a setup that signs all email with DKIM and keeps DMARC at reject" in why_hard,
          "the -all why: just as strong under DMARC, failures follow the DMARC policy, M3AAWG in context")
    check(why_soft.startswith("With ~all, email sent in your name from servers you haven't authorized is usually "
                              "still delivered"), "the ~all why leads with the impact")
    det = " ".join(x if isinstance(x, str) else x[1] for x in atr.EXPLANATIONS["spf"]["details"])
    check("Use -all until you sign your email with DKIM and DMARC is at quarantine or reject." in det
          and "M3AAWG recommends ~all alongside DKIM on all email and DMARC at reject; Microsoft recommends -all." in det,
          "the learn text explains both endings and both sources")
    import re as _re
    every = " ".join([spf_text, why_hard, why_soft, det, ar._OUTCOME_TEXT[("SPF policy", "softfail_no_mail")][1]])
    check(not _re.search(r"(?:^|[.!?]\s)[-~?+]all\b", every), "no sentence starts with an SPF ending")
    check("adds no protection" not in every and "does add a risk" not in every, "the overstatements are gone")
    # The wording fixes.
    check("authorised" not in spf_text, "US spelling")
    check("receivers" not in spf_text, "says what it means for the domain's owner, not for 'receivers'")
    d = sample()
    d["spf"] = {"status": "null_sender", "record": "v=spf1 -all", "lookup_count": 0}
    t = atr.strip_tags(atr.render_detail_sections(Report("example.com", "example.com", d, "2026-11-28T00:00:00Z", "3.5.38")))
    check("Null sender" not in t and "SPF says the domain sends no mail (v=spf1 -all)" in t, "no 'null sender' (that's the empty envelope address)")
    d["spf"] = {"status": "missing", "record": None, "lookup_count": None, "domain": "example.com"}
    t = atr.strip_tags(atr.render_detail_sections(Report("example.com", "example.com", d, "2026-11-28T00:00:00Z", "3.5.38")))
    check("trivially easy" not in t and "email you send may land in spam or be rejected" in t, "missing SPF wording")
    check("recipients can't tell" not in atr.EXPLANATIONS["spf"]["why"], "why-it-matters no longer overstates SPF")



def test_dmarc_review():
    """Wording review (3.5.39): sp=none is High (it is p=none for every
    subdomain). 3.5.41: RFC 9989 (May 2026) removed pct= because email
    systems applied it unpredictably (Appendix A.6): any value but 100 is
    Medium, pct=100 is Low, no pct= passes."""
    from vendor_audit import audit_txt_report as atr
    from test_findings import sample

    def run(**dm):
        d = sample()
        d["dmarc"] = {"present": True, "rua": ["mailto:d@example.com"], "record_count": 1, "pct": None, **dm}
        got = {x["label"]: (x["severity"], x["outcome"]) for x in ac.assess_results(d)}
        t = atr.strip_tags(atr.render_detail_sections(Report("example.com", "example.com", d,
                                                                      "2026-11-28T00:00:00Z", "3.5.41")))
        return got, " ".join(t.split())
    got, t = run(policy="reject", sp="none")
    check(got.get("DMARC sp") == ("high", "none"), f"sp=none: {got.get('DMARC sp')}")
    check("any other subdomain is still delivered" in t, "report line: subdomains still get fake email delivered")
    got, t = run(policy="reject", pct=50)
    check(got.get("DMARC pct") == ("medium", "partial") and "may get a weaker policy than you set" in t and "pct=50" in t
          and "RFC 9989 Appendix A.6" in t, f"reject, pct=50: {got.get('DMARC pct')}")
    got, t = run(policy="quarantine", pct=0)
    check(got.get("DMARC pct") == ("medium", "partial") and "may get a weaker policy than you set" in t and "pct=0" in t,
          f"quarantine, pct=0: {got.get('DMARC pct')}")
    got, t = run(policy="reject", pct="abc")
    check(got.get("DMARC pct") == ("medium", "partial"), f"unparseable pct: {got.get('DMARC pct')}")
    got, t = run(policy="reject", pct=100)
    check(got.get("DMARC pct") == ("low", "obsolete_100") and "does nothing now; remove it" in t,
          f"pct=100: {got.get('DMARC pct')}")
    got, t = run(policy="reject")
    check(got.get("DMARC pct") == ("pass", "absent") and "DMARC doesn't use the obsolete pct= tag" in t, f"no pct: {got.get('DMARC pct')}")
    check(ac._parse_dmarc_record("v=DMARC1; p=reject")["pct"] is None, "absent pct parses as None")
    check(ac._parse_dmarc_record("v=DMARC1; p=reject; pct=100")["pct"] == 100, "pct=100 parses")
    check("receivers" not in " ".join(v[1] for lb in ("DMARC policy", "DMARC sp", "DMARC pct")
                                     for v in ac.RUBRIC["findings"][lb].values()), "no 'receivers' in the DMARC findings")
    check("7489" not in t, "report cites RFC 9989, not RFC 7489")


def test_dmarc_multiple_records_discarded():
    """3.5.42: RFC 9989 §4.10 discards every record when there is more than
    one, so that is Critical (as no record is), the other DMARC rows aren't
    scored, the report says they aren't applied, and SPF rules that depend
    on DMARC treat the domain as having none."""
    from vendor_audit import audit_txt_report as atr
    from vendor_audit import audit_records as ar
    from test_findings import sample
    d = sample()
    recs = ["v=DMARC1; p=reject; rua=mailto:d@example.com", "v=DMARC1; p=none; rua=mailto:x@reports.example.net"]
    d["dmarc"] = {**ac._parse_dmarc_record(recs[0]), "record_count": 2, "records": recs,
                  "inherited_from": None, "rua_external": []}
    d["spf"] = dict(d["spf"], status="hardfail", record="v=spf1 include:_spf.google.com -all")
    got = {x["label"]: (x["severity"], x["outcome"]) for x in ac.assess_results(d)}
    check(got.get("DMARC single record") == ("critical", "multiple"), f"multiple: {got.get('DMARC single record')}")
    for lb in ("DMARC policy", "DMARC pct", "DMARC sp", "DMARC rua reporting", "DMARC alignment"):
        check(lb not in got, f"{lb} not scored when the records are discarded")
    check(got.get("SPF policy") == ("pass", "hardfail"), f"-all with no DMARC in effect: {got.get('SPF policy')}")
    t = " ".join(atr.strip_tags(atr.render_detail_sections(Report("example.com", "example.com", d,
                                "2026-11-28T00:00:00Z", "3.5.42"))).split())
    check("More than one DMARC record — email systems discard them all" in t, "Critical line")
    check("What each record says isn't rated, because email systems discard them all" in t, "why nothing else is rated")
    check("record 2 published:" in t.lower() and "p=none" in t, "every record shown")
    ev = str(ar.evidence_for("DMARC single record", d))
    check("DMARC record 2 published" in ev, "evidence shows every record")
    d["dmarc"] = {**d["dmarc"], "record_count": 1, "records": None}
    got = {x["label"]: (x["severity"], x["outcome"]) for x in ac.assess_results(d)}
    check(got.get("DMARC policy") == ("pass", "reject") and got.get("DMARC single record") == ("pass", "single"),
          "one record: scored as before")


def test_ns_health_and_security_txt_speed():
    """3.5.25: measured on the server, Amazon Route 53 never answers
    version.bind, so the nameserver check waited its full 2 s, and the two
    security.txt addresses (each 0.4-0.8 s behind a redirect) were fetched
    one after the other. Now: the follow-up DNS questions go out together
    with timeouts scaled to the server's own answer time, and both
    security.txt addresses are fetched at once, still judged in order."""
    import time as _t
    import dns.exception
    import dns.flags
    import dns.message
    import dns.rdataclass
    import dns.rdatatype
    import dns.rrset
    import httpx
    waits = {}

    def fake_udp(q, where, timeout=None):
        name = q.question[0].name.to_text()
        chaos = dns.rdataclass.to_text(q.question[0].rdclass) == "CH"
        kind = "version" if chaos else "recursion" if q.flags & dns.flags.RD else \
            dns.rdatatype.to_text(q.question[0].rdtype)
        waits[kind] = timeout
        if chaos:                                   # Route 53: no answer at all
            _t.sleep(timeout)
            raise dns.exception.Timeout()
        r = dns.message.make_response(q)
        if name == "example.com." and not q.flags & dns.flags.RD:
            r.flags |= dns.flags.AA
            if kind == "SOA":
                r.answer.append(dns.rrset.from_text("example.com.", 3600, "IN", "SOA",
                                                    "ns1.example.net. h.example.com. 7 7200 3600 1209600 3600"))
        return r

    with mock.patch.object(ac, "resolve", side_effect=lambda n, t, lifetime=None, **_kw: ["192.0.2.1"] if t == "A" else []), \
         mock.patch.object(ac.dns.query, "udp", side_effect=fake_udp), \
         mock.patch.object(ac.dns.query, "tcp", side_effect=fake_udp), \
         mock.patch.object(ac, "_is_public_ip", return_value=True), \
         mock.patch.object(ac, "_parent_delegation", return_value={}):
        t0 = _t.monotonic()
        h = ac.check_ns_health("example.com", ns_list=["ns1.example.net"])
        took = _t.monotonic() - t0
    check(took < 0.9, f"a server that ignores version.bind cost {took:.2f}s (was 2 s)")
    check(abs(waits.get("version", 9) - 0.4) < 0.01, f"version.bind waits 0.4 s for a fast server: {waits}")
    check(waits.get("recursion", 0) >= 1.0, f"the recursion probe still gets at least 1 s: {waits}")
    check(h["serials"] == {"ns1.example.net": 7} and not h["lame_ns"] and not h.get("versions"),
          f"the results are the same: {h['serials']}, {h['lame_ns']}, {h.get('versions')}")

    # security.txt: both addresses at once; /.well-known/ still decides first.
    real = "Contact: mailto:security@example.com\nExpires: 2030-01-01T00:00:00Z\n"

    def fetcher(answers, delay=0.5):
        def get(url, **kw):
            _t.sleep(delay)
            status, body = answers[url.rsplit("example.com", 1)[1]]
            return httpx.Response(status, text=body, request=httpx.Request("GET", url))
        return get
    cases = (
        ("/.well-known/ wins even when both are real",
         {"/.well-known/security.txt": (200, real), "/security.txt": (200, real.replace("security@", "other@"))},
         True, "https://example.com/.well-known/security.txt"),
        ("/security.txt when /.well-known/ is missing",
         {"/.well-known/security.txt": (404, ""), "/security.txt": (200, real)},
         True, "https://example.com/security.txt"),
        ("a page swallowing /.well-known/ still means none",
         {"/.well-known/security.txt": (200, "<html>home</html>"), "/security.txt": (200, real)},
         False, None),
    )
    for what, answers, present, at in cases:
        with mock.patch.object(ac, "_http_get", side_effect=fetcher(answers)):
            t0 = _t.monotonic()
            r = ac.check_security_txt("example.com")
            took = _t.monotonic() - t0
        check(r["present"] is present and r.get("found_at") == at, f"{what}: {r.get('present')}, {r.get('found_at')}")
        check(took < 0.8, f"{what}: {took:.2f}s for two 0.5 s fetches (were one after the other)")

    # 3.5.26: http:// is tried only when https:// didn't connect at all.
    # Measured on the server: one site answers 500 and 404 over https, and
    # the check then also fetched both http:// addresses (+1.1 s).
    def scheme_fetcher(https_fails):
        seen = []

        def get(url, **kw):
            seen.append(url)
            path = url.rsplit("example.com", 1)[1]
            if url.startswith("https://") and path in https_fails:
                raise httpx.ConnectError("refused", request=httpx.Request("GET", url))
            status = 200 if url.startswith("http://") else (500 if "well-known" in path else 404)
            return httpx.Response(status, text=real if status == 200 else "", request=httpx.Request("GET", url))
        return get, seen
    for what, fails, http_tried in (
        ("https answers 500 and 404", set(), False),
        ("one https address answers, the other doesn't connect", {"/security.txt"}, False),
        ("neither https address connects", {"/.well-known/security.txt", "/security.txt"}, True),
    ):
        get, seen = scheme_fetcher(fails)
        with mock.patch.object(ac, "_http_get", side_effect=get):
            r = ac.check_security_txt("example.com")
        tried = any(u.startswith("http://") for u in seen)
        check(tried is http_tried, f"{what}: http:// tried = {tried}: {seen}")
        check(r["present"] is http_tried, f"{what}: present = {r['present']}")


TESTS = [test_client_hello_shape, test_probe_replies, test_against_real_openssl, test_cipher_and_pq_ratings,
         test_mail_server_certificates, test_wildcard_dns, test_dmarc_alignment, test_cache_control_on_cookies,
         test_vulnerable_libraries, test_vulnerability_data, test_page_checks, test_new_checks_documented,
         test_caa_allows_current_ca, test_cert_covers_other_form, test_ripestat_hedged_and_cached,
         test_ripestat_shared_connection, test_infra_routing_one_round, test_slow_site_limit,
         test_http_redirect_hops, test_slow_site_checks, test_info_promoted_to_low, test_no_mail_domain_dmarc, test_checks_3_5_35, test_first_hop_and_downgrade, test_spf_ending_guidance, test_dmarc_review,
         test_ns_health_and_security_txt_speed]


def run():
    for fn in TESTS:
        before = len(_failures)
        fn()
        print(f"  {'ok  ' if len(_failures) == before else 'FAIL'} {fn.__name__}")
    if _failures:
        print("\nFAILURES:\n" + "\n".join(_failures))
        return 1
    print("\nAll 3.5.17 check tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(run())


def test_dmarc_np():
    """3.5.58: np= (RFC 9989 §4.7) sets the policy for subdomains that don't
    exist; without it they follow sp=, else p=. Weaker than that is Medium."""
    import re
    from vendor_audit import audit_txt_report as atr
    from test_findings import sample
    base = {"present": True, "policy": "reject", "pct": None, "sp": None, "np": None,
            "rua": ["mailto:d@example.com"], "record_count": 1}
    cases = (("p=reject, no np", {}, ("pass", "absent")),
             ("p=reject, np=reject", {"np": "reject"}, ("pass", "set")),
             ("p=reject, np=quarantine", {"np": "quarantine"}, ("medium", "weaker")),
             ("p=reject, np=none", {"np": "none"}, ("medium", "weaker")),
             ("p=reject, sp=quarantine, np=quarantine", {"sp": "quarantine", "np": "quarantine"}, ("pass", "set")),
             ("p=reject, sp=quarantine, np=none", {"sp": "quarantine", "np": "none"}, ("medium", "weaker")),
             ("p=quarantine, np=reject", {"policy": "quarantine", "np": "reject"}, ("pass", "set")),
             ("p=quarantine, np=none", {"policy": "quarantine", "np": "none"}, ("medium", "weaker")),
             ("p=none, np=none", {"policy": "none", "np": "none"}, None),
             ("p=reject, sp=none, np=none", {"sp": "none", "np": "none"}, None),
             ("p=reject, sp=none, np=reject", {"sp": "none", "np": "reject"}, None),
             ("p=reject, np=bogus", {"np": "bogus"}, None),
             ("two DMARC records", {"np": "none", "record_count": 2}, None),
             ("inherited", {"np": "none", "inherited_from": "example.com"}, None),
             ("no DMARC", {"present": False, "policy": None}, None))
    for what, extra, want in cases:
        d = sample()
        d["dmarc"] = {**base, **extra}
        got = next(((x["severity"], x["outcome"]) for x in ac.assess_results(d) if x["label"] == "DMARC np"), None)
        check(got == want, f"{what}: {got}, want {want}")
        t = atr.strip_tags(atr.render_detail_sections(Report("example.com", "example.com", d,
                                                                      "2026-11-29T00:00:00Z", "3.5.58")))
        line = re.search(r"^\s+(PASS|MEDIUM|FAIL|HIGH)\s+(np= is|DMARC np= is|No np=|DMARC has no np=).*$", t, re.M)
        check((line is not None) == (want is not None), f"{what}: report line {'shown' if want else 'not shown'}")
    d = sample()
    d["dmarc"] = {**base, "np": "none"}
    t = atr.strip_tags(atr.render_detail_sections(Report("example.com", "example.com", d, "2026-11-29T00:00:00Z", "x")))
    check("DMARC np= is weaker than your other subdomain policy" in t and "np=none" in t, "the weaker line says what")
    check(ac._parse_dmarc_record("v=DMARC1; p=reject; NP=None")["np"] == "none", "np= parsed, case-insensitive")
    from vendor_audit import audit_records as ar
    check("RFC 9989 §7.4 says a domain at p=reject must sign its email with DKIM" in ar._CHECK_TEXT["DKIM (common selectors)"][1],
          "DKIM not-found explanation names RFC 9989 §7.4")
