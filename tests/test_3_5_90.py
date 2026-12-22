"""3.5.90: security checks added together — domains that don't exist in
DNS records, nameservers anyone can claim, the Chrome Root Store, wildcard
certificates, DHE groups, mail server TLS, keys and greetings, CSP
form-action and <meta> delivery, login pages without HSTS, paste blocking,
source maps, NSEC zone listing and CAA issuewild."""
import contextlib
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import warnings

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from vendor_audit import audit_checks as ac, audit_records as ar, audit_txt_report as atr, tls_hello  # noqa: E402
from vendor_audit.report import Report  # noqa: E402
from vendor_audit.web import example                                                           # noqa: E402

_failures = []


def check(cond, msg):
    if not cond:
        _failures.append(f"FAIL {msg}")


def found(results, label):
    return next(((f["severity"], f["outcome"]) for f in ac.assess_results(results) if f["label"] == label), None)


def detail(results):
    data = Report("sample-vendor.example", "sample-vendor.example", results, "2026-12-10T00:00:00Z",
                           "3.5.90")
    return re.sub(r"\s+", " ", atr.strip_tags(atr.render_detail_sections(data)))


# ── DER helpers: a certificate with only the fields the parsers read ─────────

def _tlv(tag, body):
    n = len(body)
    if n < 0x80:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + body


def _oid(dotted):
    parts = [int(x) for x in dotted.split(".")]
    out = bytes([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        enc = [p & 0x7F]
        p >>= 7
        while p:
            enc.insert(0, 0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(enc)
    return _tlv(0x06, out)


def _fake_cert(extensions):
    """A DER certificate shell: version, serial, signature, issuer, validity,
    subject, key, and the given [(oid, extnValue content)] extensions."""
    seq = lambda *xs: _tlv(0x30, b"".join(xs))          # noqa: E731
    name = seq(_tlv(0x31, seq(_oid("2.5.4.3"), _tlv(0x0C, b"test"))))
    exts = seq(*[seq(_oid(o), _tlv(0x04, v)) for o, v in extensions])
    tbs = seq(_tlv(0xA0, _tlv(0x02, b"\x02")), _tlv(0x02, b"\x01"), seq(_oid("1.2.840.113549.1.1.11")),
              name, seq(_tlv(0x17, b"260101000000Z"), _tlv(0x17, b"270101000000Z")), name,
              seq(seq(_oid("1.2.840.10045.2.1"), _oid("1.3.132.0.34")), _tlv(0x03, b"\x00\x04" + b"\x01" * 96)),
              _tlv(0xA3, exts))
    return seq(tbs, seq(_oid("1.2.840.113549.1.1.11")), _tlv(0x03, b"\x00\x01"))


def _sct_list(*millis):
    """An embedded SCT list (RFC 6962 §3.3) with these timestamps."""
    scts = b""
    for ms in millis:
        sct = b"\x00" + b"\x11" * 32 + ms.to_bytes(8, "big") + b"\x00\x00" + b"\x04\x03\x00\x02\x30\x00"
        scts += len(sct).to_bytes(2, "big") + sct
    return _tlv(0x04, len(scts).to_bytes(2, "big") + scts)


# ── Chrome Root Store ────────────────────────────────────────────────────────

def test_chrome_roots():
    ski = bytes.fromhex("79B459E67BB6E5E40173800888C81A58F6E99B6E")
    der = _fake_cert([("2.5.29.14", _tlv(0x04, ski)),
                      ("1.3.6.1.4.1.11129.2.4.2", _sct_list(1_800_000_000_000, 1_790_000_000_000))])
    check(ac._cert_ski(der) == ski.hex().upper(), f"SKI: {ac._cert_ski(der)}")
    check(ac._cert_earliest_sct(der) == "2026-09-21T14:13:20Z", f"earliest SCT: {ac._cert_earliest_sct(der)}")
    check(ac._cert_earliest_sct(_fake_cert([])) is None, "no SCTs")

    roots = ac.CHROME_ROOTS["roots"]
    isrg = next(k for k, v in roots.items() if v["name"] == "ISRG Root X1")
    usertrust = next(k for k, v in roots.items() if v["name"] == "USERTrust RSA Certification Authority")
    check(len(roots) > 80 and "sct_not_after" in roots[usertrust], "bundled Chrome Root Store")
    t = {"chain_root_sha256": isrg, "chain_root_name": "ISRG Root X1", "chain_key_ids": []}
    check(ac.chrome_trust(t)[0] == "trusted", "a root with no date")
    t = {"chain_root_sha256": usertrust, "chain_key_ids": [], "cert_earliest_sct": "2026-10-20T00:00:00Z"}
    check(ac.chrome_trust(t)[:2] == ("distrusted", "USERTrust RSA Certification Authority"), f"{ac.chrome_trust(t)}")
    t["cert_earliest_sct"] = "2026-06-01T00:00:00Z"
    check(ac.chrome_trust(t)[0] == "trusted", "issued before the date")
    t["cert_earliest_sct"] = None
    check(ac.chrome_trust(t)[0] is None, "a dated root and no SCT: not determined")
    # A cross-signed path: the chain OpenSSL built ends at USERTrust, but one
    # of its CA certificates was issued by a Chrome root with no date.
    t.update(cert_earliest_sct="2026-10-20T00:00:00Z", chain_key_ids=[roots[isrg]["ski"]])
    check(ac.chrome_trust(t)[0] == "trusted", "another path to a Chrome root")
    t = {"chain_root_sha256": "0" * 64, "chain_root_name": "Entrust Root Certification Authority - G2",
         "chain_key_ids": ["ABCDEF"]}
    check(ac.chrome_trust(t)[0] == "not_in_chrome", "a root Chrome removed")
    check(ac.chrome_trust({})[0] is None, "chain not read")


# ── Unregistered domains, claimable nameservers ──────────────────────────────

def test_unregistered():
    check(ac.spf_named_domains("v=spf1 include:_spf.google.com a:mail.Old.example mx:x.example "
                               "exists:%{i}.x.example ip4:192.0.2.1 redirect=_spf.other.example -all")
          == ["_spf.google.com", "mail.old.example", "x.example", "_spf.other.example"], "SPF names")
    # Names under a real suffix, so the registered domain is known; the
    # lookups are replaced, so nothing here is looked up.
    r = example.results()
    r["spf"] = {"record": "v=spf1 include:_spf.lapsed-test.com include:_spf.sample-vendor.com ~all"}
    r["dmarc"] = {"rua": ["mailto:dmarc@reports-test.com"], "ruf": [], "inherited_from": None}
    r["tls_rpt"] = {"present": True, "rua": "mailto:tls@lapsed-test.com"}
    r["caa"] = {"iodef": ["mailto:ca@sample-vendor.com"]}
    r["mx"] = {"entries": [{"host": "mx1.mailhost-test.com"}, {"host": "192.0.2.25"}]}
    r["ns_health"] = {"ns_list": ["ns1.dnshost-test.com"]}
    cands = ac.unregistered_candidates(r, "www.sample-vendor.com")
    check(cands["spf"] == [("_spf.lapsed-test.com", "lapsed-test.com")], f"own domain left out: {cands['spf']}")
    check(sorted(o for _n, o in cands["reports"]) == ["lapsed-test.com", "reports-test.com"],
          f"reports: {cands['reports']}")
    check(cands["mx"] == [("mx1.mailhost-test.com", "mailhost-test.com")], f"IP MX left out: {cands['mx']}")
    real = ac._domain_exists
    ac._domain_exists = lambda n, lifetime=2.0: {"lapsed-test.com": False, "reports-test.com": None}.get(n, True)
    try:
        u = ac.check_unregistered_domains(r, "www.sample-vendor.com")
    finally:
        ac._domain_exists = real
    check(u["missing"] == {"spf": ["_spf.lapsed-test.com"], "reports": ["lapsed-test.com"]},
          f"missing: {u['missing']}")
    check(u["unknown"] == ["reports-test.com"], f"unknown: {u['unknown']}")
    check(ac.unregistered_outcome(u) == "spf", "SPF first")
    check(ac.unregistered_outcome({"checked": ["a.example"], "missing": {}, "unknown": ["a.example"]}) == "unchecked",
          "4.1.13: nothing could be looked up, so it isn't a pass")

    # SPF mechanisms isn't rated as well for the same include.
    d = example.results()
    d["spf"].update(missing_includes=["_spf.lapsed.example"], void_lookups=1)
    d["unregistered_domains"] = {"checked": ["lapsed.example"], "missing": {"spf": ["_spf.lapsed.example"]},
                                 "unknown": []}
    check(found(d, "Unregistered domains in records") == ("critical", "spf"), "rated here")
    check(found(d, "SPF mechanisms") != ("high", "missing_include"), "not twice")
    text = detail(d)
    check("CRITICAL Your SPF record names a domain that doesn't exist" in text and
          "_spf.lapsed.example" in text, "report line")

    # Nameservers.
    check(ac.claimable_provider("NS1.DigitalOcean.com.") == "DigitalOcean", "DigitalOcean")
    check(ac.claimable_provider("ns2-07.azure-dns.net") == "Azure DNS", "Azure DNS")
    check(ac.claimable_provider("ns-1170.awsdns-18.org") is None, "Route 53 isn't listed")
    d = example.results()
    d["ns_health"].update(lame_ns=["ns1.digitalocean.com"],
                          ns_list=[*d["ns_health"]["ns_list"], "ns1.digitalocean.com"])
    check(found(d, "Authoritative delegation") == ("critical", "claimable"), f"{found(d, 'Authoritative delegation')}")
    check("at DigitalOcean, where anyone can create the zone" in detail(d), "names the provider")
    d["ns_health"].update(lame_ns=["ns9.other.example"])
    check(found(d, "Authoritative delegation") == ("high", "some_lame"), "lame elsewhere stays High")
    d["ns_health"].update(probed=0)
    d["unregistered_domains"] = {"checked": ["lapsed.example"], "missing": {"ns": ["ns4.lapsed.example"]},
                                 "unknown": []}
    check(found(d, "Authoritative delegation") == ("critical", "unregistered"), "even when none could be probed")
    d = example.results()
    d["unregistered_domains"] = {"checked": ["lapsed.example"], "missing": {"mx": ["mx3.lapsed.example"]},
                                 "unknown": []}
    check(found(d, "MX hosts resolve") == ("critical", "unregistered"), "MX")
    ev = ar.evidence_for("MX hosts resolve", d)
    check(any("mx3.lapsed.example" in str(i) for i in ev), f"MX evidence: {ev}")


# ── DHE ──────────────────────────────────────────────────────────────────────

@contextlib.contextmanager
def _dhe_server(tmp, dh_bits=None):
    key, crt = os.path.join(tmp, "k.pem"), os.path.join(tmp, "c.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
                    "-days", "2", "-subj", "/CN=localhost"], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("DHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0")
    ctx.load_cert_chain(crt, key)
    if dh_bits:
        dh = os.path.join(tmp, "dh.pem")
        subprocess.run(["openssl", "dhparam", "-dsaparam", "-out", dh, str(dh_bits)], check=True, capture_output=True)
        ctx.load_dh_params(dh)
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    srv.settimeout(0.2)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            try:
                conn.settimeout(2)
                with ctx.wrap_socket(conn, server_side=True) as t:
                    t.recv(1)
            except Exception:           # noqa: BLE001
                pass
    th = threading.Thread(target=serve, daemon=True)
    th.start()
    try:
        yield srv.getsockname()[1]
    finally:
        stop.set()
        th.join(2)
        srv.close()


def test_dhe():
    for bits, want in ((None, None), (1024, "very_weak"), (1536, "weak"), (2048, "strong")):
        check(ac.dhe_outcome({"dhe": "accepted", "dhe_bits": bits}) == want, f"{bits} bits → {want}")
    check(ac.dhe_outcome({"dhe": "refused"}) == "none", "refused")
    check(ac.dhe_outcome({"dhe": "unreachable"}) is None, "no answer")
    if not shutil.which("openssl"):
        print("    (skipped the local server: no openssl command)")
        return
    with tempfile.TemporaryDirectory() as tmp:
        with _dhe_server(tmp, 1024) as port:
            r = tls_hello.dhe_probe("127.0.0.1", port=port, timeout=3)
        check(r.pop("reply").startswith("ServerHello: TLSv1.2, TLS_DHE_RSA"), "the server's answer")      # 4.1.21
        check(r == {"result": "accepted", "bits": 1024, "suite": "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"}, f"{r}")
        with _dhe_server(tmp, 2048) as port:
            r = tls_hello.dhe_probe("127.0.0.1", port=port, timeout=3)
        check(r["result"] == "accepted" and r["bits"] == 2048, f"2048-bit group: {r}")


# ── Mail servers ─────────────────────────────────────────────────────────────

@contextlib.contextmanager
def _smtp_server(tmp, min_v=ssl.TLSVersion.TLSv1_2):
    key, crt = os.path.join(tmp, "mk.pem"), os.path.join(tmp, "mc.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
                    "-days", "2", "-subj", "/CN=localhost"], check=True, capture_output=True)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = min_v
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    ctx.load_cert_chain(crt, key)
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    srv.settimeout(0.2)
    stop = threading.Event()

    def handle(conn):
        try:
            conn.settimeout(3)
            f = conn.makefile("rb")
            conn.sendall(b"220 localhost ESMTP test\r\n")
            while True:
                line = f.readline()
                if not line:
                    return
                cmd = line.strip().upper()
                if cmd.startswith(b"EHLO"):
                    conn.sendall(b"250-localhost\r\n250 STARTTLS\r\n")
                elif cmd == b"STARTTLS":
                    conn.sendall(b"220 ready\r\n")
                    with ctx.wrap_socket(conn, server_side=True) as t:
                        t.recv(1)
                    return
                else:
                    conn.sendall(b"250 ok\r\n")
        except Exception:               # noqa: BLE001
            pass

    def serve():
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            threading.Thread(target=handle, args=(conn,), daemon=True).start()
    th = threading.Thread(target=serve, daemon=True)
    th.start()
    try:
        yield srv.getsockname()[1]
    finally:
        stop.set()
        th.join(2)
        srv.close()


def test_mail_servers():
    st = {"results": {
        "mx1.example.net": {"banner": "220 mx1.example.net Microsoft ESMTP MAIL Service ready at Wed",
                            "cert_key_type": "RSA", "cert_key_bits": 2048, "cert_sig_alg": "sha256WithRSAEncryption"},
        "x-com.mail.protection.outlook.com": {"banner": "220 BN8 Microsoft ESMTP MAIL Service ready at Wed"},
        "mx2.example.net": {"banner": "220 mx2.example.net ESMTP Exim 4.96 Wed, 09 Dec 2026"}}}
    info = ac.mail_greeting_info(st)
    check(info["exchange"] == ["mx1.example.net"], f"Exchange Online isn't on-premises: {info['exchange']}")
    check(info["versions"] == [("mx2.example.net", "Exim", "4.96")], f"versions: {info['versions']}")
    check(ac.mail_software_outcome(st) == "exchange_onprem" and ac.mail_version_outcome(st) == "shown", "outcomes")
    check(ac.mail_version_outcome({"results": {"a": {"banner": "220 a ESMTP Postfix (Ubuntu)"}}}) == "hidden",
          "Postfix without a version")
    check(ac.mail_version_outcome({"results": {"a": {"banner": None}}}) is None, "no greeting read")
    check(ac.mail_cert_key_outcome(st) == "strong", "strong key")
    st["results"]["mx2.example.net"].update(cert_key_type="RSA", cert_key_bits=1024, cert_sig_alg="sha256WithRSA")
    check(ac.mail_cert_key_outcome(st) == "weak_key", "weak key")
    check(ac.mail_weak_tls_outcome({"results": {"a": {"legacy": "refused", "obsolete": "unreachable"}}}) is None,
          "half an answer isn't a pass")
    check(ac.mail_weak_tls_outcome({"results": {"a": {"legacy": "refused", "obsolete": "refused"},
                                                "b": {"legacy": "unreachable", "obsolete": "accepted"}}})
          == "accepted", "one host accepts")
    if not shutil.which("openssl"):
        print("    (skipped the local mail server: no openssl command)")
        return
    real = ac._SMTP_PORT
    with tempfile.TemporaryDirectory() as tmp:
        try:
            with _smtp_server(tmp) as port:
                ac._SMTP_PORT = port
                got = ac.check_mx_weak_tls([{"host": "127.0.0.1"}])
            r = got["results"]["127.0.0.1"]
            check(r["legacy"] in ("refused", "unprobed") and r["obsolete"] == "refused", f"modern server: {r}")
            # The raw probe's SMTP dialogue: a server that isn't ready says nothing.
            with _smtp_server(tmp) as port:
                ok = tls_hello.cipher_probe("127.0.0.1", tls_hello.TLS12_AEAD_SUITES, port=port, timeout=3,
                                            prelude=tls_hello.smtp_starttls_prelude("127.0.0.1"))
            check(ok["result"] == "accepted", f"AEAD suites over STARTTLS: {ok}")
        finally:
            ac._SMTP_PORT = real


# ── Web page and headers ─────────────────────────────────────────────────────

def test_page():
    html = ('<html><head><meta http-equiv="Content-Security-Policy" content="script-src \'self\'">'
            '<script src="/app.min.js"></script><script src="https://cdn.other.example/x.js"></script>'
            '<script>var a=1;\n//# sourceMappingURL=data:application/json;base64,e30=</script></head>'
            '<body><form method="post"><input type="password" name="p" onpaste="return false;"></form>'
            '<input type="password" id="pin"></body></html>')
    page = ac.check_page_security_signals(html, "https://www.sample-vendor.example/", "sample-vendor.example")
    a = page["a11y"]
    check(a["password_fields"] == 2 and len(a["paste_blocked"]) == 1, f"paste: {a['password_fields']}, "
                                                                        f"{a['paste_blocked']}")
    check(ac.paste_outcome(a) == "blocked", "blocked")
    check(ac.first_party_scripts(html, "https://www.sample-vendor.example/")
          == ["https://www.sample-vendor.example/app.min.js"], "own scripts only")
    real = ac._script_source_map
    ac._script_source_map = lambda u: ("app.min.js.map", None)
    try:
        sm = ac.check_source_maps(html, "https://www.sample-vendor.example/")
    finally:
        ac._script_source_map = real
    check([m["map"] for m in sm["maps"]] == ["embedded (data: URL)", "app.min.js.map"], f"maps: {sm['maps']}")
    check(ac.source_map_outcome(sm) == "referenced", "referenced")
    check(ac.source_map_outcome({"checked": [], "maps": [], "errors": ["x"]}) is None, "nothing read")

    csp = ac.analyze_csp("default-src 'self'; form-action 'self'")
    check(csp["form_action_outcome"] == "set", "form-action set")
    check(ac.analyze_csp("default-src 'self'")["form_action_outcome"] == "missing",
          "default-src doesn't cover form-action")
    check(ac.analyze_csp("form-action *")["form_action_outcome"] == "missing", "form-action *")

    d = example.results()
    d["page_signals"]["meta_csp"] = "script-src 'self'"
    check(found(d, "CSP delivery") == ("low", "meta_only"), "meta only")
    d["server_header"]["csp"] = "script-src 'self'"
    check(found(d, "CSP delivery") == ("pass", "header"), "header")

    d = example.results()
    d["hsts"] = {"present": False}
    check(found(d, "HSTS") == ("critical", "missing_login"), f"login page: {found(d, 'HSTS')}")
    check("Your page has a password field" in detail(d), "says why")
    d["page_signals"]["a11y"].update(password_forms=[], password_fields=0)
    check(found(d, "HSTS") == ("high", "missing"), "no login page")
    del d["page_signals"]
    check(found(d, "HSTS") == ("high", "missing"), "quick scan")


# ── DNS and certificates ─────────────────────────────────────────────────────

def test_dns_and_certs():
    check(ac.nsec_outcome({"domain": {"dnskey": True, "nsec3": None}}) == "nsec", "NSEC")
    check(ac.nsec_outcome({"domain": {"dnskey": True, "nsec3": {"iterations": 0}}}) == "nsec3", "NSEC3")
    check(ac.nsec_outcome({"domain": {"dnskey": False}}) is None, "unsigned")
    caa = {"present": True, "issue": ["letsencrypt.org"], "issue_wild": []}
    check(ac.caa_issuewild_outcome(caa, {"cert_san_names": ["a.example"]}) == "missing", "no issuewild")
    check(ac.caa_issuewild_outcome(caa, {"cert_san_names": ["*.a.example"]}) is None, "wildcards in use")
    check(ac.caa_issuewild_outcome({**caa, "issue_wild": [";"]}, {}) == "set", "issuewild set")
    check(ac.wildcard_cert_outcome({"cert_san_names": ["a.example", "*.a.example"]}) == "wildcard", "wildcard")

    d = example.results()
    rated = {f["label"]: (f["severity"], f["outcome"]) for f in ac.assess_results(d)}
    for label, want in (("Certificate in browser root store", ("pass", "trusted")),
                        ("Wildcard certificate", ("pass", "names")),
                        ("DHE key exchange", ("pass", "none")),
                        ("Unregistered domains in records", ("pass", "none")),
                        ("Mail server legacy TLS", ("pass", "refused")),
                        ("Mail server certificate key", ("pass", "strong")),
                        ("Mail server version shown", ("pass", "hidden")),
                        ("Password paste allowed", ("pass", "allowed")),
                        ("Source maps", ("pass", "none")),
                        ("CAA wildcard rule", ("low", "missing"))):
        check(rated.get(label) == want, f"example: {label} {rated.get(label)}")
    text = detail(d)
    for line in ("PASS Your certificate chains to a root browsers trust for it",
                 "PASS DHE key exchange not offered (ECDHE only)",
                 "PASS Your mail servers refuse TLS 1.0 and 1.1, RC4 and 3DES",
                 "LOW Your CAA records don't restrict wildcard certificates"):
        check(line in text, f"report line: {line}")
    for label in ("Mail server legacy TLS", "Mail server certificate key", "Mail server software",
                  "Mail server version shown", "Password paste allowed", "Source maps"):
        check(label in ac.DEEP_ONLY_CHECKS, f"{label} is deep only")


def run():
    for fn in (test_chrome_roots, test_unregistered, test_dhe, test_mail_servers, test_page, test_dns_and_certs):
        before = len(_failures)
        fn()
        print(f"  {'ok  ' if len(_failures) == before else 'FAIL'} {fn.__name__}")
    if _failures:
        print("\n3.5.90 FAILURES:\n" + "\n".join(_failures))
        return 1
    print("\nAll 3.5.90 checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(run())
