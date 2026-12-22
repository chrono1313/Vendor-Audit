"""3.5.86: mail server password login before encryption, TLS-RPT address
validity, mail client SRV records, HSTS on the other form of the name, and
the redirect target's mail servers, nameservers and routes."""
import os
import re
import socket
import ssl
import sys
import tempfile
import threading
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from vendor_audit import audit, audit_checks as ac, audit_records as ar, audit_txt_report as atr  # noqa: E402
from vendor_audit.report import Report  # noqa: E402
from test_findings import sample                                                    # noqa: E402
from test_new_checks import _make_cert                                              # noqa: E402

_failures = []


def check(cond, msg):
    if not cond:
        _failures.append(f"FAIL {msg}")


def detail(results, original="example.com", audited=None):
    data = Report(original, audited or original, results, "2026-12-08T00:00:00Z", "3.5.86")
    return atr.strip_tags(atr.render_detail_sections(data))


def line(text, word, phrase):
    return re.search(rf"^\s+{word}\s+.*{re.escape(phrase)}", text, re.M) is not None


def found(results, label):
    return next(((f["severity"], f["outcome"]) for f in ac.assess_results(results) if f["label"] == label), None)


# ── Mail server password login ───────────────────────────────────────────────

def test_probe_keeps_login_methods_offered_before_starttls():
    with tempfile.TemporaryDirectory() as tmp:
        made = _make_cert(tmp, "mx", ["rsa:2048"])
        if made is None:
            print("    (skipped: no openssl command)")
            return
        key, crt = made
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(2)
        port = srv.getsockname()[1]

        def serve():
            for _ in range(2):
                try:
                    c, _ = srv.accept()
                except OSError:
                    return
                f = c.makefile("rb")
                c.sendall(b"220 mx.test ESMTP\r\n")
                f.readline()
                # Both the RFC 4954 form and the old AUTH= form.
                c.sendall(b"250-mx.test\r\n250-AUTH PLAIN LOGIN\r\n250-AUTH=LOGIN\r\n250 STARTTLS\r\n")
                f.readline()
                c.sendall(b"220 go ahead\r\n")
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(crt, key)
                try:
                    t = ctx.wrap_socket(c, server_side=True)
                    t.recv(100)
                    t.close()
                except (OSError, ssl.SSLError):
                    c.close()
        threading.Thread(target=serve, daemon=True).start()
        with mock.patch.object(ac, "_SMTP_PORT", port):
            got = ac.check_starttls_mx([{"priority": 10, "host": "127.0.0.1"}])
        srv.close()
    host = got["results"]["127.0.0.1"]
    check(host["auth_before_tls"] == ["LOGIN", "PLAIN"], f"methods kept: {host}")
    check(ac.mail_login_outcome(got) == "before_tls", "rated")


def test_password_login_rating_and_report():
    d = sample()
    d["mx"] = {"entries": [{"priority": 10, "host": "mx1.example.com"}, {"priority": 20, "host": "mx2.example.com"}]}
    d["starttls_mx"] = {"mx_count": 2, "results": {
        "mx1.example.com": {"error": None, "tls_version": "TLSv1.3", "cert_verified": True, "auth_before_tls": []},
        "mx2.example.com": {"error": None, "tls_version": "TLSv1.3", "cert_verified": True,
                            "auth_before_tls": ["CRAM-MD5", "LOGIN"]}}}
    check(found(d, "Mail server password login") == ("high", "before_tls"), f"{found(d, 'Mail server password login')}")
    text = detail(d)
    check(line(text, "HIGH", "A mail server offers password login before encryption"), "report line")
    check("mx2.example.com, before STARTTLS: " in " ".join(text.split()) and "LOGIN" in text, "names the server and method")
    ev = dict(ar.evidence_for("Mail server password login", d)[0][1])
    check(ev.get("mx2.example.com, before STARTTLS") == "CRAM-MD5, LOGIN", f"evidence: {ev}")
    # CRAM-MD5 alone doesn't send the password.
    d["starttls_mx"]["results"]["mx2.example.com"]["auth_before_tls"] = ["CRAM-MD5", "NTLM"]
    check(found(d, "Mail server password login") == ("pass", "none"), "challenge methods pass")
    # Results from before 3.5.86 (no field) aren't rated.
    for r in d["starttls_mx"]["results"].values():
        r.pop("auth_before_tls")
    check(found(d, "Mail server password login") is None, "unknown isn't rated")
    check("Mail server password login" in ac.DEEP_ONLY_CHECKS, "deep only")


# ── TLS-RPT address ──────────────────────────────────────────────────────────

def test_tls_rpt_address():
    cases = {"mailto:tlsrpt@example.com": "present", "https://reports.example.com/tlsrpt": "present",
             "mailto:a@example.com,mailto:b@example.net": "present",
             "tlsrpt@example.com": "bad_address", "": "bad_address", "mailto:a@example.com, ftp://x.example": "bad_address"}
    for rua, want in cases.items():
        check(ac.tls_rpt_outcome({"present": True, "rua": rua or None}) == want, f"{rua!r}: want {want}")
    check(ac.tls_rpt_outcome({"present": False}) == "missing", "missing")
    d = sample()
    d["tls_rpt"] = {"present": True, "rua": "tlsrpt@example.com", "record": "v=TLSRPTv1; rua=tlsrpt@example.com"}
    check(found(d, "TLS-RPT") == ("low", "bad_address"), f"{found(d, 'TLS-RPT')}")
    text = detail(d)
    check(line(text, "LOW", "Your TLS-RPT record has no valid reporting address"), "report line")
    check("tlsrpt@example.com" in text, "names the address")


# ── Mail client SRV records ──────────────────────────────────────────────────

def test_mail_srv():
    zone = {"_submissions._tcp.example.com": ["0 1 465 smtp.example.com."],
            "_imaps._tcp.example.com": ["0 0 0 ."],                 # "." = not offered (RFC 6186 §4)
            "_imap._tcp.example.com": ["10 1 143 imap.example.com."]}
    with mock.patch.object(ac, "resolve", side_effect=lambda n, t, **k: zone.get(n, [])):
        got = ac.check_mail_srv("example.com")
    check(set(got["services"]) == {"_submissions._tcp", "_imap._tcp"}, f"services: {got}")
    check(got["services"]["_submissions._tcp"][0] == {"priority": 0, "weight": 1, "port": 465,
                                                      "target": "smtp.example.com"}, "parsed")
    check(ac.mail_srv_outcome(got) == "implicit_tls", "implicit TLS offered")
    only = {"services": {"_submission._tcp": [{"priority": 0, "weight": 1, "port": 587, "target": "s.example.com"}]}}
    check(ac.mail_srv_outcome(only) == "starttls_only", "only STARTTLS ports")
    check(ac.mail_srv_outcome({"services": {}}) is None, "none published: not rated")
    d = sample()
    d["mail_srv"] = only
    check(found(d, "Mail client settings") == ("low", "starttls_only"), f"{found(d, 'Mail client settings')}")
    check(line(detail(d), "LOW", "Your DNS points email apps only at connections that start unencrypted"),
          "report line")


# ── HSTS on www and apex ─────────────────────────────────────────────────────

def test_probe_reads_the_first_responses_hsts():
    class R:
        def __init__(self, url, headers, history=()):
            self.url, self.headers, self.history = url, headers, list(history)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    first = R("https://www.example.com/", {"strict-transport-security": "max-age=600"})
    with mock.patch.object(ac, "_http_stream", return_value=R("https://example.com/", {"strict-transport-security":
                                                              "max-age=31536000"}, [first])):
        got = ac._probe_final_host("https://www.example.com")
    check(got == ("example.com", None, True, "max-age=600"), f"the www host's own header: {got}")
    with mock.patch.object(ac, "_http_stream", return_value=R("https://example.com/", {})):
        check(ac._probe_final_host("https://example.com")[3] == "", "no header: empty")


def test_hsts_other_form():
    d = sample()
    d["tls"]["host"] = "example.com:443"
    d["hsts"] = {"present": True, "header": "max-age=31536000", "max_age": 31536000, "includes_subdomains": False}
    d["www_apex_unified"] = {"apex_host": "example.com", "www_host": "www.example.com", "apex_final": "example.com",
                             "www_final": "example.com", "apex_final_https": True, "www_final_https": True,
                             "apex_first_hsts": "max-age=31536000", "www_first_hsts": ""}
    check(found(d, "HSTS on www and apex") == ("medium", "missing"), f"{found(d, 'HSTS on www and apex')}")
    check(line(detail(d), "MEDIUM", "The other form of your domain (with or without www) doesn't send HSTS"), "report line")
    d["hsts"]["includes_subdomains"] = True
    check(found(d, "HSTS on www and apex") == ("pass", "covered"), "includeSubDomains covers www")
    d["www_apex_unified"]["www_first_hsts"] = "max-age=63072000; includeSubDomains"
    check(found(d, "HSTS on www and apex") == ("pass", "sent"), "www sends its own")
    # Audited on www: the bare domain needs its own; includeSubDomains on www doesn't cover it.
    d["tls"]["host"] = "www.example.com:443"
    d["www_apex_unified"]["apex_final"] = "www.example.com"
    d["www_apex_unified"]["apex_first_hsts"] = ""
    check(found(d, "HSTS on www and apex") == ("medium", "missing"), "apex without HSTS")
    # No HSTS on the audited name: the HSTS finding says it, not this one.
    d["hsts"] = {"present": False}
    check(found(d, "HSTS on www and apex") is None, "one cause, one finding")


# ── Redirect target copies ───────────────────────────────────────────────────

def _redirected():
    d = sample()
    d["redirect"] = {"redirected": True, "original": "foo.example", "final": "bar.example"}
    d["redirect_target_mx"] = {"entries": [{"priority": 10, "host": "mx.bar.example"}]}
    d["redirect_target_starttls_mx"] = {"mx_count": 1, "results": {"mx.bar.example": {
        "error": None, "tls_version": "TLSv1", "cert_verified": True, "auth_before_tls": ["PLAIN"]}}}
    d["redirect_target_ns_health"] = {"probed": 2, "lame_ns": ["ns2.bar.example"], "open_resolver_ns": [],
                                      "unprobed": [], "ns_list": ["ns1.bar.example", "ns2.bar.example"],
                                      "tcp": {"ns1.bar.example": True, "ns2.bar.example": False}}
    d["redirect_target_infra_routing"] = {
        "ns": {"hosts": {"ns1.bar.example": {"v4": ["192.0.2.1"], "v6": []},
                         "ns2.bar.example": {"v4": ["192.0.2.2"], "v6": []}},
               "lookups": [{"host": "ns1.bar.example", "address": "192.0.2.1", "asn": 64500, "rpki_status": "valid",
                            "prefix": "192.0.2.0/24"}]},
        "mx": {"hosts": {"mx.bar.example": {"v4": ["192.0.2.25"], "v6": []}}, "lookups": []}}
    return d


def test_redirect_target_ratings():
    got = {f["label"]: (f["severity"], f["outcome"]) for f in ac.assess_results(_redirected())}
    p = ac._REDIRECT_PREFIX
    check(got.get(p + "STARTTLS-MX", (None, None))[1] == "tls_legacy", f"STARTTLS: {got.get(p + 'STARTTLS-MX')}")
    check(got.get(p + "Mail server password login", (None, None))[1] == "before_tls", "password login")
    check(got.get(p + "Authoritative delegation", (None, None))[1] == "some_lame", "lame nameserver")
    check(got.get(p + "Nameservers on IPv6", (None, None))[1] == "fewer_than_two", "nameserver IPv6")
    check(got.get(p + "Mail servers on IPv6", (None, None))[1] == "none", "mail server IPv6")
    # Not run (same registered domain, or an older result): nothing rated.
    d = _redirected()
    for k in ("redirect_target_ns_health", "redirect_target_infra_routing", "redirect_target_starttls_mx"):
        d.pop(k)
    labels = {f["label"] for f in ac.assess_results(d)}
    check(not {p + "Authoritative delegation", p + "STARTTLS-MX", p + "Nameservers on IPv6"} & labels,
          f"nothing made up: {sorted(x for x in labels if x.startswith(p))}")
    ev = ar.evidence_for(p + "Mail server password login", _redirected())
    check(ev and dict(ev[0][1]).get("mx.bar.example, before STARTTLS") == "PLAIN", f"target evidence: {ev}")


def test_redirect_target_report():
    text = detail(_redirected(), "foo.example", "bar.example")
    starttls = text[text.find("MX STARTTLS PROBE"):]
    check("Redirect target: bar.example" in starttls and "mx.bar.example" in starttls, "target's mail servers")
    check(line(starttls, "HIGH", "A mail server offers password login before encryption"), "target login line")
    check("ns2.bar.example: not authoritative (lame)" in " ".join(text.split()), "target's nameservers")
    check(re.search(r"Redirect target: bar\.example[\s\S]*Hosts and addresses: mx\.bar\.example", text) is not None,
          "target's mail server addresses")


def test_audit_runs_redirect_target_copies():
    calls: dict = {}

    def fake(name):
        def f(*a, **k):
            calls.setdefault(name, []).append(a)
            if name == "check_redirect":
                final = calls["_final"]
                return {"redirected": final != a[0], "final": final, "error": None, "elapsed_ms": 5}
            if name == "check_mx":
                return {"entries": [{"priority": 10, "host": f"mx.{a[0]}"}]}
            return {}
        return f

    def run(final):
        calls.clear()
        calls["_final"] = final
        ps = [mock.patch.object(audit, n, side_effect=fake(n)) for n in dir(audit) if n.startswith("check_")]
        ps.append(mock.patch.object(ac, "_has_a_or_aaaa", return_value=True))
        for p in ps:
            p.start()
        try:
            env = audit.safe_run_audit("foo-example.com", deep=True)
        finally:
            for p in ps:
                p.stop()
        return env, calls

    env, c = run("bar-example.com")
    check(env["ok"], env.get("error"))
    check(["bar-example.com"] in [list(x) for x in c.get("check_ns_health", [])],
          f"target nameservers: {c.get('check_ns_health')}")
    check(["bar-example.com"] in [list(x) for x in c.get("check_infra_routing", [])], "target routing")
    check(any(x[0][0]["host"] == "mx.bar-example.com" for x in c.get("check_starttls_mx", [])),
          "target mail servers probed")
    check("redirect_target_ns_health" in env["results"], "kept in the results")
    # Same registered domain (a subdomain): its nameservers are the same zone's, so not again.
    env, c = run("shop.foo-example.com")
    check([list(x) for x in c.get("check_ns_health", [])] == [["foo-example.com"]], f"once: {c.get('check_ns_health')}")


def run():
    for fn in (test_probe_keeps_login_methods_offered_before_starttls, test_password_login_rating_and_report,
               test_tls_rpt_address, test_mail_srv, test_probe_reads_the_first_responses_hsts, test_hsts_other_form,
               test_redirect_target_ratings, test_redirect_target_report, test_audit_runs_redirect_target_copies):
        before = len(_failures)
        fn()
        print(f"  {'ok  ' if len(_failures) == before else 'FAIL'} {fn.__name__}")
    if _failures:
        print("\n3.5.86 FAILURES:\n" + "\n".join(_failures))
        return 1
    print("\nAll 3.5.86 checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(run())
