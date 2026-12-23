"""4.1.51: getting the page visitors get, and saying so when the audit can't.

- A plain 403 over HTTP/2 is asked again over HTTP/1.1, once, under Vendor
  Audit's own name; when that works, the site's other requests use HTTP/1.1.
- A short "Access Denied" page marked 200 is a refusal, not the site's page.
- What's on a page that JavaScript builds is "not checked".
"""
import copy
import pathlib
import socket
import ssl
import subprocess
import threading
from types import SimpleNamespace

import evidence_fixtures as fx
import h2.config
import h2.connection
import h2.events
import httpx
import pytest

from vendor_audit import audit_checks as ac
from vendor_audit import audit_records as ar
from vendor_audit import audit_txt_report as atr
from vendor_audit.report import Report
from vendor_audit.web import render_html

D = "sample-vendor.example"
PAGE = b"<!DOCTYPE html><html lang=en><head><title>Sample Vendor</title></head><body><h1>Welcome</h1></body></html>"
DENIED = b"<HTML><HEAD><TITLE>Access Denied</TITLE></HEAD><BODY><H1>Access Denied</H1>You don't have permission.</BODY></HTML>"
SHELL = """<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<link rel="stylesheet" href="/umi.css"><style>body{margin:0}</style><script>window.routerBase = "/";</script></head>
<body><noscript>You need to enable JavaScript to run this app.</noscript><div id="root"></div>
<script src="/umi.js"></script></body></html>"""


# ── A site that refuses HTTP/2 ───────────────────────────────────────────────

class Site:
    """A local HTTPS server standing in for D: answers(protocol, headers) -> (status, headers, body)."""

    def __init__(self, tmp, answers):
        self.answers, self.seen = answers, []
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{tmp}/k.pem", "-out",
                        f"{tmp}/c.pem", "-days", "2", "-subj", f"/CN={D}"], check=True, capture_output=True)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(f"{tmp}/c.pem", f"{tmp}/k.pem")
        self.ctx.set_alpn_protocols(["h2", "http/1.1"])
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _answer(self, protocol, headers):
        self.seen.append((protocol, headers.get("user-agent")))
        return self.answers(protocol, headers)

    def _serve(self, conn):
        try:
            with self.ctx.wrap_socket(conn, server_side=True) as s:
                (self._h2 if s.selected_alpn_protocol() == "h2" else self._h1)(s)
        except OSError:
            pass

    def _h1(self, s):
        while True:
            raw = b""
            while b"\r\n\r\n" not in raw:
                got = s.recv(65535)
                if not got:
                    return
                raw += got
            headers = {k.strip().lower(): v.strip() for k, _, v in
                       (x.partition(":") for x in raw.decode("latin-1").split("\r\n")[1:]) if k}
            status, extra, body = self._answer("HTTP/1.1", headers)
            lines = [f"HTTP/1.1 {status} X", f"Content-Length: {len(body)}", *(f"{k}: {v}" for k, v in extra.items())]
            s.sendall("\r\n".join(lines).encode() + b"\r\n\r\n" + body)

    def _h2(self, s):
        c = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False, header_encoding="utf-8"))
        c.initiate_connection()
        s.sendall(c.data_to_send())
        while data := s.recv(65535):
            for e in c.receive_data(data):
                if isinstance(e, h2.events.RequestReceived):
                    status, extra, body = self._answer("HTTP/2", dict(e.headers))
                    c.send_headers(e.stream_id, [(":status", str(status)), *((k.lower(), v) for k, v in extra.items())])
                    c.send_data(e.stream_id, body, end_stream=True)
            s.sendall(c.data_to_send())


@pytest.fixture
def site(tmp_path, monkeypatch):
    """site(answers) starts one; every connection to D or its www form goes there."""
    made, real = [], socket.create_connection
    monkeypatch.setattr(ac, "_http1_hosts", {})
    monkeypatch.setattr(ac, "_tls", threading.local())
    monkeypatch.setattr(ac, "_http_timeout", 5)
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)

    def connect(address, *a, **kw):
        if address[1] == 443:
            assert address[0].endswith(D), address
            address = ("127.0.0.1", made[0].port)
        return real(address, *a, **kw)
    monkeypatch.setattr(socket, "create_connection", connect)

    def start(answers):
        made.append(Site(tmp_path, answers))
        return made[0]
    yield start
    for s in made:
        s.listener.close()


def _fussy(protocol, _headers):
    return (403, {}, b"Error 403 Forbidden") if protocol == "HTTP/2" else (200, {"Server": "x"}, PAGE)


def test_a_page_refused_over_http2_is_read_over_http1(site):
    s = site(_fussy)
    r = ac.check_redirect(D)
    resp = r["_response"]
    assert resp.status_code == 200 and b"Welcome" in resp._body_chunk and r["http2_refused"] == 403
    assert [p for p, _ in s.seen] == ["HTTP/2", "HTTP/1.1"]                 # one more request, no others
    assert {name for _, name in s.seen} == {ac.USER_AGENT}                  # under the same name
    # The site does offer HTTP/2, so it isn't rated as having none.
    assert ac.check_http_version(D, _cached_response=resp)["version"] == "HTTP/2"
    # The rest of the audit's requests, with and without www, go the way that works.
    assert ac._http_get(f"https://{D}/.well-known/security.txt").status_code == 200
    assert ac._http_get(f"https://www.{D}/").status_code == 200
    assert [p for p, _ in s.seen[2:]] == ["HTTP/1.1", "HTTP/1.1"]


def test_a_site_that_refuses_both_is_refused(site):
    s = site(lambda _p, _h: (403, {}, b"Forbidden"))
    r = ac.check_redirect(D)
    assert r["_response"].status_code == 403 and "http2_refused" not in r
    assert len(s.seen) == 2 and not ac.needs_http1(D)
    assert ac.check_server_header(D, _cached_response=r["_response"])["status_code"] == 403


@pytest.mark.parametrize("status, headers", [
    (200, {}), (404, {}), (429, {}), (503, {}), (403, {"cf-mitigated": "challenge"})])
def test_no_second_request_for_anything_else(site, status, headers):
    s = site(lambda _p, _h: (status, headers, PAGE))
    r = ac.check_redirect(D)
    assert r["_response"].status_code == status and len(s.seen) == 1 and "http2_refused" not in r


def test_a_bot_check_over_http1_is_not_the_page(site):
    site(lambda p, _h: (403, {}, b"no") if p == "HTTP/2" else (200, {}, b"<title>Checking your browser - reCAPTCHA</title>"))
    r = ac.check_redirect(D)
    assert r["_response"].status_code == 403 and not ac.needs_http1(D)


def test_hosts_are_remembered_for_a_while_only(monkeypatch):
    monkeypatch.setattr(ac, "_http1_hosts", {})
    ac._use_http1({"A.example."})
    assert ac.needs_http1("a.example") and not ac.needs_http1("b.example") and not ac.needs_http1(None)
    later = ac.time.monotonic() + ac._HTTP1_FOR_S + 1
    monkeypatch.setattr(ac, "time", SimpleNamespace(monotonic=lambda: later))
    assert not ac.needs_http1("a.example")
    ac._use_http1({"b.example"})
    assert list(ac._http1_hosts) == ["b.example"]


def test_the_mta_sts_policy_gets_the_same_second_try(monkeypatch):
    policy, asked = "version: STSv1\nmode: enforce\nmx: mail.sample-vendor.example\nmax_age: 604800\n", []

    def answer(client, method, url, **_kw):
        http2 = client._transport._pool._http2
        asked.append(http2)
        r = httpx.Response(403 if http2 else 200, text="no" if http2 else policy, request=httpx.Request(method, url),
                           extensions={"http_version": b"HTTP/2" if http2 else b"HTTP/1.1"})
        return r
    monkeypatch.setattr(ac, "_has_a_or_aaaa", lambda _h: True)
    monkeypatch.setattr(ac, "_request_capped", answer)
    monkeypatch.setattr(ac.transcript, "note_body", lambda *_a: None)
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    got = ac.check_mta_sts_policy(D)
    assert got["fetched"] and got["mode"] == "enforce" and asked == [True, False]


def test_the_report_says_how_the_page_was_read():
    d = _base()
    d["redirect"] = {**d["redirect"], "http2_refused": 403}
    rows = dict(ar._ev_http_version(lambda k: d.get(k) or {})[0][1])
    assert rows["The audit's own request over HTTP/2"] == "refused (HTTP 403), and answered over HTTP/1.1"
    assert "HTTP 200, over HTTP/1.1. Over HTTP/2, the site refused the audit (HTTP 403)" in atr.render_markdown(_report(d))


# ── Refusals marked 200 ──────────────────────────────────────────────────────

def _base():
    d = copy.deepcopy(fx.base())
    d["server_header"] = {**d["server_header"], "status_code": 200}
    return d


def _report(d):
    return Report(D, D, d, "2026-12-23T14:30:00Z")


def _rated(d):
    return {f["label"]: f for f in ac.assess_results(d)}


@pytest.mark.parametrize("status, body, want", [
    (200, DENIED, "Access Denied"),
    (200, b"<html><head><title>Request Rejected</title></head><body>The requested URL was rejected.</body></html>",
     "Request Rejected"),
    (200, PAGE, None), (403, DENIED, None),
    (200, DENIED.replace(b"Access Denied</TITLE>", b"Access Denied: a history of locks</TITLE>"), None),
    (200, DENIED + b"x" * 5000, None),                          # a whole page, whatever its title
    (200, b"", None)])
def test_refusal_pages(status, body, want):
    resp = httpx.Response(status, content=body, request=httpx.Request("GET", f"https://{D}/"))
    assert ac.refusal_title(resp, body.decode()) == want


def test_a_refusal_marked_200_is_not_rated():
    resp = httpx.Response(200, content=DENIED, headers={"Strict-Transport-Security": "max-age=0"},
                          request=httpx.Request("GET", f"https://{D}/"))
    d = _base()
    d["server_header"] = ac.check_server_header(D, _cached_response=resp)
    assert ac.home_page_refused(d) == '"Access Denied" page'
    got = _rated(d)
    assert "Compression" not in got and "Character encoding" not in got
    assert got["HSTS"]["severity"] == "info"
    assert got["HSTS"]["text"] == 'HSTS: not checked — the site refused the audit\'s request ("Access Denied" page)'
    assert 'refused the audit\'s request for its home page ("Access Denied" page), so' in atr.render_markdown(_report(d))


def test_the_notice_tells_the_owner_how_to_let_it_through():
    url = "https://github.com/chrono1313/Vendor-Audit#letting-vendor-audit-through"
    readme = pathlib.Path(__file__).resolve().parent.parent / "README.md"
    assert "### Letting Vendor Audit through\n" in readme.read_text(encoding="utf-8")
    for server in ({"status_code": 403}, {"status_code": 403, "bot_challenge": True, "bot_challenge_kind": "block"}):
        d = _base()
        d["server_header"] = {**d["server_header"], **server}
        assert f"If you run this site, you can [let Vendor Audit through]({url})." in atr.render_markdown(_report(d))
        page = render_html.render_result({"ok": True, "domain": D, "audit_domain": D, "results": d,
                                          "timestamp": "2026-12-23T14:30:00Z", "duration_ms": 1200})
        assert f'If you run this site, you can <a href="{url}" target="_blank" rel="noopener">let Vendor Audit through</a>.' in page


# ── Pages built by JavaScript ────────────────────────────────────────────────

@pytest.mark.parametrize("html, want", [
    (SHELL, True),
    (SHELL.replace('<div id="root"></div>', '<div id="root">Loading…</div>'), True),
    (SHELL.replace('<div id="root"></div>', "<p>" + "We sell fiber internet across the state. " * 3 + "</p>"), False),
    (SHELL.replace('<div id="root"></div>', '<a href="/en">EN</a>'), False),
    (SHELL.replace('<div id="root"></div>', '<img src="/coming-soon.png">'), False),
    (SHELL.replace("</body>", "<!--" + "x" * 200_000 + "--></body>"), False),         # perhaps not read to its end
    ("<html><head><script>x</script></head><frameset><frame src=a.html></frameset></html>", False),
    ("<html><body></body></html>", False), (PAGE.decode(), False)])
def test_shells(html, want):
    assert ac.page_is_shell(html, ac.parse_page(html)) is want


@pytest.mark.parametrize("key", ["page_signals", "page_contents"])
def test_a_shell_is_not_rated_for_what_is_not_in_it(key):
    d = _base()
    signals = ac.check_page_security_signals(SHELL, f"https://{D}/", D)
    d["page_signals"] = signals if key == "page_signals" else None
    d["page_contents"] = signals if key == "page_contents" else None
    got = _rated(d)
    why = "not checked — JavaScript builds the page, and Vendor Audit doesn't run it"
    if key == "page_signals":
        for label in ("Page title", "Page language declared", "Page heading", "Privacy policy link", "Subresource Integrity",
                      "Mixed content (in-page)", "Third-party scripts"):
            assert (got[label]["severity"], got[label]["text"]) == ("info", f"{label}: {why}")
        assert got["Page zoom allowed"]["severity"] == "pass"               # the viewport tag is in the HTML
        assert "almost empty page that JavaScript fills in" in atr.render_markdown(_report(d))
    # The headers are the site's own.
    was = _rated(_base())
    for label in ("HSTS", "Referrer-Policy", "CSP script-src safety"):
        assert got[label]["severity"] == was[label]["severity"]
    assert "By JavaScript, which Vendor Audit doesn't run" in atr.render_markdown(_report(d))


def test_what_a_shell_does_show_still_counts():
    d = _base()
    html = SHELL.replace('src="/umi.js"', 'src="http://cdn.example.net/umi.js"')
    d["page_signals"] = ac.check_page_security_signals(html, f"https://{D}/", D)
    assert d["page_signals"]["js_shell"]
    assert _rated(d)["Mixed content (in-page)"]["severity"] in ac.ISSUE_SEVERITIES
