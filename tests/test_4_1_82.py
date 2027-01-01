"""4.1.82: when statistics are saved and shown, and the sync command; then five
findings that were wrong: a public site refused, a
saved page's old time read as a slow clock, mail servers that greet late, a site
that stopped answering, and HSTS on a preloaded domain."""
import contextlib
import copy
import importlib.util
import json
import os
import smtplib
import socket
import sqlite3
import sys
import threading
import time
from datetime import date, datetime, timedelta, timezone
from email.utils import format_datetime
from importlib.machinery import SourceFileLoader
from unittest import mock

import httpx
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, HERE)

import evidence_fixtures as fx                                           # noqa: E402
from vendor_audit import audit_checks as ac, tls_hello                   # noqa: E402
from vendor_audit.web import example, stats, stats_page as sp, validate  # noqa: E402

KEY = bytes(range(32))


@pytest.fixture(scope="module")
def tool():
    loader = SourceFileLoader("vendor_audit_stats_82", os.path.join(ROOT, "deploy", "vendor-audit-stats"))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def _until(what, limit=20):
    end = time.monotonic() + limit
    while not what() and time.monotonic() < end:
        time.sleep(0.02)
    return what()


# ── statistics: when ─────────────────────────────────────────────────────────

def test_the_timings():
    assert (stats.WAIT_S, stats.BUSY_S, stats.PAGE_S, stats.POLL_S) == (5, 60, 3600, 5)


def test_a_row_is_saved_after_the_longest_wait_though_audits_run(tmp_path, monkeypatch):
    monkeypatch.setattr(stats, "BUSY_S", 0.3)
    w = stats.Writer(str(tmp_path / "s"), KEY, busy=lambda: True, wait=0.1)
    saved = []
    w._save = lambda domain, *_a: saved.append(time.monotonic())
    began = time.monotonic()
    w._pause(began + 0.1)
    assert 0.4 <= time.monotonic() - began < 2


@pytest.fixture
def writer(tmp_path, monkeypatch):
    monkeypatch.setattr(stats, "POLL_S", 0.05)
    made = []

    def make(name="s"):
        w = stats.Writer(str(tmp_path / name), KEY, wait=0)
        made.append(w)
        w.thread.start()
        return w
    yield make
    for w in made:
        w.stop()


def _offer(w, first, last):
    for i in range(first, last):
        w.offer(f"d{i}.com", example.results())


def _rows(tmp_path, n):
    try:
        with contextlib.closing(sqlite3.connect(tmp_path / "s")) as db:
            return db.execute("SELECT count(*) FROM results").fetchone()[0] == n
    except sqlite3.OperationalError:                        # the thread hasn't made its tables yet
        return False


def test_the_page_changes_once_an_hour(writer, tmp_path):
    w = writer()
    assert _until(lambda: w.page) and not w.page.open and not w.page.lines
    _offer(w, 0, 21)
    assert _until(lambda: _rows(tmp_path, 21))
    time.sleep(0.3)
    assert not w.page.lines                                 # saved, and not on the page yet
    w.page_due = 0                                          # an hour later
    assert _until(lambda: w.page.open) and len(w.page.lines) == 21
    shown = w.page
    w.page_due = 0
    time.sleep(0.3)
    assert w.page is shown                                  # nothing new, so nothing is made


def test_a_start_shows_what_is_saved(writer, tmp_path):
    w = writer()
    _offer(w, 0, 20)
    assert _until(lambda: _rows(tmp_path, 20))
    w.stop()
    again = writer()
    assert _until(lambda: again.page) and again.page.open


def test_sync(writer, tmp_path, tool):
    w = writer()
    _offer(w, 0, 5)
    assert _until(lambda: _rows(tmp_path, 5))
    said = []
    tool.main(["--sync", "--file", str(tmp_path / "s")], out=said.append)
    assert said == ["The statistics page is up to date: 5 domains. Its numbers appear at 10."] and len(w.page.lines) == 5
    _offer(w, 5, 22)
    assert _until(lambda: _rows(tmp_path, 22))
    tool.main(["--sync", "--file", str(tmp_path / "s")], out=said.append)
    assert said[1] == "The statistics page is up to date: 22 domains." and w.page.open
    assert not (tmp_path / stats.SYNC_NAME).exists() and tool.SYNC == stats.SYNC_NAME


def test_sync_with_nobody_there(tmp_path, tool):
    with pytest.raises(tool.Problem, match="no statistics yet"):
        tool.sync(str(tmp_path / "none"))
    stats.Store(str(tmp_path / "s"), KEY).close()
    with pytest.raises(tool.Problem, match="didn't answer within 0.3 seconds"):
        tool.sync(str(tmp_path / "s"), wait=0.3)
    assert not (tmp_path / stats.SYNC_NAME).exists()        # nothing is left asking


def test_sync_never_follows_a_link(tmp_path, tool):
    stats.Store(str(tmp_path / "s"), KEY).close()
    (tmp_path / stats.SYNC_NAME).symlink_to(tmp_path / "elsewhere")
    with pytest.raises(OSError):
        tool.sync(str(tmp_path / "s"), wait=0.3)
    assert not (tmp_path / "elsewhere").exists()


def test_the_file_says_nothing_about_when(tmp_path):
    store = stats.Store(str(tmp_path / "s"), KEY)
    store.make_page(date(2027, 1, 4))
    assert json.loads(store.db.execute("SELECT value FROM meta WHERE name='page'").fetchone()[0]) == {"domains": 0, "min": 10}


def test_an_error_making_the_page_is_tried_again_later(tmp_path):
    w = stats.Writer(str(tmp_path / "s"), KEY)
    w._new_page = mock.Mock(side_effect=ValueError("odd row"), __self__=w)
    w._update_page()
    w._update_page()
    assert w._new_page.call_count == 1 and time.monotonic() + 50 < w.page_due <= time.monotonic() + stats.RETRY_S


def test_no_cdn_keeps_the_page(monkeypatch):
    from fastapi.testclient import TestClient
    from vendor_audit.web import app as web
    monkeypatch.setattr(stats, "_writer", mock.Mock(off=False, page=sp.Snapshot(date(2027, 1, 4), [])))
    monkeypatch.setattr(web.limiter, "enabled", False)
    for path in ("/statistics", "/statistics?show=dmarc"):
        assert TestClient(web.app).get(path).headers["cache-control"] == "no-store"


# ── public IPv4 addresses written as IPv6 ────────────────────────────────────

def _dns(*addresses):
    def lookup(host, *_a, **_k):
        return [(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 0)) for a in addresses]
    return mock.patch.object(validate.socket, "getaddrinfo", lookup)


def test_a_public_address_in_mapped_form_is_public():
    with _dns("1.1.1.1", "::ffff:1.1.1.1", "::ffff:8.8.8.8"):
        assert validate.validate_domain_input("sample-vendor.example").addresses == ("1.1.1.1", "8.8.8.8")


@pytest.mark.parametrize("inside", ["10.0.0.5", "127.0.0.1", "169.254.169.254", "192.168.1.1", "100.64.0.1", "0.0.0.0"])
def test_a_private_address_in_mapped_form_is_still_refused(inside):
    for answer in ((f"::ffff:{inside}",), ("1.1.1.1", f"::ffff:{inside}")):
        with _dns(*answer), pytest.raises(validate.ValidationError) as e:
            validate.validate_domain_input("sample-vendor.example")
        assert e.value.code == "non_public"


def test_nothing_connects_to_the_mapped_form():
    from vendor_audit import netguard
    assert not netguard.is_public_address("::ffff:1.1.1.1") and not netguard.is_public_address("::ffff:10.0.0.5")


def test_it_is_no_ipv6_address(monkeypatch):
    monkeypatch.setattr(ac, "resolve", lambda _d, kind, **_k: ["1.1.1.1"] if kind == "A" else ["::ffff:1.1.1.1"])
    asked = []
    monkeypatch.setattr(ac, "ripestat_json", lambda name, params, *_a, **_k: asked.append(params) or ({"data": {}}, 1, None))
    got = ac.check_ip_routing("sample-vendor.example")
    assert got["v6"]["error"] == ac._UNROUTED and len(asked) == 1       # RIPEstat isn't asked about it
    d = copy.deepcopy(fx.base())
    d["ip_routing"]["v6"] = got["v6"]
    assert {x["label"]: x["outcome"] for x in ac.assess_results(d)}["IPv6"] == "unrouted"
    assert ac.ipv4_mapped("::ffff:1.2.3.4") and not ac.ipv4_mapped("2001:db8::1") and not ac.ipv4_mapped("1.2.3.4") and not ac.ipv4_mapped("x")


# ── the time on a saved page ─────────────────────────────────────────────────

def _headers(ago=0.0, **more):
    return httpx.Headers({"date": format_datetime(datetime.now(timezone.utc) - timedelta(seconds=ago), usegmt=True), **more})


def test_a_saved_home_page_is_no_slow_clock():
    home = ac.check_clock_skew(_headers(8795)["date"])
    assert home["outcome"] == "bad_skew"
    ac.watch_site({"site.example", "www.site.example"}, reset=True)
    ac._note_clock("www.site.example", _headers(8795))
    ac._note_clock("site.example", _headers(1))
    ac._note_clock("elsewhere.example", _headers(0))                    # not the site
    near = ac.take_site_clock({"site.example", "www.site.example"})
    got = ac.settle_clock(home, near)
    assert got["outcome"] == "in_sync" and got["home_page_time"] == home["server_time"]
    assert ac.take_site_clock({"site.example", "elsewhere.example"}) is None


def test_a_clock_that_is_wrong_everywhere_still_is():
    home = ac.check_clock_skew(_headers(900)["date"])
    ac.watch_site({"site.example"}, reset=True)
    for ago in (901, 900, 899):
        ac._note_clock("site.example", _headers(ago))
    assert ac.settle_clock(home, ac.take_site_clock({"site.example"}))["outcome"] == "bad_skew"
    assert ac.settle_clock(home, None) is home
    fine = ac.check_clock_skew(_headers(2)["date"])
    assert ac.settle_clock(fine, {"skew_seconds": 0.0, "outcome": "in_sync"}) is fine
    none = ac.check_clock_skew(None)
    assert ac.settle_clock(none, {"skew_seconds": 0.0, "outcome": "in_sync"}) is none


def test_the_evidence_shows_both_times():
    from vendor_audit import audit_records as ar
    d = copy.deepcopy(fx.base())
    d["clock"] = {"outcome": "in_sync", "skew_seconds": 1.0, "server_time": "2027-01-01 06:27:29 UTC", "home_page_time": "2027-01-01 04:00:55 UTC"}
    rows = dict(ar._ev_clock(lambda k: d.get(k) or {})[0][1])
    assert rows["Time on the home page, a saved copy"] == "2027-01-01 04:00:55 UTC"


# ── a site that stopped answering ────────────────────────────────────────────

def _notes(*order, tls=None):
    """Requests in the order they started: "+" answered, "-" dropped."""
    n = [(f"https://site.example/{i}", None if x == "+" else "no answer", float(i)) for i, x in enumerate("".join(order))]
    return {"site.example": n + ([("TLS connection to site.example", None if tls == "+" else "reset", None)] if tls else [])}


@pytest.mark.parametrize("notes, want", [
    (_notes("++-------", tls="+"), "stopped"),
    (_notes("+++++-----"), "stopped"),
    (_notes("++-+-----"), "most_dropped"),                  # a later one was answered: unreliable, not stopped
    (_notes("+-------+"), "most_dropped"),
    (_notes("+++---", tls=None), "most_dropped"),           # three dropped are too few to say
    (_notes("+++++++---"), "some_dropped"),
    (_notes("--------", tls="+"), "most_dropped"),          # no request answered at all
    (_notes("++++++++"), "ok"),
])
def test_stopped(notes, want):
    assert ac.connection_reliability(notes)["status"] == want


def test_what_it_says():
    d = copy.deepcopy(fx.base())
    d["connection_reliability"] = ac.connection_reliability(_notes("++-------", tls="+"))
    f = next(x for x in ac.assess_results(d) if x["label"] == "Connection reliability")
    assert (f["severity"], f["text"]) == ("info", "Your site answered 3 of the audit's 10 HTTPS requests, then stopped — it may have blocked "
                                                  "the audit or gone down; Vendor Audit can't tell which")


def test_requests_are_noted_with_when_they_started():
    ac.watch_site({"site.example"}, reset=True)
    began = time.monotonic()
    ac._note_request("site.example", "x", None, began)
    ac._note_request("site.example", "TLS connection to site.example", None)
    assert [x[2] for x in ac.take_site_requests({"site.example"})["site.example"]] == [began, None]


# ── HSTS on a preloaded domain ───────────────────────────────────────────────

@pytest.mark.parametrize("hsts, password, want", [
    ({"present": False, "preloaded": True}, 0, ("missing_preloaded", "medium")),
    ({"present": False, "preloaded": True}, 1, ("missing_preloaded", "medium")),
    ({"present": True, "header": "max-age=0", "max_age": 0, "preloaded": True}, 0, ("missing_preloaded", "medium")),
    ({"present": False, "preloaded": False}, 0, ("missing", "high")),
    ({"present": False, "preloaded": False}, 1, ("missing_login", "critical")),
    ({"present": False}, 0, ("missing", "high")),
    ({"present": True, "header": "max-age=63072000", "max_age": 63072000, "preloaded": True}, 0, ("ok_preloaded", "pass")),
])
def test_hsts(hsts, password, want):
    d = copy.deepcopy(fx.base())
    d["hsts"] = {"header": None, **hsts}
    d["page_signals"]["a11y"].update(password_forms=[{}] * password, password_fields=password)
    got = [x for x in ac.assess_results(d) if x["label"] == "HSTS"]
    assert [(x["outcome"], x["severity"]) for x in got] == [want]


# ── mail servers that greet late ─────────────────────────────────────────────

class _LateServer:
    """A mail server on this machine that holds its greeting back, as postscreen does."""

    def __init__(self, wait, teaser=True):
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port, self.wait, self.teaser = self.sock.getsockname()[1], wait, teaser
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                c, _a = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        try:
            if self.teaser:
                c.sendall(b"220-mx.example ESMTP\r\n")
            time.sleep(self.wait)
            c.sendall(b"220 mx.example ESMTP\r\n")
            while line := c.recv(1000):
                if line[:4].upper() == b"EHLO":
                    c.sendall(b"250 mx.example\r\n")
                elif line[:4].upper() == b"QUIT":
                    break
        except OSError:
            pass
        finally:
            c.close()


def _ask(monkeypatch, wait, **limits):
    server = _LateServer(wait)
    monkeypatch.setattr(ac, "_SMTP_PORT", server.port)
    for name, value in limits.items():
        monkeypatch.setattr(ac, name, value)
    monkeypatch.setattr(ac, "shared_get", lambda _k: None)
    monkeypatch.setattr(ac, "shared_put", lambda *_a: None)
    return server


def test_a_late_greeting_is_waited_for(monkeypatch):
    _ask(monkeypatch, 1.2, _STARTTLS_CONNECT_TIMEOUT=0.5)               # longer than it may take to connect
    got = ac.check_starttls_mx([{"host": "127.0.0.1"}])["results"]["127.0.0.1"]
    assert got["error"] == "Server does not advertise STARTTLS"


def test_one_that_never_comes_says_so(monkeypatch):
    _ask(monkeypatch, 5, _STARTTLS_STEP_TIMEOUT=0.3)
    got = ac.check_starttls_mx([{"host": "127.0.0.1"}])["results"]["127.0.0.1"]
    assert got["error"] == "connected, but sent no greeting within 0.3 seconds"


def test_the_limits_fit_in_the_audit():
    from vendor_audit import audit
    assert ac._STARTTLS_BUDGET + 2 < audit.AUDIT_WALL_DEADLINE_S and ac._MX_WEAK_BUDGET + 1.5 < audit.AUDIT_WALL_DEADLINE_S
    assert ac._STARTTLS_STEP_TIMEOUT == ac._MX_WEAK_STEP_TIMEOUT == 10
    assert ac._STARTTLS_LATE[1] < audit.AUDIT_WALL_DEADLINE_S // 2


def test_the_old_encryption_probes_wait_too(monkeypatch):
    server = _ask(monkeypatch, 1.0, _MX_WEAK_CONNECT_TIMEOUT=0.4)
    began = time.monotonic()
    assert ac._smtp_legacy_version_probe("127.0.0.1") == ("unreachable", None)      # greeted, and offers no STARTTLS
    assert time.monotonic() - began >= 1.0
    began = time.monotonic()
    got = tls_hello.cipher_probe("127.0.0.1", tls_hello.RC4_SUITES, port=server.port, timeout=5, connect=0.4,
                                 prelude=tls_hello.smtp_starttls_prelude("127.0.0.1"))
    assert got["result"] == "unreachable" and time.monotonic() - began >= 1.0


def test_a_first_answer_is_kept_when_time_runs_out(monkeypatch):
    monkeypatch.setattr(ac, "_MX_WEAK_BUDGET", 0.3)
    monkeypatch.setattr(ac, "_smtp_legacy_version_probe", lambda _h: ("accepted", "TLSv1"))
    monkeypatch.setattr(ac.tls_hello, "cipher_probe", lambda *_a, **_k: time.sleep(1) or {})
    got = ac.check_mx_weak_tls([{"host": "mx.example"}])
    assert ac.mail_weak_tls_outcome(got) == "accepted"


def test_a_dead_server_costs_no_more_than_before(monkeypatch):
    waits = []

    def connect(_address, timeout=None, *_a, **_k):
        waits.append(timeout)
        raise TimeoutError("timed out")
    monkeypatch.setattr(ac.socket, "create_connection", connect)
    monkeypatch.setattr(smtplib.socket, "create_connection", connect)
    ac._smtp_legacy_version_probe("mx.example")
    tls_hello.cipher_probe("mx.example", tls_hello.RC4_SUITES, timeout=10, connect=2.8)
    assert waits == [2.8, 2.8]
