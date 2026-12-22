"""4.1.20: the command line rates only domains that exist, refuses options it
can't use before it starts, and has tests; RIPEstat's older answers stand in
while it is slow."""
import contextlib
import csv
import io
import json
import os
import sys
import time
from unittest import mock

import httpx
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

import evidence_fixtures as fx                                      # noqa: E402
import vendor_audit                                                 # noqa: E402
from vendor_audit import audit, audit_checks as ac, cli             # noqa: E402

D = "sample-vendor.example"
TS = "2026-12-21T00:00:00Z"
NOWHERE = {"_unresolvable": True, "mx": {"entries": []}, "spf": {"status": "missing"}, "dmarc": {"present": False},
           "ip_routing": {"v4": {"address": None, "error": "no A record"}, "v6": {"address": None, "error": "no AAAA record"}}}


def _audit(name, ssl_active=False):
    name = audit.normalize_domain(name)
    if name.startswith("broken."):
        raise RuntimeError("boom")
    results = json.loads(json.dumps(NOWHERE)) if name.startswith("gone.") else fx.base()
    if name.startswith("silent."):
        results = json.loads(json.dumps(NOWHERE).replace("no A record", "A record lookup failed: timeout"))
    return {"domain": name, "audit_domain": name, "results": results, "timestamp": TS}


@pytest.fixture
def run(tmp_path, monkeypatch):
    """run(args...) -> (exit code, stdout, stderr) in an empty folder."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(audit, "run_audit", _audit)
    monkeypatch.setattr(cli, "set_dns_server", lambda _s: None)
    monkeypatch.setattr(cli, "set_http_timeout", lambda _s: None)

    def go(*args):
        out, err, code = io.StringIO(), io.StringIO(), 0
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.object(sys, "argv", ["vendor-audit", *args]):
            try:
                cli.main()
            except SystemExit as e:
                code = e.code or 0
        return code, out.getvalue(), err.getvalue()
    return go


# ── One domain ──────────────────────────────────────────────────────────────

def test_one_domain(run, tmp_path):
    code, out, _ = run("--domain", f"sam@{D}", "--outcsv", "a.csv", "--report", "r.md")
    assert code == 0 and f"Vendor Audit — {D}" in out
    assert next(csv.DictReader(open("a.csv")))["meta_domain_input"] == D
    assert open("r.md", encoding="utf-8").read().startswith(f"# Vendor Audit — {D}")
    run(D, "--outcsv", "a.csv")
    assert len(list(csv.DictReader(open("a.csv")))) == 2, "added to, with one header"
    code, out, err = run(D, "--json")
    saved = json.loads(out)
    assert code == 0 and saved["findings"] and saved["summary"] and "Free software" in err


@pytest.mark.parametrize("name, kind, says", [
    ("gone.example", "resolution", "did not resolve to any IPv4 or IPv6 address"),
    ("silent.example", "lookup_failed", "failed or timed out"),
    ("not a domain", "validation", "not a domain: 'not a domain'"), ("localhost", "validation", "not a domain"),
    ("a@one.example, b@two.example", "validation", "not a domain"),
])
def test_nothing_to_rate(run, name, kind, says):
    """Before: two Criticals, and exit code 0."""
    code, out, _ = run(name, "--report", "r.md", "--outcsv", "a.csv")
    assert code == 1 and says in out and "Critical" not in out
    assert not os.path.exists("r.md") and not os.path.exists("a.csv")
    code, out, _ = run(name, "--json")
    saved = json.loads(out)
    assert code == 1 and set(saved) == {"schema", "error"} and saved["error"]["kind"] == kind and says in saved["error"]["message"]
    open("x.json", "w").write(out)
    code, _, err = run("--compare", "x.json", "x.json")
    assert code == 1 and "rated nothing" in err


# ── A file of domains ───────────────────────────────────────────────────────

def test_file(run):
    open("d.txt", "w", encoding="utf-8-sig").write(
        f"{D}\n# a note\n\nhttps://www.{D}/\nSam <sam@{D}>\ngone.example\nnot a domain\nbroken.example\nother.example\n")
    code, out, _ = run("--file", "d.txt", "--outcsv", "a.csv", "--report", "reps", "--concurrency", "2")
    rows = {r["meta_domain_input"]: r for r in csv.DictReader(open("a.csv"))}
    assert code == 0 and "2 repeated lines left out" in out and "2 of 5 domains rated" in out and "3 couldn't be" in out
    assert rows[D]["findings_critical"] == "1" and rows["other.example"]["findings_critical"] == "1"
    for name, why in (("gone.example", "did not resolve"), ("not a domain", "not a domain"), ("broken.example", "RuntimeError: boom")):
        assert why in rows[name]["email_spf_status"] and rows[name]["findings_critical"] == "", name
    assert sorted(f.split("_")[0] for f in os.listdir("reps")) == ["other.example", D]


def test_file_with_nothing_rated(run):
    open("d.txt", "w").write("gone.example\n")
    assert run("--file", "d.txt")[0] == 1
    assert [f for f in os.listdir("reports") if f.startswith("vendor_audit_")], "the default place the help names"


# ── Options ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("args, says", [
    (["--concurrency", "0", "--file", "d.txt"], "whole number of 1 or more"), (["--http-timeout", "0", D], "1 or more"),
    (["--http-timeout", "-1", D], "1 or more"), (["--http-timeout", "x", D], "1 or more"),
    (["--dns-server", "not-an-ip", D], "isn't an IP address"), (["--json", "--file", "d.txt"], "--json works with one domain"),
    (["--outcsv", "nowhere/a.csv", D], "there is no folder 'nowhere'"), (["--outcsv", "nowhere/a.csv", "--file", "d.txt"], "no folder"),
    (["--outcsv", "old.csv", D], "has other columns"), (["--file", "missing.txt"], "cannot read --file"),
    (["--file", "empty.txt"], "contains no domains"), ([], "a domain is required"),
])
def test_refused_before_any_audit(run, monkeypatch, args, says):
    monkeypatch.setattr(audit, "run_audit", lambda *a, **k: pytest.fail("audited"))
    open("d.txt", "w").write(D)
    open("empty.txt", "w").write("# nothing\n")
    open("old.csv", "w").write("a,b\n1,2\n")
    code, _, err = run(*args)
    assert code == 2 and says in err


def test_version_is_one_number(run):
    from vendor_audit import audit_render, audit_txt_report
    assert {m.__version__ for m in (audit, ac, cli, audit_render, audit_txt_report)} == {vendor_audit.__version__}
    assert ac.RUBRIC["rubric_version"] == vendor_audit.__version__
    assert run("--version")[1].count(vendor_audit.__version__) == 6


# ── SSL Labs ────────────────────────────────────────────────────────────────

LABS = {"host": D, "status": "READY", "testTime": 1766275200000, "criteriaVersion": "2009r", "certs": [
    {"id": "leaf", "subject": f"CN={D}", "keyAlg": "RSA", "keySize": 1024, "sigAlg": "SHA1withRSA", "issues": 1, "altNames": [D]}],
    "endpoints": [
        {"ipAddress": "192.0.2.1", "grade": "B", "hasWarnings": True, "details": {
            "protocols": [{"name": "TLS", "version": "1.2"}, {"name": "TLS", "version": "1.0"}], "forwardSecrecy": 1,
            "certChains": [{"certIds": ["leaf"], "issues": 2}], "poodle": True, "heartbleed": True, "supportsRc4": True}},
        {"ipAddress": "192.0.2.2", "grade": "A", "details": {}},
        {"ipAddress": "2001:db8::1", "statusMessage": "Unable to connect to the server"}]}


def _labs(monkeypatch, *answers):
    asked, queue = [], list(answers)

    def call(path, email=None, params=None, **_):
        asked.append(params)
        answer = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(answer, Exception):
            raise answer
        return answer, {}
    monkeypatch.setattr(cli, "_ssllabs_call", call)
    monkeypatch.setattr(cli.time, "sleep", lambda _s: None)
    return asked


def test_ssl_labs(run, monkeypatch):
    busy = {"status": "IN_PROGRESS", "endpoints": [{"ipAddress": "192.0.2.1", "eta": 30, "statusDetailsMessage": "Testing"}]}
    asked = _labs(monkeypatch, cli.SslLabsRateLimitError("429"), {"status": "DNS"}, busy, LABS)
    code, out, _ = run(D, "--ssl", "me@example.com", "--ssl-no-cache", "--outcsv", "a.csv")
    assert code == 0 and "SSL Labs grade: B" in out
    assert asked[0]["startNew"] == "on" and all("startNew" not in p for p in asked[2:]), "polling must not start another test"
    result = cli.cmd_ssl_scan(D, email="me@example.com")
    assert result["worst_grade"] == "B" and result["grades"] == ["B", "A"]
    text = " ".join(result["findings"])
    for word in ("1.0", "Heartbleed", "POODLE", "RC4"):
        assert word.lower() in text.lower(), (word, result["findings"])


@pytest.mark.parametrize("answers", [
    [RuntimeError("SSL Labs returned 441")], [{"status": "ERROR", "statusMessage": "no such host"}],
    [{"status": "READY", "endpoints": []}], [httpx.ConnectError("refused")], [{"status": "DNS"}, httpx.ReadTimeout("slow")],
])
def test_ssl_labs_without_a_result_leaves_the_audit(run, monkeypatch, answers):
    _labs(monkeypatch, *answers)
    code, out, _ = run(D, "--ssl", "me@example.com")
    assert code == 0 and "Grade" in out


@pytest.mark.parametrize("answer", [{"status": "IN_PROGRESS"}, cli.SslLabsRateLimitError("429")])
def test_ssl_labs_that_never_ends(monkeypatch, answer):
    clock = iter(range(0, 10 ** 6, 600))
    monkeypatch.setattr(cli.time, "monotonic", lambda: next(clock))
    asked = _labs(monkeypatch, answer)
    assert cli.cmd_ssl_scan(D, email="me@example.com") is None and len(asked) < 10


def test_ssl_labs_errors(monkeypatch):
    for status, error in ((400, "400 Bad Request — email: missing"), (429, "429"), (441, "register"), (500, "500"),
                          (503, "maintenance"), (529, "Overloaded")):
        answer = httpx.Response(status, json={"errors": [{"field": "email", "message": "missing"}]})
        with mock.patch.object(ac, "_request_capped", return_value=answer), pytest.raises(RuntimeError, match=error):
            cli._ssllabs_call("analyze", email="me@example.com")


# ── RIPEstat ────────────────────────────────────────────────────────────────

def test_one_answer_for_a_network():
    assert ac.ripe_resource("192.0.2.77") == "192.0.2.0" and ac.ripe_resource("2001:db8:1:2::9") == "2001:db8:1::"
    assert ac.ripe_resource("not an address") == "not an address"


@pytest.fixture
def stat(monkeypatch, tmp_path):
    monkeypatch.setattr(ac, "RIPE_HEDGE_AFTER", 0.1)
    monkeypatch.setattr(ac, "_ripe_db_path", str(tmp_path / "ripe.sqlite"))
    ac.ripe_cache_clear()
    state = {"wait": 0.0, "fail": False, "asked": 0}

    def ask(*a, **k):
        state["asked"] += 1
        time.sleep(state["wait"])
        if state["fail"]:
            raise httpx.ReadTimeout("no answer")
        return httpx.Response(200, json={"n": state["asked"]}, request=httpx.Request("GET", "https://stat.ripe.net/"))
    monkeypatch.setattr(ac, "_request_capped", ask)
    yield state
    ac.ripe_cache_clear()


def _age(seconds):
    """Make every stored answer `seconds` older."""
    import sqlite3
    ac.ripe_cache_clear()
    with sqlite3.connect(ac._ripe_db_path) as con:
        con.execute("UPDATE ripe SET fetched_at = fetched_at - ?", (seconds,))


def _ask(fresh=False):
    return ac.ripestat_json("prefix-overview", {"resource": "192.0.2.0"}, 1, fresh=fresh)


def test_an_older_answer_while_ripestat_is_slow(stat):
    assert _ask()[0] == {"n": 1} and _ask()[1] == 0, "the second time from the cache"
    _age(ac.RIPE_CACHE_TTL + 60)
    stat["wait"] = 0.4
    started = time.monotonic()
    value, _sent, when = _ask()
    assert value == {"n": 1} and when < time.time() - ac.RIPE_CACHE_TTL and time.monotonic() - started < 0.35
    time.sleep(0.5)
    assert _ask()[0] == {"n": 2}, "the late answer was kept"


def test_an_older_answer_when_ripestat_fails(stat):
    _ask()
    _age(ac.RIPE_CACHE_TTL + 60)
    stat["fail"] = True
    assert _ask()[0] == {"n": 1}
    with pytest.raises(httpx.ReadTimeout):
        _ask(fresh=True)                    # a re-audit asked for live data
    _age(ac.RIPE_STALE_MAX)
    with pytest.raises(httpx.ReadTimeout):
        _ask()                              # too old by now


def test_a_quick_answer_replaces_the_older_one(stat):
    _ask()
    _age(ac.RIPE_CACHE_TTL + 60)
    assert _ask()[0] == {"n": 2}
