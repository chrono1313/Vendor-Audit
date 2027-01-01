"""4.1.80: the statistics. What a row may hold, the key, how long rows are
kept, that a visitor never waits for them, and the command that reads them."""
import copy
import json
import logging
import os
import re
import sqlite3
import stat
import sys
import threading
import time
from datetime import datetime, timezone
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from unittest import mock

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, HERE)

import evidence_fixtures as fx                                           # noqa: E402
from vendor_audit import audit_checks as ac                              # noqa: E402
from vendor_audit.web import stats, stats_facts as sf                    # noqa: E402

D = "sample-vendor.example"
KEY = bytes(range(32))


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


# ── what a row may hold ──────────────────────────────────────────────────────

def _strings(x):
    if isinstance(x, dict):
        for k, v in x.items():
            yield from _strings(k)
            yield from _strings(v)
    elif isinstance(x, (list, tuple)):
        for v in x:
            yield from _strings(v)
    elif isinstance(x, str):
        yield x


def test_a_row_names_nobody():
    text = json.dumps(sf.row(D, fx.base()))
    assert not re.search(r"sample|vendor\.|mailhost|dnshost|\.example|https?:|@|\d+\.\d+\.\d+\.\d+|[0-9a-f]{0,4}:[0-9a-f]{0,4}::", text)


def _poison(x, key=""):
    if isinstance(x, dict):
        return {k: _poison(v, k) for k, v in x.items()}
    if isinstance(x, list):
        return [_poison(v, key) for v in x]
    return x + " ZQX" if isinstance(x, str) else x


@pytest.mark.parametrize("key", sorted(k for k, v in fx.base().items() if isinstance(v, dict) and not k.startswith("_")))
def test_words_from_a_site_or_its_dns_are_never_copied(key):
    d = fx.base()
    d[key] = _poison(d[key])
    try:
        row = sf.row(D, d)
    except Exception:                                   # a result no audit makes; stats.py drops the row
        return
    assert "ZQX" not in json.dumps(row)


def test_names_that_arent_on_a_list_become_other():
    d = fx.base()
    d["server_header"].update(server="Joe's Own Server 9", cdn="Joe CDN")
    d["ip_routing"]["v4"]["asn_name"] = "JOES-COUNTY-OFFICE"
    d["tls"].update(cert_issuer="Joe Internal CA", cert_aki=None)
    d["caa"]["issue"] = ["joes-ca.example", "letsencrypt.org; accounturi=https://acme.example/acct/12345"]
    d["tech_eol"]["techs"] = [{"tech": "joe-app", "version": "1.2"}, {"tech": "php", "version": "8.3.99-joe"}]
    got = sf.row(D, d)["facts"]
    assert [got[k] for k in ("web_server", "cdn", "website_host", "certificate_from", "caa_allows", "software")] == \
        ["other", ["other"], ["other"], "other", ["Let's Encrypt", "other"], ["php 8.3"]]


@pytest.mark.parametrize("name, ending", [("a.gov", ".gov"), ("a.co.uk", ".uk"), ("a.com", ".com"), ("maps.google", "other"), ("a.xn--p1ai", "other")])
def test_an_ending_only_when_many_share_it(name, ending):
    assert sf.ending(name) == ending


def test_every_fact_is_held_to_its_kind():
    got = sf.row(D, fx.base())["facts"]
    assert len(got) > 60 and set(got) <= set(sf.FACTS)
    for name, value in got.items():
        kind, _what, _read_it, allowed = sf.FACTS[name]
        assert type(value) is {sf.YES: bool, sf.NUMBER: int, sf.WORD: str, sf.WORDS: list}[kind], name
        assert kind != sf.WORD or allowed is None or value in allowed, name
    assert sf._held_to(sf.NUMBER, True, None) is sf._held_to(sf.NUMBER, "5", None) is sf._held_to(sf.WORD, "x", ("y",)) is None


def test_no_two_questions_share_a_name():
    names = [c.lower() for c in ac.RUBRIC["findings"]] + [*sf.FACTS, "ending", "month", "deep", "version"]
    assert len(names) == len(set(names)) and all(re.fullmatch(r"[a-z0-9_]+", n) for n in sf.FACTS)


def test_a_check_that_couldnt_be_made_says_so():
    d = fx.base()
    assert sf.row(D, d)["checks"]["DMARC policy"] == "quarantine"
    fx.FIXTURES[("DMARC policy", "unchecked")](d)
    assert sf.row(D, d)["checks"]["DMARC policy"] == "not_checked"
    d = fx.base()
    d["server_header"]["bot_challenge"] = True
    got = sf.row(D, d)
    assert got["checks"]["Page title"] == "not_checked" and got["facts"]["site_blocked"] is True and "csp" not in got["facts"]
    assert set(got["checks"]) <= set(ac.RUBRIC["findings"])


# ── the key and the codes ────────────────────────────────────────────────────

def test_the_code():
    code = stats.code_of(KEY, "example.com")
    assert code == stats.code_of(KEY, "WWW.Example.com.") and len(code) == 16
    assert code != stats.code_of(KEY, "shop.example.com") and code != stats.code_of(b"x" * 32, "example.com")
    assert stats.plain_name("www.com") == "www.com"


@pytest.mark.parametrize("text, good", [
    ("vendor-audit-stats-key:" + "ab" * 32 + "\n", True), ("none", False), ("", False), ("ab" * 32, False),
    ("vendor-audit-stats-key:" + "ab" * 31, False)])
def test_without_a_key_nothing_is_saved_or_said_about_it(tmp_path, monkeypatch, caplog, text, good):
    (tmp_path / "state").mkdir()
    (tmp_path / stats.KEY_NAME).write_text(text)
    monkeypatch.setenv("STATE_DIRECTORY", str(tmp_path / "state"))
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))
    monkeypatch.setattr(stats, "WAIT_S", 0)
    monkeypatch.setattr(stats.log, "propagate", True)
    with caplog.at_level(logging.INFO):
        stats.start()
        stats.offer(D, fx.base())
        stats.stop()
    assert (tmp_path / "state" / stats.NAME).exists() is good
    assert ("statistics: on" in caplog.text) is good and "ab" * 31 not in caplog.text


def test_no_credential_folder_at_all(monkeypatch, tmp_path):
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    monkeypatch.setenv("STATE_DIRECTORY", str(tmp_path))
    stats.start()
    stats.offer(D, {})
    stats.stop()
    assert stats._writer is None and not list(tmp_path.iterdir())


def test_another_key_turns_it_off_and_leaves_the_file(tmp_path):
    where = str(tmp_path / stats.NAME)
    s = stats.Store(where, KEY)
    s.save("example.com", fx.base())
    s.close()
    with pytest.raises(stats.KeyChanged):
        stats.Store(where, b"x" * 32)
    w = stats.Writer(where, b"x" * 32, wait=0)
    w.thread.start()
    w.offer("example.org", fx.base())
    w.stop()
    assert w.off and sqlite3.connect(where).execute("SELECT count(*) FROM results").fetchone() == (1,)


def test_the_key_never_goes_in_the_repo():
    skip = {".git", "__pycache__", ".venv", ".pytest_cache", ".ruff_cache", "node_modules"}
    label = re.compile(rb"vendor-audit-stats-key:[0-9a-f]{16}")
    for folder, inside, files in os.walk(ROOT):
        inside[:] = [d for d in inside if d not in skip]
        for name in files:
            assert not name.endswith((".key", ".sqlite", ".db")), os.path.join(folder, name)
            with open(os.path.join(folder, name), "rb") as f:
                assert not label.search(f.read()), os.path.join(folder, name)
    ignored = _read(".gitignore").split("\n")
    assert {"*.key", "*.sqlite", "*.sqlite-*", "*.db", "*.env.local"} <= set(ignored)
    unit = _read("deploy", "vendor-audit.service").split("\n")
    assert "LoadCredential=stats.key:/etc/vendor-audit/stats.key" in unit and "SetCredential=stats.key:none" in unit
    assert not any(re.search("stats.key|vendor-audit-stats", _read("deploy", name)) for name in ("web.env", "web.env.example"))


# ── the file ─────────────────────────────────────────────────────────────────

@pytest.fixture
def store(tmp_path):
    before = os.umask(0o077)                            # as UMask= in the unit file
    s = stats.Store(str(tmp_path / stats.NAME), KEY)
    os.umask(before)
    s.where = tmp_path / stats.NAME
    yield s
    s.close()


def _rows(s):
    return [(m, bool(deep), stats.unpack(data)) for m, deep, data in s.db.execute("SELECT month, deep, data FROM results ORDER BY month")]


def _normal(**change):
    d = fx.base()
    d["_scan"] = {"deep": False}
    for key in ("page_signals", "starttls_mx"):
        d.pop(key)
    d["dmarc"].update(change)
    return d


def test_one_row_for_a_domain_in_a_month(store):
    store.save("example.com", fx.base(), month="2027-01")
    store.save("www.example.com", _normal(policy="reject"), month="2027-01")
    store.save("example.com", _normal(), month="2027-02")
    (jan, deep, data), (feb, feb_deep, feb_data) = _rows(store)
    assert (jan, deep, feb, feb_deep) == ("2027-01", True, "2027-02", False)
    # The newer results count, and what only the Deep audit read is still there.
    assert data["facts"]["dmarc_policy"] == data["checks"]["DMARC policy"] == "reject"
    assert data["facts"]["mail_tls_version"] == "TLSv1.3" and "Image alt text" in data["checks"]
    assert "mail_tls_version" not in feb_data["facts"] and "Image alt text" not in feb_data["checks"]


def test_nothing_in_the_file_is_a_name_or_a_time(store):
    store.save("example.com", fx.base())
    store.save("shop.example.com", fx.base())
    raw = store.where.read_bytes()
    assert b"example" not in raw and KEY not in raw and KEY.hex().encode() not in raw
    assert stat.S_IMODE(store.where.stat().st_mode) == 0o600
    cols = [r[1] for r in store.db.execute("PRAGMA table_info(results)")]
    assert cols == ["code", "month", "ending", "main", "deep", "version", "data"]
    assert sorted(store.db.execute("SELECT main FROM results").fetchall()) == [(0,), (1,)]
    # Rows lie in the order of their codes, not of the audits.
    assert "WITHOUT ROWID" in store.db.execute("SELECT sql FROM sqlite_master WHERE name='results'").fetchone()[0]


@pytest.mark.parametrize("month, first", [("2027-12", "2027-01"), ("2027-01", "2026-02"), ("2028-02", "2027-03")])
def test_rows_go_after_a_year(store, month, first):
    assert stats.oldest_month(month) == first
    n = int(first[:4]) * 12 + int(first[5:]) - 2
    store.save("example.com", _normal(), month=first)
    store.save("example.com", _normal(), month=f"{n // 12}-{n % 12 + 1:02d}")
    store.save("example.org", _normal(), month=f"{n // 12}-{n % 12 + 1:02d}")
    assert store.clean(month) == 2 and [r[0] for r in _rows(store)] == [first]
    assert stats.code_of(KEY, "example.org") not in store.where.read_bytes()      # overwritten, not only unlinked


# ── a visitor never waits ────────────────────────────────────────────────────

def test_a_row_waits_for_its_page_and_for_a_quiet_moment(tmp_path):
    busy = threading.Event()
    busy.set()
    w = stats.Writer(str(tmp_path / "s"), KEY, busy.is_set, wait=0.2)
    saved = []
    w._save = lambda domain, *_a: saved.append((domain, time.monotonic()))
    w.thread.start()
    began = time.monotonic()
    w.offer("example.com", {})
    time.sleep(0.5)
    assert not saved
    busy.clear()
    for _ in range(300):
        if saved:
            break
        time.sleep(0.01)
    assert saved[0][1] - began >= 0.5
    w.stop()


def test_offering_is_instant_and_a_full_queue_drops(tmp_path, monkeypatch):
    monkeypatch.setattr(stats, "WAITING", 3)
    w = stats.Writer(str(tmp_path / "s"), KEY, wait=60)
    w.thread.start()
    results = fx.base()
    began = time.perf_counter()
    for _ in range(1000):
        w.offer("example.com", results)
    assert (time.perf_counter() - began) < 0.5          # 1,000 of them
    assert w.dropped >= 996
    w.stop()


def test_stopping_saves_what_waits(tmp_path):
    w = stats.Writer(str(tmp_path / "s"), KEY, wait=60)
    w.thread.start()
    for n in range(5):
        w.offer(f"example{n}.com", _normal())
    w.stop()
    assert not w.thread.is_alive() and sqlite3.connect(tmp_path / "s").execute("SELECT count(*) FROM results").fetchone() == (5,)


def test_an_error_costs_one_row(tmp_path, caplog, monkeypatch):
    monkeypatch.setattr(stats.log, "propagate", True)
    w = stats.Writer(str(tmp_path / "s"), KEY, wait=0)
    w.thread.start()
    w.offer("example.com", {"dmarc": 5})
    w.offer("example.org", _normal())
    w.stop()
    assert "a row wasn't saved" in caplog.text and "example" not in caplog.text
    assert sqlite3.connect(tmp_path / "s").execute("SELECT count(*) FROM results").fetchone() == (1,)


@pytest.mark.parametrize("trouble", ["none", "slow", "broken", "off"])
def test_a_page_comes_as_fast_whatever_the_database_does(tmp_path, monkeypatch, trouble):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from vendor_audit.web import app as web, example
    calls = []

    def save(*_a, **_k):
        calls.append(time.monotonic())
        if trouble == "slow":
            time.sleep(5)
        if trouble == "broken":
            raise sqlite3.OperationalError("disk I/O error")

    async def audit(_pool, domain, **_k):
        return {**example.envelope(), "domain": domain}
    monkeypatch.setattr(web, "_run_audit_in_pool", audit)
    monkeypatch.setattr(web, "_new_pool", lambda: mock.Mock())
    monkeypatch.setattr(web, "validate_domain_input", lambda d, dns_check=True: mock.Mock(domain=d, original=d, addresses=["192.0.2.1"]))
    monkeypatch.setattr(web, "_take_issued_token", lambda _p: True)
    monkeypatch.setattr(web.limiter, "enabled", False)
    monkeypatch.setattr(stats, "WAIT_S", 0)
    monkeypatch.setattr(stats.Store, "save", save)
    monkeypatch.setenv("STATE_DIRECTORY", str(tmp_path))
    (tmp_path / stats.KEY_NAME).write_text("vendor-audit-stats-key:" + "ab" * 32)
    if trouble == "off":
        monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    else:
        monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))
    monkeypatch.setattr(stats.Writer, "stop", lambda self, limit=3.0: self.closing.set())
    with TestClient(web.app, follow_redirects=False) as client:
        for n in range(3):
            began = time.perf_counter()
            page = client.get(f"/audit/result?domain={trouble}{n}.com&p=x")
            assert page.status_code == 200 and "Vendor Audit" in page.text
            assert time.perf_counter() - began < 1.5
        time.sleep(0.3)
    assert bool(calls) is (trouble != "off")


def test_no_page_reads_the_file():
    """on, page and public look at memory (4.1.81; tests/test_4_1_81.py)."""
    web = _read("src", "vendor_audit", "web", "app.py")
    assert set(re.findall(r"\bstats\.(\w+)", web)) == {"start", "stop", "offer", "on", "page", "public", "py"}


def test_the_privacy_page_says_so():
    text = re.sub(r"\s+", " ", _read("src", "vendor_audit", "web", "templates", "privacy.html"))
    text = re.sub(r"{%.*?%}|</?a\b[^>]*>", "", text).replace("totalstotals", "totals")      # the link to them, 4.1.81
    assert ("Results are kept for up to one year without the domain's name or any IP address. A code takes the place of the name, "
            "so each domain is counted once. They're used to define IT maturity and to retire checks for standards nobody uses. "
            "Only totals are published.") in text
    assert stats.MONTHS == 12 and "anonym" not in text.lower()


# ── the command ──────────────────────────────────────────────────────────────

@pytest.fixture(scope="module")
def tool():
    loader = SourceFileLoader("vendor_audit_stats", os.path.join(ROOT, "deploy", "vendor-audit-stats"))
    mod = module_from_spec(spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


NOW = datetime(2027, 3, 15, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def data(tmp_path_factory):
    where = str(tmp_path_factory.mktemp("s") / stats.NAME)
    s = stats.Store(where, KEY)
    base = fx.base()

    def save(name, month, **dmarc):
        d = copy.copy(base)
        d["dmarc"] = {**base["dmarc"], **dmarc}
        s.save(name, d, month=month)
    save("a.gov", "2027-01", policy="none")
    save("a.gov", "2027-03", policy="reject")
    save("b.gov", "2027-02", policy="reject")
    save("c.com", "2027-03", policy="quarantine")
    save("shop.c.com", "2027-03", policy="none")
    save("old.com", "2026-06", policy="none")
    s.close()
    return where


def _ask(tool, data, *args):
    lines = []
    tool.main(["--file", data, *args], out=lines.append, now=NOW)
    return "\n".join(lines)


def test_each_domain_counts_once_by_its_latest_month(tool, data):
    got = _ask(tool, data, "dmarc_policy")
    assert got.split("\n")[0] == "dmarc_policy: 4 domains"
    assert re.search(r"reject +2 +50%", got) and re.search(r"none +1 +25%", got) and re.search(r"quarantine +1 +25%", got)
    assert re.search(r"none +2 +40%", _ask(tool, data, "dmarc_policy", "--all-names"))
    assert _ask(tool, data, "dmarc_policy", "--months", "3").startswith("dmarc_policy: 3 domains")


def test_filters(tool, data):
    got = _ask(tool, data, "DMARC policy", "--where", "ending=.gov", "--where", "dmarc_policy!=none")
    assert got.startswith("Where ending=.gov and dmarc_policy!=none: 2 domains") and re.search(r"reject +2 +100%", got)
    assert ": 4 domains" in _ask(tool, data, "--where", "spf_lookups>=6") and ": 0 domains" in _ask(tool, data, "--where", "spf_lookups > 6")
    assert ": 4 domains" in _ask(tool, data, "--where", "caa_allows=let's encrypt") and ": 0 domains" in _ask(tool, data, "--where", "caa=no")


def test_by_month_and_by_another_answer(tool, data):
    got = _ask(tool, data, "dmarc_policy", "--by", "month")
    assert re.search(r"2027-01 +1 +100% +0% +0%", got) and re.search(r"2027-03 +2 +0% +50% +50%", got), got
    assert re.search(r"\.gov +2 +100%", _ask(tool, data, "dmarc_policy", "--by", "ending"))


def test_the_list_the_summary_and_numbers(tool, data):
    got = _ask(tool, data, "--list")
    assert "The DMARC policy" not in got and re.search(r"dmarc_policy +DMARC policy \(p=\)", got) and re.search(r"MTA-STS +check", got)
    assert "DNS record TTLs" in _ask(tool, data, "--list", "ttl")
    assert "4 domains, audited from 2026-06 to 2027-03" in _ask(tool, data)
    assert "lowest 6, middle 6, highest 6" in _ask(tool, data, "spf_lookups")
    assert "can have more than one" in _ask(tool, data, "libraries")


@pytest.mark.parametrize("args, says", [
    (["dmarc"], "could be"), (["zzz"], "Nothing is called"), (["caa", "--where", "spf"], "needs a question"),
    (["caa", "--where", "spf_lookups>x"], "needs a number"), (["caa", "--months", "0"], "1 or more")])
def test_mistakes_are_explained(tool, data, args, says):
    with pytest.raises(tool.Problem, match=says):
        _ask(tool, data, *args)
    with pytest.raises(tool.Problem, match="There are no statistics yet"):
        _ask(tool, data + "x", "caa")


def test_the_command_only_reads(tool, data):
    before = open(data, "rb").read()
    os.chmod(data, 0o400)
    _ask(tool, data, "--list")
    assert open(data, "rb").read() == before
    text = _read("deploy", "vendor-audit-stats")
    assert "mode=ro" in text and not re.search(r"INSERT|DELETE|UPDATE|/etc/vendor-audit", text)
