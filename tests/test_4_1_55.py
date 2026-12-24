"""4.1.55: the front page's audit count: one number, in one file."""
import asyncio
import importlib.machinery
import importlib.util
import json
import os
import re
import threading

import pytest

from vendor_audit.web import app as webapp
from vendor_audit.web import counter

DEPLOY = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "deploy")


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.setenv("STATE_DIRECTORY", str(tmp_path))
    return tmp_path


def _saved(folder):
    return json.loads((folder / counter.NAME).read_text())


# ── The file ─────────────────────────────────────────────────────────────────

def test_no_folder_no_count(monkeypatch, tmp_path):
    monkeypatch.delenv("STATE_DIRECTORY", raising=False)
    monkeypatch.chdir(tmp_path)
    counter.add()
    assert counter.path() is None and counter.line() is None and not list(tmp_path.iterdir())


def test_it_holds_only_a_number(folder):
    assert counter.line() is None
    counter.add()
    counter.add()
    assert _saved(folder) == {"audits": 2}
    assert [p.name for p in folder.iterdir()] == [counter.NAME]


def test_it_goes_on_from_the_file(folder):
    counter.write(counter.path(), 928)
    counter.add()
    assert _saved(folder) == {"audits": 929}
    assert counter.line() == ("929", "audits run")


@pytest.mark.parametrize("n, shown", [(0, None), (1, ("1", "audit run")), (12345, ("12,345", "audits run"))])
def test_how_it_reads(folder, n, shown):
    counter.write(counter.path(), n)
    assert counter.line() == shown


@pytest.mark.parametrize("text", ["", "{", "[]", "12", '{"audits": "9"}', '{"audits": true}',
                                  '{"audits": -1}', '{"count": 9}'])
def test_a_damaged_file_is_left_alone(folder, text):
    (folder / counter.NAME).write_text(text)
    counter.add()
    assert (folder / counter.NAME).read_text() == text and counter.line() is None


def test_a_folder_that_cannot_be_written_never_breaks_an_audit(monkeypatch, tmp_path):
    monkeypatch.setenv("STATE_DIRECTORY", str(tmp_path / "missing"))
    counter.add()
    assert counter.line() is None


def test_two_at_once_are_both_counted(folder):
    threads = [threading.Thread(target=counter.add) for _ in range(40)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert _saved(folder)["audits"] == 40


# ── What counts ──────────────────────────────────────────────────────────────

def _run(monkeypatch, answers, asks):
    """Runs `asks` groups of simultaneous requests for one domain, each audit giving the next of `answers`."""
    left = list(answers)

    async def audit(pool, domain, **_kw):
        await asyncio.sleep(0.01)
        got = left.pop(0)
        if isinstance(got, Exception):
            raise got
        return got
    monkeypatch.setattr(webapp, "_run_audit_in_pool", audit)

    async def go():
        for n in asks:
            await asyncio.gather(*(webapp._run_audit_shared(None, "sample-vendor.example") for _ in range(n)), return_exceptions=True)
            await asyncio.sleep(0.05)
        await asyncio.get_running_loop().shutdown_default_executor()
    asyncio.run(go())


def test_only_audits_that_gave_a_result_count(folder, monkeypatch):
    _run(monkeypatch, [{"ok": True}, {"ok": False, "error": {}}, RuntimeError("x"), {"ok": True}], [1, 1, 1, 1])
    assert _saved(folder)["audits"] == 2


def test_requests_that_share_a_run_count_once(folder, monkeypatch):
    _run(monkeypatch, [{"ok": True}], [3])
    assert _saved(folder)["audits"] == 1


# ── The front page ───────────────────────────────────────────────────────────

def _front():
    from fastapi.testclient import TestClient
    return TestClient(webapp.app).get("/").text


def test_the_line_is_under_the_form(folder):
    counter.write(counter.path(), 928)
    html = _front()
    assert '</form>\n<p class="count"><strong>928</strong> audits run</p>' in html


def test_no_count_no_line(monkeypatch):
    monkeypatch.delenv("STATE_DIRECTORY", raising=False)
    assert 'class="count"' not in _front()


# ── The service, and the count it starts from ────────────────────────────────

def test_the_service_has_a_folder_of_its_own():
    unit = open(os.path.join(DEPLOY, "vendor-audit.service"), encoding="utf-8").read()
    assert re.search(r"^StateDirectory=vendor-audit$", unit, re.M) and re.search(r"^StateDirectoryMode=0700$", unit, re.M)
    assert not re.search(r"^ReadWritePaths=", unit, re.M)


def _starter():
    path = os.path.join(DEPLOY, "vendor-audit-count-start")
    loader = importlib.machinery.SourceFileLoader("count_start", path)
    spec = importlib.util.spec_from_loader("count_start", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


HEAD = "T10:00:00-08:00 host vendor-audit[12]: INFO vendor_audit.web: "
ASKED = webapp.AUDIT_LOG_REQUEST % ("a.example", "a.example", "192.0.2.1", "192.0.2.9", "", " deep=1")


def test_the_log_is_counted_as_the_site_would(tmp_path, monkeypatch, capsys):
    s = _starter()
    lines = ["-- Journal begins --", "2026-11-23" + HEAD + "starting process pool with 16 workers", "2026-11-23" + HEAD + ASKED,
             "2026-11-24" + HEAD + webapp.AUDIT_LOG_CACHE_HIT % ("html", "a.example", "192.0.2.9", ""), "2026-11-24" + HEAD + ASKED,
             "2026-11-24" + HEAD + "audit joined a run in progress: domain='a.example' deep=1",
             "2026-11-25" + HEAD + webapp.AUDIT_LOG_REQUEST % ("vendor_audit.web: audit joined a run in progress: x", "b.example", "", "192.0.2.9", "", "")]
    assert s.count(lines) == 2 and s.count([]) == 0

    monkeypatch.setattr(s, "FOLDER", str(tmp_path / "state"))
    monkeypatch.setattr(s.shutil, "chown", lambda *a: None)
    monkeypatch.setattr(s.subprocess, "run", lambda *a, **k: type("R", (), {"stdout": "\n".join(lines)}))
    monkeypatch.setattr(s.sys, "argv", ["x"])
    assert s.main() == 0 and "starts at 2." in capsys.readouterr().out
    where = str(tmp_path / "state" / counter.NAME)
    assert counter.read(where) == 2 and os.stat(where).st_mode & 0o777 == 0o600
    counter.add(where)
    assert s.main() == 0 and "Nothing changed" in capsys.readouterr().out and counter.read(where) == 3
    monkeypatch.setattr(s.sys, "argv", ["x", "--replace"])
    assert s.main() == 0 and counter.read(where) == 2
