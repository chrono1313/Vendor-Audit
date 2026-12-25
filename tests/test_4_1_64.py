"""4.1.64: RIPEstat's answers outlive a restart, in a file of their own."""
import importlib
import os
import re
import sqlite3
import time
from unittest import mock

import pytest

from vendor_audit import audit_checks as ac

ROOT = os.path.join(os.path.dirname(__file__), "..")


@pytest.fixture
def files(tmp_path):
    ripe, shared = str(tmp_path / "ripe.sqlite"), str(tmp_path / "shared.sqlite")
    ac._ripe_db_local.__dict__.clear()
    ac.set_ripe_cache_file(ripe, shared)
    yield ripe, shared
    ac.set_ripe_cache_file(None)
    ac._ripe_db_local.__dict__.clear()


def _keys(path, table):
    with sqlite3.connect(path) as con:
        return [k for (k,) in con.execute(f"SELECT key FROM {table}")]


def test_names_of_domains_stay_out_of_the_lasting_file(files):
    ripe, shared = files
    ac._ripe_db_put("prefix-overview 192.0.2.0", {"a": 1}, time.time())
    ac.shared_put("hstspreload|sample-vendor.example", {"b": 2}, 3600)
    assert ac._ripe_db_get("prefix-overview 192.0.2.0")[0] == {"a": 1}
    assert ac.shared_get("hstspreload|sample-vendor.example")[0] == {"b": 2}
    assert _keys(ripe, "ripe") and not _keys(ripe, "shared")
    assert _keys(shared, "shared") and not _keys(shared, "ripe")


def test_a_start_drops_only_what_is_too_old(files):
    ripe, _shared = files
    now = time.time()
    for key, age in (("new", 60), ("older", ac.RIPE_CACHE_TTL + 60), ("too old", ac.RIPE_STALE_MAX + 60)):
        ac._ripe_db_put(key, {}, now - age)
    ac._ripe_db_local.__dict__.clear()                      # a restart
    ac.tidy_ripe_cache(ripe)
    assert sorted(_keys(ripe, "ripe")) == ["new", "older"]
    assert ac._ripe_db_get("new") and not ac._ripe_db_get("older") and ac._ripe_db_get("older", ac.RIPE_STALE_MAX)


def test_a_damaged_file_starts_over(files):
    ripe, _shared = files
    with open(ripe, "wb") as fh:
        fh.write(b"this is not a database" * 100)
    ac.tidy_ripe_cache(ripe)
    ac._ripe_db_put("k", {"a": 1}, time.time())
    assert ac._ripe_db_get("k")[0] == {"a": 1}


def test_a_folder_that_is_not_there_is_no_problem(files, tmp_path):
    ac.tidy_ripe_cache(str(tmp_path / "missing" / "ripe.sqlite"))


def test_where_the_file_goes(monkeypatch, tmp_path):
    app = importlib.import_module("vendor_audit.web.app")
    monkeypatch.delenv("VENDOR_AUDIT_RIPE_CACHE_FILE", raising=False)
    monkeypatch.setenv("STATE_DIRECTORY", str(tmp_path))
    assert app._ripe_cache_file() == str(tmp_path / "vendor-audit-ripe-cache.sqlite")
    monkeypatch.setattr(app.tempfile, "gettempdir", lambda: "/elsewhere")
    for folder in ("", str(tmp_path / "missing")):
        monkeypatch.setenv("STATE_DIRECTORY", folder)
        assert app._ripe_cache_file() == "/elsewhere/vendor-audit-ripe-cache.sqlite"
    monkeypatch.setenv("STATE_DIRECTORY", str(tmp_path))
    with mock.patch.object(app.os, "access", return_value=False):
        assert app._ripe_cache_file().startswith("/elsewhere/")
    monkeypatch.setenv("VENDOR_AUDIT_RIPE_CACHE_FILE", "/named.sqlite")
    assert app._ripe_cache_file() == "/named.sqlite"
    assert app.SHARED_CACHE_FILE != app.RIPE_CACHE_FILE


def test_the_service_has_a_lasting_folder():
    with open(os.path.join(ROOT, "deploy", "vendor-audit.service"), encoding="utf-8") as fh:
        assert re.search(r"^StateDirectory=vendor-audit$", fh.read(), re.M)
