"""3.5.78: RIPEstat's RPKI statuses, and the cache the web workers share."""
import multiprocessing
import os
import sqlite3
import sys
import time
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from vendor_audit import audit_checks as ac  # noqa: E402
from test_more_checks import _fake_ripestat  # noqa: E402

DATA = {"data": {"resource": "192.0.2.0/24", "asns": [{"asn": 64500, "holder": "EXAMPLE-NET"}]}}


def test_rpki_statuses():
    assert ac.rpki_status("valid") == ("valid", None)
    assert ac.rpki_status("unknown") == ("not-found", None)
    status, why = ac.rpki_status("invalid_asn")
    assert status == "invalid" and "different network" in why
    status, why = ac.rpki_status("invalid_length")
    assert status == "invalid" and "maximum length" in why
    assert ac.rpki_status("") == ("error", None)
    # Until 3.5.78 an invalid route read as a failed lookup (Info).
    d = {"ip_routing": {"v4": {"address": "192.0.2.10", "prefix": "192.0.2.0/24", "asn": 64500,
                               "rpki_status": "invalid", "rpki_detail": ac._RPKI_DETAIL["invalid_asn"],
                               "irr_in_ris": True, "error": None}, "v6": {}}}
    from test_findings import sample
    r = {**sample(), **d}
    f = next(x for x in ac.assess_results(r) if x["label"] == "IPv4 RPKI")
    assert (f["outcome"], f["severity"]) == ("invalid", "high")
    assert ac._rpki_worst([{"rpki_status": ac.rpki_status("invalid_length")[0]}]) == "invalid"


def _with_server(fn, tmp_path):
    base, seen, stop = _fake_ripestat(lambda n, path: DATA)
    db = str(tmp_path / "ripe.sqlite")
    try:
        with mock.patch.object(ac, "RIPESTAT_BASE", base):
            ac.set_ripe_cache_file(db)
            ac.ripe_cache_clear()
            return fn(seen, db)
    finally:
        ac.set_ripe_cache_file(None)
        ac.ripe_cache_clear()
        stop()


def test_shared_cache(tmp_path):
    def run(seen, db):
        got, sent, cached_at = ac.ripestat_json("prefix-overview", {"resource": "192.0.2.10"}, 3)
        assert got == DATA and sent == 1 and cached_at is None
        ac.ripe_cache_clear()               # another worker: an empty memory cache
        got, sent, cached_at = ac.ripestat_json("prefix-overview", {"resource": "192.0.2.10"}, 3)
        assert got == DATA and sent == 0 and isinstance(cached_at, float) and time.time() - cached_at < 5
        assert len(seen) == 1, "the second worker's answer came from the shared file"
        # fresh=True asks RIPEstat again, and stores the new answer.
        got, sent, cached_at = ac.ripestat_json("prefix-overview", {"resource": "192.0.2.10"}, 3, fresh=True)
        assert sent == 1 and cached_at is None and len(seen) == 2
        # Older than the keep time: asked again.
        con = sqlite3.connect(db)
        con.execute("UPDATE ripe SET fetched_at = fetched_at - ?", (ac.RIPE_CACHE_TTL + 60,))
        con.commit()
        con.close()
        ac.ripe_cache_clear()
        ac._ripe_db_local.__dict__.clear()
        _, sent, cached_at = ac.ripestat_json("prefix-overview", {"resource": "192.0.2.10"}, 3)
        assert sent == 1 and cached_at is None and len(seen) == 3, "an expired answer is fetched again"
    _with_server(run, tmp_path)


def test_broken_cache_file_falls_back(tmp_path):
    def run(seen, db):
        with open(db, "wb") as fh:
            fh.write(b"this is not a database" * 100)
        ac._ripe_db_local.__dict__.clear()
        got, sent, _ = ac.ripestat_json("prefix-overview", {"resource": "192.0.2.11"}, 3)
        assert got == DATA and sent == 1, "a broken file is skipped, and RIPEstat answers"
    _with_server(run, tmp_path)


def test_keep_time_is_four_hours():
    assert ac.RIPE_CACHE_TTL == 4 * 3600


def _hammer(db, n, out):
    ac.set_ripe_cache_file(db)
    ok = 0
    for i in range(n):
        ac._ripe_db_put(f"k{i % 50}", {"i": i}, time.time())
        if ac._ripe_db_get(f"k{(i * 7) % 50}") is not None:
            ok += 1
    out.put(ok)


def test_many_workers_at_once(tmp_path):
    """Several processes reading and writing the file at once, as 16 audits
    would, without errors or long waits."""
    db = str(tmp_path / "ripe.sqlite")
    ctx = multiprocessing.get_context("fork")
    out = ctx.Queue()
    t0 = time.monotonic()
    procs = [ctx.Process(target=_hammer, args=(db, 400, out)) for _ in range(8)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(30)
    took = time.monotonic() - t0
    hits = [out.get(timeout=5) for _ in procs]
    assert all(h > 300 for h in hits), hits
    assert took < 15, f"8 processes x 400 writes and reads took {took:.1f}s"


def test_report_shows_source_and_reason():
    from test_findings import sample
    from test_new_checks import detail
    r = sample()
    r["ip_routing"] = {"v4": {"address": "192.0.2.10", "prefix": "192.0.2.0/24", "asn": 64500, "asn_name": "EX",
                              "rpki_status": "invalid", "rpki_detail": ac._RPKI_DETAIL["invalid_length"],
                              "irr_in_ris": True, "error": None},
                       "v6": {"address": None, "error": "no AAAA record"},
                       "ripe_cached_at": 1796688000.0, "ripe_fresh": False}
    text = " ".join(detail(r).split())
    assert "Routing data: RIPEstat, from cache (looked up 2026-12-08 00:00 UTC)." in text, text[:300]
    assert "Why: the announced prefix is more specific than the ROA's maximum length allows" in text
    from vendor_audit import audit_records as ar
    import json
    ev = json.dumps(ar.evidence_for("IPv4 RPKI", r))
    assert "invalid: the announced prefix is more specific" in ev and "from cache" in ev
    r["ip_routing"]["ripe_cached_at"] = None
    r["ip_routing"]["ripe_fresh"] = True
    assert "Routing data: RIPEstat, looked up live (re-audit)." in " ".join(detail(r).split())
