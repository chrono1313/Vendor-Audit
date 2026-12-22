"""3.5.75: live progress on the waiting page."""
import json
import os
import sys
import tempfile
import time
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from vendor_audit import audit, audit_checks, progress  # noqa: E402


def _fake_checks(slow=None):
    """Every check in run_audit, replaced by a quick fake."""
    slow = slow or {}

    def make(name):
        def fake(*a, **k):
            time.sleep(slow.get(name, 0.01))
            if name == "check_redirect":
                return {"redirected": False, "final": a[0], "error": None, "elapsed_ms": 10}
            if name == "check_ip_routing":
                return {"v4": {"address": "192.0.2.10"}, "v6": {"address": None}}
            return {}
        return fake
    patches = [mock.patch.object(audit, n, side_effect=make(n)) for n in dir(audit) if n.startswith("check_")]
    patches.append(mock.patch.object(audit_checks, "_has_a_or_aaaa", return_value=True))
    return patches


def test_audit_notes_each_check():
    path = os.path.join(tempfile.mkdtemp(), "job.json")
    patches = _fake_checks()
    for p in patches:
        p.start()
    try:
        env = audit.safe_run_audit("example.com", progress_path=path)
    finally:
        for p in patches:
            p.stop()
    assert env["ok"], env.get("error")
    snap = json.load(open(path))
    assert snap["phase"] == "finishing"
    assert "tls" in snap["planned"] and "redirect" in snap["checks"]
    assert all(v[1] is not None for v in snap["checks"].values()), "every check noted as finished"
    assert audit._progress is progress.NULL, "notes stop when the audit ends"
    # Without a path, nothing is written and nothing changes.
    patches = _fake_checks()
    for p in patches:
        p.start()
    try:
        assert audit.safe_run_audit("example.com")["ok"]
    finally:
        for p in patches:
            p.stop()


def test_lines():
    now = time.time()
    snap = {"elapsed": 6.0, "written_at": now, "phase": "pool",
            "planned": ["spf", "dmarc", "tls", "tls_legacy", "ns_soa"],
            "checks": {"redirect": [0, 0.8], "spf": [0.8, 1.0], "dmarc": [0.8, 1.1], "tls": [0.8, None],
                       "tls_legacy": [0.8, 1.5], "ns_soa": [0.8, 1.0]}}
    got = {x["label"]: x for x in progress.lines(snap, "sample-vendor.example", deep=False)}
    assert got["Fetching sample-vendor.example's home page"]["state"] == "done"
    assert got["Email records: SPF, DMARC, DKIM, MX, MTA-STS"]["state"] == "done"
    tls = got["TLS certificate, versions and ciphers"]
    assert tls["state"] == "running" and tls["note"] == "waiting on sample-vendor.example's web server · 5 s"
    assert "Mail servers: STARTTLS and DANE" not in got, "deep-only lines only for deep audits"
    # 3.5.87: library versions run on every scan, so their line shows on a quick one too.
    assert got["Page scripts and libraries"]["state"] == "pending"
    deep = {x["label"]: x for x in progress.lines(snap, "sample-vendor.example", deep=True)}
    assert deep["Page scripts and libraries"]["state"] == "pending"
    snap["phase"] = "finishing"
    done = progress.lines(snap, "sample-vendor.example", deep=True)
    assert done[-1]["label"] == "Writing the report"
    assert "Page scripts and libraries" not in {x["label"] for x in done}, "a deep line that never ran is dropped"


def test_lines_name_no_owner():
    """The visitor typed a name in; the waiting page doesn't say it's theirs."""
    for label, _keys, waits in progress.LINES:
        assert "your" not in label.lower() and "your" not in waits.lower(), label


def test_waiting_page_and_status(tmp_path):
    from fastapi.testclient import TestClient
    import base64
    import hashlib
    import re
    from vendor_audit.web import app as webapp
    client = TestClient(webapp.app)
    r = client.get("/audit?domain=example.com")
    assert r.headers["cache-control"] == "no-store", "each waiting page has its own token"
    token = re.search(r'data-status="/progress\?p=([A-Za-z0-9_-]+)"', r.text).group(1)
    assert f"p={token}" in re.search(r'url=([^"]+)"', r.text).group(1), "the result request carries the token"
    assert '<script data-cfasync="false">' in r.text, "Cloudflare's Rocket Loader leaves it alone"
    assert '<li class="pending"><span>Fetching example.com&#39;s home page</span></li>' in r.text, \
        "the lines are in the page from the start"
    from vendor_audit.web import theme
    script = re.findall(r"<script[^>]*>(.*?)</script>", r.text.replace(theme.HEAD, ""), re.S)   # 3.5.91
    assert len(script) == 1
    digest = base64.b64encode(hashlib.sha256(script[0].encode()).digest()).decode()
    assert f"'sha256-{digest}'" in r.headers["content-security-policy"], "the inline script is allowed by hash"
    assert digest not in client.get("/").headers["content-security-policy"], "other pages don't allow it"
    # Unknown token: waiting. Known token with a progress file: its lines.
    assert client.get(f"/progress?p={token}").json() == {"state": "waiting"}
    with mock.patch.object(webapp, "PROGRESS_DIR", str(tmp_path)):
        webapp._remember_token(token, "job1", False, "example.com")
        (tmp_path / "job1.json").write_text(json.dumps({
            "elapsed": 1.0, "written_at": time.time(), "phase": "pool", "planned": ["tls"],
            "checks": {"redirect": [0, 0.5], "tls": [0.5, None]}}))
        s = client.get(f"/progress?p={token}")
    body = s.json()
    assert s.headers["cache-control"] == "no-store"
    assert body["state"] == "running" and body["lines"][0]["state"] == "done"
    assert client.get("/progress?p=../../etc/passwd").json() == {"state": "waiting"}
    webapp._tokens.pop(token, None)
