"""4.1.7: automatic data updates.

- tools/refresh_data.py runs every refresh script and keeps only real
  changes (a new "_generated_on" alone doesn't count, until the committed
  date is 90 days old).
- .github/workflows/data-refresh.yml runs it daily and merges when the
  tests pass; the VM's deploy/vendor-audit-update moves to origin/main only
  when nothing but those data files changed.
"""
import os
import re
import shutil
import subprocess
import sys
from datetime import date

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "tools"))

import refresh_data                                                      # noqa: E402

SCRIPT = os.path.join(ROOT, "deploy", "vendor-audit-update")
WORKFLOW = os.path.join(ROOT, ".github", "workflows", "data-refresh.yml")


def _script_files():
    text = open(SCRIPT, encoding="utf-8").read()
    block = re.search(r'DATA_FILES="\n(.*?)\n"', text, re.S).group(1)
    return tuple(block.split())


def test_one_list_of_data_files():
    assert _script_files() == refresh_data.DATA_FILES + refresh_data.GOLDEN_FILES
    workflow = open(WORKFLOW, encoding="utf-8").read()
    allowed = re.search(r"\^src/vendor_audit/\((.*?)\)\\\.json\$", workflow).group(1)
    assert {f"src/vendor_audit/{n}.json" for n in allowed.split("|")} == set(refresh_data.DATA_FILES)
    for f in refresh_data.GOLDEN_FILES:
        assert f in workflow and os.path.exists(os.path.join(ROOT, f))
    for _name, script, files in refresh_data.SOURCES:
        assert os.path.exists(os.path.join(ROOT, "tools", script))
        for f in files:
            assert os.path.exists(os.path.join(ROOT, "src", "vendor_audit", f))
    assert "rubric.json" not in " ".join(refresh_data.DATA_FILES)


def test_real_change():
    rc = refresh_data.real_change
    old = {"_generated_on": "2026-12-01", "roots": {"a": 1}}
    today = date(2026, 12, 12)
    assert rc(old, {"_generated_on": "2026-12-12", "roots": {"a": 1}}, today) is None
    assert rc(old, {"_generated_on": "2026-12-12", "roots": {"a": 2}}, today) == "changed"
    assert rc(None, {"roots": {}}, today) == "changed"
    stale = {"_generated_on": "2026-09-01", "roots": {"a": 1}}
    assert rc(stale, {"_generated_on": "2026-12-12", "roots": {"a": 1}}, today) == "dated"


def test_old_workflows_gone():
    for old in ("eol-data.yml", "kev-data.yml"):
        assert not os.path.exists(os.path.join(ROOT, ".github", "workflows", old))


# ── The VM update script, against a throwaway repository ─────────────────

def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
                   cwd=cwd, check=True, capture_output=True)


@pytest.fixture
def repos(tmp_path):
    if not shutil.which("git") or not shutil.which("sh"):
        pytest.skip("needs git and sh")
    origin, vm = tmp_path / "origin", tmp_path / "vm"
    origin.mkdir()
    _git(origin, "init", "-q", "-b", "main")
    (origin / "src" / "vendor_audit").mkdir(parents=True)
    (origin / "src" / "vendor_audit" / "kev.json").write_text('{"a": 1}\n')
    (origin / "src" / "vendor_audit" / "audit.py").write_text("x = 1\n")
    _git(origin, "add", "-A")
    _git(origin, "commit", "-q", "-m", "one")
    _git(tmp_path, "clone", "-q", str(origin), str(vm))
    return origin, vm, tmp_path


def _run(vm, tmp_path, healthy="true"):
    marker = tmp_path / "restarted"
    env = dict(os.environ, VA_UPDATE_REPO=str(vm), VA_UPDATE_RESTART=f"touch {marker}",
               VA_UPDATE_HEALTHY=healthy)
    out = subprocess.run(["sh", SCRIPT], env=env, capture_output=True, text=True)
    return out, marker.exists()


def _head(repo):
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True).stdout


def test_update_up_to_date(repos):
    _origin, vm, tmp = repos
    out, restarted = _run(vm, tmp)
    assert out.returncode == 0 and "up to date" in out.stdout and not restarted


def test_update_data_only(repos):
    origin, vm, tmp = repos
    (origin / "src" / "vendor_audit" / "kev.json").write_text('{"a": 2}\n')
    _git(origin, "commit", "-q", "-am", "data")
    out, restarted = _run(vm, tmp)
    assert out.returncode == 0 and "updated" in out.stdout and restarted
    assert _head(vm) == _head(origin)


def test_update_waits_for_code(repos):
    origin, vm, tmp = repos
    before = _head(vm)
    (origin / "src" / "vendor_audit" / "kev.json").write_text('{"a": 2}\n')
    (origin / "src" / "vendor_audit" / "audit.py").write_text("x = 2\n")
    _git(origin, "commit", "-q", "-am", "code and data")
    out, restarted = _run(vm, tmp)
    assert out.returncode == 0 and "code changes waiting" in out.stdout and not restarted
    assert _head(vm) == before


def test_update_rolls_back_when_unhealthy(repos):
    origin, vm, tmp = repos
    before = _head(vm)
    (origin / "src" / "vendor_audit" / "kev.json").write_text('{"a": 2}\n')
    _git(origin, "commit", "-q", "-am", "data")
    out, restarted = _run(vm, tmp, healthy="false")
    assert out.returncode == 1 and "going back" in out.stdout and restarted
    assert _head(vm) == before
