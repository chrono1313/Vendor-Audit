"""4.1.11: a second data refresh on the same day gets its own branch.

The branch was data/<date>; a run by hand after the scheduled run on the
same UTC day couldn't push it (the first run's branch already existed), so
the run failed. It is now data/<date>-run<run number>, and a pull request
that can't be closed no longer stops the run.
"""
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKFLOW = os.path.join(ROOT, ".github", "workflows", "data-refresh.yml")


def test_branch_is_unique_per_run():
    text = open(WORKFLOW, encoding="utf-8").read()
    assert 'branch="data/$day-run${{ github.run_number }}"' in text
    assert 'branch="data/$day"\n' not in text


def test_closing_old_pull_requests_cannot_fail_the_run():
    text = open(WORKFLOW, encoding="utf-8").read()
    close = text[text.index('gh pr close "$n"'):]
    assert close.splitlines()[1].strip().startswith("|| echo")
