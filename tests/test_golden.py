"""3.5.96: every test case still produces the reports in tests/golden/.

tests/golden/ holds what the example results and each test case in
evidence_fixtures.py produce: findings, evidence, summary, CSV row and the
Markdown report as differences from the example, and a digest of the
results page. A change that alters any of them fails here. When the change
is meant, rewrite the files and review their diff before committing:

    python3 tools/parity.py golden --write
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "tools"))

import parity  # noqa: E402


def test_golden():
    lines = parity.golden_compare()
    assert not lines, ("output differs from tests/golden/ — if that's intended, run "
                       "`python3 tools/parity.py golden --write` and review the diff:\n" + "\n".join(lines[:80]))


if __name__ == "__main__":
    lines = parity.golden_compare()
    print("\n".join(lines) if lines else "golden: no differences")
    sys.exit(1 if lines else 0)
