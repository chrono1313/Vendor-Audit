"""4.1.0: the grade. The most severe finding sets the letter, and how many
findings there are at that severity sets the plus or minus; every output
shows it."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

import evidence_fixtures as fx                                         # noqa: E402
from vendor_audit.report import Report, grade_for                        # noqa: E402

DOMAIN = "sample-vendor.example"


def counts(**kw):
    return {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "pass": 0, **kw}


def test_scale():
    cases = [({}, "A+"), ({"info": 9}, "A+"), ({"low": 1}, "A"), ({"low": 5}, "A"), ({"low": 6}, "A-"),
             ({"medium": 2, "low": 30}, "B+"), ({"medium": 3}, "B"), ({"medium": 5}, "B"), ({"medium": 6}, "B-"),
             ({"high": 1, "medium": 20}, "C+"), ({"high": 2}, "C"), ({"high": 3}, "C"), ({"high": 4}, "C-"),
             ({"critical": 1, "high": 9}, "D"), ({"critical": 2}, "F"), ({"critical": 7}, "F")]
    for kw, want in cases:
        assert grade_for(counts(**kw))[0] == want, (kw, grade_for(counts(**kw)))
    assert grade_for(counts(high=2, low=1))[1:] == ("high", 2)


def _report(results):
    return Report(DOMAIN, DOMAIN, results, "2026-12-12T00:00:00Z")


def test_every_output_shows_it():
    from vendor_audit import audit_render, audit_txt_report
    from vendor_audit.web import render_html
    r = _report(fx.base())
    assert r.summary()["grade"] == r.grade and r.summary()["grade_reason"] == r.grade_reason
    row = audit_render.results_to_csv_row(r)
    assert row["findings_grade"] == r.grade and "findings_grade" in audit_render.CSV_FIELDS
    md = audit_txt_report.markdown_report(r)
    assert f"**Grade: {r.grade}** — {r.grade_reason}" in md
    from vendor_audit.web import example
    env = example.envelope()
    page = render_html.render_result(env)
    r = render_html.report_for(env)
    assert f'<span class="grade-letter grade-{r.grade_severity}">{r.grade}</span>' in page      # 4.1.1: under the ring


def test_reason_is_the_count():
    d = fx.base()
    r = _report(d)
    assert r.grade_reason.split()[1] == r.grade_severity
    assert r.grade_reason == f"{r.counts[r.grade_severity]} {r.grade_severity} finding" + \
        ("s" if r.counts[r.grade_severity] != 1 else ""), "4.1.2: the reason is the count, not the findings"


def test_compare_shows_both_grades():
    from vendor_audit import compare
    scan = (DOMAIN, DOMAIN, fx.base(), "2026-12-12T00:00:00Z")
    text = compare.render_compare(compare.compare(scan, scan))
    g = _report(fx.base()).grade
    assert text.count(f"Grade {g:<2} · ") == 2, text[:400]


def test_overview_layout():
    """4.1.1: no verdict line or Findings card. 4.1.40: one card with the
    findings, then IT maturity, comes before the fact cards."""
    from vendor_audit.web import example, render_html
    page = render_html.render_result(example.envelope())
    assert 'class="verdict' not in page and '<span class="stat-title">Findings</span>' not in page
    assert 'class="sev-row"' not in page, "4.1.2: no severity bars"
    order = [page.index(x) for x in ('class="panel ov-card"', 'class="grade"', 'class="ring-wrap"', 'id="categories"', 'id="maturity"',
                                     'class="ov-foot"', 'class="stat-cards stat-cards-after"')]
    assert order == sorted(order), order
