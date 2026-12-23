"""4.1.40: findings and IT maturity in one card on the overview, a band each."""
import re

import evidence_fixtures as fx
import pytest

from vendor_audit import maturity, profile
from vendor_audit.maturity import NOT_RATED
from vendor_audit.report import Report
from vendor_audit.web import render_html

D, TS = "sample-vendor.example", "2026-12-22T16:20:00Z"


def _report(results):
    return Report(D, D, results, TS)


def _card(results):
    html = render_html.render_result({"ok": True, "domain": D, "audit_domain": D, "results": results, "timestamp": TS,
                                      "duration_ms": 1800})
    return html[html.index('class="panel ov-card"'):html.index('class="stat-cards stat-cards-after"')], html


def _words(html):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html)).replace("&#x27;", "'")


def _behind_a_cdn():
    d = fx.base()
    d["server_header"] = {**d["server_header"], "cdn": "Cloudflare"}
    d["tech_eol"] = {"techs": [], "any_eol": False}
    d["versioned_libs"] = {**d["versioned_libs"], "libraries": []}
    d["dkim"] = {}
    return d


def test_the_tiles_add_up_to_the_counts():
    data, (card, html) = _report(fx.base()), _card(fx.base())
    cats = card[card.index('id="categories"'):card.index('id="maturity"')]
    for sev in ("critical", "high", "medium", "low"):
        assert sum(int(n) for n in re.findall(rf"</span>(\d+) {sev}</span>", cats)) == data.counts[sev], sev
    assert sum(int(n) for n in re.findall(r"(\d+) passed", cats)) == data.counts["pass"]
    assert len(re.findall("<h3>", cats)) == 6
    assert html.count('id="categories"') == 1 and "<h2>Categories</h2>" not in html


def test_a_category_without_findings_says_so():
    html = render_html._findings_band_html(type("Data", (), {
        "counts": {"pass": 9, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}, "grade": "A", "grade_severity": None,
        "grade_reason": "No findings", "issue_count": 0, "home_page_missing": True, "category_rows": [
            {"category": "HTTP", "counts": {}, "passed": 9, "total": 9}, {"category": "Website", "not_checked": True}]}))
    assert "No findings</span>" in html and "Not checked. Home page couldn't be fetched" in html


@pytest.mark.parametrize("results", [fx.base(), {}, _behind_a_cdn()], ids=["example", "nothing", "cdn"])
def test_the_scale_shows_the_result(results):
    d = results
    m, (card, _html) = profile.build(_report(d)).maturity, _card(d)
    lit = re.findall(r'<span class="ov-step ov-on"><i class="seg-\w+"></i>(\w+)</span>', card)
    assert lit == ([] if m.result == maturity.UNKNOWN else [m.result])
    assert re.findall(r'<span class="ov-step(?: ov-on)?"><i class="[\w-]*"></i>(\w+)</span>', card) == [
        "Poor", "Weak", "Mixed", "Good", "Strong"]


def test_an_area_that_isnt_rated_says_why():
    m, (card, _html) = profile.build(_report(_behind_a_cdn())).maturity, _card(_behind_a_cdn())
    why = {a.name: a.why for a in m.areas if a.result == NOT_RATED}
    assert why == {"Software upkeep": "No software version to check", "Automation": "Cloudflare handles the certificate",
                   "Key care": "Cloudflare handles the certificate"}
    assert m.rated == "3 of 6 areas rated." and "3 of 6 areas rated. Cloudflare runs the website's encryption" in _words(card)
    assert all(not a.why for a in m.areas if a.result != NOT_RATED)
    assert maturity.why_not_rated("Follow-through", [1], "Cloudflare") == "One sign isn't enough to rate it"
    assert maturity.why_not_rated("Automation", [], "") == "Nothing that shows it"


def test_all_areas_rated_says_nothing_about_it():
    assert profile.build(_report(fx.base())).maturity.rated == "" and "areas rated" not in _card(fx.base())[0]


def test_full_details_has_an_arrow_and_no_highlight():
    html = _card(fx.base())[1]
    link = re.search(r'<a class="nav-link" href="#profile">.*?</a>', html)[0]
    assert 'Full details<span class="nav-caret" aria-hidden="true"></span>' in link and "nav-hl" not in html


def test_nothing_is_left_of_the_old_layout():
    html = _card(fx.base())[1] + _card(_behind_a_cdn())[0]
    css = html[html.index("<style>"):html.index("</style>")]
    used = set(re.findall(r"[\w-]+", " ".join(re.findall(r'class="([^"]*)"', html))))
    for name in set(re.findall(r"\.((?:ov|ring|grade|cat|tile|panel|pf)[\w-]*)", css)):
        assert name in used or name in render_html._RESULT_JS or name.startswith(("grade-", "ring-")), name
