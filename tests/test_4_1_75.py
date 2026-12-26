"""4.1.75: severity and category buttons at the top of the list of checks.
Only they set those filters."""
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

import evidence_fixtures as fx                                           # noqa: E402
from vendor_audit.web import render_html                                 # noqa: E402

D = "sample-vendor.example"


@pytest.fixture(scope="module")
def page():
    return render_html.render_result({"ok": True, "domain": D, "audit_domain": D, "results": fx.base(),
                                      "timestamp": "2026-12-26T21:00:00Z", "duration_ms": 1})


def _buttons(page, group):
    return re.findall(rf'data-group="{group}" data-value="([^"]+)"', page)


def test_there_is_a_button_for_each_severity_and_category_in_the_list(page):
    rows = re.findall(r'<tr data-sev="(\w+)" data-id="[\w-]+">.*?<td class="col-cat">([^<]+)</td>', page)
    assert len(rows) == page.count('<tr data-sev="') > 100
    order = ["critical", "high", "medium", "low", "info"]
    assert _buttons(page, "sev") == [s for s in order if s in {s for s, _c in rows}]
    cats = _buttons(page, "cat")
    assert len(cats) == len(set(cats)) and set(cats) == {c for _s, c in rows}


def test_they_sit_in_the_list_and_nowhere_else(page):
    start, end = page.index('id="filters"'), page.index('class="checks-table"')
    assert start < page.index('data-group="sev"') < page.index('data-group="cat"') < end
    assert page.rindex("data-group=") < end and page.index("data-group=") > start
    # Each row of buttons has a name a screen reader can read.
    for group in ("sev", "cat"):
        assert f'role="group" aria-labelledby="pick-{group}"' in page and page.count(f'id="pick-{group}"') == 1


def test_no_link_sets_them(page):
    assert set(re.findall(r'href="#checks-([\w-]+)"', page)) <= {"issues", "pass", "all"}
    js = render_html._RESULT_JS
    route = js[js.index("function route("):js.index("doc.addEventListener('click'")]
    assert "clearPicks()" in route and ".push(" not in route          # a link clears them and never adds one
    assert js.count("picks[group].push(value)") == 1


def test_a_group_with_one_choice_has_no_buttons():
    d = {k: v for k, v in fx.base().items() if k in ("spf",)}
    small = render_html.render_result({"ok": True, "domain": D, "audit_domain": D, "results": d,
                                       "timestamp": "2026-12-26T21:00:00Z", "duration_ms": 1})
    for group in ("sev", "cat"):
        assert len(_buttons(small, group)) != 1
