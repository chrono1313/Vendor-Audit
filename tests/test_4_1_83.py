"""4.1.83: the statistics page has one filter for all of it, in place of a form
that answered one question at a time, and shows numbers from 10 domains."""
import os
import re
import sys
from datetime import date

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

from test_4_1_81 import _data, site                                      # noqa: E402,F401  (a fixture)
from vendor_audit.web import stats_page as sp                            # noqa: E402


def _domains(*groups):
    """Each group: (how many, ending, DMARC outcome, IT maturity, facts)."""
    lines = []
    for n, ending, dmarc, maturity, *more in groups:
        facts = {"maturity": maturity, **(more[0] if more else {})}
        lines += [sp.answers(_data({"DMARC policy": dmarc}, **facts), ending) for _ in range(n)]
    return sp.Snapshot(date(2027, 1, 4), lines)


MIXED = ((30, ".gov", "reject", "Good"), (10, ".gov", "none", "Mixed"), (40, ".com", "none", "Good"), (9, ".org", "reject", "Strong"))


def _rows(view, title):
    return {r["name"]: r for b in view["settings"] + view["results"] if b["name"] == title for r in b["rows"]}


def _options(view, name):
    f = next(x for x in view["filters"] if x["name"] == name)
    return {value: enough for value, _text, enough in f["options"]}, f["picked"]


def test_ten():
    assert sp.MIN == 10
    assert not _domains((9, ".com", "none", "Good")).open and _domains((10, ".com", "none", "Good")).open


def test_no_filter():
    s = _domains(*MIXED)
    v = s.fixed()
    assert v is s.view() and v is s.view(ending="", dmarc="") and not v["filtered"] and v["enough"] and v["these"] is None
    assert _rows(v, "DMARC policy")["Reject"]["text"] == "45%"                     # 39 of 89


def test_every_chart_follows_the_filter():
    v = _domains(*MIXED).view(ending="gov")
    assert v["these"] == "about 40 domains that end in .gov" and v["filtered"]
    dmarc = _rows(v, "DMARC policy")["Reject"]
    assert (dmarc["text"], dmarc["width"], dmarc["all_text"], dmarc["all_width"]) == ("75%", 75, "45%", 45)
    assert _rows(v, "IT maturity")["Good"]["text"] == "75%" and _rows(v, "IT maturity")["Good"]["all_text"] == "80%"
    assert next(b["of"] for b in v["settings"] if b["name"] == "DMARC policy") == "Of about 40 domains that receive email."
    common = {r["name"]: r for g in v["common"] if g["rows"] for r in g["rows"]}
    assert common["DMARC"]["text"] == common["DMARC"]["all_text"] == "100%"


def test_one_of_each_kind_together():
    s = _domains(*MIXED)
    v = s.view(ending="gov", maturity="good", dmarc="reject")
    assert v["these"] == "about 30 domains that end in .gov, have a DMARC policy of reject and are rated Good"
    assert set(sp.FILTERS) == {"ending", "provider", "dmarc", "maturity"}           # one value each: no doubles, and no .gov and .com


def test_too_few_match():
    v = _domains(*MIXED).view(ending="org")                                         # 9
    assert not v["enough"] and v["these"] is None and v["filtered"] and not v["common"] + v["settings"] + v["results"]
    assert "9" not in str({k: x for k, x in v.items() if k not in ("total", "filters")})


def test_a_choice_that_leaves_too_few_is_off():
    s = _domains(*MIXED)
    assert _options(s.view(), "ending") == ({"com": True, "gov": True, "org": False, "us": False, "net": False, "edu": False}, "")
    with_gov = s.view(ending="gov")
    assert _options(with_gov, "maturity")[0] == {"strong": False, "good": True, "mixed": True, "weak": False, "poor": False}
    endings, picked = _options(with_gov, "ending")
    assert picked == "gov" and endings["com"]                                       # its own kind is judged without it
    assert _options(s.view(ending="org"), "ending")[0]["org"]                       # what's picked stays on, to be sent again


def test_a_part_with_too_few_says_so_alone():
    v = _domains((15, ".gov", "reject", "Good", {"gets_email": False}), (5, ".gov", "reject", "Good"), (30, ".com", "none", "Good")).view(ending="gov")
    assert v["enough"] and v["common"][0]["rows"] is None and v["common"][0]["of"] is None      # 5 receive email
    assert v["common"][2]["rows"] and _rows(v, "IT maturity")["Good"]["text"] == "100%"


def test_the_order_is_the_same_with_any_filter():
    lines = [sp.answers(_data({"IPv6": "routed" if i < 30 else "missing", "DNSSEC": "ok" if i >= 25 else "not_enabled"}), ".gov" if i >= 28 else ".com")
             for i in range(40)]
    s = sp.Snapshot(date(2027, 1, 4), lines)
    names = [r["name"] for r in s.view()["common"][2]["rows"]]
    assert names[:2] == ["IPv6", "DNSSEC"] and [r["name"] for r in s.view(ending="gov")["common"][2]["rows"]] == names


def test_every_choice_is_an_answer():
    for name, (_label, key, options) in sp.FILTERS.items():
        answers = sp.QUESTIONS[key][1]
        assert {a for _v, a, _w in options} == set(answers) - {"Something else"}, name
        assert len({v for v, _a, _w in options}) == len(options) and all(re.fullmatch(r"[a-z0-9-]+", v) for v, _a, _w in options)
    assert len(sp.SETTINGS) == 6 and {k for k, _of in sp.SETTINGS + sp.RESULTS} <= set(sp.QUESTIONS)


# ── the page ─────────────────────────────────────────────────────────────────

def test_the_page_filtered(site):                                                   # noqa: F811
    c = site(_domains(*MIXED))
    page = c.get("/statistics?ending=gov&provider=&dmarc=&maturity=good").text
    assert "Showing <b>about 30 domains that end in .gov and are rated Good</b>." in page and 'content="noindex"' in page
    assert page.count(" selected") == 2 and 'value="gov" selected' in page and 'value="good" selected' in page
    assert '<a href="/statistics">Clear</a>' in page and page.count('class="mark"') > 10 and '<div class="both">' in page
    assert "Ask your own question" not in page and re.search(r'<option value="org" disabled>\.org \(too few\)</option>', page)


def test_the_page_unfiltered(site):                                                 # noqa: F811
    page = site(_domains(*MIXED)).get("/statistics").text
    body = page.split("<h1>")[1]
    assert "Showing" not in body and "Clear" not in body and 'class="mark"' not in body and ">These<" not in body and "All domains:" not in body
    assert "Nothing is shown for fewer than 10 domains." in body and 'name="robots"' not in page


def test_the_page_with_too_few(site):                                               # noqa: F811
    page = site(_domains(*MIXED)).get("/statistics?ending=org").text
    assert "Too few domains to show" in page and "Fewer than 10 domains match." in page and "What's common" not in page
    assert "How it's counted" in page and '<a href="/statistics">Clear</a>' in page


@pytest.mark.parametrize("query", ["ending=%3Cscript%3Ealert(1)%3C/script%3E", "ending=bank&maturity=x", "show=dmarc&where=gov&and=good", "ending=" + "g" * 5000])
def test_anything_else_is_ignored(site, query):                                     # noqa: F811
    r = site(_domains(*MIXED)).get("/statistics?" + query)
    assert r.status_code == 200 and "alert(1)" not in r.text and "Showing" not in r.text.split("<h1>")[1]


def test_small_shares_are_escaped(site):                                            # noqa: F811
    s = _domains((1, ".com", "reject", "Good"), (40, ".com", "none", "Good"))
    page = site(s).get("/statistics").text
    assert '<span class="n">&lt;5%</span>' in page and '<span class="n"><5%' not in page
