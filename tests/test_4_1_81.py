"""4.1.81: the public statistics page. What each answer is read from, what it
never shows, when it opens and changes, and that it only ever reads memory."""
import json
import os
import re
import sys
import time
from datetime import date

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, HERE)

import evidence_fixtures as fx                                           # noqa: E402
from vendor_audit import checks                                          # noqa: E402
from vendor_audit.web import example, learn, stats, stats_facts as sf, stats_page as sp  # noqa: E402

KEY = bytes(range(32))
MONDAY = date(2027, 1, 4)


def _data(c=None, **facts):
    return {"checks": {"TLS connection": "ok", **(c or {})},
            "facts": {"gets_email": True, "site_blocked": False, "grade": "B+", "maturity": "Good", **facts}}


def _answer(key, data, ending=".com"):
    i = sp.answers(data, ending)[sp._COLUMN[key]]
    return None if i is None else sp.QUESTIONS[key][1][i]


def _snapshot(n, **kinds):
    """n domains; the first kinds[x] of them with a DMARC policy of x."""
    policies = [p for p, k in kinds.items() for _ in range(k)] + ["none"] * n
    return sp.Snapshot(MONDAY, [sp.answers(_data({"DMARC policy": policies[i]}), ".gov" if i % 2 else ".com") for i in range(n)])


# ── what an answer is read from ──────────────────────────────────────────────

CHECKED = {"SPF policy": sp._SPF, "DMARC policy": sp._DMARC, "MTA-STS": sp._MTA, "TLS-RPT": sp._TLS_RPT, "DANE TLSA on MX": sp._DANE,
           "HTTP→HTTPS redirect": sp._HTTPS, "TLS 1.3": sp._TLS13, "HSTS": sp._HSTS, "security.txt": sp._SECURITY_TXT,
           "IPv4 RPKI": sp._RPKI, "IPv6": sp._IPV6, "CAA records": sp._CAA, "DNSSEC": sp._DNSSEC}
NO_ANSWER = {"DMARC policy": {"outside", "unchecked"}, "MTA-STS": {"published", "unchecked"}, "HTTP→HTTPS redirect": {"challenge", "refused"},
             "CAA records": {"outside", "unchecked"}, "DNSSEC": {"outside", "unchecked"}, "IPv4 RPKI": {"lookup_failed"}, "TLS 1.3": set(), "HSTS": set()}


@pytest.mark.parametrize("label", CHECKED)
def test_every_outcome_has_an_answer_or_is_left_out_on_purpose(label):
    rubric = {c.label: set(c.outcomes) for c in checks.REGISTRY.values()}[label]
    assert {o for o in rubric if CHECKED[label](o) is None} == NO_ANSWER.get(label, {"unchecked"})
    assert set(CHECKED[label].__self__) <= rubric                                   # and none is misspelled


def test_websites_are_told_from_silence():
    outcomes = {c.label: set(c.outcomes) for c in checks.REGISTRY.values()}["TLS connection"]
    assert outcomes - sp._WEBSITE == {"silent", "no_answer", "no_website", "unchecked"} and sp._NO_HTTPS < sp._WEBSITE < outcomes


@pytest.mark.parametrize("key, data, want", [
    ("dmarc", _data({"DMARC policy": "reject"}), "Reject"),
    ("dmarc", _data({"DMARC policy": "reject"}, gets_email=False), None),
    ("dmarc", _data({"DMARC policy": sf.NOT_CHECKED}), None),
    ("dmarc", _data({"DMARC policy": "not_first"}), "Broken record"),
    ("spf", _data({"SPF policy": "softfail"}), "~all"),
    ("spf", _data({"SPF single record": "multiple"}), "Something else"),
    ("spf", _data({"SPF single record": "single"}), None),
    ("email-provider", _data(email_provider=["Microsoft 365", "other"]), "Microsoft 365"),
    ("email-provider", _data(email_provider=["Google Workspace"]), "Google"),
    ("email-provider", _data(email_provider=[sf.OWN]), "Its own servers"),
    ("email-provider", _data(email_provider=["other"]), "Another provider"),
    ("email-provider", _data(), None),
    ("dane", _data(), None),                                                        # no Deep audit
    ("hsts", _data({"HSTS": "ok"}), "Yes"),
    ("hsts", _data({"HSTS": "ok"}, site_blocked=True), None),
    ("hsts", _data({"TLS connection": "no_tls"}), "No"),                            # no HTTPS, so no HSTS
    ("tls-1-3", _data({"TLS connection": "old_tls_only"}), "No"),
    ("tls-1-3", _data({"TLS connection": "silent"}), None),
    ("tls-1-3", _data(), None),
    ("csp", _data({"TLS connection": "no_tls"}), None),
    ("csp", _data(csp="report only"), "Report only"),
    ("http-3", _data(http3=True), "Yes"),
    ("certificate", _data(certificate_days=47), "47 days or less"),
    ("certificate", _data(certificate_days=90), "48 to 90 days"),
    ("certificate", _data(certificate_days=199), "91 to 200 days"),
    ("certificate", _data(certificate_days=397), "Over 200 days"),
    ("grade", _data(grade="A+"), "A"),
    ("grade", {"checks": {}, "facts": {}}, None),
    ("maturity", _data(maturity="Can't tell"), None),
])
def test_an_answer(key, data, want):
    assert _answer(key, data) == want


def test_endings():
    assert _answer("ending", _data(), ".gov") == ".gov" and _answer("ending", _data(), ".bank") == "Something else"


def test_the_example_report_reads_the_same_here():
    """A real result, through the same row the statistics save."""
    data = json.loads(json.dumps(sf.row("example.com", example.results())))
    got = {key: _answer(key, data) for key in sp.QUESTIONS}
    assert got["dmarc"] == "Quarantine" and got["spf"] == "~all" and got["tls-1-3"] == "Yes" and got["caa"] == "Yes"
    assert got["dnssec"] == "No" and got["certificate"] == "48 to 90 days" and got["grade"] == "D" and got["csp"] == "None"
    assert not [k for k, v in got.items() if v is None]


def test_a_line_is_only_small_numbers():
    line = sp.answers(sf.row("sample-vendor.example", fx.base()), ".example")
    assert len(line) == len(sp.QUESTIONS) and all(x is None or type(x) is int and 0 <= x < 7 for x in line)


# ── what is shown ────────────────────────────────────────────────────────────

@pytest.mark.parametrize("k, n, text", [
    (0, 20, "0%"), (20, 20, "100%"), (1, 20, "5%"), (1, 45, "Under 5%"), (44, 45, "Over 95%"), (13, 40, "35%"), (1, 99, "Under 5%"),
    (4, 100, "Under 5%"), (5, 100, "5%"), (4, 210, "Under 3%"), (1, 2000, "Under 1%"), (1999, 2000, "Over 99%"), (105, 210, "50%"),
])
def test_a_share(k, n, text):
    assert sp.share(k, n)[0] == text


def test_the_bar_says_no_more_than_the_number():
    for n in (20, 57, 99, 100, 333):
        widths = {}
        for k in range(n + 1):
            text, width = sp.share(k, n)
            assert widths.setdefault(text, width) == width and 0 <= width <= 100


def test_numbers_of_domains():
    assert [sp.about(n) for n in (20, 24, 25, 212, 1234)] == ["about 20", "about 20", "about 30", "about 210", "about 1,230"]


def test_nothing_for_fewer_than_twenty():
    assert not _snapshot(19).open and _snapshot(20).open
    s = _snapshot(30, reject=10)                                                    # 15 each of .gov and .com
    assert s.ask("dmarc", "", "")["rows"] and s.ask("dmarc", "gov", "")["rows"] is None
    assert "these" not in s.ask("dmarc", "gov", "")                                 # not even how many
    assert s.fixed()["settings"][2]["rows"] is None and s.fixed()["settings"][2]["of"] is None       # nobody's email provider is known
    filters = dict(s.fixed()["filters"])
    assert ("gov", "End in .gov", False) in filters["Domain ending"] and ("good", "Are rated Good", True) in filters["IT maturity"]


def test_a_question_with_filters():
    s = _snapshot(80, reject=60)                                                    # the first 60, so 30 of 40 .gov
    got = s.ask("dmarc", "gov", "good")
    assert got["these"] == "about 40 domains that end in .gov and are rated Good" and got["all"] == "about 80 domains"
    assert got["rows"][0] == ("Reject", "75%", 75, "75%") and got["rows"][2][:2] == ("None", "25%")
    assert s.ask("dmarc", "gov", "gov")["these"] == "about 40 domains that end in .gov"
    assert s.ask("dmarc", "gov", "com")["rows"] is None
    plain = s.ask("dmarc")
    assert plain["these"] == "about 80 domains" and plain["all"] is None


@pytest.mark.parametrize("show", ["", "ending", "nothing", "<script>", "__class__"])
def test_only_our_questions(show):
    assert _snapshot(40).ask(show, "gov") is None


def test_an_unknown_filter_is_ignored():
    assert _snapshot(40).ask("dmarc", "<b>", "x" * 5000)["these"] == "about 40 domains"


def test_most_common_first():
    lines = [sp.answers(_data({"IPv6": "routed" if i < 10 else "missing", "DNSSEC": "ok" if i < 30 else "not_enabled", "CAA records": "missing"}), ".com")
             for i in range(40)]
    dns = sp.Snapshot(MONDAY, lines).fixed()["common"][2]
    assert [(r["name"], r["text"]) for r in dns["rows"]] == [("DNSSEC", "75%"), ("IPv6", "25%"), ("CAA", "0%"), ("RPKI", None)]


def test_every_part_of_the_page_is_wired():
    assert {k for _h, keys in sp.ASK for k in keys} == set(sp.QUESTIONS) - {"ending"}
    for _name, _of, base, items in sp.COMMON:
        assert base in sp.QUESTIONS
        for _title, _what, page, key, count in items:
            assert page in learn.PAGES and set(count) <= set(sp.QUESTIONS[key][1])
    values = [v for _h, items in sp.FILTERS for v, *_ in items]
    assert len(values) == len(set(values)) == len(sp._FILTER)


# ── when it is made ──────────────────────────────────────────────────────────

def _fill(store, n, start=0, month="2027-01"):
    results = example.results()
    for i in range(start, start + n):
        store.save(f"d{i}.com", results, month=month)


def _writer(tmp_path):
    return stats.Writer(str(tmp_path / "s"), KEY, wait=0)


def test_it_opens_at_twenty_and_then_changes_on_mondays(tmp_path, monkeypatch):
    monkeypatch.setattr(stats, "month_of", lambda when=None: "2027-01")
    w = _writer(tmp_path)
    w._new_page(MONDAY)
    assert w.page is not None and not w.page.open
    _fill(w._store(), 19)
    w._new_page(MONDAY)
    assert not w.page.open
    _fill(w._store(), 1, 19)
    w._new_page(date(2027, 1, 6))                                                   # a Wednesday: as soon as there are 20
    first = w.page
    assert first.open and first.made == date(2027, 1, 6) and len(first.lines) == 20
    _fill(w._store(), 5, 20)
    w._new_page(date(2027, 1, 10))
    assert w.page is first                                                          # Sunday: the same numbers
    w._new_page(date(2027, 1, 11))
    assert len(w.page.lines) == 25 and w.page.made == date(2027, 1, 11)


def test_a_restart_shows_the_same_numbers(tmp_path, monkeypatch):
    monkeypatch.setattr(stats, "month_of", lambda when=None: "2027-01")
    w = _writer(tmp_path)
    _fill(w._store(), 21)
    w._new_page(MONDAY)
    _fill(w._store(), 5, 21)
    w.store.close()
    again = _writer(tmp_path)
    again._load_page()
    again._new_page(date(2027, 1, 8))
    assert len(again.page.lines) == 21 and again.page.fixed() == w.page.fixed()
    monkeypatch.setattr(sp, "SHAPE", [["other", []]])                               # a release with other questions
    assert again._store().load_page() is None


def test_each_domain_once_by_its_latest_month_and_only_its_own_name(tmp_path):
    store = stats.Store(str(tmp_path / "s"), KEY)
    old = example.results()
    old["dmarc"] = {**old["dmarc"], "policy": "none"}
    for n in range(20):
        store.save(f"d{n}.com", old, month="2026-12")
        store.save(f"d{n}.com", example.results(), month="2027-01")
    store.save("www.d1.com", example.results(), month="2027-01")
    store.save("mail.d1.com", example.results(), month="2027-01")
    store.save("gone.com", example.results(), month="2026-01")                      # over a year old
    page = store.make_page(date(2027, 1, 5))
    assert len(page.lines) == 20 == store.domains("2027-01")
    assert {line[sp._COLUMN["dmarc"]] for line in page.lines} == {1}                # Quarantine, the latest


def test_the_snapshot_in_the_file_has_no_code_or_month(tmp_path):
    store = stats.Store(str(tmp_path / "s"), KEY)
    _fill(store, 3)
    store.make_page(MONDAY)
    saved = json.loads(store.db.execute("SELECT value FROM meta WHERE name='page'").fetchone()[0])
    assert set(saved) == {"made", "shape", "lines"} and all(x is None or type(x) is int for line in saved["lines"] for x in line)


def test_the_thread_makes_it_at_start_and_after_the_twentieth(tmp_path):
    w = _writer(tmp_path)
    w.thread.start()
    for i in range(20):
        w.offer(f"d{i}.com", example.results())
    until = time.time() + 20
    while not (w.page and w.page.open) and time.time() < until:
        time.sleep(0.02)
    w.stop()
    assert w.page.open and len(w.page.lines) == 20
    again = _writer(tmp_path)
    again.thread.start()                                                            # no audit at all
    until = time.time() + 10
    while not again.page and time.time() < until:
        time.sleep(0.02)
    again.stop()
    assert again.page.open


# ── the page itself ──────────────────────────────────────────────────────────

class _Writer:
    off = False

    def __init__(self, page):
        self.page = page


@pytest.fixture
def site(monkeypatch):
    from fastapi.testclient import TestClient
    from vendor_audit.web import app as web
    monkeypatch.setattr(web.limiter, "enabled", False)

    def with_page(page):
        monkeypatch.setattr(stats, "_writer", page and _Writer(page if isinstance(page, sp.Snapshot) else None))
        return TestClient(web.app)
    return with_page


def test_off_loading_and_too_few(site):
    c = site(None)
    assert c.get("/statistics").status_code == 404
    assert "/statistics" not in c.get("/").text + c.get("/privacy").text + c.get("/sitemap.xml").text
    assert site("loading").get("/statistics").status_code == 503
    c = site(_snapshot(19))
    page = c.get("/statistics?show=dmarc").text
    assert "once 20 different domains have been audited" in page and "%" not in re.sub(r"<style>.*?</style>", "", page, flags=re.S).split("<h1>")[1]
    assert 'content="noindex"' in page and "19" not in page.split("<h1>")[1].split("<footer>")[0]
    assert "/statistics" not in c.get("/").text + c.get("/privacy").text + c.get("/sitemap.xml").text


def test_open(site):
    c = site(_snapshot(60, reject=30))
    page = c.get("/statistics").text
    assert "about 60 domains" in page and "January 4, 2027" in page and 'name="robots"' not in page
    assert '<a href="/statistics">Statistics</a> · <a href="/privacy">' in c.get("/").text
    assert '<a href="/statistics">totals</a>' in c.get("/privacy").text and "https://vendoraudit.org/statistics<" in c.get("/sitemap.xml").text
    assert c.head("/statistics").status_code == 200


def test_a_question_has_an_address(site):
    c = site(_snapshot(60, reject=30))
    page = c.get("/statistics?show=dmarc&where=gov&and=good").text
    assert "about 30 domains that end in .gov and are rated Good" in page and 'content="noindex"' in page
    for chosen in ('value="dmarc" selected', 'value="gov" selected', 'value="good" selected'):
        assert page.count(chosen) == 1
    assert "Too few domains to show" in c.get("/statistics?show=dmarc&where=gov&and=com").text
    bad = c.get("/statistics", params={"show": "<script>alert(1)</script>", "where": '"><b>', "and": "x"})
    assert bad.status_code == 200 and "alert(1)" not in bad.text and '"><b>' not in bad.text


def test_the_page_keeps_the_sites_own_rules(site):
    r = site(_snapshot(60, reject=30)).get("/statistics?show=dmarc&where=gov")
    body = r.text.split("<body>")[1]
    assert " style=" not in r.text and "<script" not in body.split("<main>")[1]     # the CSP allows neither
    assert r.text.count("<h1>") == 1 and re.search(r"style-src [^;]*sha256-", r.headers["content-security-policy"])
    assert "set-cookie" not in r.headers and len(r.content) < 40_000
    style = re.search(r"<style>(.*?)</style>", r.text, re.S)[1]
    assert not re.search(r"(?m)^\s*(?:[^{]*,\s*)?button\b", style)                 # the theme button isn't the form's
    levels = [int(x) for x in re.findall(r"<h([1-6])", body)]
    assert all(b <= a + 1 for a, b in zip(levels, levels[1:]))


def test_no_page_reads_the_file(site, monkeypatch):
    c = site(_snapshot(60))
    monkeypatch.setattr(stats.sqlite3, "connect", lambda *a, **k: pytest.fail("the page opened the file"))
    for path in ("/", "/privacy", "/statistics", "/statistics?show=grade&where=gov", "/sitemap.xml"):
        assert c.get(path).status_code == 200
