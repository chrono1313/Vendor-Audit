"""4.1.74: three more accessibility checks, and three gaps in the older ones.
The expected answers were compared with axe-core 4.14.1 in Chrome."""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

import evidence_fixtures as fx                                           # noqa: E402
from vendor_audit import audit_checks as ac                              # noqa: E402
from vendor_audit import audit_records, audit_txt_report, profile        # noqa: E402
from vendor_audit.report import Report                                   # noqa: E402

D = "sample-vendor.example"


def read(body="", head="", lang="en", end="</body></html>"):
    html = f'<!doctype html><html lang="{lang}"><head><title>t</title>{head}</head><body><p>{"word " * 200}</p>{body}{end}'
    return ac.check_page_security_signals(html, f"https://{D}/", D)["a11y"]


def rated(a11y):
    d = fx.base()
    d["page_signals"]["a11y"] = a11y
    return {f["label"]: (f["severity"], f["text"]) for f in ac.assess_results(d)}


@pytest.mark.parametrize("tag, severity", [
    ('<meta http-equiv="refresh" content="300">', "low"), ('<meta http-equiv="Refresh" content="5; url=/x">', "low"),
    ('<meta http-equiv="refresh" content="0;url=/x">', "pass"), ('<meta http-equiv="refresh" content="80000">', "pass"),
    ('<noscript><meta http-equiv="refresh" content="3"></noscript>', "pass"), ("", "pass")])
def test_a_page_that_reloads_by_itself(tag, severity):
    assert rated(read(head=tag))["Automatic refresh"][0] == severity


@pytest.mark.parametrize("body, broken", [
    ('<div role="buttton">a</div>', 1), ('<ul role="foo list"><li>a</li></ul>', 0), ('<section role="doc-chapter">a</section>', 0),
    ('<div role="widget">a</div>', 1), ('<div role="{{ role }}">a</div>', 0), ('<div role="">a</div>', 0),
    ('<button aria-labeledby="x">a</button>', 1), ('<div role="img" aria-label="a" aria-description="b"></div>', 0),
    ('<div role="img" aria-labelledby="nope"></div>', 1), ('<input aria-labelledby="nope">', 1),
    ('<label for="q">Q</label><input id="q" aria-labelledby="nope">', 0), ('<label>Q <input aria-labelledby="nope"></label>', 0),
    ('<input aria-labelledby="k"><b id="k">K</b>', 0), ('<input aria-labelledby="nope k"><b id="k">K</b>', 0),
    ('<div class="collapse" aria-labelledby="nope">a</div>', 0), ('<div role="dialog" aria-labelledby="nope">a</div>', 0),
    ('<iframe aria-labelledby="nope" src="/f"></iframe>', 1), ('<template><div role="nope" aria-foo="1"></div></template>', 0)])
def test_labels_and_roles_that_dont_work(body, broken):
    a = read(body)
    assert a["aria_broken"] == broken and len(a["examples"]["aria_broken"]) == broken


def test_an_id_past_the_end_of_what_was_read_isnt_missing():
    assert read('<input aria-labelledby="later">', end="")["aria_broken"] == 0


def test_a_page_with_no_aria_isnt_rated():
    assert "Screen reader labels" not in rated(read("<p>a</p>"))


@pytest.mark.parametrize("field, asked, bare", [
    ('<input type="email" name="e">', 1, 1), ('<input type="email" name="e" autocomplete="email">', 1, 0),
    ('<input type="tel" autocomplete="section-a shipping tel">', 1, 0), ('<input type="email" autocomplete="off">', 1, 1),
    ('<input name="first_name">', 1, 1), ('<input name="q">', 0, 0), ('<input name="name">', 0, 0),
    ('<input type="email" name="hp_email">', 0, 0), ('<input type="email" tabindex="-1">', 0, 0),
    ('<input type="email" style="display: none">', 0, 0), ('<input type="hidden" name="email">', 0, 0)])
def test_contact_fields_say_what_they_are_for(field, asked, bare):
    a = read(field)
    assert (a["contact_fields"], a["contact_fields_bare"]) == (asked, bare)
    got = rated(a).get("Form autofill")
    assert (got and got[0]) == (None if not asked else "info" if bare else "pass")


@pytest.mark.parametrize("code, good", [("en", True), ("en-US", True), ("EN-gb", True), ("fil", True), ("zh-Hant-TW", True), ("es-419", True),
                                        ("english", False), ("en_US", False), ("jp", False), ("{{lang}}", False)])
def test_language_codes(code, good):
    assert rated(read(lang=code))["Page language declared"][0] == ("pass" if good else "low")


@pytest.mark.parametrize("field, unnamed", [
    ('<input type="image" src="/go.png">', 1), ('<input type="image" src="/go.png" alt="Go">', 0),
    ('<input type="button">', 1), ('<input type="button" value="Go">', 0), ('<input type="submit">', 0)])
def test_picture_buttons_need_a_name(field, unnamed):
    a = read(field)
    assert a["empty_buttons"] == unnamed and len(a["examples"]["buttons_unnamed"]) == unnamed


@pytest.mark.parametrize("body, severity", [
    ("<h1>x</h1>", "pass"), ("<main>x</main>", "pass"), ('<div role="main">x</div>', "pass"),
    ('<a href="#c">Skip to content</a><div id="c">x</div>', "pass"), ('<a href="#gone">Skip to content</a>', "info"),
    ('<a href="#c">Contact</a><div id="c">x</div>', "info"), ("<p>x</p>", "info")])
def test_other_ways_to_reach_the_content(body, severity):
    got = rated(read(body))["Page heading"]
    assert got[0] == severity and (("no top-level heading" in got[1]) == ("<h1>" not in body))


@pytest.mark.parametrize("link, found", [
    ('<a href="/accessibility/">Accessibility</a>', "/accessibility/"), ('<a href="/a11y">Accessibility statement</a>', "/a11y"),
    ('<a href="/files/vpat.pdf">Report</a>', "/files/vpat.pdf"), ('<a href="#">Accessibility</a>', None),
    ('<a href="javascript:open()">Accessibility</a>', None), ('<a href="/about">Accessible design</a>', None)])
def test_a_page_about_accessibility_is_shown_but_never_missed(link, found):
    a = read(link)
    assert a["accessibility_link"] == found
    d = fx.base()
    d["page_signals"]["a11y"] = a
    shown = str(profile.build(Report(D, D, d, "2026-12-26 10:00:00")).sections)
    assert ("Accessibility page" in shown) == bool(found)


def test_full_details_marks_a_code_that_isnt_one():
    for lang, marked in (("english", True), ("en", False)):
        d = fx.base()
        d["page_signals"]["a11y"] = read(lang=lang)
        table = str([s for s in profile.build(Report(D, D, d, "2026-12-26 10:00:00")).sections if s.title == "Page contents"])
        assert ("Page language declared" in table) == marked


def test_an_older_saved_audit_isnt_rated_on_what_it_didnt_read():
    a = {k: v for k, v in read("<h1>x</h1>").items() if k in ("html_lang_set", "html_lang", "links_total", "h1_count", "title_set")}
    got = rated(a)
    assert got["Page language declared"][0] == "pass" and not {"Automatic refresh", "Screen reader labels", "Form autofill"} & set(got)


def test_the_evidence_names_what_is_wrong():
    d = fx.base()
    d["page_signals"]["a11y"] = read('<button aria-labeledby="x">a</button><input type="email" name="e">', '<meta http-equiv="refresh" content="60">')
    G = lambda k: d.get(k) or {}                                         # noqa: E731
    for label, said in (("Automatic refresh", "60 seconds"), ("Screen reader labels", "aria-labeledby on <button>"),
                        ("Form autofill", '<input type="email" name="e">')):
        assert said in str(audit_records._EVIDENCE[label](G)), label


def test_the_guide_gives_the_legal_deadline():
    text = str(audit_txt_report.EXPLANATIONS)
    assert "April 26, 2027" in text and "April 26, 2028" in text and "28 CFR §35.200" in text
