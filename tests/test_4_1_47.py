"""4.1.47: the sources behind each deadline, linked where the deadline is stated."""
import re

import evidence_fixtures as fx
from fastapi.testclient import TestClient

from vendor_audit import audit_txt_report as atr
from vendor_audit import checks
from vendor_audit.checks import deadlines
from vendor_audit.report import Report
from vendor_audit.web import learn, render_html
from vendor_audit.web.app import app

D, TS = "sample-vendor.example", "2026-12-22T16:20:00Z"


def test_every_source_has_a_name_and_every_name_a_source():
    used = {url for rows in deadlines.DEADLINES.values() for d in rows for url in d.source.split()}
    assert used == set(deadlines.TITLES)
    assert len(set(deadlines.TITLES.values())) == len(deadlines.TITLES)


def test_a_finding_lists_the_sources_of_its_own_deadlines():
    assert [t for t, _u in checks.sources_for("DMARC policy", "none")] == ["CISA BOD 18-01: Enhance Email and Web Security"]
    assert len(checks.sources_for("DMARC policy", "missing")) == 3
    assert checks.sources_for("DMARC policy", "reject") == () and checks.sources_for("SPF syntax", "invalid") == ()
    assert checks.sources_for("redirect target: DMARC policy", "none") == checks.sources_for("DMARC policy", "none")


def test_a_deadline_never_shows_without_its_source():
    """In every fixture, on the panel and in the text report."""
    for label, outcome in {(k[0], k[1]) for k in fx.FIXTURES if k[0] in deadlines.DEADLINES}:
        text = checks.deadline_for(label, outcome)
        assert bool(text) == bool(checks.deadline_sources(label, outcome)), (label, outcome)
    d = fx.FIXTURES[("DMARC policy", "missing")](fx.base())
    html = render_html.render_result({"ok": True, "domain": D, "audit_domain": D, "results": d, "timestamp": TS, "duration_ms": 1})
    md = atr.markdown_report(Report(D, D, d, TS))
    panel = html[html.index('id="check-dmarc-policy"'):]
    panel = panel[:panel.index("</article>")]
    for title, url in checks.sources_for("DMARC policy", "missing"):
        assert f'href="{url}"' in panel and f"Source: {title}, {url}" in md


def test_the_learn_page_links_every_source_of_a_check():
    client = TestClient(app)
    for label in deadlines.DEADLINES:
        path, anchor = learn.url_for_check(label).removeprefix(learn.SITE).split("#")
        page = client.get(path).text
        section = page[page.index(f'id="{anchor}"'):]
        section = section[:section.index("</section>")]
        for _title, url in checks.sources_for(label):
            assert re.search(rf'<a href="{re.escape(url)}">', section), (label, url)
