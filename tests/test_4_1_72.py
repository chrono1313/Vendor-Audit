"""4.1.72: links from every finding reach their section, the guides match what
an audit does, and an error page has the audit box."""
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from vendor_audit import audit_checks as ac                              # noqa: E402
from vendor_audit import audit_records, audit_txt_report                 # noqa: E402
from vendor_audit.web import learn                                       # noqa: E402

D = "sample-vendor.example"


@pytest.fixture(scope="module")
def client():
    from fastapi.testclient import TestClient
    from vendor_audit.web import app as web
    web.limiter.enabled = False
    try:
        with TestClient(web.app, base_url="http://localhost") as c:
            yield c
    finally:
        web.limiter.enabled = True


@pytest.mark.parametrize("label, anchor", [
    ("EOL library: jquery 1.12.4", "about-eol-libraries"), ("EOL library: font-awesome 4.7.0", "about-eol-libraries"),
    ("EOL OS: ubuntu 18.04", "about-eol-os"), ("EOL tech: php 7.4.33", "about-eol-tech"),
    ("EOL tech: exim 4.90", "about-eol-mail"), ("EOL tech: bind 9.8", "about-eol-dns"),
    ("redirect target: SPF policy", "spf-policy"), ("SPF policy", "spf-policy")])
def test_a_findings_link_reaches_its_section(client, label, anchor):
    path, got = learn.url_for_check(label).removeprefix(learn.SITE).split("#")
    assert got == anchor and client.get(path).text.count(f'id="{anchor}"') == 1


def test_every_page_has_each_id_once_and_reads_right(client):
    for slug in learn.PAGES:
        page = client.get(f"/learn/{slug}").text
        ids = re.findall(r'\bid="([^"]+)"', page)
        assert len(ids) == len(set(ids)), slug
        assert '<h2 id="how-it-works">How it works</h2>' in page and "Check a domain:" in page, slug
        for anchor in re.findall(r'href="#([^"]+)"', page):
            assert anchor in ids, (slug, anchor)
    assert "The check Vendor Audit runs" in client.get("/learn/bimi").text
    assert "The 25 checks Vendor Audit runs" in client.get("/learn/page-content").text


@pytest.mark.parametrize("slug", ["end-of-life", "nameservers"])
def test_a_guide_doesnt_open_with_a_paragraph_it_repeats(client, slug):
    page = client.get(f"/learn/{slug}").text
    body = page[page.index("<h1"):page.index('id="checks"')]
    said = [re.sub(r"<[^>]+>", "", p) for p in re.findall(r"<p[^>]*>(.*?)</p>", body, re.S)]
    said = [p for p in said if len(p) > 80]
    assert len(said) == len(set(said))
    assert len(re.findall("even listed as affected", body)) == (slug == "end-of-life")


def test_the_guides_say_what_a_deep_audit_reads(client):
    page = client.get("/learn/page-content").text
    assert "single GET" not in page and "homepage" not in page
    assert str(ac.SITE_FILES_MAX) in audit_records.check_explanation("Source maps")[0]
    for path in ("/learn/tls", learn.CHECKS_PATH):
        text = client.get(path).text
        assert "SSL Labs option" not in text and "a deep scan can include" not in text and "command line version" in text
    assert "single GET" not in str(audit_txt_report.EXPLANATIONS)


@pytest.mark.parametrize("typed, title, shown", [
    ("exa mple.com", "That input couldn't be audited", "exa mple.com"),
    ('"><script>x</script>', "That input couldn't be audited", None)])
def test_an_error_page_has_the_audit_box(client, typed, title, shown):
    r = client.get("/audit", params={"domain": typed, "deep": 1})
    page = r.text.replace("&#39;", "'")
    assert r.status_code == 400 and title in page and 'action="/audit"' in page and "checked> Deep checks" in page
    assert "code:" not in page and "<script>x" not in page
    assert shown is None or f'value="{shown}"' in page
    assert "checked> Deep" not in client.get("/audit", params={"domain": typed}).text


def test_a_domain_that_isnt_there(client, monkeypatch):
    from vendor_audit.web import app as web
    from vendor_audit.web.validate import ValidationError
    real = web.validate_domain_input

    def nothing(raw, **k):
        if k.get("dns_check", True):
            raise ValidationError("Vendor Audit couldn't find a website or mail server at that domain. Check the spelling.", code="cannot_resolve")
        return real(raw, **k)
    monkeypatch.setattr(web, "validate_domain_input", nothing)
    where = re.search(r'url=(/audit/result[^"]+)"', client.get("/audit", params={"domain": D}).text).group(1).replace("&amp;", "&")
    r = client.get(where)
    page = r.text.replace("&#39;", "'")
    assert r.status_code == 400 and "That domain couldn't be audited" in page and "Check the spelling" in page and f'value="{D}"' in page


def test_a_missing_page(client):
    r = client.get("/nope")
    assert r.status_code == 404 and 'action="/audit"' in r.text and 'value=""' in r.text and "different domain" not in r.text
