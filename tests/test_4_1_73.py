"""4.1.73: the privacy page, and what the front page says."""
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from vendor_audit import audit_checks as ac                              # noqa: E402
from vendor_audit.web import learn                                       # noqa: E402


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


def test_the_front_page_links_to_it_and_says_no_more(client):
    page = client.get("/").text
    assert re.search(r'<p class="privacy"><a href="/privacy">Privacy Policy</a></p>', page) and "logged" not in page
    assert ac.check_page_security_signals(page, "https://example.com/", "example.com")["a11y"]["privacy_link"] == "/privacy"


def test_the_privacy_page_matches_the_code(client):
    from vendor_audit.web import app as web
    r = client.get("/privacy")
    assert r.status_code == 200 and "set-cookie" not in r.headers
    assert f"up to {web.HTML_CACHE_TTL_S // 3600} hours" in r.text and "deleted after 30 days" in r.text
    kept = open(os.path.join(HERE, "..", "deploy", "journald@vendor-audit.conf"), encoding="utf-8").read()
    assert "MaxRetentionSec=30day" in kept
    source = open(ac.__file__, encoding="utf-8").read()
    asked = {h for h in ("stat.ripe.net", "hstspreload.org") if f"https://{h}/" in source}
    assert asked == {"stat.ripe.net", "hstspreload.org"} and "RIPEstat and hstspreload.org" in r.text
    assert "{{" not in r.text and f"<loc>{learn.SITE}/privacy</loc>" in client.get("/sitemap.xml").text


def test_the_front_page_names_it_maturity_and_has_a_link_preview(client):
    page = client.get("/").text
    assert "What you get" in page and 'href="/learn/it-maturity"' in page
    assert len(re.findall(r'property="og:(?:type|site_name|title|description|url)"', page)) == 5
    for path in set(re.findall(r'href="(/[^"#]*)"', page)):
        assert client.get(path).status_code == 200, path


def test_every_audit_box_says_the_same_about_deep(client):
    for path in ("/", "/learn/", learn.CHECKS_PATH, "/learn/spf"):
        assert "mail encryption, page content and library versions" in client.get(path).text, path
