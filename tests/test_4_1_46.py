"""4.1.46: IIS with nothing in front of it, sources beside the advice, and the IT maturity guide."""
import re

import evidence_fixtures as fx
import pytest
from fastapi.testclient import TestClient

from vendor_audit import audit_checks as ac
from vendor_audit import audit_txt_report as atr
from vendor_audit import checks, maturity, profile
from vendor_audit.report import Report
from vendor_audit.web import learn, render_html
from vendor_audit.web.app import app

D, TS, LABEL = "sample-vendor.example", "2026-12-22T16:20:00Z", "Proxy in front of IIS"


def _get(path):
    r = TestClient(app).get(path)
    assert r.status_code == 200, path
    return r.text


def _with(**server):
    d = fx.base()
    d["server_header"] = {**d["server_header"], "cdn": None, "via": None, "cookies": [], **server}
    return d


# ── The check ────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("server, want", [
    ({"server": "Microsoft-IIS/10.0"}, "not_seen"), ({"server": "Microsoft-IIS/8.5"}, "not_seen"),
    ({"server": "microsoft-iis/10.0", "cdn": "Cloudflare"}, "seen"), ({"server": "Microsoft-IIS/10.0", "via": "1.1 proxy"}, "seen"),
    ({"server": "Microsoft-IIS/10.0", "via": " "}, "not_seen"),
    ({"server": "nginx"}, None), ({"server": "cloudflare", "cdn": "Cloudflare"}, None), ({"server": None}, None),
])
def test_when_it_applies(server, want):
    rows = {f["label"]: f for f in ac.assess_results(_with(**server))}
    assert (rows.get(LABEL) or {}).get("outcome") == want
    if want:
        assert rows[LABEL]["severity"] == {"seen": "pass", "not_seen": "medium"}[want]


@pytest.mark.parametrize("cookie, seen", [
    ("BIGipServerpool_web", True), ("TS01a2b3c4", True), ("NSC_xyz", True), ("cookiesession1", True), ("ARRAffinity", True),
    ("ARRAffinitySameSite", True), ("ApplicationGatewayAffinityCORS", True), ("AWSALB", True), ("incap_ses_1_2", True),
    ("__cf_bm", True), ("ASP.NET_SessionId", False), ("TSession", False), ("TSettings", False), ("sessionid", False)])
def test_a_firewalls_cookie_shows_it(cookie, seen):
    outcome, how = ac.iis_front({"server": "Microsoft-IIS/10.0", "cookies": [{"name": cookie}]})
    assert outcome == ("seen" if seen else "not_seen") and (cookie in how if seen else how is None)


def test_it_says_what_it_cant_tell():
    c = checks.REGISTRY[LABEL]
    what, why, fix = c.explanation
    assert "can't tell for certain" in what
    # 4.1.48: the risk is being reachable, patched or not.
    assert "even with every update installed" in why and "zero-days" in why and "nstall" not in fix
    assert "Vendor Audit didn't find" in c.outcomes["not_seen"].text and "nothing else needs doing" in fix


def test_on_the_maturity_card_only_when_none_is_seen():
    def signs(d):
        return {s.text: s.good for a in profile.build(Report(D, D, d, TS)).maturity.areas for s in a.signs}
    assert signs(_with(server="Microsoft-IIS/10.0"))["IIS on the internet: no proxy seen"] is False
    assert not [t for t in signs(_with(server="Microsoft-IIS/10.0", cdn="Cloudflare")) if "Proxy" in t]


# ── Sources ──────────────────────────────────────────────────────────────────

def test_the_sources_are_on_the_panel_the_text_report_and_the_learn_page():
    d, sources = _with(server="Microsoft-IIS/10.0"), checks.sources_for(LABEL)
    assert len(sources) == 4
    html = render_html.render_result({"ok": True, "domain": D, "audit_domain": D, "results": d, "timestamp": TS, "duration_ms": 1})
    panel = html[html.index('id="check-proxy-in-front-of-iis"'):]
    panel = panel[:panel.index("</article>")]
    text, page = atr.markdown_report(Report(D, D, d, TS)), _get("/learn/server-headers")
    section = page[page.index('id="proxy-in-front-of-iis"'):]
    section = section[:section.index("</section>")]
    for title, url in sources:
        assert f'href="{url}"' in panel and f'href="{url}"' in section and url in text, title
    assert "<h3>Sources</h3>" in panel


def test_a_source_needs_a_title_and_an_https_address():
    with pytest.raises(ValueError, match="source"):
        @checks.check("Made up", category="Website", topic="csp", standard="x", rank=1)
        class MadeUp:
            outcomes = {"a": checks.Pass("a")}
            sources = (("Title", "http://example.com/"),)
    assert "Made up" not in checks.REGISTRY and checks.sources_for("No such check") == ()


# ── The Learn pages ──────────────────────────────────────────────────────────

def test_every_check_is_on_the_learn_pages():
    listed = [label for labels in learn.checks_by_page().values() for label in labels]
    assert sorted(listed) == sorted(checks.REGISTRY)


def test_the_maturity_guide_has_every_sign_and_level():
    page = _get(learn.MATURITY_PATH)
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", page[page.index("<main>"):])).replace("&#39;", "'")
    for area, label, good, bad in maturity.SIGNS:
        assert f">{label}</a></h3>" in page.replace("&#39;", "'"), label
        for sign in (*good.values(), *bad.values()):
            assert sign.split("{")[0] in text, sign
    for name, _words in maturity.AREAS:
        assert f"<h2 id=\"{name.lower().replace(' ', '-')}\">{name}</h2>" in page
    for least, level in maturity.LEVELS:
        assert f"<b>{level}</b>" in page and (not least or f"{least}%" in text)
    assert "{" not in text
    # The page's own words for the rest of the rule. Change both together.
    assert (maturity.POINTS, maturity.MIN_SIGNS, maturity.MIN_AREAS) == ({"Strong": 2, "Mixed": 1, "Weak": 0}, 2, 3)


def test_the_guides_links_lead_somewhere():
    for link in set(re.findall(r'href="(/learn/[\w-]+)#([\w-]+)"', _get(learn.MATURITY_PATH))):
        assert f'id="{link[1]}"' in _get(link[0]), link


def test_the_guide_is_linked():
    html = render_html.render_result({"ok": True, "domain": D, "audit_domain": D, "results": fx.base(), "timestamp": TS, "duration_ms": 1})
    assert f'href="{learn.SITE}{learn.MATURITY_PATH}">Guide to IT maturity</a>' in html
    assert f'href="{learn.MATURITY_PATH}"' in _get("/learn/")
    assert f"<loc>{learn.SITE}{learn.MATURITY_PATH}</loc>" in _get("/sitemap.xml")
