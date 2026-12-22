"""4.1.17: how long an audit takes doesn't depend on how a page is written;
nameserver checks stay off private addresses in the web service; and the
service carries on when a worker process dies or gets stuck."""
import asyncio
import multiprocessing
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from unittest import mock

import dns.exception
import dns.query
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from vendor_audit import audit_checks as ac, netguard, page_tags  # noqa: E402

D = "sample-vendor.example"


# ── Page searches ───────────────────────────────────────────────────────────

# Each repeats the beginning of a search and never gives it its end.
SLOW = ["<meta ", "<meta name=generator ", '<meta name="generator" content="', '<meta content="WordPress 6.4" ', "<script ",
        '<script src="https://x.example/jquery-1.', "<script src=/a.js?%d>", "<link ", '<link rel="canonical" ', "<title",
        "<title>", "<title></titl", '<a class="shopify ', '<a class="', 'Powered by <a href="x" ', "maps/api/js?key=1&",
        "/keycloak.js?a=1&", "/wp-content/plugins/woocommerce/a/", '/jquery-1.1', "/*", "/* jQuery ", "/*! jQuery Migrate - ",
        'data-name="jira" ajs- ', "Atlassian Jira ", '"buildInfo":{', "/owa/auth/15.1", "//# sourceMappingURL=", "<", "<div>",
        "<!--", "&#", '"', "'", " ", "=", "a=", "/vue.global.", "1.", "<p"]
SEARCHES = {
    "versioned libraries": lambda h: ac.check_versioned_libraries(h),
    "title": lambda h: ac.page_title(h),
    "Atlassian": lambda h: ac._atlassian_version(h),
    "Grafana": lambda h: ac._grafana_version("grafanaBootData" + h),
    "Exchange": lambda h: ac._exchange_build({}, h),
    "Roundcube": lambda h: ac._roundcube_version(h),
    "body signals": lambda h: [p.search(h) for p, _ in ac._BODY_SIGNALS],
    "generator": lambda h: next(page_tags.meta(h, "generator"), None),
    "links": lambda h: list(page_tags.tags(h, "link")),
    "parsed page": lambda h: ac.parse_page(h),
}


def _page(bit, size):
    if "%d" in bit:
        return "<html>" + "".join(bit % i for i in range(size // len(bit)))
    return "<html>" + (bit * (size // len(bit) + 1))[:size]


@pytest.mark.parametrize("name", SEARCHES)
def test_time_grows_with_the_page_not_its_square(name):
    """Four times the page may take about four times as long. A search that
    looks ahead from every beginning takes sixteen."""
    for bit in SLOW:
        small, large = _page(bit, 65536), _page(bit, 262144)
        t = time.perf_counter()
        SEARCHES[name](small)
        first = time.perf_counter() - t
        t = time.perf_counter()
        SEARCHES[name](large)
        second = time.perf_counter() - t
        assert second < 1.5 and (second < 0.15 or second < 9 * first), \
            f"{name} on repeated {bit!r}: {first:.2f} s at 64 KB, {second:.2f} s at 256 KB"


def test_page_tags():
    page = ("<META NAME=generator CONTENT='WordPress 6.4.2'><metadata name=x><script async data-src=/a.js></script>"
            "<script src='/b.js' src='/c.js'></script><link href=/x rel='alternate canonical'><meta name=\"q\" content=\"it's\">")
    assert list(page_tags.meta(page, "generator")) == ["WordPress 6.4.2"]
    assert [t.get("src") or t.get("data-src") for t in page_tags.tags(page, "script")] == ["/a.js", "/b.js"]
    assert list(page_tags.meta(page, "q")) == ["it's"], "the other kind of quote inside"
    assert next(page_tags.tags(page, "link")) == {"href": "/x", "rel": "alternate canonical"}
    assert page_tags.element_text("<TITLE lang=en>A <b>\n</Title >", "title") == "A <b>\n"
    assert page_tags.element_text("<title>open", "title") is None
    for nothing in ("", None, "<meta", "<meta name=generator content=x"):
        assert list(page_tags.tags(nothing, "meta")) == []


@pytest.mark.parametrize("tag, library, version", [
    ('<meta name="generator" content="WordPress 6.4.2" />', "wordpress", "6.4.2"),
    ('<meta content="WordPress 5.8" name="generator">', "wordpress", "5.8"),
    ('<meta name="Generator" content="Drupal 9 (https://www.drupal.org)" />', "drupal", "9"),
    ('<meta name="generator" content="TYPO3 6.2 CMS">', "typo3", "6.2"),
    ('<meta name="generator" content="MediaWiki 1.39.4">', "mediawiki", "1.39.4"),
    ("<meta name=generator content='Joomla! 3.10'>", "joomla", "3.10"),
    ('<script src="https://maps.googleapis.com/maps/api/js?key=k&v=3.55"></script>', "google-maps", "3.55"),
    ('<link href="/wp-content/plugins/woocommerce/assets/css/w.css?ver=8.2.1">', "woocommerce", "8.2.1"),
])
def test_versions_are_still_found(tag, library, version):
    found = {x["library"]: x["version"] for x in ac.check_versioned_libraries(f"<html><head>{tag}</head>")["libraries"]}
    assert found.get(library) == version


def test_script_addresses_are_bounded():
    many = "".join(f"<script src=/{i}.js></script>" for i in range(5000))
    assert len(ac._script_addresses(many)) == ac._MAX_SCRIPTS
    assert ac._script_addresses("<script src='/a.js b'></script><script>x</script><script src=/a.js></script>") == ["/a.js"]


def test_atlassian_versions():
    assert ac._atlassian_version('<meta name="ajs-version-number" content="7.19.16">com-atlassian-confluence') == \
        {"atlassian_product": "confluence", "atlassian_version": "7.19.16"}
    jira = '<meta name="application-name" content="JIRA" data-name="jira" data-version="8.20.10">'
    assert ac._atlassian_version(jira)["atlassian_version"] == "8.20.10"


# ── Nameservers at private addresses ────────────────────────────────────────

def _nameserver_queries(address):
    sent = []

    def query(_q, where, *a, **k):
        sent.append(where)
        raise dns.exception.Timeout()

    def resolve(name, rtype, *a, **k):
        name = str(name).rstrip(".")
        return {(D, "NS"): [f"ns1.{D}.", f"ns2.{D}."], (f"ns1.{D}", "A"): [address], (f"ns2.{D}", "A"): [address]}.get(
            (name, rtype), [])
    with mock.patch.object(ac, "resolve", resolve), mock.patch.object(dns.query, "udp", query), \
            mock.patch.object(dns.query, "tcp", query), mock.patch.object(dns.query, "udp_with_fallback", query):
        ac.check_ns_health(D)
    return sent


def test_the_service_sends_no_queries_to_private_nameservers():
    with mock.patch.object(netguard, "installed", return_value=True):
        for private in ("10.0.0.5", "169.254.169.254", "127.0.0.1", "::1"):
            assert _nameserver_queries(private) == []
        assert set(_nameserver_queries("8.8.8.8")) == {"8.8.8.8"}
    assert "10.0.0.5" in _nameserver_queries("10.0.0.5"), "the command line can audit a network it is on"


# ── The worker pool ─────────────────────────────────────────────────────────

def _worker(domain, **_):
    if domain == "dies":
        os._exit(1)
    if domain == "stuck":
        time.sleep(60)
    if domain == "slow":
        time.sleep(1.2)
    return {"ok": True, "domain": domain}


@pytest.fixture
def service(monkeypatch):
    from vendor_audit.web import app as web
    made = []

    def new_pool():
        made.append(ProcessPoolExecutor(2, mp_context=multiprocessing.get_context("fork")))
        return made[-1]
    monkeypatch.setattr(web, "_worker_audit", _worker)
    monkeypatch.setattr(web, "_new_pool", new_pool)
    before = getattr(web.app.state, "pool", None)
    web.app.state.pool = new_pool()
    yield web, made
    for pool in made:
        pool.kill_workers()
    web.app.state.pool = before


def test_audits_work_again_after_a_worker_dies(service):
    web, made = service

    async def run():
        first = web.app.state.pool
        bad = await web._run_audit_in_pool(first, "dies")
        # Submitted to the pool the request saw, already broken by then.
        return bad, await web._run_audit_in_pool(first, "a"), await web._run_audit_in_pool(web.app.state.pool, "b")
    bad, a, b = asyncio.run(run())
    assert bad["ok"] is False and bad["error"]["kind"] == "internal"
    assert a["ok"] and b["ok"], "until 4.1.17 every audit failed from here on"
    assert len(made) <= 4


def test_a_stuck_worker_is_replaced(service, monkeypatch):
    web, made = service
    monkeypatch.setattr(web, "AUDIT_TIMEOUT_S", 0.3)
    monkeypatch.setattr(web, "STUCK_WORKER_S", 0.5)

    async def run():
        first = web.app.state.pool
        stuck = await web._run_audit_in_pool(first, "stuck")
        await asyncio.sleep(1.0)
        return stuck, web.app.state.pool is not first
    stuck, replaced = asyncio.run(run())
    assert stuck["error"]["kind"] == "timeout" and replaced


def test_a_worker_that_finishes_late_is_left_alone(service, monkeypatch):
    web, made = service
    monkeypatch.setattr(web, "AUDIT_TIMEOUT_S", 0.3)
    monkeypatch.setattr(web, "STUCK_WORKER_S", 3)

    async def run():
        await web._run_audit_in_pool(web.app.state.pool, "slow")
        await asyncio.sleep(2.2)
    asyncio.run(run())
    assert len(made) == 1
