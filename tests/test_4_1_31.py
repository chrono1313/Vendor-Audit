"""4.1.31: the www and apex check uses the home page the audit already
fetched, and answers exactly as it did when it loaded the page itself."""
import collections

import httpx
import pytest

from vendor_audit import audit_checks as ac

APEX, WWW = "https://example.com", "https://www.example.com"
PAGE = "<!doctype html><html><head><link rel=canonical href='https://example.com/'></head><body>Hello</body></html>"


def page(body=PAGE, **headers):
    return 200, headers, body


def to(url, code=301, **headers):
    return code, {"location": url, **headers}, ""


# {address: answer}; an address that isn't here doesn't answer.
SITES = {
    "www redirects to the bare domain": {APEX: page(), WWW: to(APEX + "/")},
    "the bare domain redirects to www": {APEX: to(WWW + "/", **{"strict-transport-security": "max-age=600"}),
                                         WWW: page(**{"strict-transport-security": "max-age=31536000"})},
    "both redirect to a page": {APEX: to(APEX + "/en"), APEX + "/en": page(), WWW: to(APEX + "/")},
    "both go to another site": {APEX: to("https://example.net/"), WWW: to("https://example.net/"),
                                "https://example.net": page()},
    "two sites with one canonical": {APEX: page(), WWW: page()},
    "two sites": {APEX: page("<html><body>one</body></html>"), WWW: page("<html><body>two</body></html>")},
    "www doesn't answer": {APEX: page()},
    "the bare domain doesn't answer": {WWW: page()},
    "www goes round in circles": {APEX: page(), WWW: to(WWW + "/a"), WWW + "/a": to(WWW + "/")},
    "back to http": {APEX: to("http://example.com/"), "http://example.com": page(), WWW: to(APEX + "/")},
}


@pytest.fixture
def web(monkeypatch):
    """Serves one of SITES and counts the requests for each address."""
    asked = collections.Counter()

    def serve(site):
        def handler(request):
            url = str(request.url).rstrip("/")
            asked[url] += 1
            if url not in site:
                raise httpx.ConnectTimeout("timed out", request=request)
            code, headers, body = site[url]
            return httpx.Response(code, headers={"content-type": "text/html", **headers}, text=body)
        client = httpx.Client(transport=httpx.MockTransport(handler))
        monkeypatch.setattr(ac, "_get_client", lambda: client)
        monkeypatch.setattr(ac, "_has_a_or_aaaa", lambda *a, **k: True)
        monkeypatch.setattr(ac, "RETRY_PAUSE_S", 0)
        return asked
    return serve


def _home(domain="example.com"):
    return ac._check_redirect_once(domain).get("_response")


@pytest.mark.parametrize("name", SITES)
def test_the_answer_is_the_same_as_loading_the_page_again(web, name):
    web(SITES[name])
    fresh = ac.check_www_apex_unification("example.com")
    assert ac.check_www_apex_unification("example.com", _cached_response=_home()) == fresh


@pytest.mark.parametrize("name", ["www redirects to the bare domain", "the bare domain redirects to www",
                                  "both redirect to a page", "both go to another site"])
def test_a_site_with_one_address_is_loaded_once(web, name):
    site = SITES[name]
    asked = web(site)
    ac.check_www_apex_unification("example.com", _cached_response=_home())
    pages = [u for u, (code, _h, _b) in site.items() if code == 200]
    assert [asked[u] for u in pages] == [1]


def test_two_sites_load_only_the_other_one(web):
    asked = web(SITES["two sites"])
    ac.check_www_apex_unification("example.com", _cached_response=_home())
    assert asked[APEX] == 1 and asked[WWW] == 2             # where it ends, then its canonical link


def test_without_a_home_page_it_asks_as_before(web):
    asked = web(SITES["www redirects to the bare domain"])
    assert ac.check_www_apex_unification("example.com")["outcome"] == "unified"
    assert asked[APEX] == 2


def test_the_cors_check_still_makes_its_own_request(web):
    """Its answer depends on the Origin header, which the first fetch doesn't send."""
    asked = web(SITES["www redirects to the bare domain"])
    home = _home()
    ac.check_www_apex_unification("example.com", _cached_response=home)
    ac.check_cors("example.com")
    assert asked[APEX] == 2
