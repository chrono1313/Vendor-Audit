"""4.0.2: the error-page probe follows redirects that only move the same
address to another host (the bare domain to www, http to https), as a
browser would. Before, that redirect alone ended the probe, so a site
whose bare domain moves every address to www never had its error page
read ("not determined" on 71 of 158 corpus domains)."""
import os
import sys
from unittest import mock

import httpx

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from vendor_audit import audit_checks as ac                              # noqa: E402

NGINX_404 = ("<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center>"
             "<hr><center>nginx/1.14.0 (Ubuntu)</center></body></html>")


def _run(handler):
    client = httpx.Client(transport=httpx.MockTransport(handler))
    with mock.patch.object(ac, "_get_client", return_value=client):
        return ac.check_error_page("example.com")


def test_follows_the_www_redirect():
    def handler(request):
        if request.url.host == "example.com":
            return httpx.Response(301, headers={"Location": f"https://www.example.com{request.url.path}"})
        return httpx.Response(404, text=NGINX_404)
    r = _run(handler)
    assert r["outcome"] == "default_with_version" and r["detected"] == "nginx", r
    assert r["probe_url"].startswith("https://www.example.com/vendor-audit-probe-"), r["probe_url"]


def test_a_custom_page_on_www():
    def handler(request):
        if request.url.host == "example.com":
            return httpx.Response(301, headers={"Location": f"https://www.example.com{request.url.path}"})
        return httpx.Response(404, text="<html><body>Sorry, we couldn't find that page.</body></html>")
    assert _run(handler)["outcome"] == "custom_404"


def test_redirect_to_another_page_is_still_no_signal():
    def handler(request):
        return httpx.Response(302, headers={"Location": "https://example.com/"})
    r = _run(handler)
    assert r["outcome"] == "spa_or_2xx" and r["status"] == 302, r


def test_a_redirect_loop_stops():
    def handler(request):
        host = "www.example.com" if request.url.host == "example.com" else "example.com"
        return httpx.Response(301, headers={"Location": f"https://{host}{request.url.path}"})
    r = _run(handler)
    assert r["outcome"] == "spa_or_2xx" and r["status"] == 301, r
