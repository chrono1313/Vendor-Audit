"""4.0.1: security.txt is read again, and the HTTP helpers take only httpx's
own arguments.

4.0.0 removed the helpers' translation of old requests-style arguments
(verify=, allow_redirects=), but the security.txt check still passed them,
so every fetch failed and the check went unrated. The tests faked the
helpers, so none noticed. These run the check through a real httpx client
with a fake network."""
import os
import re
import sys
from unittest import mock

import httpx

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from vendor_audit import audit_checks as ac                              # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "vendor_audit")


def _client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_security_txt_is_read():
    def handler(request):
        if request.url.path == "/.well-known/security.txt":
            return httpx.Response(200, text="Contact: mailto:security@example.com\n"
                                            "Expires: 2099-12-01T00:00:00Z\n",
                                  headers={"content-type": "text/plain"})
        return httpx.Response(404)
    with mock.patch.object(ac, "_get_client", return_value=_client(handler)):
        r = ac.check_security_txt("example.com")
    assert r["present"] and not r.get("error"), r
    assert r["contact"] == ["mailto:security@example.com"]


def test_change_password_through_httpx():
    def handler(request):
        if request.url.host == "example.com":
            return httpx.Response(301, headers={"Location": f"https://www.example.com{request.url.path}"})
        if request.url.path == "/.well-known/change-password":
            return httpx.Response(302, headers={"Location": "/account/password"})
        return httpx.Response(404)
    with mock.patch.object(ac, "_get_client", return_value=_client(handler)):
        r = ac.check_change_password("example.com")
    assert r["outcome"] == "present" and r["location"] == "https://www.example.com/account/password", r


def test_no_requests_style_arguments():
    """No call to the HTTP helpers passes arguments httpx doesn't take."""
    bad = []
    for name in sorted(os.listdir(SRC)) + [os.path.join("web", n) for n in sorted(os.listdir(os.path.join(SRC, "web")))]:
        if not name.endswith(".py"):
            continue
        text = open(os.path.join(SRC, name), encoding="utf-8").read()
        for m in re.finditer(r"\b_http_(?:get|stream)\(", text):
            depth, i = 1, m.end()
            while depth and i < len(text):
                depth += {"(": 1, ")": -1}.get(text[i], 0)
                i += 1
            call = text[m.start():i]
            if not call.startswith(("_http_get(url, max_bytes", "_http_stream(url, **kwargs")) and \
                    re.search(r"\b(verify|allow_redirects|stream)\s*=", call):
                bad.append(f"{name}: {call[:100]}")
    assert not bad, "\n".join(bad)
