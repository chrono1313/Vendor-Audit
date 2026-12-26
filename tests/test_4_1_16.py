"""4.1.16: a domain whose DNS lookups got no answer isn't said not to
resolve, which reads as a mistyped name. The page says the lookup failed
and to try again."""
import os
import re
import socket
import sys
from unittest import mock

import dns.exception
import dns.resolver
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from vendor_audit import audit, audit_checks as ac, audit_render  # noqa: E402
from vendor_audit.report import Report                            # noqa: E402
from vendor_audit.web import validate                             # noqa: E402

D = "sample-vendor.example"
SAYS = f"The DNS lookup for {D} failed or timed out, so the domain couldn't be audited. Try again in a minute."
FAILED4, FAILED6 = "A record lookup failed: timeout", "AAAA record lookup failed: no_nameservers"
NO4, NO6 = "no A record", "no AAAA record"


def _dns(address, www=None, mx=dns.resolver.NXDOMAIN()):
    """The system resolver fails with `address` (and `www`); MX with `mx`."""
    def lookup(host, *a, **k):
        code = (www if host.startswith("www.") and www is not None else address)
        raise socket.gaierror(code, "no")
    return (mock.patch.object(validate.socket, "getaddrinfo", lookup),
            mock.patch.object(dns.resolver.Resolver, "resolve", side_effect=mx))


@pytest.mark.parametrize("address, www, mx, code", [
    (socket.EAI_AGAIN, None, dns.exception.Timeout(), "lookup_failed"),
    (socket.EAI_FAIL, None, dns.resolver.NXDOMAIN(), "lookup_failed"),
    (socket.EAI_NONAME, socket.EAI_AGAIN, dns.resolver.NXDOMAIN(), "lookup_failed"),
    (socket.EAI_NONAME, None, dns.exception.Timeout(), "lookup_failed"),
    (socket.EAI_NONAME, None, dns.resolver.NoNameservers(), "lookup_failed"),
    (socket.EAI_NONAME, None, dns.resolver.NXDOMAIN(), "cannot_resolve"),
    (socket.EAI_NONAME, None, ValueError("not a DNS answer"), "cannot_resolve"),
])
def test_before_the_audit(address, www, mx, code):
    a, b = _dns(address, www, mx)
    with a, b, pytest.raises(validate.ValidationError) as e:
        validate.validate_domain_input(D)
    assert e.value.code == code
    assert str(e.value).startswith(SAYS if code == "lookup_failed" else "Vendor Audit couldn't find a website or mail server")


@pytest.mark.parametrize("v4, v6, extra, kind", [
    (FAILED4, FAILED6, {}, "lookup_failed"), (NO4, FAILED6, {}, "lookup_failed"),
    (NO4, NO6, {"mx": {"error": "timeout", "entries": []}}, "lookup_failed"),
    (None, None, {"ip_routing": {"error": "timed out"}}, "lookup_failed"),
    (NO4, NO6, {}, "resolution"),
])
def test_during_the_audit(v4, v6, extra, kind, capsys):
    r = {"_unresolvable": True, "mx": {"entries": []},
         "ip_routing": {"v4": {"address": None, "error": v4}, "v6": {"address": None, "error": v6}}, **extra}
    outcome = {"domain": D, "audit_domain": D, "results": r, "timestamp": "2026-12-21T00:00:00Z"}
    with mock.patch.object(audit, "run_audit", return_value=outcome):
        e = audit.safe_run_audit(D)
    assert e["ok"] is False and e["error"]["kind"] == kind
    assert (e["error"]["message"].startswith(SAYS)) == (kind == "lookup_failed")
    audit_render.render(Report(D, D, r, "2026-12-21T00:00:00Z"))
    out = capsys.readouterr().out
    assert (SAYS in out, "check the domain name is correct" in out) == (kind == "lookup_failed", kind == "resolution")


def test_the_website():
    from fastapi.testclient import TestClient
    from vendor_audit.web import app as web
    web.limiter.enabled = False
    try:
        with TestClient(web.app, base_url="http://localhost") as c:
            for code, status, title in ((socket.EAI_AGAIN, 503, "Audit could not be completed"),
                                        (socket.EAI_NONAME, 400, "That domain couldn't be audited")):
                waiting = c.get("/audit", params={"domain": D}).text
                result = re.search(r'url=(/audit/result[^"]+)"', waiting).group(1).replace("&amp;", "&")
                a, b = _dns(code)
                with a, b:
                    pages = [c.get(result), c.get(f"/audit/{D}.html"), c.get(f"/audit/{D}.md")]
                for page in pages:
                    text = page.text.replace("&#39;", "'")
                    assert (page.status_code, SAYS in text) == (status, status == 503), page.url
                    assert (title if "html" in page.headers["content-type"] else "# Vendor Audit") in text
                assert ("Input rejected" in pages[2].text) == (status == 400)
    finally:
        web.limiter.enabled = True


def test_wording_rules():
    text = ac.lookup_failed_message(D)
    assert "—" not in text and not re.search(r"\bTechnically\b", text) and "your" not in text.lower()
