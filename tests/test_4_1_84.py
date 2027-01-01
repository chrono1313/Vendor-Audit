"""4.1.84: RFC 10025, the cookie standard of December 2026. Cookies browsers
don't store, attributes given twice, and prefixes in any mix of capitals."""
import copy
import os
import sys

import httpx
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, HERE)

import evidence_fixtures as fx                                           # noqa: E402
from vendor_audit import audit_checks as ac, audit_records as ar, checks  # noqa: E402
from vendor_audit.web import learn                                       # noqa: E402

GOOD = "sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"


def _cookies(*headers, url="https://www.example.com/"):
    return ac._parse_set_cookies(httpx.Response(200, headers=[("Set-Cookie", h) for h in headers], request=httpx.Request("GET", url)))


def _rated(*headers, **k):
    d = copy.deepcopy(fx.base())
    d["server_header"]["cookies"] = _cookies(*headers, **k)
    return {x["label"]: (x["outcome"], x["severity"]) for x in ac.assess_results(d) if "ookie" in x["label"]}


# ── rejected ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("header, want", [
    (GOOD, []),
    ("sid=abc; SameSite=None", ["samesite_none"]),
    ("sid=abc; SameSite=none; secure", []),
    ("sid=" + "x" * 4093 + "; Secure", []),                                 # 4,096 with the name
    ("sid=" + "x" * 4094 + "; Secure", ["size"]),
    ("sid=abc; Secure; Path=/" + "x" * 5000, []),                           # attributes don't count
    ("sid=abc; Domain=example.com", []),
    ("sid=abc; Domain=.example.com", []),
    ("sid=abc; Domain=WWW.Example.com", []),
    ("sid=abc; Domain=app.www.example.com", ["domain"]),
    ("sid=abc; Domain=shop.example.com", ["domain"]),
    ("sid=abc; Domain=ample.com", ["domain"]),
    ("sid=abc; Domain=other.example", ["domain"]),
    ("sid=abc; Domain=com", ["domain"]),
    ("sid=abc; Domain=", []),
    ("__Host-sid=abc; SameSite=None", []),                                  # the prefix check's finding
])
def test_rejected(header, want):
    assert _cookies(header)[0]["rejected"] == want


def test_a_public_suffix_for_its_own_host_is_kept():
    assert ac._cookie_domain_refused("co.uk", "www.example.co.uk") and not ac._cookie_domain_refused("co.uk", "co.uk")
    assert not ac._cookie_domain_refused("example.co.uk", "www.example.co.uk") and not ac._cookie_domain_refused(None, "example.com")


def test_size_counts_bytes_and_the_value_is_never_kept():
    got = _cookies("sid=" + "s3cret" * 900 + "; Secure")[0]
    assert got["size"] == 3 + 5400 and "s3cret" not in str(got)
    assert _cookies(GOOD)[0]["size"] is None


def test_a_response_without_its_request():
    got = ac._parse_set_cookies(httpx.Response(200, headers=[("Set-Cookie", "sid=abc; Domain=other.example; Secure")]))
    assert got[0]["rejected"] == []                                         # its host isn't known, so nothing is said


def test_a_deleted_cookie_is_no_finding():
    assert _cookies("old=; Max-Age=0; Domain=other.example; SameSite=None; Secure; Secure") == []


def test_ratings():
    assert _rated(GOOD)["Cookies browsers reject"] == ("accepted", "pass")
    got = _rated(GOOD, "embed=1; HttpOnly; SameSite=None")
    assert got["Cookies browsers reject"] == ("rejected", "low")
    assert got["Cookie SameSite"] == ("none_with_secure", "info")           # not "other sites may be able to…" as well
    assert got["Cookie Secure"] == ("some_insecure", "medium")              # some browsers still keep it
    assert "Cookies browsers reject" not in _rated()


def test_a_cookie_no_browser_keeps_isnt_judged_on_its_attributes():
    got = _rated(GOOD, "x=1; Domain=other.example")
    assert got["Cookies browsers reject"][0] == "rejected"
    assert (got["Cookie Secure"][1], got["Cookie HttpOnly"][1], got["Cookie SameSite"][1], got["Cookie Domain scope"][1]) == ("pass",) * 4
    alone = _rated("x=1; Domain=other.example")
    assert set(alone) >= {"Cookies browsers reject"} and "Cookie Secure" not in alone


def test_a_cdns_cookies_dont_count():
    got = _rated("__cf_bm=1; SameSite=None; SameSite=None")
    assert "Cookies browsers reject" not in got and "Repeated cookie attributes" not in got


# ── repeated ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("header, want", [
    (GOOD, []),
    ("sid=a; path=/; secure; HttpOnly; SameSite=strict; secure; HttpOnly; SameSite=Lax", ["Secure", "HttpOnly", "SameSite"]),
    ("sid=a; Path=/; Path=/app; Secure;", ["Path"]),
    ("sid=a; Secure; ; ;", []),                                             # empty parts aren't attributes
    ("sid=a; Secure; X-Own=1; x-own=2", ["x-own"]),
])
def test_repeated(header, want):
    got = _cookies(header)[0]
    assert got["repeated"] == want
    assert _rated(header)["Repeated cookie attributes"] == (("repeated", "info") if want else ("none", "pass"))


def test_the_last_one_counts():
    assert _cookies("sid=a; SameSite=Strict; SameSite=Lax; Secure")[0]["samesite"] == "Lax"


# ── prefixes ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("header, want", [
    ("__Host-sid=a; Secure; Path=/", "valid"), ("__host-sid=a; Secure; Path=/", "valid"),
    ("__host-sid=a; Secure; Path=/app", "invalid_prefix"), ("__HOST-sid=a; Path=/", "invalid_prefix"),
    ("__SECURE-sid=a; Path=/", "invalid_prefix"), ("__secure-sid=a; Secure", "valid"),
    ("__hostsid=a", None), ("x__Host-sid=a", None),
])
def test_prefixes_in_any_case(header, want):
    assert _rated(header).get("Cookie name prefixes", (None,))[0] == want


# ── what is shown ────────────────────────────────────────────────────────────


def test_the_evidence_names_the_rule():
    d = {"server_header": {"cookies": _cookies("cart=" + "x" * 5000 + "; Secure", "lang=en; Domain=other.example", "embed=1; SameSite=None")}}
    rows = dict(ar._ev_cookies_rejected(lambda k: d[k])[0][1])
    assert rows == {"cart": "5,004 bytes for its name and value; the most is 4,096",
                    "lang": "Domain=other.example isn't a domain this site can set cookies for", "embed": "SameSite=None without Secure"}
    d = {"server_header": {"cookies": _cookies("sid=a; Secure; Secure; SameSite=Lax; SameSite=None")}}
    assert dict(ar._ev_cookies_repeated(lambda k: d[k])[0][1]) == {"sid": "more than one Secure and SameSite"}


def test_a_result_saved_before_this_release():
    d = copy.deepcopy(fx.base())
    d["server_header"]["cookies"] = [{"name": "sid", "secure": True, "httponly": True, "samesite": "Lax", "path": "/", "domain": None,
                                      "infra": False, "issues": []}]
    got = {x["label"]: x["outcome"] for x in ac.assess_results(d)}
    assert got["Cookies browsers reject"] == "accepted" and got["Repeated cookie attributes"] == "none"


def test_the_new_standard_everywhere():
    cookie = [c for c in checks.REGISTRY.values() if c.topic == "cookies"]
    assert len(cookie) == 9
    for folder, _dirs, names in os.walk(os.path.join(ROOT, "src", "vendor_audit")):
        for name in names:
            if name.endswith((".py", ".html")):
                with open(os.path.join(folder, name), encoding="utf-8") as f:
                    assert "6265" not in f.read(), name
    assert 'href="https://www.rfc-editor.org/rfc/rfc10025' in learn.standard_html("RFC 10025 §5.7")
