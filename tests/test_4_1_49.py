"""4.1.49: more bad signs than good ones hold IT maturity at Weak; ASP.NET's
version number says less than it seemed to; WordPress's own libraries; names."""
import re

import evidence_fixtures as fx
import pytest
from fastapi.testclient import TestClient

from vendor_audit import audit_checks as ac
from vendor_audit import audit_txt_report as atr
from vendor_audit import maturity, profile, services
from vendor_audit.maturity import GOOD, MIXED, POOR, STRONG, UNKNOWN, WEAK, Area, Sign
from vendor_audit.report import Report
from vendor_audit.web import render_html
from vendor_audit.web.app import app

D, TS = "sample-vendor.example", "2026-12-22T16:20:00Z"


def _report(d):
    return Report(D, D, d, TS)


def _areas(good, bad, dash=3):
    return (Area("Automation", STRONG, tuple(Sign("x", g, "c") for g in [True] * good + [False] * bad + [None] * dash)),)


# ── More bad signs than good ones ────────────────────────────────────────────

@pytest.mark.parametrize("result, good, bad, want", [
    (MIXED, 12, 20, True), (GOOD, 9, 10, True), (STRONG, 1, 2, True),
    (MIXED, 10, 10, False), (MIXED, 19, 12, False),              # a tie holds nothing back, and a dash doesn't count
    (WEAK, 5, 9, False), (POOR, 5, 9, False), (UNKNOWN, 1, 2, False)])
def test_bad_signs_that_outnumber_good_ones_hold_it_at_weak(result, good, bad, want):
    assert maturity.capped(result, _areas(good, bad)) is want


def _two_strong_areas_and_mostly_bad_signs():
    """Strong software upkeep and automation, and most of the rest missing."""
    d = fx.base()
    for key in (("DMARC policy", "missing"), ("SPF policy", "missing"), ("Legacy TLS disabled", "tls1_0_accepted"), ("HSTS", "missing"),
                ("IPv6", "missing"), ("Forward secrecy", "static_rsa"), ("CAA records", "missing"), ("IPv4 RPKI", "not-found"),
                ("TLS 1.2 SHA-1 signatures", "accepted"), ("Post-quantum key exchange", "not_offered"),
                ("Clickjacking protection", "missing"), ("X-Content-Type-Options", "missing"),
                ("CSP script-src safety", "unsafe_inline"), ("Server header", "origin_with_version"),
                ("Cookie Secure", "some_insecure"), ("Cookie HttpOnly", "some_not")):
        d = fx.FIXTURES[key](d)
    d["tech_eol"] = ac.check_tech_eol({"server": "Microsoft-IIS/10.0", "x_aspnetmvc_version": "5.2"})
    d["os_eol"] = {"os_findings": [{"os": "iis", "name": "Microsoft IIS", "version": "10.0", "eol_status": "ok"}]}
    d["versioned_libs"] = {"libraries": [], "any_eol": False, "vulnerable": {"libraries": [], "worst": None}}
    return d


def test_the_page_and_the_text_report_say_why():
    d = _two_strong_areas_and_mostly_bad_signs()
    m = profile.build(_report(d)).maturity
    good, bad = maturity.tally(m.areas)
    assert bad > good and m.signs == good + bad
    assert maturity.overall([a.result for a in m.areas]) == MIXED and m.result == WEAK and m.capped, m.score
    note = f"Bad signs outnumber good ones, {bad} to {good}, so it can't be better than weak."
    assert m.cap == note and f"{m.score}. {note} Every finding" in m.how
    html = render_html.render_result({"ok": True, "domain": D, "audit_domain": D, "results": d, "timestamp": TS, "duration_ms": 1})
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", html)).replace("&#x27;", "'")
    assert text.count(note) == 2 and "IT maturity looks weak" in atr.markdown_report(_report(d))
    assert note in atr.markdown_report(_report(d))


def test_a_result_that_isnt_held_back_says_nothing():
    m = profile.build(_report(fx.base())).maturity
    assert (m.result, m.capped, m.cap) == (MIXED, False, "")


def test_the_guide_states_the_rule():
    page = TestClient(app).get("/learn/it-maturity").text
    assert "When bad signs outnumber good ones across all the areas" in page
    assert "When bad signs outnumber good ones across all the areas, the result can't be better than weak." in maturity.RULE


# ── ASP.NET 4.0.30319 ────────────────────────────────────────────────────────

def _iis():
    return {"server": "Microsoft-IIS/10.0", "x_aspnet_version": "4.0.30319", "x_aspnetmvc_version": "5.2",
            "stack": ["ASP.NET 4.0.30319", "ASP.NET MVC 5.2", "Next.js"]}


def test_aspnet_4_isnt_called_supported():
    techs = {t["tech"]: t for t in ac.check_tech_eol(_iis())["techs"]}
    assert techs["asp.net"]["eol_status"] == "undetermined" and techs["asp.net-mvc"]["eol_status"] == "ok"
    d = fx.base()
    d["tech_eol"] = ac.check_tech_eol(_iis())
    found = {f["label"]: f["severity"] for f in ac.assess_results(d)}
    assert found["EOL tech: asp.net 4.0.30319"] == "info"
    signs = [s.text for a in profile.build(_report(d)).maturity.areas for s in a.signs]
    assert "ASP.NET MVC 5.2: still supported" in signs and not [s for s in signs if "30319" in s]


def test_software_is_listed_once():
    d = fx.base()
    d["server_header"] = {**d["server_header"], **_iis()}
    d["tech_eol"] = ac.check_tech_eol(_iis())
    md = atr.markdown_report(_report(d))
    table = md[md.index("### Software and versions"):]
    table = table[:table.index("\n### ")]
    assert table.count("| ASP.NET |") == 1 and table.count("| ASP.NET MVC |") == 1 and "ASP.NET 4.0" not in table
    assert "| Next.js | Not shown |" in table


# ── Library versions ─────────────────────────────────────────────────────────

WP = "https://www.sample-vendor.example/wp-includes/js/"


def _libs(*addresses):
    out = ac.check_versioned_libraries("".join(f'<script src="{a}"></script>' for a in addresses))
    return {x["library"]: (x["version"], x["eol_status"]) for x in out["libraries"]}, out["vulnerable"]["worst"]


@pytest.mark.parametrize("address, want, worst", [
    (WP + "jquery/jquery.min.js?ver=3.7.1", {"jquery": ("3.7.1", "ok")}, None),
    (WP + "jquery/jquery.js?ver=1.12.4-wp", {"jquery": ("1.12.4", "eol")}, None),
    (WP + "jquery/jquery.js?ver=1.12.4", {"jquery": ("1.12.4", "eol")}, None),
    (WP + "jquery/jquery.min.js?x=1&#038;ver=3.5.1&#038;y=2", {"jquery": ("3.5.1", "ok")}, None),
    (WP + "underscore.min.js?ver=1.13.8", {"underscore": ("1.13.8", "unknown")}, None),
    (WP + "underscore.min.js?ver=1.13.7", {"underscore": ("1.13.7", "unknown")}, "high"),
    # A site's own number, another file, and another folder.
    (WP + "jquery/jquery.min.js?ver=6.4.2", {}, None), (WP + "jquery/jquery.min.js?ver=1700000000", {}, None),
    (WP + "jquery/jquery.min.js?ver=3.7.1.55", {}, None),
    ("/wp-content/themes/x/jquery.min.js?ver=3.7.1", {}, None),
    ("https://cdn.sample-vendor.example/AlpineJS/3.14.1/alpine.min.js", {"alpinejs": ("3.14.1", "unknown")}, None),
    ("https://cdn.sample-vendor.example/ajax/libs/alpinejs/3.14.1/cdn.min.js", {"alpinejs": ("3.14.1", "unknown")}, None),
])
def test_versions_from_script_addresses(address, want, worst):
    assert _libs(address) == (want, worst)


def test_a_second_copy_of_jquery_1_is_still_checked():
    """WordPress patches its own copy, not one a theme brings."""
    assert _libs(WP + "jquery/jquery.js?ver=1.12.4-wp", "/themes/x/jquery-1.12.4.min.js")[1] == "medium"


# ── Names ────────────────────────────────────────────────────────────────────

def test_names():
    assert services.txt_service("ms-domain-verification=00000000-0000-0000-0000-000000000000")[0] == "Microsoft Azure"
    assert services.txt_service("AVALARA-SAML-DOMAIN=0000")[0] == "Avalara"
    assert profile._issuer({"cert_issuer": "WE6"}) == profile._issuer({"cert_issuer": "WR6"}) == "Google Trust Services"


def test_who_hosts_the_website():
    def hosting(chain, xpb=None):
        d = fx.base()
        d["dangling_cname"] = {"names": {f"www.{D}": {"chain": chain, "end": "ok"}}, "dangling": []}
        d["server_header"]["x_powered_by"] = xpb
        rows = [r for r in profile.build(_report(d)).providers.rows if r[0] == "Website hosting"]
        return rows[0][1] if rows else None
    assert hosting(["abc123.wpeproxy.com"]) == hosting([], "WP Engine") == "WP Engine"
    assert hosting(["www.sample-vendor.example.cdn.example"]) is None
