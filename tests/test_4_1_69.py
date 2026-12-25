"""4.1.69: more versions read from what the audit already receives."""
import json
import os

import pytest

import evidence_fixtures as fx
from vendor_audit import audit_checks as ac
from vendor_audit import audit_txt_report, maturity, profile
from vendor_audit.report import Report

D, TODAY = "sample-vendor.example", "2026-12-25"
ROOT = os.path.join(os.path.dirname(__file__), "..")


def _smtp(*banners):
    return {"results": {f"mx{i}.{D}": {"banner": b, "tls_version": "TLSv1.2"} for i, b in enumerate(banners, 1)}}


def _dns(*versions):
    return {"versions": {f"ns{i}.{D}": v for i, v in enumerate(versions, 1)}}


def _os(smtp=None, dns=None):
    return ac.check_os_eol("", today=TODAY, starttls_mx=smtp, ns_health=dns)["os_findings"]


# ── Mail servers and nameservers on Windows ──────────────────────────────────

@pytest.mark.parametrize("version, release, status, day", [
    ("6.0.3790.4675", "2003", "eol", "2015-07-14"), ("7.5.7601.17514", "2008 R2", "eol", "2020-01-14"),
    ("7.0.6002.18264", "2008", "eol", "2020-01-14"), ("8.0.9200.16384", "2012", "eol", "2023-10-10"),
    ("8.5.9600.16384", "2012 R2", "eol", "2023-10-10"), ("10.0.14393.4169", "2016", "ok", None),
    ("10.0.17763.1697", "2019", "ok", None), ("10.0.20348.1", "2022", "ok", None), ("10.0.26100.1", "2025", "ok", None)])
def test_windows_from_the_iis_mail_service(version, release, status, day):
    f, = _os(_smtp(f"220 mail Microsoft ESMTP MAIL Service, Version: {version} ready at  Fri, 25 Dec 2026"))
    assert (f["os"], f["name"], f["version"], f["eol_status"], f.get("eol_last_release")) == \
        ("mail-windows-server", "Windows Server", release, status, day)
    assert f["detail"] == f"mx1.{D}"


def test_every_windows_build_has_dates():
    rows = ac.OS_EOL["windows-server"]["releases"]
    for build, release in ac._WINDOWS_BUILDS.items():
        assert rows[ac._WINDOWS_ROWS[release]]["eol"], build
        if build in {r["latest"].split(".")[2] for r in rows.values()}:
            assert rows[ac._WINDOWS_ROWS[release]]["latest"].endswith("." + build)


def test_an_unknown_build_is_not_guessed():
    assert _os(_smtp("220 mail Microsoft ESMTP MAIL Service, Version: 10.0.99999.1 ready", "220 mx ESMTP Postfix")) == []


def test_windows_dns():
    f, = _os(None, _dns("Microsoft DNS 6.1.7601 (1DB15D39)", "Microsoft DNS 6.1.7601 (1DB15D39)", "PowerDNS", None))
    assert (f["os"], f["version"], f["eol_status"], f["detail"]) == ("dns-windows-server", "2008 R2", "eol", f"ns1.{D}, ns2.{D}")
    assert "6.1.7601" not in str(_os(None, _dns("not really Microsoft DNS 6.1.7601")))


def test_the_iis_mail_service_is_not_exchange():
    assert not ac.greets_as_exchange(_smtp("220 mail Microsoft ESMTP MAIL Service, Version: 8.5.9600.16384 ready at Fri"))
    assert ac.greets_as_exchange(_smtp("220 mail Microsoft ESMTP MAIL Service ready at Fri"))
    assert ac.mail_version_outcome(_smtp("220 mail Microsoft ESMTP MAIL Service, Version: 8.5.9600.16384 ready")) == "shown"


# ── Linux releases from a nameserver's BIND package ──────────────────────────

@pytest.mark.parametrize("raw, key, release, status", [
    ("9.18.28-0ubuntu0.22.04.1-Ubuntu", "dns-ubuntu", "22.04", "ok"), ("9.11.3-1ubuntu1.18.04.5-Ubuntu", "dns-ubuntu", "18.04", "eol"),
    ("9.11.5-P4-5.1+deb10u11-Debian", "dns-debian", "10", "eol"), ("9.18.33-1~deb12u2-Debian", "dns-debian", "12", "ok"),
    ("9.11.4-P2-RedHat-9.11.4-26.P2.el7_9.16", "dns-rhel", "7", "eol"), ("9.8.2rc1-RedHat-9.8.2-0.68.rc1.el6", None, None, None),
    ("9.11.36-RedHat-9.11.36-16.el8_10.2", "dns-rhel", "8", "unknown"), ("9.16.23-RH", None, None, None), ("9.18.28", None, None, None)])
def test_linux_from_bind(raw, key, release, status):
    found = _os(None, _dns(raw))
    if key is None:
        assert not found or raw.endswith("el6") and found[0]["version"] == "6"
    else:
        assert [(f["os"], f["version"], f["eol_status"]) for f in found] == [(key, release, status)]


def test_a_rebuild_of_red_hat_is_only_judged_when_all_of_them_agree():
    f, = _os(None, _dns("9.11.4-26.P2.el7"))
    days = [r["7"]["eol"] for k in ac._EL_FAMILY if "7" in (r := ac.OS_EOL[k].get("releases") or {})]
    assert f["eol_last_release"] == max(days) and "CentOS" in f["notes"][0]


# ── In the reports ───────────────────────────────────────────────────────────

def _site(smtp=None, dns=None):
    d = fx.base()
    d["os_eol"] = {**d["os_eol"], "os_findings": _os(smtp, dns)}
    return d


def test_rated_where_it_belongs():
    d = _site(_smtp("220 mail Microsoft ESMTP MAIL Service, Version: 8.5.9600.16384 ready"), _dns("Microsoft DNS 6.1.7601 (1DB15D39)"))
    f = {x["label"]: x for x in ac.assess_results(d)}
    mail, dns = f["EOL OS: mail-windows-server 2012 R2"], f["EOL OS: dns-windows-server 2008 R2"]
    assert (mail["category"], mail["severity"], dns["category"], dns["severity"]) == ("Email", "critical", "DNS", "critical")
    rep = Report(D, D, d, "2026-12-25T00:00:00Z")
    md = audit_txt_report.markdown_report(rep)
    assert "End-of-life OS on a mail server: Windows Server 2012 R2 (EOL 2023-10-10)" in md
    assert "End-of-life OS on a nameserver: Windows Server 2008 R2 (EOL 2020-01-14)" in md
    assert f"Mail servers: mx1.{D}" in md and "ran out" not in md and "paid Extended Security Updates ended" in md
    software = next(a for a in profile.build(rep).maturity.areas if a.name == "Software upkeep")
    assert software.result == maturity.WEAK
    assert any(s.text.startswith("Mail server on Windows Server 2012 R2: end of life") for s in software.signs)


def test_a_domain_without_a_website_gets_it_too():
    d = _site(None, _dns("Microsoft DNS 6.1.7601 (1DB15D39)"))
    d["ip_routing"] = {"v4": {"error": "no A record"}, "v6": {"error": "no AAAA record"}}
    assert "EOL OS: dns-windows-server 2008 R2" in {x["label"] for x in ac.assess_results(d)}


# ── The page ─────────────────────────────────────────────────────────────────

def _libs(html, header=""):
    r = ac.check_versioned_libraries(html, header)
    return {(x["library"], x["version"]) for x in r["libraries"]}, r["vulnerable"]


@pytest.mark.parametrize("html, header, want", [
    ('<meta name="generator" content="Drupal 10 (https://www.drupal.org)"><script src="/core/misc/drupal.js?v=10.6.9"></script>', "", {("drupal", "10.6.9")}),
    ('<script src="/core/modules/big_pipe/js/big_pipe.js?v=11.4.2"></script>', "", {("drupal", "11.4.2")}),
    ('<script src="/core/assets/vendor/jquery/jquery.min.js?v=3.7.1"></script>', "", {("jquery", "3.7.1")}),
    ('<script src="/core/assets/vendor/once/once.min.js?v=1.0.1"></script>', "", set()),               # the library's own number
    ('<script src="/themes/custom/x/js/x.js?v=10.6.9"></script>', "", set()),                           # a theme's
    ('<script src="/core/misc/drupal.js?sz9f2k"></script>', "Drupal 10 (https://www.drupal.org)", {("drupal", "10")}),
    ("<p>x</p>", "WordPress 6.8.13", {("wordpress", "6.8.13")}), ("<p>x</p>", "Nonsense", set()),
    ('<meta name="generator" content="concrete5 - 8.5.2">', "", {("concrete-cms", "8.5.2")}),
    ('<meta name="generator" content="Concrete CMS">', "", set())])
def test_site_software(html, header, want):
    assert _libs(html, header)[0] == want


def test_an_exact_drupal_release_is_checked_for_exploited_flaws():
    page = '<script src="/core/misc/drupal.js?v={}"></script>'
    newest = ac.LIBRARY_EOL["drupal"]["releases"]["10"]["latest"]
    for version, hit in (("10.4.1", True), (newest, False)):
        flaws = [e["cve"] for e in ac.KEV["products"]["drupal"] if ac._kev_affected("drupal", version, e["affected"], cve=e["cve"])]
        assert bool(flaws) is hit and _libs(page.format(version))[0] == {("drupal", version)}


def test_a_library_with_no_known_flaw_is_kept():
    _found, v = _libs('<script src="https://unpkg.com/react@19.2.7/umd/react.js"></script>'
                      '<script src="https://code.jquery.com/jquery-1.8.0.min.js"></script>')
    assert {x["library"] for x in v["libraries"]} == {"jquery"} and all(x["library"] != "jquery" for x in v["clean"])


def _upkeep(d):
    return next(a for a in profile.build(Report(D, D, d, "2026-12-25T00:00:00Z")).maturity.areas if a.name == "Software upkeep")


def _bare():
    d = fx.base()
    for k, field in (("tech_eol", "techs"), ("os_eol", "os_findings"), ("versioned_libs", "libraries")):
        d[k] = {**(d.get(k) or {}), field: []}
    d["versioned_libs"]["vulnerable"] = {"libraries": [], "worst": None, "clean": []}
    d["software_updates"] = {"items": []}
    d["server_header"] = {**d["server_header"], "server": "Apache", "x_powered_by": None, "stack": []}
    return d


def test_a_library_without_dates_counts_for_software_upkeep():
    d = _bare()
    d["versioned_libs"]["libraries"] = [{"library": "jquery", "version": "3.7.1", "eol_status": "ok"},
                                        {"library": "react", "version": "19.2.7", "eol_status": "unknown"}]
    d["versioned_libs"]["vulnerable"]["clean"] = [{"library": "jquery", "version": "3.7.1"}, {"library": "react", "version": "19.2.7"}]
    a = _upkeep(d)
    assert [s.text for s in a.signs if s.good] == ["jquery 3.7.1: still supported", "No known flaws: react 19.2.7"]    # jQuery only once
    assert a.result == maturity.STRONG
    d["versioned_libs"]["vulnerable"].update(libraries=[{"library": "x", "version": "1", "worst": "low", "vulnerabilities": []}], worst="low")
    assert not any("No known flaws" in s.text for s in _upkeep(d).signs)


@pytest.mark.parametrize("change", [{"server": "openresty/1.21.4.1"}, {"x_powered_by": "Servlet/3.0"},
                                    {"stack": ["Generator: Elementor 3.18.3; features: x"]}, {"stack": ["Comment: Yoast SEO 19.2"]}])
def test_showing_any_version_is_not_called_hiding_it(change):
    d = _bare()
    good = "The site shows no software version, which is good practice"
    assert _upkeep(d).why == good
    d["server_header"].update(change)
    assert _upkeep(d).why == "No software version to check"


@pytest.mark.parametrize("comment, want", [
    ("<!-- This site is optimized with the Yoast SEO plugin v19.2 - https://yoast.com/ -->", "Yoast SEO 19.2"),
    ("<!-- This site is optimized with the Yoast SEO Premium plugin v24.1 (Yoast SEO v24.3) -->", "Yoast SEO 24.1"),
    ("<!-- All in One SEO 4.7.1.1 - aioseo.com -->", "All in One SEO 4.7.1.1"),
    ("<!-- This site uses the Google Analytics by MonsterInsights plugin v9.0.1 - Using -->", "MonsterInsights 9.0.1"),
    ("<p>the Yoast SEO plugin v19.2</p>", None)])
def test_versions_in_comments(comment, want):
    assert [f"{n} {m[1]}" for n, rx in ac._COMMENT_VERSIONS if (m := rx.search(comment))] == ([want] if want else [])


def test_full_details_names_it_once():
    d = _bare()
    d["server_header"]["stack"] = ["Comment: Yoast SEO 19.2", "Generator: concrete5 - 8.5.2"]
    d["versioned_libs"]["libraries"] = [ac._annotate_library_eol("concrete-cms", "8.5.2", TODAY)]
    md = audit_txt_report.markdown_report(Report(D, D, d, "2026-12-25T00:00:00Z"))
    assert "| Yoast SEO | 19.2 |" in md and "A comment in the home page's code" in md
    assert "| Concrete CMS | 8.5.2 | Ended August 5, 2025" in md and "| concrete5 |" not in md


def test_the_generator_header_reaches_the_check():
    from types import SimpleNamespace

    from vendor_audit import scheduler
    resp = SimpleNamespace(headers={"X-Generator": "Drupal 10"})
    assert scheduler._generator_header(SimpleNamespace(redirect={"_response": resp})) == "Drupal 10"
    assert scheduler._generator_header(SimpleNamespace(redirect={})) == ""
    assert json.load(open(os.path.join(ROOT, "src/vendor_audit/library_eol.json")))["concrete-cms"]["endoflife"]["product"] == "concrete-cms"
