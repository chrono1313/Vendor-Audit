"""4.1.54: what reading three real reports turned up. A saved page kept its email
addresses hidden, a page's own files were looked for on the wrong host, and a
domain that redirects to another organization's had the two mixed up."""
import copy
import re
from datetime import datetime, timezone
from types import SimpleNamespace

import evidence_fixtures as fx
import pytest

from vendor_audit import audit_checks as ac
from vendor_audit import audit_records, maturity, page_seen, profile, scheduler
from vendor_audit import audit_txt_report as atr
from vendor_audit.report import Report
from vendor_audit.web import app, example, render_html

D, OTHER, TS = "sample-vendor.example", "sample-group.example", "2026-12-23T16:00:00Z"


def _plain(cell):
    if isinstance(cell, list):
        return "".join(_plain(c) for c in cell if c)
    return cell.text if isinstance(cell, profile.Cell) else str(cell or "")


def _table(p, sid, caption=""):
    s = next((s for s in p.sections if s.id == sid), None)
    t = next((t for t in s.parts if isinstance(t, profile.Table) and t.caption.startswith(caption)), None) if s else None
    return (t.heads, [[_plain(c) for c in row] for row in t.rows]) if t else None


def _rows(table):
    return [[_plain(c) for c in row] for row in table.rows]


def _redirecting():
    """The example's website and email, reached from another organization's domain."""
    d = copy.deepcopy(fx.base())
    for key in ("spf", "dmarc", "mx", "mta_sts", "mta_sts_policy", "tls_rpt", "dkim", "ns_health", "infra_routing"):
        d["redirect_target_" + key] = copy.deepcopy(d.get(key) or {})
    d["redirect"] = {**(d.get("redirect") or {}), "redirected": True, "original": OTHER, "final": D}
    d["spf"].update(record="v=spf1 include:_spf.google.com -all", txt_records=["v=spf1 include:_spf.google.com -all", "docusign=1234"],
                    lookup_tree=[{"term": "include:_spf.google.com"}])
    d["ns_soa"] = {**(d.get("ns_soa") or {}), "zone": D}
    d["dmarc"] = {"present": True, "record": f"v=DMARC1; p=none; rua=mailto:x@{OTHER}", "policy": "none", "rua": [f"mailto:x@{OTHER}"]}
    d["mx"] = {"entries": [{"host": "aspmx.l.google.com", "priority": 1}]}
    d["ns_health"] = {"ns_list": ["ns1.bluehost.com", "ns2.bluehost.com"], "probed": 2,
                      "serials": {"ns1.bluehost.com": 126102713, "ns2.bluehost.com": 126102713}}
    d["infra_routing"] = {"ns": {"zone": OTHER, "lookups": []}, "mx": {"lookups": [
        {"host": "aspmx.l.google.com", "address": "192.0.2.7", "prefix": None, "asn": None, "rpki_status": None,
         "error": "prefix-overview: The read operation timed out"}]}}
    return d


def _profile(d, typed=D):
    return profile.build(Report(typed, D, d, TS))


# ── Email addresses in a page that goes through Cloudflare ───────────────────

def test_the_results_page_tells_cloudflare_to_leave_addresses_alone():
    """developers.cloudflare.com/waf/tools/scrape-shield/email-address-obfuscation"""
    page = render_html.render_result(example.envelope())
    for html in (page, render_html.to_standalone(page, "https://vendoraudit.org")):
        body = html[html.index("<body>"):]
        assert body.startswith("<body><!--email_off-->") and body.count("<!--email_off-->") == 1
        assert body.rstrip().endswith("<!--/email_off--></body></html>") and body.count("<!--/email_off-->") == 1
        assert not re.search(r"[\w.]@[\w.]+", html[:html.index("<body>")].partition("</style>")[2])


def test_so_does_every_other_page():
    for t in ("form", "loading", "error", "learn_index", "learn_topic", "learn_checks", "learn_maturity", "privacy"):
        src = app.templates.env.loader.get_source(app.templates.env, f"{t}.html")[0]
        assert "<body><!--email_off-->" in src and "<!--/email_off--></body>" in src, t


# ── Where the page came from ─────────────────────────────────────────────────

@pytest.mark.parametrize("redirect, page", [
    ({"final": D, "final_url": f"https://www.{D}/en/home"}, f"https://www.{D}/en/home"),
    ({"final": D}, f"https://{D}/"), ({}, f"https://{D}/")])
def test_relative_addresses_start_at_the_page_itself(redirect, page):
    au = SimpleNamespace(redirect=redirect, audit_domain=D)
    assert scheduler._page_url(au) == page


def test_scripts_are_read_from_where_the_page_loads_them():
    html = '<script src="js/app.js"></script><script src="/x.js"></script>'
    assert [u for u, _kind in ac.site_file_addresses(html, f"https://www.{D}/en/home")] == [
        f"https://www.{D}/en/js/app.js", f"https://www.{D}/x.js"]


# ── Certificate length ───────────────────────────────────────────────────────

@pytest.mark.parametrize("seconds, days", [(90 * 86400 - 1, 90), (90 * 86400, 90), (47 * 86400 - 1, 47), (160 * 3600, 6), (200 * 86400 - 1, 200)])
def test_a_90_day_certificate_is_90_days(seconds, days):
    start = datetime(2026, 11, 14, 13, 27, 34, tzinfo=timezone.utc)
    assert ac.cert_days(start, datetime.fromtimestamp(start.timestamp() + seconds, tz=timezone.utc)) == days


# ── A lookup that failed ─────────────────────────────────────────────────────

@pytest.mark.parametrize("second, outcome", [
    ({"rpki_status": "valid"}, "valid"), ({"rpki_status": None, "error": "prefix-overview: The read operation timed out"}, "valid_so_far"),
    ({"rpki_status": None, "error": "RIPEstat did not answer in time"}, "valid_so_far"),
    ({"rpki_status": None, "error": ac.NOT_ANNOUNCED}, "valid"), ({"rpki_status": "not-found"}, "not-found"),
    ({"rpki_status": "invalid"}, "invalid")])
def test_a_pass_says_when_some_routes_were_not_read(second, outcome):
    assert ac._rpki_worst([{"rpki_status": "valid"}, second]) == outcome


def test_nothing_read_is_still_not_checked():
    assert ac._rpki_worst([{"rpki_status": None, "error": "RIPEstat did not answer in time"}]) == "lookup_failed"


def test_network_table_says_the_lookup_failed():
    _heads, rows = _table(_profile(_redirecting(), OTHER), "network")
    assert ["aspmx.l.google.com", "192.0.2.7", "Lookup failed", "", "Couldn't check"] in rows


# ── Plain HTTP on the name that was typed ────────────────────────────────────

def _found(d, label="HTTP→HTTPS redirect"):
    return next(((f["severity"], f["outcome"]) for f in ac.assess_results(d) if f["label"] == label), None)


def test_the_typed_name_is_asked_over_plain_http():
    c = next(c for c in scheduler.COLLECTORS if c.key == "http_redirect_typed")
    assert c.when(SimpleNamespace(redirected_other_org=True)) and not c.when(SimpleNamespace(redirected_other_org=False))


@pytest.mark.parametrize("typed, site, expected", [
    ("http_available", "https_only", ("high", "redirecting_available")), ("https_only", "https_only", ("pass", "https_only")),
    ("unreachable", "https_only", ("pass", "https_only")), ("http_available", "http_available", ("high", "http_available"))])
def test_one_that_serves_a_page_is_the_same_finding(typed, site, expected):
    d = _redirecting()
    d["http_redirect"] = {"status": site, "start_host": D}
    d["http_redirect_typed"] = {"status": typed, "start_host": OTHER, "detail": "What it said"}
    assert _found(d) == expected
    text = str(audit_records.evidence_for("HTTP→HTTPS redirect", d))
    assert f"http://{OTHER}" in text and "What it said" in text


# ── Two domains, kept apart ──────────────────────────────────────────────────

def test_each_domain_has_its_own_email_and_dns():
    p = _profile(_redirecting(), OTHER)
    titles = {s.id: s.title for s in p.sections}
    assert titles["email"] == f"Email at {OTHER}" and titles["email-target"] == f"Email at {D}"
    assert titles["dns"] == f"DNS at {OTHER}" and titles["dns-target"] == f"DNS at {D}"
    facts = [{r[0]: r[1] for r in _rows(t)} for sid in ("dns", "dns-target")
             for t in next(s for s in p.sections if s.id == sid).parts if isinstance(t, profile.Table) and t.heads[0] == "Item"]
    typed, target = facts
    assert typed["Zone"] == OTHER and "DNSSEC" not in typed and "Certificates allowed from (CAA)" not in typed
    assert target["Zone"] == D and "DNSSEC" in target
    ids = [s.id for s in p.sections] + [t.id for s in p.sections for t in s.parts if isinstance(t, profile.Table) and t.id]
    assert len(ids) == len(set(ids)) and {"txt", "txt-target"} <= set(ids)


def test_a_rating_beside_a_fact_is_about_the_same_domain():
    p = _profile(_redirecting(), OTHER)
    checks = {s.id: {c.check for t in s.parts if isinstance(t, profile.Table) for r in t.rows for cell in r
                     for c in (cell if isinstance(cell, list) else [cell]) if isinstance(c, profile.Cell) and c.check} for s in p.sections}
    assert "DMARC policy" in checks["email"] and not any(c.startswith("redirect target: ") for c in checks["email"] | checks["dns"])
    assert "redirect target: DMARC policy" in checks["email-target"] and "DMARC policy" not in checks["email-target"]


def test_providers_and_services_come_from_both():
    p = _profile(_redirecting(), OTHER)
    roles = {r[0]: r[1] for r in _rows(p.providers)}
    assert roles[f"Receives email for {OTHER}"] == "Google Workspace" and roles[f"DNS for {OTHER}"] == "Bluehost"
    assert f"Receives email for {D}" in roles and f"DNS for {D}" in roles and roles["Website"]
    services = {r[0]: r[2] for r in _rows(p.services)}
    assert f"MX at {OTHER}: aspmx.l.google.com" in services["Google Workspace"] and f"TXT at {OTHER}: docusign=" in services["Docusign"]
    assert any(f" at {D}: " in x for x in services.values())


def test_one_domain_reads_as_before():
    p = _profile(fx.base())
    assert [s.title for s in p.sections if s.id.startswith(("email", "dns"))] == ["Email", "DNS"]
    assert not any(" for " in r[0] for r in _rows(p.providers)) and not any(" at " in r[2] for r in _rows(p.services))


def test_the_reports_draw_both():
    d = _redirecting()
    report = Report(OTHER, D, d, TS)
    md = atr.render_markdown(report)
    assert f"Email at {OTHER}" in md and f"DNS at {D}" in md
    html = render_html._render_profile_html(report, report.records, OTHER, TS, 1200, report.profile)
    ids = re.findall(r' id="([^"]+)"', html)
    assert len(ids) == len(set(ids)) and "profile-email-target" in ids


# ── IT maturity on both ──────────────────────────────────────────────────────

def test_the_redirect_targets_good_signs_count_too():
    d = _redirecting()
    area = next(a for a in maturity.build(profile._Facts(Report(OTHER, D, d, TS))).areas if a.name == "Email control")
    target = [s for s in area.signs if s.check.startswith("redirect target: ")]
    assert any(s.good for s in target)
    assert all(s.text.endswith(", on the redirect target") for s in target)
    assert not any(s.text.endswith("redirect target") for s in area.signs if s not in target)


def test_a_broken_record_only_spoils_its_own_domain():
    d = _redirecting()
    d["redirect_target_spf"] = {**d["redirect_target_spf"], "record_count": 2, "multiple": True, "all_records": ["v=spf1 -all", "v=spf1 ~all"]}
    f = profile._Facts(Report(OTHER, D, d, TS))
    f.outcomes["redirect target: SPF single record"] = "multiple"
    f.severities["redirect target: SPF single record"] = "high"
    signs = next(a for a in maturity.build(f).areas if a.name == "Email control").signs
    assert any(s.good is not False and s.check == "SPF policy" for s in signs)
    assert not any(s.good and s.check == "redirect target: SPF policy" for s in signs)


# ── Software ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("text, name, version", [
    ("All in One SEO (AIOSEO) 5.0.7", "All in One SEO (AIOSEO)", "5.0.7"),
    ("Powered by Slider Revolution 6.6.20 - responsive, Mobile-Friendly", "Slider Revolution", "6.6.20"),
    ("Elementor 3.18.3; features: a; settings: b", "Elementor", "3.18.3"), ("WPML ver:4.6.3 stt:1,4;", "WPML", "4.6.3"),
    ("Drupal 10 (https://www.drupal.org)", "Drupal", "10"), ("Joomla! - Open Source Content Management", "Joomla!", ""),
    ("ASP.NET 4.0.30319", "ASP.NET", "4.0.30319"), ("WordPress", "WordPress", "")])
def test_a_name_and_its_version(text, name, version):
    assert profile._name_and_version(text) == (name, version)


def test_every_generator_tag_is_kept():
    body = b'<html><meta name="generator" content="Big Theme 6.10.6"><meta name="generator" content="Search Plugin 5.0.7"></html>'
    resp = SimpleNamespace(headers={}, _body_chunk=body, text="", url=f"https://{D}/", status_code=200, history=[])
    try:
        stack = ac.check_server_header(D, _cached_response=resp)["stack"]
    except AttributeError:                      # the header object needs more than a dict
        import httpx
        resp.headers = httpx.Headers()
        stack = ac.check_server_header(D, _cached_response=resp)["stack"]
    assert stack[:2] == ["Generator: Big Theme 6.10.6", "Generator: Search Plugin 5.0.7"]
    d = fx.base()
    d["server_header"]["stack"] = stack
    rows = _table(_profile(d), "software")[1]
    assert any(r[:2] == ["Big Theme", "6.10.6"] for r in rows) and any(r[:2] == ["Search Plugin", "5.0.7"] for r in rows)


def test_wordpress_themes_and_plugins():
    html = """<link href="https://a.example/wp-includes/css/x.css?ver=6.9">
<link href="/wp-content/themes/big-theme/style.css?ver=1700000000"><script src="/wp-content/plugins/slider/a.js?ver=6.6.20"></script>
<script src='/wp-content/plugins/plain/a.js?ver=6.9'></script><script src="/wp-content/plugins/two/a.js?ver=1.2.3"></script>
<script src="/wp-content/plugins/two/b.js?x=1&#038;ver=4.5.6"></script><script>var a="https:\\/\\/a.example\\/wp-content\\/plugins\\/inline\\/x.js?ver=2.0.1"</script>"""
    assert page_seen._wordpress(html) == [["theme", "big-theme", None], ["plugin", "inline", "2.0.1"], ["plugin", "plain", None],
                                          ["plugin", "slider", "6.6.20"], ["plugin", "two", None]]
    same = "".join(f'<script src="/wp-content/plugins/p{i}/a.js?ver=3.2.1"></script>' for i in range(3))
    assert [v for _k, _f, v in page_seen._wordpress(same)] == [None] * 3          # the site's own number, on all of them


def test_a_site_builders_credit_and_a_hosting_companys_header():
    d = fx.base()
    d["page_contents"] = {**(d.get("page_contents") or d.get("page_signals")), "seen": {
        "built_by": page_seen._credit(SimpleNamespace(anchors=["/a", "https://connect.civicplus.com/referral"])),
        "wordpress": [["plugin", "slider", "6.6.20"]]}}
    d.pop("page_signals", None)
    home = d["server_header"]["final_url"]
    d["transcript"] = {"http": [{"url": home, "status": 200, "headers": [["host-header", "c2hhcmVkLmJsdWVob3N0LmNvbQ=="]]}]}
    p = _profile(d)
    roles = {r[0]: r[1:] for r in _rows(p.providers)}
    assert roles["Website platform"][0] == "CivicPlus" and roles["Website hosting"][0] == "Bluehost (shared hosting)"
    assert "shared.bluehost.com" in roles["Website hosting"][1]
    assert _table(p, "software", "WordPress")[1] == [["slider", "Plugin", "6.6.20"]]
    for bad in ("not base64!", "/////w==", "", "aGVsbG8gd29ybGQh"):
        d["transcript"]["http"][0]["headers"] = [["host-header", bad]]
        assert profile._host_header(profile._Facts(Report(D, D, d, TS))) == ""


# ── Tidying ──────────────────────────────────────────────────────────────────

def test_only_redirects_to_the_home_page_are_listed():
    d = fx.base()
    d["transcript"] = {"http": [{"url": u, "status": s, "headers": [["location", to]] if to else []} for u, s, to in (
        (f"http://{D}", 301, f"https://{D}/"), (f"https://{D}/", 302, "/en/home"), (f"https://{D}/en/home", 301, f"https://www.{D}/en/home"),
        (f"https://{D}/security.txt", 301, f"https://www.{D}/security.txt"), (f"https://{D}/js/app.js", 301, f"https://www.{D}/js/app.js"),
        (f"https://www.{D}/en/home", 200, None))]}
    heads, rows = _table(_profile(d), "website", "Redirects")
    assert [r[0] for r in rows] == [f"http://{D}", f"https://{D}/", f"https://{D}/en/home"]


def test_a_key_the_parent_never_lists_is_not_a_fault():
    d = fx.base()
    key = "AwEAAc" + "A" * 80 + "=="
    d["transcript"] = {"dns": [
        {"type": "DNSKEY", "name": D, "answers": [f"257 3 13 {key[:88]}", f"256 3 13 {key[:84]}AAAA"]},
        {"type": "DS", "name": D, "answers": []}]}
    d["ns_soa"] = {**(d.get("ns_soa") or {}), "zone": D}
    got = _table(_profile(d), "dns", "DNSSEC keys")
    assert got and {r[1]: r[-1] for r in got[1]} == {"Signs the keys": "No", "Signs the records": "Not needed"}


@pytest.mark.parametrize("own, shown", [("en-US", ["es", "es-mx"]), ("", ["en", "en-us", "es", "es-mx"]), ("fr", ["en", "en-us", "es", "es-mx"])])
def test_other_languages_are_other_ones(own, shown):
    f = profile._Facts(Report(D, D, fx.base(), TS))
    facts = profile._page_seen(f, {"languages": ["en", "en-us", "es", "es-mx"]}, own)[0]
    assert dict(_rows(facts))["Other languages"] == f"{len(shown)}: {', '.join(shown)}"


@pytest.mark.parametrize("days, text", [(1, "1 day"), (89, "89 days"), (729, "729 days"), (2937, "About 8 years"), (730, "About 2 years")])
def test_far_dates_are_in_years(days, text):
    assert profile._apart(days) == text


def test_serial_numbers_that_are_dates():
    blue = ["ns1.bluehost.com"]
    assert str(profile._serial_day("126102713", blue)[0]) == "2026-10-27"
    assert profile._serial_day("126102713", ["ns1.other.example"])[0] is None
    assert str(profile._serial_day("2026102701", [])[0]) == "2026-10-27"
    assert profile._serial_day("126992713", blue)[0] is None and profile._serial_day("42", blue)[0] is None


def test_a_column_nobody_fills_is_left_out():
    t = profile._trim(profile.Table(("A", "B", "C"), [("x", "", "1"), ("y", None, "2")], "T", id="t"))
    assert t.heads == ("A", "C") and t.rows == [("x", "1"), ("y", "2")] and t.id == "t"
    two = profile.Table(("A", "B"), [("x", "")])
    assert profile._trim(two) is two


def test_ipv6_addresses_of_mail_servers_are_shown():
    d = fx.base()
    d["mx"] = {"entries": [{"host": "mx.example", "priority": 1}], "mx_hosts": {"mx.example": {
        "v4": [f"192.0.2.{i}" for i in range(1, 7)], "v6": ["2001:db8::1", "2001:db8::2"]}}}
    cell = _table(_profile(d), "email", "Mail servers")[1][0][2]
    assert "2001:db8::1, 2001:db8::2" in cell and "192.0.2.4" in cell and "192.0.2.5" not in cell and cell.endswith("and 2 more")


def test_page_searches_cannot_stall():
    import time
    for bad in ("/wp-content/plugins/a/" * 60000, "/wp-includes/" * 90000, "/wp-content/plugins/a/x?" * 50000,
                "/wp-content/plugins/" + "a" * 2_000_000, ("/wp-content/plugins/a/x?" + "ver" * 30) * 20000):
        t = time.monotonic()
        page_seen._wordpress(bad)
        assert time.monotonic() - t < 2
    t = time.monotonic()
    profile._name_and_version("a " * 5000)
    profile._name_and_version("1" * 200 + " " * 200)
    assert time.monotonic() - t < 1
