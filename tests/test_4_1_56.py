"""4.1.56: Full details says what the facts come to: domains that look
connected, one company doing several jobs, headers and policies in words."""
import copy
from datetime import date

import evidence_fixtures as fx
import pytest

from vendor_audit import audit_checks as ac
from vendor_audit import audit_txt_report as atr
from vendor_audit import explain, profile, scheduler, services
from vendor_audit.report import Report
from vendor_audit.web import render_html

D, OTHER, TS = "sample-vendor.example", "sample-group.example", "2026-12-23T16:00:00Z"


def _plain(cell):
    if isinstance(cell, list):
        return "".join(_plain(c) for c in cell if c)
    return cell.text if isinstance(cell, profile.Cell) else str(cell or "")


def _build(d, typed=D, site=D):
    return profile.build(Report(typed, site, d, TS))


def _table(p, sid, caption=""):
    s = next((s for s in p.sections if s.id == sid), None)
    t = next((t for t in s.parts if isinstance(t, profile.Table) and t.caption.startswith(caption)), None) if s else None
    return [[_plain(c) for c in row] for row in t.rows] if t else None


def _facts(p, sid):
    s = next(s for s in p.sections if s.id == sid)
    return {_plain(r[0]): _plain(r[1]) for t in s.parts if isinstance(t, profile.Table) and len(t.heads) == 2 for r in t.rows}


# ── Domains that look connected ──────────────────────────────────────────────

def _links(d, **kw):
    return dict(_table(_build(d, **kw), "together", "Other domains") or [])


def test_other_domains_and_why():
    d = fx.base()
    assert _links(d) == {}
    d["tls"]["cert_san_names"] = [D, f"www.{D}", "www.sample-sister.example", "abc.mybluehost.me", "sni.cloudflaressl.com"]
    d["dmarc"] = {**d["dmarc"], "rua": ["mailto:a@sample-sister.example!10m", "mailto:b@ag.dmarcian.com"], "ruf": ["mailto:c@sample-it.example"]}
    d["security_txt"] = {**d["security_txt"], "contact": ["mailto:x@sample-it.example", "https://hackerone.com/sample"]}
    got = _links(d)
    assert got["sample-sister.example"] == "The website's certificate covers it too; DMARC reports are set to go to it"
    assert got["sample-it.example"] == "DMARC failure reports are set to go to it; security.txt gives it as the contact"
    assert not {"mybluehost.me", "cloudflaressl.com", "dmarcian.com", D} & set(got)


def test_a_certificate_strangers_share_connects_nobody():
    d = fx.base()
    d["tls"]["cert_san_names"] = [D] + [f"www.stranger{i}.example" for i in range(profile.MAX_OTHER_DOMAINS + 1)]
    assert _links(d) == {}


def test_a_redirects_target_and_what_leads_back():
    d = fx.base()
    d["redirect"] = {**d["redirect"], "redirected": True, "original": OTHER, "final": D}
    for k in ("dmarc", "ns_health", "infra_routing", "mx", "spf"):
        d["redirect_target_" + k] = copy.deepcopy(d[k])
    d["redirect_target_dmarc"]["rua"] = [f"mailto:a@{OTHER}"]
    d["dmarc"] = {**d["dmarc"], "rua": [f"mailto:a@{OTHER}"]}
    d["tls"]["cert_san_names"] = [D, OTHER]
    assert _links(d, typed=OTHER) == {D: f"Visitors to this domain are sent there; Its certificate covers {OTHER} too; Its DMARC reports are set to go to {OTHER}"}


# ── One company, several jobs ────────────────────────────────────────────────

@pytest.mark.parametrize("asn, ns, mx, expected", [
    (13335, "a.ns.cloudflare.com", "x.mail.protection.outlook.com",
     [["Cloudflare", "Website, DNS", "The website and DNS can stop together, and without DNS no email arrives either"]]),
    (13335, "a.ns.cloudflare.com", "route1.mx.cloudflare.net",
     [["Cloudflare", "Website, Incoming email, DNS", "The website, incoming email and DNS can all stop together"]]),
    (8075, "ns1.bluehost.com", "x.mail.protection.outlook.com",
     [["Microsoft", "Website, Incoming email", "The website and incoming email can stop together"]]),
    (64496, "ns-cloud-a1.googledomains.com", "aspmx.l.google.com",
     [["Google", "Incoming email, DNS", "Incoming email and DNS can stop together, and without DNS nobody can reach the website either"]]),
    (13335, "ns1.bluehost.com", "x.mail.protection.outlook.com",
     [["The website, incoming email and DNS", "Each with a different company, so one outage shouldn't stop all three"]])])
def test_what_one_outage_takes_down(asn, ns, mx, expected):
    d = fx.base()
    d["ip_routing"]["v4"]["asn"] = asn
    d["server_header"]["cdn"] = None
    d["ns_health"]["ns_list"] = [ns]
    d["mx"]["entries"] = [{"host": mx, "priority": 1}]
    assert _table(_build(d), "together", "One company") == expected


def test_without_email_there_is_less_to_compare():
    d = fx.base()
    d["mx"] = {"entries": [], "null_mx": True}
    assert _table(_build(d), "together", "One company") is None


# ── Who else sends from the same addresses ───────────────────────────────────

def _spf(tree, total):
    d = fx.base()
    d["spf"].update(lookup_tree=tree, ipv4_addresses=total)
    return _facts(_build(d), "email").get("Shared with other senders")


def test_shared_senders():
    ms, own = {"term": "include:spf.protection.outlook.com", "ipv4": 458752}, {"term": "include:_spf.sample-vendor.example", "ipv4": 95}
    assert _spf([ms, own], 460897).startswith("99.5% of them belong to Microsoft 365, whose other customers send from them too.")
    assert _spf([ms], 458752).startswith("All of them")
    assert _spf([own], 95) is None and _spf([{"term": "include:spf-00aa.pphosted.com", "ipv4": 9}], 9) is None
    inside = {"term": "include:_spf.sample-vendor.example", "ipv4": 458752, "children": [ms]}
    assert _spf([inside], 458752).startswith("All of them belong to Microsoft 365")
    assert _spf([ms, {"term": "include:amazonses.com", "ipv4": 0}], 458753).startswith("99.9% of them belong to Microsoft 365 and Amazon SES")
    assert all(services.by_suffix(h, services.SENDERS) for h in services.SHARED_SENDERS)


# ── Headers and policies in words ────────────────────────────────────────────

def test_csp_in_words():
    rules = explain.csp_rules("default-src 'self'; script-src 'self' 'unsafe-inline' 'nonce-abc' https://a.example; img-src * data:; object-src 'none';"
                              " style-src 'unsafe-inline'; upgrade-insecure-requests; report-uri /x; script-src 'none'; made-up x;"
                              " font-src a.example b.example c.example d.example e.example; frame-src")
    got = {name: allows for name, _covers, allows in rules}
    assert got["default-src"] == "This site" and got["object-src"] == "Nothing" and got["frame-src"] == "Nothing"
    assert got["script-src"] == "This site, code written in the page, code with this visit's one-time number and https://a.example"
    assert got["img-src"] == "Any site and data in the address itself (data:)" and got["style-src"] == "Styles written in the page"
    assert got["font-src"] == "a.example, b.example, c.example and 2 more sites"
    assert got["upgrade-insecure-requests"] == "Loaded over HTTPS instead" and "report-uri" not in got
    assert next(c for n, c, _a in rules if n == "made-up") == "Not a rule browsers know"
    assert explain.csp_rules(None) == [] and explain.csp_rules(" ; ;") == []


def test_permissions_in_words():
    policy = ac.parse_permissions_policy('camera=(), geolocation=(self), microphone=(), usb=(self "https://a.example"), autoplay=*')
    assert explain.permissions(policy) == [("Features turned off", "camera, microphone"), ("Features only this site may use", "location"),
                                           ("Features for this site and https://a.example", "USB devices"),
                                           ("Features open to any site", "playing media by itself")]
    assert explain.permissions(None) == []


@pytest.mark.parametrize("value, browser, shared", [
    ("max-age=7200", "For 2 hours", None), ("public, max-age=30, s-maxage=60,no-transform", "For 30 seconds", "For 1 minute"),
    ("no-store, no-cache, must-revalidate", "Never", None), ("no-cache", "Yes, but they check with the site before each use", None),
    ("private, max-age=0", "Yes, but they check with the site before each use", "Never"),
    ("max-age=600, s-maxage=0", "For 10 minutes", "Yes, but they check with the site before each use"),
    ("", "Not said, so browsers decide", None), (None, "Not said, so browsers decide", None), ("public", "Not said, so browsers decide", None),
    ("max-age=" + "9" * 5000, "Not said, so browsers decide", None)])
def test_caching_in_words(value, browser, shared):
    assert explain.caching(value, profile._span) == (browser, shared)


def test_referrer_in_words():
    assert explain.referrer("no-referrer, strict-origin-when-cross-origin").startswith("Only the site's name")
    assert explain.referrer("same-origin") == "Nothing" and explain.referrer("made-up") is None and explain.referrer(None) is None


def test_headers_section():
    d = fx.base()
    home = d["server_header"]["final_url"]
    d["server_header"].update(csp="script-src 'self'", permissions_policy="camera=()", referrer_policy="same-origin", cache_control="max-age=7200", cdn=None)
    d["hsts"] = {"present": True, "max_age": 31536000, "includes_subdomains": True, "preloaded": True, "preloaded_via": D}
    d["transcript"] = {"http": [{"url": home, "status": 200, "headers": [["X-Jetpack-Boost-Cache", "hit"], ["p3p", "x"], ["x-azure-ref", "1"]]}]}
    p = _build(d)
    facts = _facts(p, "headers")
    assert facts["HTTPS required (HSTS)"] == "For 365 days, subdomains too" and facts["On browsers' built-in HTTPS list"] == "Yes"
    assert facts["Features turned off"] == "camera" and facts["What a link tells other sites"] == "Nothing"
    assert facts["Visitors' browsers may keep the page"] == "For 2 hours"
    assert _table(p, "headers", "The security policy (CSP), rule by rule") == [["script-src", "Scripts", "This site"]]
    assert [r[1] for r in _table(p, "headers", "What other headers")] == ["Jetpack Boost", "Azure Front Door", "Outdated"]
    d["server_header"]["cdn"] = "Azure Front Door"
    assert "Azure Front Door" not in [r[1] for r in _table(_build(d), "headers", "What other headers")]


# ── Email, CAA, dates and names ──────────────────────────────────────────────

def test_failure_reports_name_their_reader():
    d = fx.base()
    d["dmarc"] = {**d["dmarc"], "ruf": [f"mailto:fail@{D}", "mailto:x@ruf.agari.com"]}
    s = next(s for s in _build(d).sections if s.id == "email")
    row = next([_plain(c) for c in r] for t in s.parts if isinstance(t, profile.Table) for r in t.rows if r[0] == "Failure reports")
    assert row == ["Failure reports", f"fail@{D}, x@ruf.agari.com", "The vendor itself, Fortra Agari. These can include parts of real emails"]


def test_caa_in_words():
    d = fx.base()
    d["caa"] = {"present": True, "records": ["x"], "issue": ["letsencrypt.org"], "issue_wild": [";"], "iodef": ["mailto:sec@" + D], "inherited_from": "up.example"}
    facts = _facts(_build(d), "dns")
    assert facts["Wildcard certificates from"] == "No one" and facts["Told when a request is refused"] == "sec@" + D
    assert facts["CAA records come from"] == "up.example"
    d["caa"].update(issue_wild=["digicert.com; x=1"], iodef=[], inherited_from=None)
    facts = _facts(_build(d), "dns")
    assert facts["Wildcard certificates from"] == "digicert.com" and facts["Told when a request is refused"] == "No one" and "CAA records come from" not in facts


@pytest.mark.parametrize("issued, expires, due", [
    ("2026-11-14", "2027-02-12", "2027-01-13"), ("2026-12-22", "2027-02-20", "2027-01-31"), ("2026-12-20", "2026-12-26", "2026-12-23"),
    ("2026-01-01", "2026-07-20", None), ("2026-01-02", "2026-01-01", None)])
def test_when_the_next_certificate_is_due(issued, expires, due):
    got = explain.renewal_day(date.fromisoformat(issued), date.fromisoformat(expires))
    assert (got.isoformat() if got else None) == due


def test_the_dates_table_has_it():
    d = fx.base()
    d["tls"].update(cert_issued="2026-11-14", cert_expires="2027-02-12", cert_lifetime_days=90)
    row = next(r for r in _table(_build(d), "dates") if "Next website certificate" in r[2])
    assert row[:3] == ["January 13, 2027", "21 days after", "Next website certificate probably due"] and "lasts 90 days" in row[3]
    d["tls"].update(cert_issued="2026-10-01", cert_expires="2026-12-30")
    assert any(r[2] == "Next website certificate was probably due" for r in _table(_build(d), "dates"))


@pytest.mark.parametrize("banner, name", [
    ("220 BY1.mail.protection.outlook.com Microsoft ESMTP MAIL Service ready at Thu, 24 Dec 2026 01:49:14 +0000 [08DF]",
     "BY1.mail.protection.outlook.com Microsoft ESMTP MAIL Service"),
    ("220 mx.example ESMTP Exim 4.97.1 Thu, 24 Dec 2026 01:49:14 +0000", "mx.example ESMTP Exim 4.97.1"),
    ("220-mx.example ESMTP Postfix (Debian)", "mx.example ESMTP Postfix (Debian)"), (None, ""), ("220 ", "")])
def test_what_a_mail_server_calls_itself(banner, name):
    assert explain.greeting(banner) == name


def test_ssl_labs_grades():
    d = fx.base()
    d["ssl_labs"] = {"worst_grade": "B", "grades": ["A", "B"], "test_time_ms": 1764547200000}
    assert _facts(_build(d), "tls")["SSL Labs grade for each address"] == "A, B, tested December 1, 2025"


# ── The two new lookups ──────────────────────────────────────────────────────

def test_microsofts_names(monkeypatch):
    chains = {"autodiscover": (["autodiscover.outlook.com", "x.ha.office365.com"], "ok"), "enterpriseregistration": (["elsewhere.example"], "ok"),
              "enterpriseenrollment": ([], "error")}
    monkeypatch.setattr(ac, "_cname_chain", lambda name, max_hops=8: chains[name.split(".")[0]])
    monkeypatch.setattr(ac, "resolve", lambda name, rtype, **_k: ["100 1 5061 sipfed.online.lync.com."] if rtype == "SRV" else [])
    got = ac.check_ms_setup(D)
    assert [n[:3] for n in got["names"]] == [["autodiscover", "CNAME", "autodiscover.outlook.com"], ["_sipfederationtls._tcp", "SRV", "sipfed.online.lync.com"]]
    assert got["error"] == "enterpriseenrollment: the lookup failed"
    d = fx.base()
    d["ms_setup"] = got
    p = _build(d)
    assert [r[1] for r in _table(p, "dns", "Set up for Microsoft")] == ["Microsoft 365", "Microsoft Teams"]
    assert {_plain(r[0]): _plain(r[1]) for r in p.services.rows}["Microsoft Teams"] == "Chat with other organizations"


def test_a_name_that_only_looks_like_microsofts(monkeypatch):
    monkeypatch.setattr(ac, "_cname_chain", lambda name, max_hops=8: (["notoutlook.com", "outlook.com.evil.example"], "ok"))
    monkeypatch.setattr(ac, "resolve", lambda *a, **_k: ["bad"])
    assert ac.check_ms_setup(D)["names"] == []


def test_the_websites_reverse_name(monkeypatch):
    answers = {"A": ["10.0.0.1", "93.184.215.14", "93.184.215.15"], "AAAA": []}
    monkeypatch.setattr(ac, "resolve", lambda name, rtype, **_k: answers[rtype])
    monkeypatch.setattr(ac, "_reverse_dns", lambda a: {"address": a, "name": "box35.bluehost.com", "confirmed": True})
    got = ac.check_site_names(D)
    assert got == {"names": [{"address": "93.184.215.14", "name": "box35.bluehost.com", "confirmed": True}]}
    d = fx.base()
    d["site_names"] = got
    d["server_header"].update(x_powered_by=None)
    p = _build(d)
    assert ["Website hosting", "Bluehost", "93.184.215.14 goes by box35.bluehost.com in reverse DNS"] in [[_plain(c) for c in r] for r in p.providers.rows]
    assert _facts(p, "network")["Website's reverse DNS name"] == "box35.bluehost.com"
    d["site_names"] = {"names": [{"address": "93.184.215.14", "name": None, "confirmed": False}]}
    assert _facts(_build(d), "network")["Website's reverse DNS name"] == "None"
    d["site_names"]["names"][0]["confirmed"] = None
    assert "Website's reverse DNS name" not in _facts(_build(d), "network")


def test_nothing_new_goes_to_the_website():
    """Both are DNS lookups, and neither is a check with a rating."""
    keys = {c.key for c in scheduler.COLLECTORS}
    assert {"ms_setup", "site_names", "redirect_target_ms_setup"} <= keys
    src = open(ac.__file__, encoding="utf-8").read()
    body = src[src.index("def check_ms_setup("):src.index("def mail_srv_outcome(")]
    assert "http" not in body.replace("https://", "").lower() and "robots.txt" not in src


# ── The page ─────────────────────────────────────────────────────────────────

def test_it_comes_first_and_both_reports_have_it():
    d = fx.base()
    d["tls"]["cert_san_names"] = [D, "sample-sister.example"]
    report = Report(D, D, d, TS)
    assert report.profile.sections[0].id == "together"
    html = render_html._render_profile_html(report, report.records, D, TS, 1200, report.profile)
    assert 'id="profile-together"' in html and "sample-sister.example" in html
    assert "How it fits together" in atr.render_markdown(report)


def test_hostile_text_is_only_text():
    d = fx.base()
    bad = "<script>alert(1)</script>"
    d["server_header"].update(csp=f"script-src {bad}; {bad} x", permissions_policy=f'camera=("{bad}")', cache_control=bad, referrer_policy=bad)
    d["dmarc"] = {**d["dmarc"], "ruf": [bad, "mailto:" + bad]}
    d["caa"] = {"present": True, "records": [bad], "issue": [bad], "issue_wild": [bad], "iodef": [bad]}
    d["ms_setup"] = {"names": [["autodiscover", "CNAME", bad, "Microsoft 365", "x"]]}
    d["site_names"] = {"names": [{"address": "1.1.1.1", "name": bad, "confirmed": True}]}
    report = Report(D, D, d, TS)
    assert bad not in render_html._render_profile_html(report, report.records, D, TS, 1200, report.profile)
