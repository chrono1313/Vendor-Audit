"""4.1.58: Full details opens with a summary and one line per subject, with
a search box, and a saved copy arrives as it was made."""
import copy
import re
from datetime import date, timedelta

import evidence_fixtures as fx
import pytest
from test_4_1_54 import OTHER, _redirecting

from vendor_audit import audit_txt_report as atr
from vendor_audit import profile
from vendor_audit.report import Report
from vendor_audit.web import render_html

D, TS = "sample-vendor.example", "2026-12-23T16:00:00Z"


def _later(day, days):
    """`day` moved by `days`, as the report writes it. The example's dates move with today's."""
    d = date.fromisoformat(day) + timedelta(days=days)
    return f"{d:%B} {d.day}, {d.year}"


def _plain(cell):
    if isinstance(cell, list):
        return "".join(_plain(c) for c in cell if c)
    return cell.text if isinstance(cell, profile.Cell) else str(cell or "")


def _build(d, typed=D):
    return Report(typed, D, d, TS).profile


def _out(d, **kw):
    return [_plain(x) for x in _build(d, **kw).stands_out]


def _sums(d):
    return {s.id: s.summary for s in _build(d).sections}


def _page(d):
    page = render_html.render_result({"ok": True, "domain": D, "audit_domain": D, "results": d, "timestamp": TS, "duration_ms": 1800})
    return page[page.index('<section class="profile"'):page.index('<section class="block reference')]


# ── What stands out ──────────────────────────────────────────────────────────

def _cloudflare():
    d = fx.base()
    d["ip_routing"]["v4"]["asn"], d["server_header"]["cdn"], d["ns_health"]["ns_list"] = 13335, "Cloudflare", ["a.ns.cloudflare.com"]
    return d


def test_what_stands_out():
    d = _cloudflare()
    d["spf"].update(lookup_tree=[{"term": "include:spf.protection.outlook.com", "ipv4": 458752}], ipv4_addresses=458753)
    d["ms_setup"] = {"names": [["enterpriseenrollment", "CNAME", "enterpriseenrollment.manage.microsoft.com", "Microsoft Intune", "Managing staff devices"]]}
    d["tls"]["cert_san_names"] = [D, "www.sample-sister.example"]
    assert _out(d) == [
        "Cloudflare runs the website and DNS, so they can stop together",
        "No longer supported: PHP 7.4.33 (ended November 28, 2022)",
        "99.9% of the IPv4 addresses allowed to send email from this domain are shared with its email services' other customers",
        "1 other domain looks connected: sample-sister.example",
        "Set up to manage staff devices with Microsoft Intune",
        f"The next website certificate is probably due {_later(d['tls']['cert_expires'], -30)}"]


def test_a_shared_company_that_does_not_stop_both(monkeypatch):
    monkeypatch.setattr(profile, "_stops", lambda f, name, jobs: "Its nameservers are on another company's network")
    assert "Cloudflare runs the website and DNS" in _out(_cloudflare())


def test_few_shared_addresses_do_not_stand_out():
    d = fx.base()
    d["spf"].update(lookup_tree=[{"term": "include:spf.protection.outlook.com", "ipv4": 40}], ipv4_addresses=100)
    assert not any("IPv4 addresses" in x for x in _out(d))


def test_a_refused_page_a_redirect_and_an_ended_certificate():
    d = fx.base()
    d["server_header"]["bot_challenge"] = "Cloudflare"
    d["tls"]["cert_expires"] = "2026-12-01"
    got = _out(d)
    assert got[0] == "A bot check answered instead of the site, so its page and headers aren't shown"
    assert got[-1] == "The website's certificate ended December 1, 2026"
    assert _sums(d)["website"].startswith("A bot check answered instead of the site")
    assert _out(_redirecting(), typed=OTHER)[0] == f"Visitors are sent to {D}"


def test_nothing_stands_out_and_nothing_breaks():
    p = _build({})
    assert p.stands_out == [] and "What stands out" not in _page({"_scan": {}})


# ── Each subject's line ──────────────────────────────────────────────────────

def test_every_section_has_its_line():
    assert all(_sums(fx.base()).values())


@pytest.mark.parametrize("change, sid, expected", [
    (lambda d: d["dmarc"].update(policy="reject", pct=50), "email", "mailhost.example. DMARC is p=reject for 50% of fake email. No MTA-STS"),
    (lambda d: d["dmarc"].update(policy="reject", testing=True), "email", "mailhost.example. DMARC is p=reject, in test mode. No MTA-STS"),
    (lambda d: d["dmarc"].update(policy="none", pct=50), "email", "mailhost.example. Fake email is delivered (DMARC). No MTA-STS"),
    (lambda d: d.update(mx={"entries": [], "null_mx": True}), "email", "Doesn't receive email. Fake email goes to spam (DMARC)"),
    (lambda d: d.update(mta_sts={"error": "timeout"}, dmarc={"error": "timeout"}), "email", "mailhost.example"),
    (lambda d: d.update(caa={"error": "timeout"}), "dns", "dnshost.example. DNSSEC is off. 3 text records"),
    (lambda d: d["http_redirect"].update(status="http_available", redirect_codes=[]), "website", "HTTP/2, answered in 214 ms. Answers without encryption too"),
    (lambda d: d["www_apex_unified"].update(www_final="www." + D), "website", "HTTP/2, answered in 214 ms"),
    (lambda d: d["http_redirect_other"].update(status="unreachable", final_url=None), "website",
     "HTTP/2, answered in 214 ms. Every way in leads to one secure address"),
    (lambda d: d["http_redirect_other"].update(final_url="https://elsewhere.example/"), "website", "HTTP/2, answered in 214 ms"),
    (lambda d: d["tls_legacy"].update(null_cipher="accepted", pq="accepted"), "tls",
     "TLS 1.3 with post-quantum key exchange. Still accepts CBC ciphers and unencrypted connections"),
    (lambda d: d["server_header"].update(cookies=[]), "headers", "HTTPS required for 365 days. No security policy (CSP). No cookies"),
    (lambda d: d["page_signals"].update(meta_csp="default-src 'self'"), "headers", "HTTPS required for 365 days. A security policy (CSP). 2 cookies"),
    (lambda d: d["security_txt"].update(expires="2025-01-01T00:00:00Z"), "files", "security.txt, which expired January 1, 2025"),
])
def test_the_line_says_what_is_inside(change, sid, expected):
    d = copy.deepcopy(fx.base())
    change(d)
    assert _sums(d)[sid] == expected


def test_a_mail_server_named_by_address():
    d = fx.base()
    d["mx"]["entries"] = [{"host": "198.51.100.25", "priority": 1}]
    assert _sums(d)["email"].startswith("198.51.100.25. ")
    assert profile._org("2001:db8::1") == "2001:db8::1" and profile._org("mx.a.example") == "a.example"


# ── The page ─────────────────────────────────────────────────────────────────

def test_the_count_beside_a_line_is_the_findings_inside_it():
    html = _page(fx.base())
    for block in re.findall(r'<details class="pf-line".*?(?=<details class="pf-line"|</section>)', html, re.S):
        said = {sev: int(n) for sev, n in re.findall(r'<span class="sev-badge sev-(\w+)">(\d+) \w+</span>', block)}
        linked = {}
        for sev, check in re.findall(r'<a class="sev-badge sev-(\w+) pf-badge" href="#check-([\w-]+)"', block) + [
                (s, c) for c, s in re.findall(r'<a class="pf-finding" href="#check-([\w-]+)"><span class="dot seg-(\w+)"', block)]:
            if sev in ("critical", "high", "medium", "low"):
                linked.setdefault(sev, set()).add(check)
        assert said == {sev: len(checks) for sev, checks in linked.items()}
    rows = html.count("<tr data-f>")
    assert rows and f"With a finding<span>{rows}</span>" in html


def test_passed_headers_are_left_to_all_checks():
    html, md = _page(fx.base()), atr.render_markdown(Report(D, D, fx.base(), TS))
    table = html[html.index("Security headers with a finding"):html.index("What the headers come to")]
    assert "Content-Security-Policy" in table and "X-Content-Type-Options" not in table
    assert "**Security headers**" in md, "the text report keeps every row"


def test_markup_of_the_lines():
    html = _page(fx.base())
    assert html.count('<details class="pf-line"') == len(_build(fx.base()).sections) + 2
    assert not re.search(r'<details class="pf-line"[^>]* open', html), "they start closed"
    assert html.count("<details") == html.count("</details>") and html.count("<div") == html.count("</div>")
    ids = re.findall(r' id="([^"]+)"', html)
    assert len(ids) == len(set(ids)) and {"profile-providers", "profile-standout", "profile-everything", "profile-evidence"} <= set(ids)


def test_hostile_text_stays_text():
    d = fx.base()
    d["ns_health"]["ns_list"] = ["ns1.<img src=x>.example"]
    d["tech_eol"]["techs"][0]["version"] = "<script>1"
    html = _page(d)
    assert "<img" not in html and "<script>1" not in html


# ── A saved copy ─────────────────────────────────────────────────────────────

def test_rocket_loader_leaves_the_script_alone():
    """Cloudflare's marker has to come before src (its Rocket Loader page says so)."""
    page = render_html.render_result({"ok": True, "domain": D, "audit_domain": D, "results": fx.base(), "timestamp": TS, "duration_ms": 1})
    scripts = re.findall(r"<script\b[^>]*>", page)
    assert all('data-cfasync="false"' in s and s.index("cfasync") < (s.find("src=") % 999) for s in scripts), scripts
    saved = render_html.to_standalone(page, "https://vendoraudit.org")
    assert all('data-cfasync="false"' in s and "src=" not in s for s in re.findall(r"<script\b[^>]*>", saved))
