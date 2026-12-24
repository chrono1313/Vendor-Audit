"""4.1.52: more on Full details, from what audits already save and already receive.

Nothing here is rated, and nothing new is requested."""
import base64
import copy
import subprocess

import evidence_fixtures as fx
import pytest

from vendor_audit import audit_checks as ac
from vendor_audit import audit_txt_report as atr
from vendor_audit import page_seen, profile, services
from vendor_audit.report import Report
from vendor_audit.web import render_html

D, TS = "sample-vendor.example", "2026-12-23T16:00:00Z"


def _plain(cell):
    if isinstance(cell, list):
        return "".join(_plain(c) for c in cell if c)
    return cell.text if isinstance(cell, profile.Cell) else str(cell or "")


def _section(d, sid):
    return next((s for s in profile.build(Report(D, D, d, TS)).sections if s.id == sid), None)


def _table(d, sid, caption):
    """The rows of the table whose caption starts with `caption`, as text, or None."""
    s = _section(d, sid)
    t = next((t for t in s.parts if isinstance(t, profile.Table) and t.caption.startswith(caption)), None) if s else None
    return [[_plain(c) for c in row] for row in t.rows] if t else None


def _with_http(*entries):
    d = copy.deepcopy(fx.base())
    d["transcript"] = {**(d.get("transcript") or {}), "http": [
        {"url": u, "method": "GET", "status": s, "version": "HTTP/2", "headers": [list(h) for h in headers]} for u, s, headers in entries]}
    return d


# ── The home page ────────────────────────────────────────────────────────────

PAGE = """<!DOCTYPE html><html lang="en"><head><title>Sample</title>
<meta name="description" content="Fiber internet,  statewide."><meta property="og:site_name" content="Sample Vendor">
<meta name="author" content="Pat Person">
<link rel="alternate" hreflang="es" href="/es/"><link rel="alternate" hreflang="x-default" href="/">
<link rel="alternate" type="application/rss+xml" href="/feed">
<script type="application/ld+json">{"@context":"https://schema.org","@graph":[{"@type":"WebSite","name":"No"},
{"@type":["LocalBusiness"],"name":"Sample Vendor, Inc.","telephone":"+1-555-0100"}]}</script>
<script>(function(w,d){d.src='https://www.googletagmanager.com/gtm.js?id='+i})(window,document,'script','dataLayer','GTM-ABC1234');</script>
<script>fbq('init', '1234567890');</script></head><body>
<a href="/about">About</a> <a href="https://www.sample-vendor.example/x">Us</a>
<a href="https://portal.sample-vendor.example/login">Sign in</a> <a href="//status.sample-vendor.example">Status</a>
<a href="https://partner.example.com/a">P</a> <a href="https://partner.example.com/b">P</a>
<a href="https://www.facebook.com/samplevendor/photos/1">F</a> <a href="https://www.facebook.com/sharer/sharer.php?u=x">Share</a>
<a href="https://www.linkedin.com/company/sample/">L</a> <a href="https://www.linkedin.com/in/pat-person">Pat</a>
<a href="https://play.google.com/store/apps/details?id=example.app&hl=en">App</a> <a href="https://www.youtube.com/watch?v=abc">Video</a>
<a href="mailto:pat@sample-vendor.example">Mail</a> <a href="tel:+15550100">Call</a> <a href="http://[bad">Bad</a>
<form action="https://forms.other.example.net/submit?id=1" method="post"><input name="q"></form>
<form action="/login" method="post"><input type="password" name="p"></form>
<footer>© 2015–2024 Sample Vendor</footer></body></html>"""


def _seen(html=PAGE, url=f"https://www.{D}/"):
    return ac.check_page_security_signals(html, url, D)["seen"]


def test_what_the_page_links_to():
    s = _seen()
    assert s["own_sites"] == [["portal.sample-vendor.example", 1], ["status.sample-vendor.example", 1]]
    assert s["other_sites"] == [["partner.example.com", 2]] and s["other_sites_total"] == 1
    assert s["profiles"] == [["Facebook", "facebook.com/samplevendor"], ["LinkedIn", "linkedin.com/company/sample"],
                             ["Google Play", "play.google.com/store/apps/details?id=example.app"]]


def test_people_are_left_out():
    text = str(_seen()).lower()
    for private in ("pat", "555", "mailto"):
        assert private not in text.replace("partner", "").replace("path", ""), private


def test_services_started_inside_the_page():
    assert [(n, i) for n, _use, i in _seen()["inline_services"]] == [("Google Tag Manager", ["GTM-ABC1234"]), ("Meta Pixel", [])]
    assert not _seen("<p>We removed fbq( from our site.</p>")["inline_services"]                  # words, not code
    assert not _seen("<script>function gtag(){dataLayer.push(arguments)}</script>")["inline_services"]
    assert _seen("<script>gtag('config','G-ABCDE12345')</script>")["inline_services"][0][2] == ["G-ABCDE12345"]


def test_forms_and_what_the_page_says():
    s = _seen()
    assert s["forms"] == [["forms.other.example.net", "/submit", "POST", False, 1], [f"www.{D}", "/login", "POST", True, 1]]
    assert (s["description"], s["site_name"], s["organization"]) == ("Fiber internet, statewide.", "Sample Vendor", "Sample Vendor, Inc.")
    assert (s["languages"], s["feeds"], s["copyright_year"]) == (["es"], 1, 2024)


@pytest.mark.parametrize("text, year", [
    ("© 2026 Sample", 2026), ("Copyright 2019 - 2023", 2023), ("(c) 2020", 2020), ("Copyright © Sample 2021", 2021),
    ("Founded in 1998", None), ("©", None), ("© Sample", None)])
def test_copyright_year(text, year):
    assert page_seen.copyright_year(text) == year


def test_a_year_that_cannot_be_right_is_left_out():
    assert _seen("<p>© 2099 Sample</p>")["copyright_year"] is None


def test_the_base_address_counts():
    s = _seen('<base href="https://other.example.net/"><a href="a">x</a><form action="b"></form>')
    assert s["other_sites"] == [["other.example.net", 1]] and s["forms"][0][0] == "other.example.net"


@pytest.mark.parametrize("html", ["", "<", "<script type='application/ld+json'>" + "[" * 5000 + "</script>",
                                  "<script type='application/ld+json'>{bad</script>", "<a href>x</a><form action='http://['></form>",
                                  "<meta name=description content='   '>", "<a href='https://" + "a" * 5000 + ".com'>x</a>"])
def test_broken_pages(html):
    s = page_seen.read(ac.parse_page(html), f"https://{D}/", ac._org_domain)
    assert s["organization"] is None and s["description"] is None


def test_long_pages_are_kept_short():
    html = "".join(f'<a href="https://site{i}.example.com/">x</a>' for i in range(300))
    d = copy.deepcopy(fx.base())
    d["page_signals"] = ac.check_page_security_signals(html, f"https://{D}/", D)
    assert len(d["page_signals"]["seen"]["other_sites"]) == 60 and d["page_signals"]["seen"]["other_sites_total"] == 300
    assert _table(d, "page", "Other sites")[-1][0] == "240 more sites"


def test_the_page_section():
    d = copy.deepcopy(fx.base())
    d["page_signals"] = ac.check_page_security_signals(PAGE, f"https://www.{D}/", D)
    assert _table(d, "page", "Where forms send")[0][:2] == ["forms.other.example.net/submit", "example.net"]
    assert _table(d, "page", "Where forms send")[1][1:4] == ["The vendor itself", "POST", "Yes"]
    assert _table(d, "page", "Services started")[0] == ["Google Tag Manager", "Loads other tags, which Vendor Audit can't see", "GTM-ABC1234"]
    assert [r[0] for r in _table(d, "page", "The vendor's other sites")] == [f"portal.{D}", f"status.{D}"]
    assert ["Copyright year", "2024"] in _table(d, "page", "What the page says")


# ── The website and its headers ──────────────────────────────────────────────

def test_redirects_and_software_by_address():
    d = _with_http((f"http://{D}/", 301, [("Location", f"https://{D}/"), ("Server", "Microsoft-IIS/8.5")]),
                   (f"https://{D}/", 302, [("Location", f"https://www.{D}/"), ("Server", "Microsoft-IIS/8.5")]),
                   (f"https://www.{D}/", 200, [("Server", "cloudflare"), ("Via", "1.1 proxy")]),
                   (f"https://{D}/vendor-audit-probe-1", 404, [("Server", "x")]),
                   ("https://hstspreload.org/api", 200, [("Server", "Google Frontend")]))
    assert _table(d, "website", "Redirects") == [[f"http://{D}/", "301", f"https://{D}/"], [f"https://{D}/", "302", f"https://www.{D}/"]]
    assert _table(d, "website", "Software each address names") == [
        [f"http://{D}", "Microsoft-IIS/8.5", "Not sent", "Not sent"], [f"https://{D}", "Microsoft-IIS/8.5", "Not sent", "Not sent"],
        [f"https://www.{D}", "cloudflare", "Not sent", "1.1 proxy"]]
    same = _with_http((f"https://{D}/", 200, [("Server", "nginx")]), (f"https://www.{D}/", 200, [("Server", "nginx")]))
    assert _table(same, "website", "Software each address names") is None


def test_sites_the_policy_allows():
    d = copy.deepcopy(fx.base())
    d["server_header"] = {**d["server_header"], "csp": (
        f"default-src 'self'; script-src 'self' 'nonce-abc' https://*.hotjar.com https://cdn.{D}/js/ data:; "
        "img-src https://*.hotjar.com:443 *; form-action pay.example.com; report-uri https://o1.ingest.sentry.io/api/1; sandbox allow-scripts"),
        "report_to": '{"endpoints":[{"url":"https://a.nel.cloudflare.com/report/v4?s=x"}]}'}
    rows = {r[0]: r[1:] for r in _table(d, "headers", "Sites the security policy (CSP) allows")}
    assert rows == {"*.hotjar.com": ["Hotjar", "Scripts, Images"], f"cdn.{D}": ["The vendor itself", "Scripts"],
                    "pay.example.com": ["", "Receiving forms"]}
    assert ["Browser error reports go to", "a.nel.cloudflare.com (Cloudflare), o1.ingest.sentry.io (Sentry)"] in _table(d, "headers", "")[0:0] + [
        [_plain(c) for c in r] for t in _section(d, "headers").parts if isinstance(t, profile.Table) for r in t.rows]
    d["server_header"].update(csp=None, csp_report_only="script-src https://x.example.com")
    assert _table(d, "headers", "Sites the security policy (CSP) names, not enforced yet")


# ── Certificate ──────────────────────────────────────────────────────────────

def _der(tmp_path, subject, *lines):
    conf = tmp_path / "c.cnf"
    conf.write_text("[req]\ndistinguished_name=dn\nx509_extensions=v3\n[dn]\n[v3]\n" + "\n".join(lines) + "\n")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(tmp_path / "k.pem"), "-out",
                    str(tmp_path / "c.der"), "-outform", "DER", "-days", "2", "-subj", subject, "-config", str(conf)],
                   check=True, capture_output=True)
    return (tmp_path / "c.der").read_bytes()


def test_what_a_certificate_says(tmp_path):
    der = _der(tmp_path, f"/C=US/ST=Oregon/L=Salem/O=Sample Vendor, Inc./CN={D}",
               "certificatePolicies=2.23.140.1.2.2,1.3.6.1.4.1.99999.1", "extendedKeyUsage=serverAuth,clientAuth",
               "crlDistributionPoints=URI:http://crl.ca.example/0a.crl",
               "authorityInfoAccess=OCSP;URI:http://ocsp.ca.example,caIssuers;URI:http://issuer.ca.example/ca.crt")
    assert ac._cert_about(der) == {"cert_org": "Sample Vendor, Inc. (Salem, Oregon, US)", "cert_checked": "OV",
                                   "cert_uses": ["server", "client"], "cert_crl": ["crl.ca.example"], "cert_ocsp": ["ocsp.ca.example"]}
    d = copy.deepcopy(fx.base())
    d["tls"] = {**d["tls"], **ac._cert_about(der)}
    rows = dict(_table(d, "certificate", ""))
    assert rows["How the owner was checked"] == "Control of the domain, and the organization's identity (OV)"
    assert rows["What it's for"] == "Websites, signing in as a client"
    assert rows["Revocation list at"] == "crl.ca.example"


def test_a_plain_certificate_says_little(tmp_path):
    assert ac._cert_about(_der(tmp_path, f"/CN={D}")) == dict.fromkeys(("cert_org", "cert_checked", "cert_uses", "cert_crl", "cert_ocsp"))


def test_every_name_on_a_long_certificate():
    d = copy.deepcopy(fx.base())
    d["tls"] = {**d["tls"], "cert_san_names": [f"h{i}.{D}" for i in range(12)] + ["*.other.example.net"]}
    assert _table(d, "certificate", "Every name it covers (13)")[0] == ["example.net", "*.other.example.net"]


# ── Email, DNSSEC and dates ──────────────────────────────────────────────────

def test_what_mail_servers_support():
    d = copy.deepcopy(fx.base())
    hosts = {"mx1.example.com": "server: 250 mx1.example.com | SIZE 157286400 | SMTPUTF8 | DSN | XEXCH50",
             "mx2.example.com": "server: 250 mx2.example.com | SIZE 0", "mx3.example.com": "server: 250 mx3.example.com"}
    d["starttls_mx"] = {**d["starttls_mx"], "results": {h: {"session": ["server: 220 hi", "audit: EHLO", x]} for h, x in hosts.items()}}
    assert _table(d, "email", "What the mail servers say") == [
        ["mx1.example.com", "150 MB", "International addresses, delivery receipts", "XEXCH50"],
        ["mx2.example.com", "No set limit", "", ""]]


def test_dnssec_keys():
    # RFC 4034 §5.4's example: key 60485, RSA with SHA-1, and its DS record.
    key = ("AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLU"
           "Uh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw==")
    assert profile._key_tag(256, 3, 5, base64.b64decode(key)) == 60485
    d = copy.deepcopy(fx.base())
    zone = d["ns_soa"].get("zone") or D
    d["transcript"] = {**(d.get("transcript") or {}), "dns": [
        {"name": zone, "type": "DNSKEY", "answers": [f"256 3 5 {key}", "257 3 13 bad key!"]},
        {"name": zone, "type": "DS", "answers": ["60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118"]}]}
    assert _table(d, "dns", "DNSSEC keys") == [["60485", "Both", "RSA with SHA-1", "1,024 bits", "Yes"]]


def test_dates():
    d = _with_http((f"https://{D}/", 200, [("Last-Modified", "Tue, 01 Dec 2026 10:00:00 GMT"), ("Date", "Wed, 23 Dec 2026 16:00:00 GMT")]))
    d["server_header"] = {**d["server_header"], "final_url": f"https://{D}/"}
    d["ns_health"] = {**d["ns_health"], "serials": {"ns1": 2026121801}}
    rows = [[_plain(c) for c in r] for r in _section(d, "dates").parts[0].rows]
    assert ["December 1, 2026", "22 days before", "Home page last changed", "Its Last-Modified header"] in rows
    assert ["December 18, 2026", "5 days before", "Last DNS change, probably",
            "The zone's serial number, 2026121801, looks like a date"] in rows
    days = [r[0] for r in rows]
    assert days.index("December 1, 2026") < days.index("December 18, 2026")
    # A page made for each visitor, and serial numbers that aren't dates, say nothing.
    d["transcript"]["http"][0]["headers"][0][1] = "Wed, 23 Dec 2026 16:00:00 GMT"
    for serial in (816887147, 2026134101, 2027010101):
        d["ns_health"]["serials"] = {"ns1": serial}
        what = [_plain(r[2]) for r in _section(d, "dates").parts[0].rows]
        assert "Home page last changed" not in what and "Last DNS change, probably" not in what


# ── Everywhere ───────────────────────────────────────────────────────────────

def test_a_long_list_opens_on_a_click():
    d = copy.deepcopy(fx.base())
    html = "".join(f'<a href="https://s{i}.example.com/">x</a>' for i in range(12)) + "<a href='https://<b>.example.com'>y</a>"
    d["page_signals"] = ac.check_page_security_signals(html, f"https://{D}/", D)
    page = render_html.render_result({"ok": True, "domain": D, "audit_domain": D, "results": d, "timestamp": TS, "duration_ms": 1200})
    assert '<details class="pf-fold"><summary>Other sites this page links to (' in page and page.count("<details") == page.count("</details>")
    assert "s11.example.com" in atr.render_markdown(Report(D, D, d, TS))


def test_none_of_it_is_rated():
    d = copy.deepcopy(fx.base())
    before = ac.assess_results(d)
    d["page_signals"] = {**(d.get("page_signals") or {}), "seen": _seen()}
    d["tls"] = {**d["tls"], "cert_org": "X", "cert_checked": "EV", "cert_uses": ["client"], "cert_crl": ["a"], "cert_ocsp": ["b"]}
    assert ac.assess_results(d) == before


def test_reports_saved_before():
    """Audits from before 4.1.52 have none of the new page or certificate facts."""
    d = copy.deepcopy(fx.base())
    d["page_signals"] = {k: v for k, v in (d.get("page_signals") or {}).items() if k != "seen"}
    assert "What the page says about itself" not in atr.render_markdown(Report(D, D, d, TS))


def test_company_names():
    assert services.by_suffix("abc.cloudfront.net", services.CLOUDS) == "Amazon CloudFront"
    assert services.by_suffix("a.nel.cloudflare.com", services.BROWSER_REPORTS) == "Cloudflare"
