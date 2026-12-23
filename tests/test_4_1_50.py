"""4.1.50: fixes from reading a day of reports.

- A home page the site refused (HTTP 403 and the like) is "not checked", not rated.
- HSTS on the form of the domain the home page isn't on, read from that form's own answer.
- HTTP/2 is offered before HTTP/1.1.
- A cached page's Age can't make an accurate clock look wrong, and ahead and behind aren't swapped.
- default-src limits object-src the way object-src itself does.
- IT maturity leaves out checks that weren't rated.
- A CDN in front of one form of the name isn't assumed in front of the other.
"""
import copy
import socket
import ssl
import threading
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime

import evidence_fixtures as fx
import httpx
import pytest

from vendor_audit import audit_checks as ac
from vendor_audit import audit_records as ar
from vendor_audit import audit_txt_report as atr
from vendor_audit import maturity, profile, services, software_age
from vendor_audit.report import Report
from vendor_audit.web import render_html

BARE, WWW = "sample-vendor.example", "www.sample-vendor.example"


def base(**server):
    d = copy.deepcopy(fx.base())
    d["tls"]["host"] = f"{BARE}:443"
    d["_audit_domain"] = BARE
    d["server_header"] = {**d["server_header"], "final_url": f"https://{BARE}/", "status_code": 200, **server}
    return d


def rated(d):
    return {f["label"]: f for f in ac.assess_results(d)}


def report(d):
    return Report(BARE, BARE, d, "2026-12-23T13:30:51Z")


# ── A refused home page ──────────────────────────────────────────────────────

@pytest.mark.parametrize("status", [403, 406, 429, 451])
def test_a_refused_page_is_not_rated(status):
    plain, d = rated(base()), base(status_code=status)
    got = rated(d)
    assert ac.home_page_refused(d) == f"HTTP {status}"
    for label in ("HSTS", "Clickjacking protection", "Privacy policy link", "Page title", "Referrer-Policy"):
        if label in plain:
            assert got[label]["severity"] == "info"
            assert got[label]["text"] == f"{label}: not checked — the site refused the audit's request (HTTP {status})"
    # Checks that don't read the home page keep their ratings.
    for label in ("DMARC policy", "TLS connection", "TLS 1.3", "DNSSEC", "security.txt", "security.txt Policy",
                  "Default error page"):
        assert got[label]["severity"] == plain[label]["severity"], label


@pytest.mark.parametrize("status", [200, 401, 404, 500, None])
def test_other_answers_are_rated_as_before(status):
    d = base(status_code=status)
    assert ac.home_page_refused(d) is None
    only_200 = {"Character encoding", "Compression"}            # as before 4.1.50
    was = {k: v["severity"] for k, v in rated(base()).items() if k not in only_200}
    assert {k: v["severity"] for k, v in rated(d).items() if k not in only_200} == was


def test_a_recognized_bot_check_keeps_its_own_words():
    d = base(status_code=403, bot_challenge=True, bot_challenge_kind="challenge")
    assert ac.home_page_refused(d) is None
    assert "bot challenge" in rated(d)["Referrer-Policy"]["text"]


def test_a_version_in_a_refusal_still_counts():
    d = base(status_code=403, server="Apache/2.4.6")
    d["tech_eol"] = ac.check_tech_eol({"x_powered_by": "PHP/7.4.33"}, {})
    got = rated(d)
    assert got["Server header"]["severity"] == "low"
    assert any(k.startswith("EOL tech: php") and v["severity"] in ac.ISSUE_SEVERITIES for k, v in got.items())


def test_the_reports_say_the_site_refused():
    d = base(status_code=403)
    text = atr.render_markdown(report(d))
    assert "**Request refused:** your site refused the audit's request for its home page (HTTP 403)" in text
    assert "Not shown: the site refused the audit's request (HTTP 403)" in text
    page = render_html.render_result({"ok": True, "domain": BARE, "audit_domain": BARE, "results": d,
                                      "timestamp": "2026-12-23T13:30:51Z", "duration_ms": 1200})
    assert "Request refused:" in page
    assert "Request refused" not in atr.render_markdown(report(base()))


def test_maturity_leaves_out_what_was_not_rated():
    d = base(status_code=403)
    f = profile._Facts(report(d))
    unrated = {label for label, s in f.severities.items() if s == "info"}
    m = maturity.build(f)
    assert not m.checks & unrated
    # The same finding counts when the site did answer.
    assert any(s.check == "HSTS" for a in maturity.build(profile._Facts(report(base()))).areas for s in a.signs)


# ── HSTS with and without www ────────────────────────────────────────────────

def two_forms(page, bare_hsts, www_hsts, sub=False):
    d = base(final_url=f"https://{page}/")
    head = "max-age=31536000" + ("; includeSubDomains" if sub else "")
    d["hsts"] = {"present": True, "header": head, "max_age": 31536000, "includes_subdomains": sub}
    d["www_apex_unified"] = {"apex_host": BARE, "www_host": WWW, "apex_final": page, "www_final": page,
                             "apex_final_https": True, "www_final_https": True,
                             "apex_first_hsts": bare_hsts, "www_first_hsts": www_hsts}
    return d


@pytest.mark.parametrize("page,bare,www,sub,want", [
    (WWW, "", "max-age=31536000", False, "missing"),                    # was "sent": www's header counted twice
    (WWW, "", "max-age=31536000; includeSubDomains", True, "missing"),  # www doesn't cover the bare name
    (WWW, "max-age=31536000", "max-age=31536000", False, "sent"),
    (WWW, "max-age=0", "max-age=31536000", False, "missing"),
    (BARE, "max-age=31536000", "", False, "missing"),
    (BARE, "max-age=31536000; includeSubDomains", "", True, "covered"),
    (BARE, "max-age=31536000", "max-age=31536000", False, "sent"),
])
def test_hsts_on_each_form(page, bare, www, sub, want):
    assert ac.hsts_other_form_outcome(two_forms(page, bare, www, sub)) == want


def test_hsts_evidence_names_the_right_hosts():
    d = two_forms(WWW, "", "max-age=31536000")
    rows = dict(ar._ev_hsts_other_form(lambda k: d if k == "__all__" else d.get(k) or {})[0][1])
    assert rows == {f"{WWW} sends": "max-age=31536000", f"{BARE} sends": "no header"}


# ── HTTP/2 first ─────────────────────────────────────────────────────────────

def test_http2_is_offered_first():
    """What goes out on the wire, read from the client's hello."""
    server, seen = socket.create_server(("127.0.0.1", 0)), []

    def listen():
        conn, _ = server.accept()
        seen.append(conn.recv(8192))
        conn.close()
    t = threading.Thread(target=listen)
    t.start()
    with httpx.Client(http2=True, verify=ac._unverified_context(), trust_env=False) as client, \
            pytest.raises(httpx.HTTPError):
        client.get(f"https://127.0.0.1:{server.getsockname()[1]}/")
    t.join()
    server.close()
    assert b"\x02h2\x08http/1.1" in seen[0]


def test_the_fetching_context_still_accepts_any_certificate():
    ctx = ac._unverified_context()
    assert ctx.verify_mode == ssl.CERT_NONE and not ctx.check_hostname


# ── Clock ────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("behind,age,want", [
    (0, 565, "in_sync"),            # a Date made now, sent with an Age
    (565, 565, "in_sync"),          # a copy 565 seconds old
    (0, None, "in_sync"),
    (900, None, "bad_skew"), (-900, None, "bad_skew"), (900, 5, "bad_skew"),
])
def test_clock_and_age(behind, age, want):
    made = format_datetime(datetime.now(timezone.utc) - timedelta(seconds=behind), usegmt=True)
    assert ac.check_clock_skew(made, None if age is None else str(age))["outcome"] == want


@pytest.mark.parametrize("skew,words,signed", [(900.0, "behind", "-900 seconds"), (-900.0, "ahead of", "+900 seconds")])
def test_ahead_and_behind(skew, words, signed):
    d = base()
    d["clock"] = {"outcome": "bad_skew", "skew_seconds": skew, "server_time": "x"}
    assert f"900.0 seconds {words} UTC" in atr.render_markdown(report(d))
    assert dict(ar._ev_clock(lambda k: d[k])[0][1])["Difference from UTC"] == signed


# ── object-src from default-src ──────────────────────────────────────────────

@pytest.mark.parametrize("policy,want", [
    ("default-src 'self' https://cdn.example.com", "none_or_self"), ("default-src 'self'", "none_or_self"),
    ("default-src 'none'", "none_or_self"), ("default-src *", "missing"), ("default-src 'self' https:", "missing"),
    ("default-src 'self' https://*", "missing"), ("script-src 'self'", "missing"),
    ("default-src *; object-src 'none'", "none_or_self"), ("default-src 'self'; object-src *", "unrestricted"),
])
def test_object_src_falls_back_to_default_src(policy, want):
    assert ac.analyze_csp(policy)["object_src_outcome"] == want


# ── Two servers, one domain ──────────────────────────────────────────────────

def test_a_cdn_on_www_says_nothing_about_the_bare_name():
    d = base(final_url=f"https://{WWW}/", cdn="Cloudflare", server="cloudflare")
    d["ip_routing"] = {**d["ip_routing"], "v4": {"asn": 64500}, "v6": {}}
    assert software_age._front(d) is None
    d["ip_routing"]["v4"]["asn"] = 13335                        # the bare name is on its network too
    assert software_age._front(d) == "Cloudflare"
    assert software_age._front(base(cdn="Fastly")) == "Fastly"


def test_windows_release_only_from_its_own_tls():
    tls = {"version": "TLSv1.3"}

    def windows(own):
        return ac.check_os_eol("Microsoft-IIS/10.0", tls, today="2026-12-23", own_tls=own)["os_findings"][0]["underlying_os"]
    assert windows(True) == "Windows Server 2022 or 2025 (TLS 1.3 negotiated)"
    assert windows(False) == "Windows Server 2016, 2019, 2022, or 2025"
    assert ac.tls_is_the_web_servers(base(cdn=None))
    assert not ac.tls_is_the_web_servers(base(cdn="Cloudflare"))
    assert not ac.tls_is_the_web_servers(base(cdn=None, final_url=f"https://{WWW}/"))


def test_findings_name_the_form_that_lacks_it():
    d = base()
    d["tls"]["version"] = "TLSv1.2"
    d["ip_routing"] = {**d["ip_routing"], "v6": {"address": None, "error": None}}
    assert rated(d)["TLS 1.3"]["text"].startswith("Your site doesn't support TLS 1.3, which")
    assert rated(d)["IPv6"]["text"].startswith("Your website has no IPv6 address")
    d["cert_variant"] = {**(d.get("cert_variant") or {}), "host": WWW, "tls_version": "TLSv1.3"}
    d["private_addrs"] = {"names": {WWW: ["192.0.2.80", "2001:db8::80"]}, "private": [], "error": None}
    got = rated(d)
    assert got["TLS 1.3"]["text"].startswith(f"{BARE} doesn't support TLS 1.3 ({WWW} does), which")
    assert got["IPv6"]["text"].startswith(f"{BARE} has no IPv6 address ({WWW} has one)")
    assert got["TLS 1.3"]["severity"] == "high" and got["IPv6"]["severity"] == "medium"


# ── The smaller ones ─────────────────────────────────────────────────────────

def test_time_left_counts_whole_days():
    day = 86400
    assert atr._humanize_seconds(60 * day + day - 1) == "60 days"
    assert atr._humanize_seconds(30 * 3600 + 3599) == "30 hours"
    assert atr._humanize_seconds(10) == "1 hour"


def test_a_certificate_with_no_subject_goes_by_its_first_name(monkeypatch):
    monkeypatch.setattr(ac, "_cert_details", lambda der: {"subject_cn": None if der == b"leaf" else "CA", "issuer_cn": "CA"})
    assert ac._chain_names([b"leaf", b"ca"], [BARE, WWW]) == [f"{BARE}, issued by CA", "CA, issued by CA"]
    assert ac._chain_names([b"leaf"]) == ["(no name), issued by CA"]


def test_spf_count_says_when_servers_are_let_in_by_name():
    tree = [{"term": "include:x", "children": [{"term": "a:mail.example.com", "children": []}]}]
    assert profile._by_name({"lookup_tree": tree}) and profile._by_name({"lookup_tree": [{"term": "mx"}]})
    assert not profile._by_name({"lookup_tree": [{"term": "include:a.example.com"}, {"term": "-a"}]})


@pytest.mark.parametrize("html", ["<script>x//# sourceMappingURL=app.js.map</script>",
                                  "<script>x\n//# sourceMappingURL=app.js.map\n</script>"])
def test_source_map_address_stops_at_the_tag(html):
    assert ac.check_source_maps(html, f"https://{BARE}/")["maps"][0]["map"] == "app.js.map"


@pytest.mark.parametrize("record,name", [
    ("d365mktkey=abc", "Microsoft Dynamics 365"), ("amazonses:abc", "Amazon SES"), ("zoho-verification=zb1.x", "Zoho"),
    ("yahoo-verification-key=abc", "Yahoo"), ("pax8-verification=abc", "Pax8"),
    ("smartsheet-gov-site-validation=abc", "Smartsheet Gov"), ("smartsheet-site-validation=abc", "Smartsheet"),
])
def test_new_names(record, name):
    assert next(n for p, n, _use in services._TXT if p.match(record)) == name


def test_new_senders_and_nameservers():
    assert services.by_suffix("spf.smtp2go.com", services.SENDERS) == "SMTP2GO"
    assert services.by_suffix("marketing.dynamics.com", services.SENDERS) == "Microsoft Dynamics 365"
    assert next(n for p, n in services._NS if p.search("ns1-09.azuregov-dns.us")) == "Azure Government DNS"
