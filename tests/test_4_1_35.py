"""4.1.35: Full details (first named Vendor profile): everything an audit learned, by subject."""
import json
import re
from unittest import mock

import evidence_fixtures as fx
import pytest

from vendor_audit import audit_checks as ac
from vendor_audit import audit_txt_report as atr
from vendor_audit import checks, profile, scheduler, services
from vendor_audit.report import Report
from vendor_audit.web import render_html

D, TS = "sample-vendor.example", "2026-12-22T16:20:00Z"
EVIL = '<script>alert(1)</script><img src=x onerror=alert(2)>"\'|`*[x](javascript:alert(3))'


def _report(results, site=D):
    return Report(D, site, results, TS)


def _plain(cell):
    if isinstance(cell, list):
        return "".join(_plain(c) for c in cell if c)
    return cell.text if isinstance(cell, profile.Cell) else str(cell or "")


def _tables(p):
    return [t for t in (p.providers, p.services, *(x for s in p.sections for x in s.parts)) if isinstance(t, profile.Table)]


def _fact(p, section, name):
    s = next(s for s in p.sections if s.id == section)
    return next((_plain(row[1]) for t in s.parts if isinstance(t, profile.Table) for row in t.rows if _plain(row[0]) == name), None)


def _page(results):
    return render_html.render_result({"ok": True, "domain": D, "audit_domain": D, "results": results, "timestamp": TS,
                                      "duration_ms": 1800})


# ── The builder ──────────────────────────────────────────────────────────────

def test_every_fixture_builds_a_profile(monkeypatch):
    """Every outcome of every check, with undeclared reads refused."""
    monkeypatch.setenv("VENDOR_AUDIT_STRICT", "1")
    for key, change in fx.FIXTURES.items():
        p = profile.build(_report(change(fx.base())))
        assert p.sections, key
        for t in _tables(p):
            assert all(len(row) == len(t.heads) for row in t.rows), (key, t.caption)
        text = json.dumps([[_plain(c) for c in row] for t in _tables(p) for row in t.rows])
        assert "None," not in text and "None/" not in text and "ASNone" not in text, key


@pytest.mark.parametrize("gone", sorted(fx.base()))
def test_a_missing_result_leaves_its_facts_out(gone):
    for value in ("absent", {}, {"error": "timeout"}):
        d = fx.base()
        d.pop(gone)
        if value != "absent":
            d[gone] = value
        assert profile.build(_report(d)).facts > 50, (gone, value)


def test_a_domain_that_redirects_elsewhere():
    """Email is the typed domain's; the website is the one it leads to."""
    p = profile.build(_report(fx.base(), site="other-vendor.example"))
    s = next(s for s in p.sections if s.id == "dns")
    assert any(D in t.caption for t in s.parts if isinstance(t, profile.Table) and t.id == "txt")


def test_an_audit_with_nothing_in_it():
    p = profile.build(_report({}))
    # Only what the report itself says about missing headers and files.
    assert p.providers is None and p.services is None and {s.id for s in p.sections} <= {"headers", "files"}
    assert "Full details" in _page({"_scan": {}})


def test_the_count_is_the_filled_cells():
    p = profile.build(_report(fx.base()))
    n = sum(1 for t in _tables(p) if not t.repeats for row in t.rows for c in row[1:] if _plain(c))
    assert p.facts == n > 200


def test_ratings_are_the_reports_own():
    """A cell names a check that exists, and the page gives it that check's rating."""
    r = _report(fx.base())
    by_label = {x["label"]: x for x in r.records}

    def cells(c):
        return [x for i in c for x in cells(i)] if isinstance(c, list) else [c] if isinstance(c, profile.Cell) else []
    seen = [c for t in _tables(profile.build(r)) for row in t.rows for cell in row for c in cells(cell) if c.check]
    assert len(seen) > 40 and all(c.check in by_label for c in seen)
    html = _page(fx.base())
    for rec_id, sev in re.findall(r'<a class="sev-badge sev-(\w+) pf-badge" href="#check-([\w-]+)"', html):
        rec = next(x for x in r.records if x["id"] == sev)
        assert rec_id in (rec["severity"], "pass")


def test_every_check_label_named_in_the_code_exists():
    src = open(profile.__file__, encoding="utf-8").read()
    named = set(re.findall(r'(?:f\.rated\([^()]*(?:\([^()]*\)[^()]*)*, |f\.finding\()"([^"]+)"', src))
    named |= {label for _h, label in profile._HEADER_CHECKS} | {p[2] for p in profile._PROBES if p[2]}
    assert len(named) > 40
    assert not {x for x in named if x not in checks.REGISTRY}


# ── What it says ─────────────────────────────────────────────────────────────

def _real():
    """The base audit with real providers' published names."""
    d = fx.base()
    d["mx"] = {**d["mx"], "entries": [{"priority": 0, "host": "sample-vendor-example.mail.protection.outlook.com"}], "mx_hosts": {}}
    d["spf"] = {**d["spf"], "lookup_tree": [
        {"term": "include:spf.protection.outlook.com", "lookups": 1, "note": None, "children": [], "ipv4": 1000},
        {"term": "include:sendgrid.net", "lookups": 2, "note": None, "ipv4": 10, "children": [
            {"term": "include:ab.sendgrid.net", "lookups": 1, "note": None, "children": [], "ipv4": 5}]},
        {"term": "include:mail.sample-vendor.example", "lookups": 1, "note": None, "children": [], "ipv4": 1}],
        "txt_records": ["v=spf1 -all", "MS=ms48210357", "google-site-verification=a", "google-site-verification=b",
                        "acme-domain-verification=1", "8f3kq20z", "openai-domain-verification=dv-1"]}
    d["dkim"] = {**d["dkim"], "found": ["selector1", "k1", "s1"], "keys": {
        s: {"algorithm": "rsa", "bits": 2048, "strength": "good", "testing": False, "hashes": None} for s in ("selector1", "k1", "s1")}}
    d["dmarc"] = {**d["dmarc"], "rua": ["mailto:x@vali.email!10m", "mailto:dmarc@sample-vendor.example"]}
    names = [f"ns-{i}.awsdns-{i}.{end}" for i, end in ((1, "com"), (2, "net"), (3, "org"), (4, "co.uk"))]
    d["ns_health"] = {**d["ns_health"], "ns_list": names}
    d["ip_routing"] = {**d["ip_routing"], "v4": {**d["ip_routing"]["v4"], "asn": 16509, "asn_name": "AMAZON-02"}}
    return d


def test_who_runs_what():
    rows = {_plain(r[0]): _plain(r[1]) for r in profile.build(_report(_real())).providers.rows}
    assert rows == {"Website": "Amazon Web Services", "Receives email": "Microsoft 365",
                    "Can send email": "Microsoft 365, SendGrid, Mailchimp, The vendor itself",
                    "Reads DMARC reports": "Valimail, The vendor itself", "DNS": "Amazon Route 53",
                    "Certificates": "Let's Encrypt"}


def test_services():
    rows = [[_plain(c) for c in r] for r in profile.build(_report(_real())).services.rows]
    # 4.1.53: from the email records and nameservers too.
    assert [r[0] for r in rows] == ["acme", "Amazon Route 53", "Google", "Mailchimp", "Microsoft 365", "OpenAI", "SendGrid",
                                    "Valimail", "Not recognized"]
    assert rows[2][2].endswith("(2 records)") and rows[-1][2].startswith("1 record ")


def test_a_shared_selector_name_isnt_guessed():
    """s1 is SendGrid's habit, not only SendGrid's: without an alias the profile says it doesn't know."""
    s = next(s for s in profile.build(_report(_real())).sections if s.id == "email")
    keys = {_plain(r[0]): _plain(r[1]) for t in s.parts if isinstance(t, profile.Table) and "DKIM" in t.caption for r in t.rows}
    assert keys == {"selector1": "Microsoft 365", "k1": "Mailchimp", "s1": "Not known"}


@pytest.mark.parametrize("record, want", [
    ("v=spf1 -all", (None, None)), ("v=DMARC1; p=none", (None, None)), ("", (None, None)),
    ("MS=ms12345678", ("Microsoft 365", "Email, documents and sign-in")), ("ZOOM_verify_x", ("Zoom", "Video meetings")),
    ("foo-site-verification=1", ("foo", "")), ("site-verification=1", ("", "")), ("random text", ("", "")),
    (EVIL, ("", "")),
])
def test_text_records(record, want):
    assert services.txt_service(record) == want


@pytest.mark.parametrize("host, want", [
    ("ns-1.awsdns-01.com.", "Amazon Route 53"), ("ada.ns.cloudflare.com", "Cloudflare"), ("ns1.name.com", "Name.com"),
    ("ns1.myname.com", None), ("cloudflare.com.evil.test", None), ("", None), (None, None),
])
def test_nameserver_names(host, want):
    assert services.nameserver(host) == want


def test_a_name_must_end_with_the_provider():
    assert services.by_suffix("aspmx.l.google.com", services.MX) == "Google Workspace"
    assert services.by_suffix("notgoogle.com", services.MX) is None
    assert services.by_suffix("google.com.evil.test", services.MX) is None


def test_a_bot_check_isnt_described_as_the_site():
    d = fx.base()
    d["server_header"] = {**d["server_header"], "bot_challenge": True}
    p = profile.build(_report(d))
    assert not {"headers", "page"} & {s.id for s in p.sections}
    assert "bot check" in _fact(p, "website", "Bot protection")


def test_dmarc_settings():
    d = fx.base()
    d["dmarc"] = {**d["dmarc"], "policy": "reject", "sp": None, "np": "none", "pct": 50, "testing": True, "adkim": "s"}
    s = next(s for s in profile.build(_report(d)).sections if s.id == "email")
    rows = {_plain(r[0]): (_plain(r[1]), _plain(r[2])) for t in s.parts if isinstance(t, profile.Table) and t.heads[0] == "Setting"
            for r in t.rows}
    assert rows["Subdomains"] == ("Not set", "Follows p=reject")
    assert rows["Names that don't exist"] == ("np=none", "Fake email is delivered")
    assert rows["Applies to"][0] == "50% of fake email" and "Test mode" in rows
    assert rows["DKIM alignment"][1] == "Only a signature for the exact domain counts"


# ── New facts ────────────────────────────────────────────────────────────────

def _spf(records):
    with mock.patch.object(ac, "resolve", side_effect=lambda name, rtype, **_k: records.get(name, []) if rtype == "TXT" else []):
        return ac.check_spf("sample-vendor.example")


def test_spf_addresses_are_counted_once():
    s = _spf({"sample-vendor.example": ["v=spf1 ip4:198.51.100.0/24 include:a.example include:b.example -all"],
              "a.example": ["v=spf1 ip4:198.51.100.0/25 ip4:203.0.113.0/28 ~all"],
              "b.example": ["v=spf1 ip4:203.0.113.200 ip4:nonsense -ip4:192.0.2.0/24 ip6:2001:db8::/32 ~all"]})
    assert s["ipv4_addresses"] == 256 + 16 + 1
    assert [n["ipv4"] for n in s["lookup_tree"]] == [128 + 16, 1]
    json.dumps(s)


def test_a_refused_include_lets_nobody_in():
    s = _spf({"sample-vendor.example": ["v=spf1 -include:a.example ~all"], "a.example": ["v=spf1 ip4:198.51.100.0/24 -all"]})
    assert s["ipv4_addresses"] == 0


def test_files_from_other_sites():
    page = ('<html><script src="https://cdn.example.net/a.js" integrity="sha384-x"></script><script src="/own.js"></script>'
            '<link rel="stylesheet" href="https://fonts.googleapis.com/css2"><iframe src="https://www.youtube.com/embed/x"></iframe></html>')
    got = ac.check_page_security_signals(page, "https://sample-vendor.com/", "sample-vendor.com")["external"]
    assert [(x["kind"], x["integrity"]) for x in got] == [("script", True), ("style sheet", False), ("frame", None)]


def test_a_normal_audit_reads_the_page_for_the_profile_only():
    """page_contents is what page_signals is, under a name only the three
    checks that every audit runs read (4.1.79)."""
    everywhere = {"Home page file listing", "Retired browser plugins", "Internal addresses in the page"}
    by_key = {c.key: c for c in scheduler.COLLECTORS}
    assert by_key["page_signals"].deep_only and not by_key["page_contents"].deep_only
    d = fx.base()
    page = d.pop("page_signals")
    without = [(f["label"], f["outcome"]) for f in ac.assess_results(d)]
    d["page_contents"] = page
    got = [(f["label"], f["outcome"]) for f in ac.assess_results(d)]
    assert [x for x in got if x[0] not in everywhere] == without and everywhere <= {x[0] for x in got}
    assert _fact(profile.build(_report(d)), "page", "Title") == page["a11y"]["title"]
    for deep, body, runs in ((False, "<html>", True), (True, "<html>", False), (False, "", False)):
        au = mock.Mock(deep=deep, body_html=body)
        assert by_key["page_contents"].when(au) is runs


# ── The page and the text report ─────────────────────────────────────────────

def _poison(x):
    if isinstance(x, dict):
        return {k: _poison(v) for k, v in x.items()}
    if isinstance(x, list):
        return [_poison(v) for v in x]
    return x + EVIL if isinstance(x, str) else x


@pytest.mark.parametrize("key", ["spf", "dkim", "dmarc", "mx", "ns_soa", "ns_health", "server_header", "error_page", "page_signals",
                                 "security_txt", "caa", "mail_srv", "tls", "starttls_mx", "https_rr", "versioned_libs", "tech_eol"])
def test_text_from_the_site_stays_text(key):
    d = fx.base()
    d[key] = _poison(d[key])
    html = _page(d)
    part = html[html.index('<section class="profile"'):]
    part = part[:part.index("<footer")]
    assert "<script" not in part and "<img" not in part
    assert not re.search(r'href="(?!#check-)', part)
    md = atr.markdown_report(_report(d))
    assert "\n<script" not in md


def test_the_page_says_nothing_else_about_vendor_audit():
    html = _page(fx.base())
    part = html[html.index('<section class="profile"'):]
    part = part[:part.index("  </div></section>\n</section>")]
    assert "collected in 1.8 seconds" in part
    text = re.sub(r"<[^>]+>", " ", part)
    for word in ("Deep", "deep scan", "TLS connections", "web requests", "Standard scan", f"v{atr.__version__}"):
        assert word not in text, word


def test_no_inline_styles_and_every_link_lands():
    """The page's CSP has no 'unsafe-inline'."""
    html = _page(fx.base())
    assert " style=" not in html
    ids = set(re.findall(r'\bid="([^"]+)"', html))
    assert not {h for h in re.findall(r'href="#([^"]+)"', html) if h not in ids}
    assert len(re.findall(r'\bid="([^"]+)"', html)) == len(ids)


def test_the_text_report_has_it():
    md = atr.markdown_report(_report(fx.base()))
    p = profile.build(_report(fx.base()))
    part = md[md.index("## Full details"):]
    assert part.startswith(f"## Full details\n\n{p.facts:,} facts about {D}")
    for s in p.sections:
        assert (f"### {s.title}\n" in part) == any(isinstance(x, profile.Table) or x.in_text for x in s.parts)
