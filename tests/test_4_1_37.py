"""4.1.37 to 4.1.39: the IT maturity result on the overview: its rule, its fixed wording and what doesn't count."""
import itertools
import re

import evidence_fixtures as fx
import pytest

from vendor_audit import audit_txt_report as atr
from vendor_audit import checks, maturity, profile, services
from vendor_audit.maturity import GOOD, MIXED, POOR, STRONG, UNKNOWN, WEAK, Sign
from vendor_audit.report import Report
from vendor_audit.web import render_html

D, TS = "sample-vendor.example", "2026-12-22T16:20:00Z"
LEVEL_NAMES = {level for _least, level in maturity.LEVELS} | {UNKNOWN}
NAMES = [name for name, _words in maturity.AREAS]


def _report(results):
    return Report(D, D, results, TS)


def _maturity(results):
    return profile.build(_report(results)).maturity


def _page(results):
    return render_html.render_result({"ok": True, "domain": D, "audit_domain": D, "results": results, "timestamp": TS,
                                      "duration_ms": 1800})


def _signs(good, bad):
    return [Sign("x: y", True, "")] * good + [Sign("x: y", False, "")] * bad


# ── The rule ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("area, good, bad, want", [
    ("Key care", 0, 0, UNKNOWN), ("Key care", 1, 0, UNKNOWN), ("Key care", 0, 1, UNKNOWN),
    ("Key care", 2, 0, STRONG), ("Key care", 1, 1, MIXED), ("Key care", 3, 1, MIXED), ("Key care", 1, 2, WEAK), ("Key care", 0, 2, WEAK),
    ("Software upkeep", 0, 0, UNKNOWN), ("Software upkeep", 1, 0, UNKNOWN),        # 4.1.38: one supported product is too little to go on
    ("Software upkeep", 2, 0, STRONG), ("Software upkeep", 0, 1, WEAK), ("Software upkeep", 9, 1, WEAK),
])
def test_an_area(area, good, bad, want):
    assert maturity.area_result(area, _signs(good, bad)) == want


def test_one_serious_sign_makes_an_area_weak():
    """4.1.39: "SPF: published" doesn't make up for "DMARC: none"."""
    serious = Sign("DMARC: none", False, "", serious=True)
    assert maturity.area_result("Email control", [*_signs(5, 0), serious]) == WEAK
    assert maturity.area_result("Email control", [serious]) == WEAK


@pytest.mark.parametrize("results, want", [
    ("SS????", UNKNOWN), ("WW????", UNKNOWN),
    ("SSSSSS", STRONG), ("SSSSSM", STRONG), ("SSS???", STRONG),
    ("SSSSMM", GOOD), ("SSSMMM", GOOD), ("SSSSMW", GOOD), ("SSSSSW", GOOD),
    ("MMMMMM", MIXED), ("SSSWWW", MIXED), ("?SWSWS", MIXED), ("WSSWMM", MIXED),
    ("WSMMWM", WEAK), ("WSMWWM", WEAK),
    ("WSMWWW", POOR), ("MMMWWW", POOR), ("WWWWWW", POOR), ("WWW???", POOR),
])
def test_the_whole(results, want):
    letters = {"S": STRONG, "M": MIXED, "W": WEAK, "?": UNKNOWN}
    assert maturity.overall([letters[c] for c in results]) == want


def test_a_better_area_never_lowers_the_whole():
    order, steps = [WEAK, MIXED, STRONG], [POOR, WEAK, MIXED, GOOD, STRONG]
    for combo in itertools.product(order, repeat=6):
        for i, r in enumerate(combo):
            if r != STRONG:
                better = [*combo[:i], order[order.index(r) + 1], *combo[i + 1:]]
                assert steps.index(maturity.overall(better)) >= steps.index(maturity.overall(combo))


def test_end_of_life_software_is_good_at_best():
    for rest in itertools.product(maturity.RESULTS, repeat=5):
        assert maturity.overall([WEAK, *rest]) != STRONG


# ── The wording, for every combination ───────────────────────────────────────

def test_every_combination_reads_right():
    words = "|".join(re.escape(w) for _n, w in maturity.AREAS)
    group = rf"(?:{'|'.join(maturity.RESULTS)}): (?:{words})(?:(?:, (?:{words}))* and (?:{words}))?\."
    pattern = re.compile(rf"{group}(?: {group}){{0,3}}")
    seen = 0
    for combo in itertools.product(maturity.RESULTS, repeat=6):
        text = maturity.summary(dict(zip(NAMES, combo)))
        assert pattern.fullmatch(text), text
        for name, result in zip(NAMES, combo):
            assert text.count(maturity._IN_TEXT[name]) == 1
        assert [r for r in maturity.RESULTS if f"{r}:" in text] == [r for r in maturity.RESULTS if r in combo]
        seen += 1
    assert seen == 4096


def test_the_headlines():
    assert [maturity.headline(r) for r in (*(level for _least, level in maturity.LEVELS), UNKNOWN)] == [
        "IT maturity looks strong", "IT maturity looks good", "IT maturity looks mixed", "IT maturity looks weak",
        "IT maturity looks poor", "Not enough evidence to judge IT maturity"]


def test_the_rule_on_the_page_has_the_real_numbers():
    for least, level in maturity.LEVELS[:-1]:
        assert re.search(rf"{level.lower()} from (?:{least}%|{least}% )", maturity.RULE), level


# ── The signs ────────────────────────────────────────────────────────────────

def test_every_sign_is_a_real_outcome():
    for area, label, good, bad in maturity.SIGNS:
        assert area in NAMES and label in checks.REGISTRY, label
        outcomes = checks.REGISTRY[label].outcomes
        assert not (set(good) | set(bad)) - set(outcomes), label
        assert not set(good) & set(bad), label
        # A bad sign is never a check that passed.
        assert not [o for o in bad if outcomes[o].severity == "pass"], label
        for text in (*good.values(), *bad.values()):
            assert re.fullmatch(r"[A-Za-z0-9][^:]*: .+[^.]", text) or "{" in text, text
    assert maturity.WEBSITE | maturity.NAMESERVERS <= {label for _a, label, _g, _b in maturity.SIGNS}


def test_the_example():
    m = _maturity(fx.base())
    assert {a.name: a.result for a in m.areas} == {
        "Software upkeep": WEAK, "Automation": STRONG, "Key care": STRONG, "Email control": WEAK, "Current standards": MIXED,
        "Follow-through": MIXED}
    assert m.headline == "IT maturity looks mixed" and not m.provider
    assert m.summary == ("Strong: automation and key care. Mixed: current standards and follow-through. "
                         "Weak: software upkeep and email control.")
    assert m.score == "6 of 12 points (50%)" and m.how.startswith("This one has 6 of 12 points (50%). An area is weak")
    assert "PHP 7.4.33: end of life since November 28, 2022" in [s.text for s in m.areas[0].signs]
    assert not m.areas[0].signs[0].good, "bad signs come first"


def test_every_fixture_has_a_result(monkeypatch):
    monkeypatch.setenv("VENDOR_AUDIT_STRICT", "1")
    for key, change in fx.FIXTURES.items():
        m = _maturity(change(fx.base()))
        assert len(m.areas) == 6 and m.result in LEVEL_NAMES, key
        assert not [s.text for a in m.areas for s in a.signs if "None" in s.text or "{" in s.text or "not known" in s.text], key


def test_an_expired_security_txt_has_its_date():
    d = fx.base()
    d["security_txt"] = {**d["security_txt"], "expired": True, "expires": "2026-03-20T00:00:00Z"}
    assert "security.txt: expired March 20, 2026" in [s.text for s in _maturity(d).areas[5].signs]


@pytest.mark.parametrize("change", ["cdn", "network"])
def test_what_a_cdn_runs_doesnt_count(change):
    d = fx.base()
    if change == "cdn":
        d["server_header"] = {**d["server_header"], "cdn": "Cloudflare"}
    else:
        d["ip_routing"] = {**d["ip_routing"], "v4": {**d["ip_routing"]["v4"], "asn": 13335}}
    m = _maturity(d)
    assert m.provider == "Cloudflare" and m.left_out.startswith("Cloudflare runs the website's encryption")
    assert not {s.check for a in m.areas for s in a.signs} & maturity.WEBSITE
    assert {a.name: a.result for a in m.areas}["Automation"] == UNKNOWN
    assert "Cloudflare runs the website" in _page(d) and "Cloudflare runs the website" in atr.markdown_report(_report(d))


def test_a_mail_providers_software_doesnt_count():
    d = fx.base()
    exim = {"tech": "exim", "name": "Exim", "version": "4.90", "eol_status": "eol", "eol_last_release": "2020-01-01", "source": "smtp"}
    d["tech_eol"] = {"techs": [exim], "any_eol": True}
    assert not [s for s in _maturity(d).areas[0].signs if "Exim" in s.text]
    d["mx"] = {**d["mx"], "entries": [{"priority": 1, "host": f"mail.{D}"}]}
    assert [s for s in _maturity(d).areas[0].signs if "Exim" in s.text]


def test_nothing_seen():
    m = _maturity({})
    assert m.result in LEVEL_NAMES and len(m.summary) > 20


def test_it_changes_no_rating_or_grade():
    a, b = _report(fx.base()), _report(fx.base())
    profile.build(b)
    assert (a.grade, a.counts, [r["severity"] for r in a.records]) == (b.grade, b.counts, [r["severity"] for r in b.records])


# ── Where it shows ───────────────────────────────────────────────────────────

def _overview(html):
    return html[html.index('id="overview"'):html.index('aria-label="All checks"')]


def _neglected():
    """Made up, after a real report from December 2026: a certificate that renews itself, and little else looked after."""
    d = fx.base()
    d["server_header"] = {**d["server_header"], "server": "Microsoft-IIS/10.0", "x_powered_by": "ASP.NET"}
    d["tech_eol"] = {"techs": [], "any_eol": False}
    d["versioned_libs"] = {"any_eol": True, "vulnerable": {"libraries": [], "worst": None}, "libraries": [
        {"library": "jquery", "version": "1.9.1", "name": "jQuery", "eol_status": "eol", "eol_last_release": "2016-05-20"}]}
    d["dmarc"] = {"present": False}
    d["caa"] = {"present": False, "records": [], "issue": [], "issue_wild": [], "iodef": []}
    d["security_txt"] = {"present": False}
    d["hsts"] = {"present": False}
    d["tls"] = {**d["tls"], "version": "TLSv1.2"}
    d["tls_legacy"] = {**d["tls_legacy"], "tls1_0": "accepted", "tls1_1": "accepted", "static_rsa": "accepted", "des3": "accepted",
                       "sha1_sig": "accepted"}
    d["ip_routing"] = {**d["ip_routing"], "v6": {}}
    d["spf"] = {**d["spf"], "void_lookups": 1, "uses_ptr": True}
    d["page_signals"] = {**d["page_signals"], "mixed_outcome": "active", "mixed_active": ["http://fonts.example/a.css"],
                         "mixed_active_count": 1}
    d["www_apex_unified"] = {**d["www_apex_unified"], "outcome": "split", "www_final": f"www.{D}"}
    d["http_redirect"] = {"status": "unreachable", "start_host": D, "detail": "HTTP port 80 not reachable"}
    d["http_redirect_other"] = {"status": "no_answer", "start_host": f"www.{D}", "host": f"www.{D}", "resolves": True}
    return d


def test_a_neglected_vendor_looks_poor():
    m = _maturity(_neglected())
    assert {a.name: a.result for a in m.areas} == {
        "Software upkeep": WEAK, "Automation": STRONG, "Key care": MIXED, "Email control": WEAK, "Current standards": WEAK,
        "Follow-through": WEAK}
    assert m.headline == "IT maturity looks poor" and m.score == "3 of 12 points (25%)"
    bad = {s.text for a in m.areas for s in a.signs if not s.good}
    assert {"3DES encryption: still on", "Forward secrecy: not for every connection", "SHA-1 signatures: still used",
            "Page files: some loaded without encryption", "SPF: an entry leads nowhere", "www and the bare name: not joined"} <= bad


def test_an_address_that_doesnt_answer_is_listed():
    s = next(s for s in profile.build(_report(_neglected())).sections if s.id == "website")
    ways = next(t for t in s.parts if t.caption == "Every way in")
    rows = [[c.text if isinstance(c, profile.Cell) else c for c in row] for row in ways.rows]
    assert [r[:2] for r in rows[:2]] == [[f"http://{D}", "No answer"], [f"http://www.{D}", "No answer"]]


# ── Display (4.1.39) ─────────────────────────────────────────────────────────

def test_tables_dont_run_together():
    """A Markdown table that follows another needs a blank line before its header."""
    lines = atr.markdown_report(_report(fx.base())).split("\n")
    heads = [i for i, line in enumerate(lines) if line.startswith("| ---")]
    assert len(heads) > 15 and all(not lines[i - 2].startswith("|") for i in heads)


def test_two_nameservers_are_both():
    d = fx.base()
    two = d["ns_health"]["ns_list"][:2]
    d["ns_health"] = {**d["ns_health"], "ns_list": two, "serials": {n: 5 for n in two}}
    assert "Yes, both serve the same version" in atr.markdown_report(_report(d))


def test_names_added():
    assert services.nameserver("ns1.domaindiscover.com") == "TierraNet"
    assert services.txt_service("00D600000006xrP=1TBxx00000001Qj") == ("Probably Salesforce", "Customer records")
    assert services.txt_service("00D6=1") == ("", "")
    d = fx.base()
    d["os_eol"] = {**d["os_eol"], "os_findings": [{"os": "iis", "name": "Microsoft IIS", "version": "10.0", "eol_status": "ok",
                                                   "source": "server_header_iis"}]}
    assert "| Microsoft IIS | 10.0 | Supported |  | Server header |" in atr.markdown_report(_report(d))


def test_it_sits_under_the_findings():
    html = _page(fx.base())
    top = _overview(html)
    assert top.index('class="panels"') < top.index('id="maturity"') < top.index("stat-cards-after")
    assert html.count("IT maturity looks mixed") == 1, "said once"
    links = re.findall(r'<a class="nav-link(?: nav-hl)?" href="#([\w-]+)">', html)
    assert links[:5] == ["overview", "checks-issues", "maturity", "checks", "profile"]
    facts = profile.build(_report(fx.base())).facts
    assert f'<a class="nav-link nav-hl" href="#profile">Full details<span class="nav-count">{facts}</span></a>' in html
    assert f"services in use and {facts} technical facts →</a>" in top
    assert "pf-card" not in html and "Vendor profile" not in html


def test_too_little_to_tell():
    d = fx.base()
    for key in ("tls", "tls_legacy", "server_header", "versioned_libs", "tech_eol", "security_txt", "error_page", "dkim", "dmarc", "spf",
                "caa", "mx", "dnssec", "clock", "hsts", "ip_routing", "http_version", "dangling_cname"):
        d.pop(key)
    assert _maturity(d).result == UNKNOWN
    assert "Not enough evidence to judge IT maturity" in _overview(_page(d))


def test_the_page_and_text_report_show_the_rule_and_every_sign():
    m, html, md = _maturity(fx.base()), _page(fx.base()), atr.markdown_report(_report(fx.base()))
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", html)).replace("&#x27;", "'")
    for part in (m.headline, m.summary, maturity.RULE, maturity.NOT_THE_GRADE):
        assert part in text and part in md, part
    for a in m.areas:
        for s in a.signs:
            assert s.text in text and s.text in md
    assert md.index("## IT maturity looks mixed") < md.index("## Email") < md.index("## Full details")
