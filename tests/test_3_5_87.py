"""3.5.87: DMARC testing mode and DNS Tree Walk, HTTP→HTTPS on the other
form of the name, ROA maxLength, security.txt Expires more than a year
ahead, the Windows Server 2012 ESU note, and long learn-page paragraphs."""
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from vendor_audit import audit_checks as ac, audit_records as ar, audit_txt_report as atr  # noqa: E402
from vendor_audit.report import Report  # noqa: E402
from test_findings import sample                                                    # noqa: E402

_failures = []


def check(cond, msg):
    if not cond:
        _failures.append(f"FAIL {msg}")


def detail(results, original="example.com"):
    data = Report(original, original, results, "2026-12-09T00:00:00Z", "3.5.87")
    return atr.strip_tags(atr.render_detail_sections(data))


def line(text, word, phrase):
    return re.search(rf"^\s+{word}\s+.*{re.escape(phrase)}", text, re.M) is not None


def found(results, label):
    return next(((f["severity"], f["outcome"]) for f in ac.assess_results(results) if f["label"] == label), None)


# ── DMARC ────────────────────────────────────────────────────────────────────

def test_dmarc_tree_walk():
    check(ac.dmarc_walk_targets("a.b.example.com") == ["b.example.com", "example.com", "com"], "one label at a time")
    long = ".".join(f"l{i}" for i in range(10)) + ".example.com"       # 12 labels
    got = ac.dmarc_walk_targets(long)
    check(got[0].count(".") == 6 and len(got) == 7, f"more than eight labels: cut to seven first: {got}")
    zone = {"_dmarc.b.example.com": ["v=DMARC1; p=quarantine; sp=reject"],
            "_dmarc.example.com": ["v=DMARC1; p=none"]}
    asked = []

    def fake(name, rtype, **kw):
        asked.append(name)
        return zone.get(name, [])
    with mock.patch.object(ac, "resolve", side_effect=fake), \
            mock.patch.object(ac, "_dmarc_external_reports", return_value={}):
        d = ac.check_dmarc("a.b.example.com")
    check(d["inherited_from"] == "b.example.com" and d["sp"] == "reject",
          f"the nearest parent's record, not the organizational domain's: {d.get('inherited_from')}")
    check(asked[:2] == ["_dmarc.a.b.example.com", "_dmarc.b.example.com"], f"queried: {asked}")
    check(d["walked"] == ["a.b.example.com", "b.example.com"], f"names kept: {d['walked']}")
    # Nothing found anywhere: every level asked, up to the TLD.
    asked.clear()
    with mock.patch.object(ac, "resolve", side_effect=lambda n, t, **k: asked.append(n) or []):
        d = ac.check_dmarc("x.y.example.org")
    check(not d["present"] and asked[-1] == "_dmarc.org", f"walked to the top: {asked}")


def test_dmarc_testing_mode():
    d = sample()
    d["dmarc"] = {"present": True, "policy": "reject", "pct": None, "sp": None, "np": None, "rua": [], "ruf": [],
                  "record": "v=DMARC1; p=reject; t=y", "testing": True, "adkim": "r", "aspf": "r"}
    check(found(d, "DMARC testing mode") == ("medium", "testing"), f"{found(d, 'DMARC testing mode')}")
    text = re.sub(r"\s+", " ", detail(d))
    check("MEDIUM Testing mode (t=y) — email systems that follow the current standard apply quarantine instead "
          "of reject" in text, "report line")
    d["dmarc"]["testing"] = False
    check(found(d, "DMARC testing mode") == ("pass", "off"), "off")
    d["dmarc"]["policy"] = "none"
    check(found(d, "DMARC testing mode") is None, "nothing to soften at p=none")
    parsed = ac._parse_dmarc_record("v=DMARC1; p=quarantine; t=y")
    check(parsed["testing"] is True and not parsed["bad_tags"], "parsed, and t is a valid tag")
    check(ac._parse_dmarc_record("v=DMARC1; p=quarantine; t=n")["testing"] is False, "t=n")


# ── HTTP→HTTPS on www and apex ───────────────────────────────────────────────

def test_http_redirect_other():
    check(ac.other_form("example.com") == "www.example.com" and ac.other_form("www.example.com") == "example.com",
          "other form")
    with mock.patch.object(ac, "_has_a_or_aaaa", return_value=False):
        check(ac.check_http_redirect_other("example.com")["status"] is None, "no address: not checked")
    with mock.patch.object(ac, "_has_a_or_aaaa", return_value=True), \
            mock.patch.object(ac, "check_http_redirect", side_effect=lambda h: {"status": "http_available",
                                                                               "final_url": f"http://{h}"}):
        got = ac.check_http_redirect_other("www.example.com")
    check(got["host"] == "example.com" and got["status"] == "http_available", f"{got}")
    d = sample()
    d["http_redirect"] = {"status": "https_only"}
    d["http_redirect_other"] = {"status": "http_available", "host": "www.example.com",
                                "final_url": "http://www.example.com", "status_code": 200}
    check(found(d, "HTTP→HTTPS on www and apex") == ("high", "http_available"), "plain HTTP on www")
    check(line(detail(d), "HIGH", "www.example.com serves your site over plain HTTP"), "report line")
    d["http_redirect"] = {"status": "http_available"}
    check(found(d, "HTTP→HTTPS on www and apex") is None, "one cause, one finding")
    d["http_redirect"] = {"status": "https_only"}
    d["http_redirect_other"]["status"] = "unreachable"
    check(found(d, "HTTP→HTTPS on www and apex") is None, "port 80 closed: not rated")


# ── ROA maxLength ────────────────────────────────────────────────────────────

def test_roa_max_length():
    answers = {
        "prefix-overview": {"resource": "192.0.2.0/24", "asns": [{"asn": 64496, "holder": "X"}]},
        "rpki-validation": {"status": "valid", "validating_roas": [
            {"origin": "64496", "prefix": "192.0.2.0/23", "max_length": 25, "validity": "valid"}]},
        "ris-prefixes": {"prefixes": {"v4": {"originating": ["192.0.2.0/24"]}}}}

    def get(name, params, timeout, fresh=False):
        return {"data": answers[name]}, 1, None
    with mock.patch.object(ac, "ripestat_json", side_effect=get), \
            mock.patch.object(ac, "resolve", side_effect=lambda n, t, **k: ["192.0.2.10"] if t == "A" else []):
        got = ac.check_ip_routing("example.com")
    v4 = got["v4"]
    check(v4["roas"] == [{"prefix": "192.0.2.0/23", "max_length": 25, "origin": "64496"}], f"kept: {v4.get('roas')}")
    check(ac.roa_loose(v4) == v4["roas"], "25 > 24: allows longer prefixes than announced")
    check(ac.roa_outcome(got) == "loose", "loose")
    v4["roas"] = [{"prefix": "192.0.2.0/24", "max_length": 24, "origin": "64496"}]
    check(ac.roa_outcome(got) == "minimal", "minimal")
    v4["rpki_status"] = "not-found"
    check(ac.roa_outcome(got) is None, "no ROA: the RPKI check says it")
    d = sample()
    d["ip_routing"]["v4"].update(prefix="192.0.2.0/24", rpki_status="valid",
                                 roas=[{"prefix": "192.0.2.0/24", "max_length": 28, "origin": "64496"}])
    check(found(d, "ROA maxLength") == ("low", "loose"), f"{found(d, 'ROA maxLength')}")
    text = detail(d)
    check(line(text, "LOW", "allows longer prefixes than the one announced"), "report line")
    check("ROA for 192.0.2.0/24 allows prefixes down to /28; only 192.0.2.0/24 is announced" in text,
          "names the ROA")


# ── security.txt Expires ─────────────────────────────────────────────────────

def test_security_txt_expires_far():
    now = datetime.now(timezone.utc)
    far = (now + timedelta(days=500)).strftime("%Y-%m-%dT%H:%M:%SZ")
    near = (now + timedelta(days=200)).strftime("%Y-%m-%dT%H:%M:%SZ")
    check(ac.security_txt_expires_far({"expires": far}) is True, "500 days: too far")
    check(ac.security_txt_expires_far({"expires": near}) is False, "200 days: fine")
    check(ac.security_txt_expires_far({"expires": "soon"}) is False, "unreadable: not judged")
    d = sample()
    d["security_txt"] = {"present": True, "contact": ["mailto:s@example.com"], "expires": far, "expired": False,
                         "expires_far": True, "found_at": "https://example.com/.well-known/security.txt"}
    check(found(d, "security.txt") == ("info", "expires_far"), f"{found(d, 'security.txt')}")
    check(line(detail(d), "INFO", "more than a year from now"), "report line")


# ── Windows Server 2012 ──────────────────────────────────────────────────────

def test_windows_2012_esu_note():
    for os_key, ver in (("iis", "8.5"), ("iis", "8.0"), ("windows-server", "2012-r2")):
        notes = ac._annotate_os_eol(os_key, ver, "test").get("notes") or []
        check(any("Extended Security Updates ended on 2026-10-13" in n for n in notes), f"{os_key} {ver}: {notes}")
    for os_key, ver in (("iis", "7.5"), ("ubuntu", "16.04")):
        notes = ac._annotate_os_eol(os_key, ver, "test").get("notes") or []
        check(not any("ended on" in n for n in notes), f"{os_key} {ver}: no such note: {notes}")
    d = sample()
    d["os_eol"] = {"os_findings": [ac._annotate_os_eol("iis", "8.5", "server_header_iis")]}
    ev = dict(ar.evidence_for("EOL OS: iis 8.5", d)[0][1])
    check("Extended Security Updates ended on 2026-10-13" in (ev.get("Note") or ""), f"on the card: {ev}")


# ── Learn pages ──────────────────────────────────────────────────────────────

def test_long_paragraphs_split():
    from markupsafe import Markup
    from vendor_audit.web import learn
    short = "One sentence. Two sentences."
    check(learn.split_paragraph(short) == [short], "short: kept")
    long = " ".join(f"Sentence number {i} has a few words in it, like e.g. this one." for i in range(20))
    parts = learn.split_paragraph(long)
    check(len(parts) >= 2 and all(len(p.split()) <= learn.LONG_PARAGRAPH_WORDS for p in parts), f"{len(parts)} parts")
    check(" ".join(parts) == long, "nothing lost")
    check(all(p.endswith(".") for p in parts), "split at sentence ends")
    html = Markup("<code>v=spf1 a. B -all</code> " + long)
    parts = learn.split_paragraph(html)
    check(all(p.count("<code>") == p.count("</code>") for p in parts), "never inside code")


def test_readme_cloudflare_exception():
    readme = open(os.path.join(os.path.dirname(__file__), "..", "README.md"), encoding="utf-8").read()
    check('starts_with(http.user_agent, "vendor-audit/")' in readme, "README gives the rule")
    check(ac.USER_AGENT.startswith("vendor-audit/"), "and the User-Agent matches it")


def run():
    for fn in (test_dmarc_tree_walk, test_dmarc_testing_mode, test_http_redirect_other, test_roa_max_length,
               test_security_txt_expires_far, test_windows_2012_esu_note, test_long_paragraphs_split,
               test_readme_cloudflare_exception):
        before = len(_failures)
        fn()
        print(f"  {'ok  ' if len(_failures) == before else 'FAIL'} {fn.__name__}")
    if _failures:
        print("\n3.5.87 FAILURES:\n" + "\n".join(_failures))
        return 1
    print("\nAll 3.5.87 checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(run())
