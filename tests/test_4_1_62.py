"""4.1.62: our own copy of the HSTS preload list, a link to report a wrong
result, the version of an Exchange mail server, and missed software updates."""
import copy
import json
import os
import re
import sys
from unittest import mock

import evidence_fixtures as fx
import pytest

from vendor_audit import audit_checks as ac
from vendor_audit import audit_records, maturity, profile
from vendor_audit import audit_txt_report as atr
from vendor_audit.report import Report
from vendor_audit.web import render_html

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import update_hsts_preload as preload  # noqa: E402
import update_latest_releases as latest  # noqa: E402

D, TS = "sample-vendor.example", "2026-12-24T16:00:00Z"


def _outcome(d, label):
    return next(((f["outcome"], f["severity"]) for f in ac.assess_results(d) if f["label"] == label), None)


# ── The preload list ─────────────────────────────────────────────────────────

LIST = {"with_subdomains": "".join(sorted(map(preload.fingerprint, ("listed.example", "dev", "xn--bcher-kva.example")))),
        "exact": "".join(sorted(map(preload.fingerprint, ("only.example", "www.only.example")))), "_generated_on": "2026-12-24"}


@pytest.fixture
def small_list():
    with mock.patch.dict(ac.HSTS_PRELOAD, LIST):
        yield


@pytest.mark.parametrize("name, entry", [
    ("listed.example", "listed.example"), ("a.b.listed.example", "listed.example"), ("LISTED.example.", "listed.example"), ("anything.dev", "dev"),
    ("only.example", "only.example"), ("www.only.example", "www.only.example"), ("mail.only.example", None),
    ("notlisted.example", None), ("example", None), ("xn--bcher-kva.example", "xn--bcher-kva.example"), ("", None)])
def test_preload_entry(small_list, name, entry):
    assert ac.preload_entry(name) == entry


def test_the_shipped_list():
    d = ac.HSTS_PRELOAD
    assert len(d["with_subdomains"]) + len(d["exact"]) == 8 * d["entries"] and d["entries"] > preload.MIN_ENTRIES
    for part in ("with_subdomains", "exact"):
        rows = [d[part][i:i + 8] for i in range(0, len(d[part]), 8)]
        assert rows == sorted(rows)
    assert ac.preload_entry("anything.dev") == "dev" and ac.preload_entry("example.com") is None
    assert "Chromium Authors" in d["_license"][0] and any("Redistributions of source code" in x for x in d["_license"])


def _hsts(domain, header, answer=None):
    page = mock.MagicMock()
    page.headers.get_list.return_value = [header] if header else []
    got = mock.Mock()
    got.json.return_value = answer or {"status": "unknown"}
    with mock.patch.object(ac, "_http_get", return_value=got) as asked, mock.patch.object(ac, "shared_get", return_value=None), \
            mock.patch.object(ac, "shared_put"):
        return ac.check_hsts(domain, _cached_response=page), asked.call_count


def test_the_service_is_asked_only_when_it_can_add_something(small_list):
    ready = "max-age=31536000; includeSubDomains; preload"
    r, asked = _hsts("www.listed.example", ready)
    assert (r["preloaded"], r["preloaded_via"], r["preload_status"], asked) == (True, "listed.example", "preloaded", 0)
    r, asked = _hsts("new.example", "max-age=31536000")
    assert (r["preloaded"], r["preload_status"], r["preload_list_date"], asked) == (False, "unknown", "2026-12-24", 0)
    r, asked = _hsts("new.example", ready, {"status": "pending"})
    assert (r["preload_status"], r["preload_list_date"], asked) == ("pending", None, 1)
    r, asked = _hsts("new.example", ready, {"status": "preloaded", "preloadedDomain": "new.example"})      # added since our copy
    assert (r["preloaded"], r["preloaded_via"], asked) == (True, "new.example", 1)


def test_a_service_that_does_not_answer_leaves_our_copys_answer(small_list):
    with mock.patch.object(ac, "_http_get", side_effect=OSError("down")), mock.patch.object(ac, "shared_get", return_value=None):
        page = mock.MagicMock()
        page.headers.get_list.return_value = ["max-age=31536000; preload"]
        r = ac.check_hsts("new.example", _cached_response=page)
    assert r["preloaded"] is False and r["preload_status"] == "unknown"


def test_the_evidence_says_where_it_looked():
    d = copy.deepcopy(fx.base())
    d["hsts"].update(preloaded=False, preload_status="unknown", preload_list_date="2026-12-24")
    assert "not on it (Chromium's list, December 24, 2026)" in json.dumps(audit_records.evidence_for("HSTS", d, "ok"))


def test_a_damaged_list_is_refused():
    with pytest.raises(SystemExit):
        preload.read('// note\n{"entries": [{"name": "a.example", "mode": "force-https"}]}')


# ── A wrong result ───────────────────────────────────────────────────────────

def _env(d):
    return {"ok": True, "domain": D, "audit_domain": D, "results": d, "timestamp": TS, "duration_ms": 900}


def test_every_panel_links_the_form_and_never_names_the_domain():
    page = render_html.render_result(_env(fx.base()))
    links = [x.split('"')[0] for x in page.split('href="')[1:] if "/issues/new" in x[:80]]
    assert len(links) == page.count('class="drawer" id="check-') > 100
    assert all("template=wrong.yml" in x and "v=4." in x and D not in x for x in links)
    assert any("c=DMARC+sp:+none" in x for x in links)


def test_the_text_report_links_it_once():
    text = atr.markdown_report(Report(D, D, fx.base(), TS))
    assert text.count("/issues/new") == 1


def test_the_form_has_the_fields_the_links_fill_in():
    with open(os.path.join(ROOT, ".github", "ISSUE_TEMPLATE", "wrong.yml"), encoding="utf-8") as fh:
        form = fh.read()
    assert {"c", "v"} <= set(re.findall(r"^    id: (\w+)$", form, re.M)) and "**This issue is public.**" in form


# ── Exchange's own web page ──────────────────────────────────────────────────

GREETING = "220 mail Microsoft ESMTP MAIL Service ready at Wed, 9 Dec 2026 10:00:00 -0800"
MX = {"results": {"mail.example": {"banner": GREETING}, "other.example": {"banner": "220 other ESMTP Postfix"}}}


def _answer(status=200, location=None, text="", **headers):
    r = mock.Mock(status_code=status, text=text, is_redirect=location is not None)
    r.headers = {**({"location": location} if location else {}), **{k.replace("_", "-"): v for k, v in headers.items()}}
    return r


def _visit(*answers):
    with mock.patch.object(ac, "_http_get", side_effect=list(answers)) as get:
        got = ac.check_mail_web(MX)["results"]
    return got["mail.example"], [c.args[0] for c in get.call_args_list], got


def test_it_follows_the_servers_own_page_to_its_sign_in():
    got, asked, everyone = _visit(_answer(301, "/owa/"), _answer(302, "https://mail.example/owa/auth/logon.aspx"),
                                  _answer(text='<link href="/owa/auth/15.1.2507/themes/a.css">'))
    assert got["exchange_version"] == "15.1.2507" and asked[0] == "https://mail.example/" and len(asked) == 3
    assert list(everyone) == ["mail.example"], "only a server that greets as Exchange is visited"


@pytest.mark.parametrize("away", ["https://login.elsewhere.example/", "http://mail.example/owa/", "//elsewhere.example/"])
def test_it_stays_on_the_same_server(away):
    got, asked, _all = _visit(_answer(302, away))
    assert "error" in got and asked == ["https://mail.example/"]


def test_a_server_without_a_web_page():
    got, _asked, _all = _visit(OSError("refused"))
    assert got == {"error": "no answer"}


def test_a_page_that_goes_round_in_circles():
    got, asked, _all = _visit(*[_answer(302, "/")] * 9)
    assert "error" in got and len(asked) == ac._MAIL_WEB_STEPS


def _exchange(build):
    d = copy.deepcopy(fx.base())
    d["starttls_mx"]["results"]["mx1.mailhost.example"]["banner"] = GREETING
    d["mail_web"] = {"results": {"mx1.mailhost.example": {"exchange_version": build, "url": "https://mx1.mailhost.example/owa/"} if build else {"error": "no answer"}}}
    d["tech_eol"] = ac.check_tech_eol(d["server_header"], d.get("error_page"), starttls_mx=d["starttls_mx"], mail_web=d["mail_web"])
    return d


def test_an_unsupported_version_is_one_finding():
    d = _exchange("15.1.2507")
    d["transcript"] = {"domain": D, "site": D, "dns": [], "tls": [], "http": [
        {"url": "https://mx1.mailhost.example/owa/", "method": "GET", "status": 200, "version": "HTTP/1.1", "headers": [["server", "Microsoft-IIS/10.0"]]}]}
    assert _outcome(d, "EOL tech: exchange 2016")[0] == "eol" and _outcome(d, "Mail server software") is None
    report = Report(D, D, d, TS)
    rec = next(r for r in report.records if r["label"] == "EOL tech: exchange 2016")
    assert rec["title"].startswith("End-of-life mail server software: Exchange Server 2016") and rec["category"] == "Email"
    assert "Subscription Edition" in rec["fix"] and "ServerTokens" not in rec["fix"]
    assert "curl -s -i -k https://mx1.mailhost.example/owa/" in json.dumps(rec["evidence"])
    assert "Request: GET https://mx1.mailhost.example/owa/" in json.dumps(rec["evidence"])
    text = json.dumps(audit_records.evidence_for("EOL tech: exchange 2016", d, "eol"))
    assert "mx1.mailhost.example" in text and "own web page" in text


def test_a_supported_one_passes_and_an_unknown_one_is_as_before():
    assert _outcome(_exchange("15.2.2956.6"), "Mail server software") == ("exchange_supported", "pass")
    assert _outcome(_exchange(None), "Mail server software") == ("exchange_onprem", "info")


# ── Updates ──────────────────────────────────────────────────────────────────

RELEASES = {"wordpress": {"judged": True, "releases": {"7.1": [["7.1.5", "2026-11-18"], ["7.1.4", "2026-10-28"], ["7.1", "2026-08-19"]], "7.0": [["7.0.9", "2026-11-18"]]}},
            "joomla": {"judged": True, "releases": {"5": [["5.4.12", "2026-12-01"], ["5.4.11", "2026-11-10"]]}},
            "php": {"judged": False, "releases": {"8.4": [["8.4.29", "2026-12-17"], ["8.4.28", "2026-11-19"]]}}}


def _updates(key, version, status="ok", today="2026-12-24"):
    with mock.patch.object(ac, "LATEST_RELEASES", RELEASES):
        got = ac.check_software_updates({"techs": [{"tech": key, "name": key, "version": version, "eol_status": status}]}, None, today)["items"]
    return (got[0]["status"], got[0]["since"]) if got else None


@pytest.mark.parametrize("key, version, said", [
    ("wordpress", "7.1.5", ("current", None)), ("wordpress", "7.1.4", ("behind", "2026-11-18")),
    ("wordpress", "7.1", ("behind", "2026-10-28")), ("wordpress", "7.1.0", ("behind", "2026-10-28")),
    ("wordpress", "7.0.9", ("current", None)), ("wordpress", "7.1.6", ("current", None)), ("wordpress", "9.9", None),
    ("joomla", "5.4.11", ("recent", "2026-12-01")), ("joomla", "5.1.0", ("behind", "2026-11-10")), ("joomla", "5.4", None),
    ("php", "8.4.1", ("shown", "2026-11-19")), ("nginx", "1.30.1", None)])
def test_updates(key, version, said):
    assert _updates(key, version) == said


def test_an_ended_release_line_has_its_own_finding():
    assert _updates("wordpress", "7.1.4", status="eol") is None


def test_thirty_days():
    assert _updates("wordpress", "7.1.4", today="2026-12-18")[0] == "recent"
    assert _updates("wordpress", "7.1.4", today="2026-12-19")[0] == "behind"


@pytest.mark.parametrize("said, outcome", [([], None), (["shown"], None), (["current", "shown"], "current"), (["recent"], "current"),
                                           (["current", "behind"], "behind")])
def test_updates_outcome(said, outcome):
    assert ac.software_updates_outcome({"items": [{"status": s} for s in said]}) == outcome


def test_an_older_audit_is_not_rated():
    d = copy.deepcopy(fx.base())
    d.pop("software_updates", None)
    assert _outcome(d, "Software updates") is None


def _with_updates(outcome):
    d = fx.FIXTURES[("Software updates", outcome)](copy.deepcopy(fx.base()))
    x = d["software_updates"]["items"][0]
    d["versioned_libs"]["libraries"] = [{"library": "no-such", "name": x["name"], "version": x["version"], "eol_status": "ok"}]
    d["versioned_libs"]["vulnerable"] = {"libraries": []}
    d["tech_eol"], d["os_eol"] = {"techs": []}, {"os_findings": []}
    return Report(D, D, d, TS).profile


def test_a_missed_update_does_not_make_software_upkeep_weak_by_itself():
    def area(outcome):
        return next(a for a in _with_updates(outcome).maturity.areas if a.name == "Software upkeep").result
    assert (area("current"), area("behind")) == (maturity.STRONG, maturity.MIXED)


def test_full_details_shows_the_newest_version():
    s = next(s for s in _with_updates("behind").sections if s.id == "software")
    cell = s.parts[0].rows[0][3]
    assert isinstance(cell, profile.Cell) and cell.text == "7.1.5 (November 18, 2026)" and cell.check == "Software updates"


def test_the_shipped_versions_are_in_order():
    for key, p in ac.LATEST_RELEASES.items():
        for line, versions in p["releases"].items():
            assert versions == sorted(versions, key=lambda v: ac._numbers(v[0]), reverse=True), (key, line)
            days = [d for _v, d in versions]
            assert days == sorted(days, reverse=True), (key, line)


def test_a_typo_upstream_is_not_kept():
    old = {"5": [["5.4.112", "2025-07-22"], ["5.4.11", "2026-11-24"], ["5.4.3", "2026-02-06"]]}
    got = latest.merged({"5": [["5.4.12", "2026-12-01"]]}, old)["5"]
    assert got == [["5.4.12", "2026-12-01"], ["5.4.11", "2026-11-24"], ["5.4.3", "2026-02-06"]]
    # Listed now: its day is before an older version's, so what we had stays.
    good = {"5": [["5.4.11", "2026-11-24"]]}
    assert latest.merged({"5": [["5.4.112", "2025-07-22"]]}, good) == good
    # Below the newest: the one that's out of order goes, not the ones around it.
    mixed = {"6": [["6.0.112", "2025-07-22"], ["6.0.3", "2026-02-06"], ["6.0.2", "2026-01-06"]]}
    assert latest.merged({"6": [["6.1.0", "2026-04-14"]]}, mixed)["6"] == [["6.1.0", "2026-04-14"], ["6.0.3", "2026-02-06"], ["6.0.2", "2026-01-06"]]


def test_a_refresh_adds_to_what_is_known():
    before = {"7.1": [["7.1.4", "2026-10-28"]]}
    assert latest.merged({"7.1": [["7.1.5", "2026-11-18"]]}, before) == {"7.1": [["7.1.5", "2026-11-18"], ["7.1.4", "2026-10-28"]]}
