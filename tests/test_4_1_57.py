"""4.1.57: a pass that another line contradicted, DKIM keys nobody rated on the
domain a redirect leads to, and what two real reports showed in Full details."""
import copy

import evidence_fixtures as fx
import pytest

from vendor_audit import audit_checks as ac
from vendor_audit import audit_records, maturity, profile
from vendor_audit import audit_txt_report as atr
from vendor_audit.report import Report

D, OTHER, TS = "sample-vendor.example", "sample-group.example", "2026-12-24T16:00:00Z"
T = "redirect target: "


def _plain(cell):
    if isinstance(cell, list):
        return "".join(_plain(c) for c in cell if c)
    return cell.text if isinstance(cell, profile.Cell) else str(cell or "")


def _rated(d):
    return {f["label"]: (f["severity"], f["outcome"]) for f in ac.assess_results(d)}


def _build(d, typed=D, site=D):
    return profile.build(Report(typed, site, d, TS))


def _rows(p, sid):
    s = next(s for s in p.sections if s.id == sid)
    return [[_plain(c) for c in row] for t in s.parts if isinstance(t, profile.Table) for row in t.rows]


def _row(p, sid, name):
    return next((r for r in _rows(p, sid) if r[0] == name), None)


def _redirecting():
    d = copy.deepcopy(fx.base())
    d["redirect"] = {**d["redirect"], "redirected": True, "original": OTHER, "final": D}
    for k in ("spf", "dmarc", "mx", "mta_sts", "mta_sts_policy", "tls_rpt", "dkim", "ns_health", "infra_routing"):
        d["redirect_target_" + k] = copy.deepcopy(d.get(k) or {})
    return d


# ── DMARC reports that nobody receives ───────────────────────────────────────

def _external(authorized, *more):
    return dict(rua=[f"mailto:a@{OTHER}", *more], rua_valid=True, rua_external=[{"address": f"a@{OTHER}", "domain": OTHER, "authorized": authorized}])


@pytest.mark.parametrize("authorized, more, passes", [
    (True, (), True), (False, (), False), (None, (), False), (False, (f"mailto:b@{D}",), True), (False, (f"mailto:b@{D}!10m",), True),
    (False, ("b@" + D,), False), (None, (f"mailto:b@{D}",), True)])
def test_no_pass_for_reports_that_never_arrive(authorized, more, passes):
    d = fx.base()
    d["dmarc"].update(_external(authorized, *more))
    got = _rated(d)
    assert got.get("DMARC rua reporting") == (("pass", "present") if passes else None)
    # 4.1.76: with no address left that gets them, no reports are sent at all.
    none_sent = "unauthorized" if passes else "unauthorized_all"
    assert got["DMARC external reports"][1] == {True: "authorized", False: none_sent, None: "unchecked"}[authorized]


def test_the_other_reporting_results_are_as_before():
    d = fx.base()
    assert _rated(d)["DMARC rua reporting"] == ("pass", "present")
    d["dmarc"].update(rua=[], rua_external=[])
    assert _rated(d)["DMARC rua reporting"] == ("low", "missing")
    d["dmarc"].update(rua=["dmarc@" + D], rua_valid=False)
    assert _rated(d)["DMARC rua reporting"] == ("low", "unusable")


def test_it_is_no_longer_a_good_sign():
    d = fx.base()

    def signs():
        return [s.text for a in maturity.build(profile._Facts(Report(D, D, d, TS))).areas for s in a.signs if "DMARC reports" in s.text]
    assert signs() == ["DMARC reports: requested"]
    d["dmarc"].update(_external(False))
    assert signs() == ["DMARC reports: sent where they aren't accepted"]       # 4.1.68: a bad one


def test_full_details_says_they_are_not_sent():
    d = fx.base()
    d["dmarc"].update(_external(False))
    p = _build(d)
    assert _row(p, "email", "Reports")[2] == f"{OTHER}. No reports are sent to {OTHER}, which hasn't agreed to receive them"
    d["dmarc"].update(_external(True))
    assert "No reports" not in _row(_build(d), "email", "Reports")[2]


# ── DKIM on the domain a redirect leads to ───────────────────────────────────

DKIM_CHECKS = ("DKIM (common selectors)", "DKIM key strength", "DKIM testing mode", "DKIM hash algorithm")


def test_the_same_keys_get_the_same_result_on_either_domain():
    d = _redirecting()
    d["redirect_target_dkim"].update(found=["selector1", "selector2"], worst_strength="weak", keys={
        "selector1": {"algorithm": "rsa", "bits": 1024, "strength": "weak"}, "selector2": {"algorithm": "rsa", "bits": 2048, "strength": "good"}})
    got = _rated(d)
    assert got[T + "DKIM key strength"] == ("low", "weak_rotation") and got["DKIM key strength"][0] == "pass"
    alone = fx.base()
    alone["dkim"] = d["redirect_target_dkim"]
    direct = _rated(alone)
    assert {c: direct.get(c) for c in DKIM_CHECKS} == {c: got.get(T + c) for c in DKIM_CHECKS}
    evidence = str(audit_records.evidence_for(T + "DKIM key strength", d))
    assert "RSA-1024" in evidence
    md = atr.render_markdown(Report(OTHER, D, d, TS))
    assert "A 1024-bit DKIM key is still published" in md
    signs = [s for a in maturity.build(profile._Facts(Report(OTHER, D, d, TS))).areas for s in a.signs]
    assert any(s.check == T + "DKIM key strength" and s.good is False for s in signs)


def test_not_rated_where_it_never_was():
    d = _redirecting()
    d["redirect_target_mx"] = {"entries": [], "null_mx": True}
    assert not any(T + c in _rated(d) for c in DKIM_CHECKS)
    d = _redirecting()
    d["redirect_target_dkim"] = {}
    assert not any(T + c in _rated(d) for c in DKIM_CHECKS)
    assert not any(k.startswith(T) for k in _rated(fx.base()))
    d["redirect_target_dkim"] = {"error": "the lookup failed"}
    assert _rated(d)[T + "DKIM (common selectors)"][1] == "unchecked"


# ── Full details ─────────────────────────────────────────────────────────────

def test_neither_of_the_two_domains_is_a_service():
    d = _redirecting()
    d["redirect_target_dmarc"]["rua"] = [f"mailto:a@{OTHER}"]
    d["dmarc"]["rua"] = [f"mailto:a@{D}"]
    p = _build(d, typed=OTHER)
    names = {_plain(r[0]) for r in p.services.rows}
    assert not names & {D, OTHER}
    readers = {_plain(r[0]): _plain(r[1]) for r in p.providers.rows if "DMARC" in _plain(r[0])}
    assert set(readers.values()) == {"The vendor itself"} and len(readers) == 2


def _outage(web, dns, ns="ns1.bluehost.com"):
    d = fx.base()
    d["ip_routing"]["v4"]["asn"] = web
    d["ip_routing"]["v6"] = {}
    d["server_header"]["cdn"] = None
    d["ns_health"]["ns_list"] = [ns]
    d["mx"]["entries"] = [{"host": "x.mail.protection.outlook.com", "priority": 1}]
    d["infra_routing"]["ns"]["lookups"] = [{"host": ns, "address": "192.0.2.1", "asn": a} for a in dns]
    return next(r[2] for r in _rows(_build(d), "together") if len(r) == 3)


def test_nameservers_on_another_network():
    text = _outage(46606, [13335, 13335])
    assert text.startswith("Its nameservers are on Cloudflare's network, so a problem with its web servers alone shouldn't stop DNS.")
    same = "The website and DNS can stop together, and without DNS no email arrives either"
    assert _outage(46606, [46606, 13335]) == same                                   # one is on its own network
    assert _outage(46606, [None]) == same                                           # not known
    assert _outage(26496, [44273], "ns1.domaincontrol.com") == same                 # its own other network


def test_security_txt_reached_through_a_redirect():
    d = fx.base()
    found, body = f"https://{D}/.well-known/security.txt", "Contact: mailto:security@sample-vendor.example"
    d["security_txt"].update(present=True, found_at=found, excerpt=None)

    def shown():
        s = next(s for s in _build(d).sections if s.id == "files")
        return next(p.text for p in s.parts if isinstance(p, profile.Raw))
    d["transcript"] = {"http": [{"url": found, "status": 301, "headers": [["location", f"https://www.{D}/.well-known/security.txt"]]},
                                {"url": f"https://www.{D}/.well-known/security.txt", "status": 200, "headers": [], "body": body}]}
    assert shown().endswith(body)
    d["transcript"]["http"][1]["url"] = "https://www.elsewhere.example/.well-known/security.txt"
    assert body not in shown()


@pytest.mark.parametrize("ends, text", [
    ({"a.example": "2027-05-15"}, "Mail server certificate ends, on a.example"),
    ({"a.example": "2027-05-15", "b.example": "2027-05-15"}, "Mail server certificates end, on a.example, b.example"),
    ({"a.example": "2027-05-15", "b.example": "2027-06-15"}, "Mail server certificate ends first, on a.example"),
    ({"a.example": "2027-05-15", "b.example": "2027-05-15", "c.example": "2027-06-15"}, "Mail server certificates end first, on a.example, b.example")])
def test_mail_certificates_that_end_the_same_day(ends, text):
    d = fx.base()
    d["starttls_mx"]["results"] = {h: {"cert_expires": day} for h, day in ends.items()}
    assert next(r[2] for r in _rows(_build(d), "dates") if "Mail server" in r[2]) == text


def test_largest_shared_sender_first():
    d = fx.base()
    d["spf"].update(ipv4_addresses=460806, lookup_tree=[{"term": f"include:{h}", "ipv4": n} for h, n in (
        ("_spf.psm.knowbe4.com", 6), ("spf.constantcontact.com", 2048), ("spf.protection.outlook.com", 458752))])
    assert "belong to Microsoft 365, Constant Contact and KnowBe4, whose" in _row(_build(d), "email", "Shared with other senders")[1]


@pytest.mark.parametrize("text, name", [
    ("Powered by WPBakery Page Builder - drag and drop page builder for WordPress.", "WPBakery Page Builder"),
    ("Joomla! - Open Source Content Management", "Joomla!"), ("e-Commerce Suite", "e-Commerce Suite"), ("Wix.com Website Builder", "Wix.com Website Builder")])
def test_a_slogan_is_not_part_of_the_name(text, name):
    assert profile._name_and_version(text) == (name, "")


# ── The Microsoft 365 account ────────────────────────────────────────────────

def _signed(name, target):
    return {"type": "TXT", "name": f"selector1._domainkey.{name}", "alias": target, "answers": ["v=DKIM1; p=x"]}


@pytest.mark.parametrize("target, account", [
    ("selector1-sample-vendor-example._domainkey.samplevendor.onmicrosoft.com", "samplevendor"),
    ("selector1-sample-vendor-example._domainkey.samplevendor.n-v1.dkim.mail.microsoft.", "samplevendor"),
    ("s1.domainkey.u123.wl.sendgrid.net", None), ("x._domainkey.a.onmicrosoft.com.evil.example", None), (None, None)])
def test_the_account_name(target, account):
    d = fx.base()
    d["transcript"] = {"dns": [_signed(D, target)]}
    row = _row(_build(d), "dns", "Microsoft 365 account")
    assert (row and row[1]) == (f"{account}, the name its DKIM records lead to" if account else None)


def test_two_domains_in_one_account_are_connected():
    d = _redirecting()
    d["transcript"] = {"dns": [_signed(OTHER, "selector1-a._domainkey.sample.onmicrosoft.com"), _signed(D, "selector1-b._domainkey.sample.n-v1.dkim.mail.microsoft")]}

    def why():
        return next(r[1] for r in _rows(_build(d, typed=OTHER), "together") if r[0] == D)
    assert "Both use the same Microsoft 365 account, sample" in why()
    d["transcript"]["dns"][1]["alias"] = "selector1-b._domainkey.other.onmicrosoft.com"
    assert "account" not in why()
