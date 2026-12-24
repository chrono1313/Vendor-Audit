"""4.1.53: the services table reads every DNS record that names a company, and
the text report, which is the one to send a vendor, has no list of raw answers."""
import copy

import evidence_fixtures as fx
import pytest

from vendor_audit import audit_txt_report as atr
from vendor_audit import profile, services
from vendor_audit.report import Report
from vendor_audit.web import example, render_html

D, TS = "sample-vendor.example", "2026-12-23T18:00:00Z"


def _plain(cell):
    if isinstance(cell, list):
        return "".join(_plain(c) for c in cell if c)
    return cell.text if isinstance(cell, profile.Cell) else str(cell or "")


def _domain():
    """A domain whose services are mostly named by its email records."""
    d = copy.deepcopy(fx.base())
    d["spf"] = {**d["spf"], "txt_records": ["v=spf1 include:_spf.sample-vendor.example ~all", "MS=ms123", "MS=ms456", "a1b2c3",
                                            "00Dabcdefghijkl=x"],
                "lookup_tree": [
                    {"term": f"include:_spf.{D}", "children": [
                        {"term": "include:_spf.psm.knowbe4.com", "children": [{"term": "include:deep.example.net", "children": []}]},
                        {"term": "exists:%{i}._spf.mta.salesforce.com", "children": []},
                        {"term": "a:mail.reseller.example.org/28", "children": []}, {"term": "a", "children": []}]},
                    {"term": "include:spf.protection.outlook.com", "children": []}]}
    d["mx"] = {**d["mx"], "null_mx": False, "entries": [{"priority": 0, "host": f"{D.replace('.', '-')}.mail.protection.outlook.com."}]}
    d["dkim"] = {**d["dkim"], "found": ["ctct1", "s1", "house"]}
    d["dmarc"] = {**d["dmarc"], "rua": ["mailto:x@vali.email", f"mailto:dmarc@{D}"]}
    d["tls_rpt"] = {**d["tls_rpt"], "present": True, "record": "v=TLSRPTv1; rua=mailto:t@reports.uriports.com"}
    d["ns_health"] = {**d["ns_health"], "ns_list": ["a.ns.cloudflare.com", "b.ns.cloudflare.com"]}
    d["dangling_cname"] = {"names": {f"www.{D}": {"chain": ["wp.wpenginepowered.com"], "end": "ok"}}, "dangling": []}
    d["transcript"] = {**(d.get("transcript") or {}), "dns": [
        {"name": f"s1._domainkey.{D}", "type": "TXT", "answers": ["k=rsa; p=x"], "alias": "s1.domainkey.u1.wl1.sendgrid.net"}]}
    return d


def _services(d):
    t = profile.build(Report(D, D, d, TS)).services
    return {_plain(r[0]): (_plain(r[1]), _plain(r[2])) for r in t.rows} if t else {}


def test_services_come_from_every_record_that_names_one():
    got = _services(_domain())
    assert got["KnowBe4"] == ("Sending email", "SPF: _spf.psm.knowbe4.com")                 # inside the vendor's own include
    assert got["Constant Contact"] == ("Sending email", "DKIM key: ctct1")
    assert got["SendGrid"] == ("Sending email", "DKIM key: s1")                             # from the record's alias
    assert got["Valimail"] == ("Reading DMARC reports", "DMARC: vali.email")
    assert got["URIports"] == ("Reading TLS reports", "TLS-RPT: reports.uriports.com")
    assert got["Cloudflare"] == ("DNS", "NS: a.ns.cloudflare.com, b.ns.cloudflare.com")
    assert got["WP Engine"] == ("Website", "CNAME: wp.wpenginepowered.com")
    assert got["example.org"] == ("Sending email", "SPF: mail.reseller.example.org")        # not known: its own domain
    assert got["Not recognized"][1].startswith("1 record ")


def test_one_company_has_one_row():
    got = _services(_domain())
    assert got["Microsoft 365"] == ("Email, documents and sign-in; Receiving email; Sending email",
                                    "TXT: MS=… (2 records); MX: sample-vendor-example.mail.protection.outlook.com; "
                                    "SPF: spf.protection.outlook.com")
    assert "Probably Salesforce" not in got
    assert got["Salesforce"][0] == "Sending email; Customer records"


def test_the_vendor_and_a_providers_own_records_are_left_out():
    got = _services(_domain())
    assert "The vendor itself" not in got and D not in got
    assert "example.net" not in got                             # only KnowBe4's record names it
    assert not any("house" in how for _use, how in got.values())


def test_a_domain_that_names_nobody():
    d = copy.deepcopy(fx.base())
    for k in ("spf", "mx", "dkim", "dmarc", "tls_rpt", "ns_health", "ns_soa", "dangling_cname"):
        d[k] = {}
    assert _services(d) == {}


def test_who_can_send_email_looks_inside_the_vendors_own_record():
    rows = {_plain(r[0]): (_plain(r[1]), _plain(r[2])) for r in profile.build(Report(D, D, _domain(), TS)).providers.rows}
    who, how = rows["Can send email"]
    assert set(who.split(", ")) == {"KnowBe4", "Salesforce", "example.org", "Microsoft 365", "Constant Contact", "SendGrid",
                                    "The vendor itself"}
    assert "_spf.psm.knowbe4.com" in how


@pytest.mark.parametrize("record, name", [
    ("ppe-" + "a1" * 20, "Proofpoint Essentials"), ("ppe-short", ""), ("sending_domain1003771=" + "ab" * 32, "Probably Salesforce Pardot"),
    ("amazon-business-verification=x", "Amazon Business"), ("neat-pulse-domain-verification-Q=x", "Neat Pulse")])
def test_new_record_names(record, name):
    assert services.txt_service(record)[0] == name


def test_the_text_report_has_no_list_of_raw_answers():
    md = example.markdown()
    assert "questions and answers" not in md.lower() and "What this audit asked" not in md
    assert "\n## Full details\n" in md and "\n## Scan\n" in md
    assert "```" in md                                          # each finding still shows its own evidence


def test_both_reports_say_the_same_about_the_services():
    d = _domain()
    page = render_html.render_result({"ok": True, "domain": D, "audit_domain": D, "results": d, "timestamp": TS, "duration_ms": 900})
    assert render_html._h(profile.SERVICES_NOTE) in page
    assert profile.SERVICES_NOTE in atr.render_markdown(Report(D, D, d, TS))
