#!/usr/bin/env python3
"""Checks added in 3.4, run against a fake DNS zone (no network).

Each check is tested where its data is collected, where it is rated, and
on the .txt line that reports it.

Run:  python3 tests/test_new_checks.py
"""
import contextlib
import copy
import json
import os
import re
import sys
import urllib.parse
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from vendor_audit import audit_checks as ac           # noqa: E402
from vendor_audit.report import Report  # noqa: E402
from vendor_audit import audit_txt_report as atr      # noqa: E402
from test_findings import sample                      # noqa: E402

_failures = []


def check(cond, msg):
    if not cond:
        _failures.append("  FAIL " + msg)


@contextlib.contextmanager
def zone(records):
    """Answer resolve() from `records`: {(name, TYPE): [values] | "ERROR:..."}.
    Names not listed answer nothing (NXDOMAIN / no data)."""
    def fake(name, rtype, lifetime=None, canonical=None):
        key = (name.rstrip(".").lower(), rtype.upper())
        val = records.get(key, [])
        out = [val] if isinstance(val, str) else list(val)
        if canonical is not None and not (out and out[0].startswith("ERROR:")):
            # 3.5.31: as a resolver does, report the CNAME's target.
            target = records.get((key[0], "CNAME"))
            canonical.append((target[0] if isinstance(target, list) else target or key[0]).rstrip(".").lower())
        return out
    with mock.patch.object(ac, "resolve", side_effect=fake):
        yield


def findings(results):
    return {f["label"]: f["severity"] for f in ac.assess_results(results)}


def findings_text(results, label):
    return next((f["text"] for f in ac.assess_results(results) if f["label"] == label), "")


def detail(results, domain="example.com"):
    data = Report(domain, domain, results, "2026-11-20T00:00:00Z", "3.4.0")
    return atr.strip_tags(atr.render_detail_sections(data))


def line(text, word, phrase):
    return re.search(rf"^\s+{word}\s+.*{re.escape(phrase)}", text, re.M) is not None


# ── Email ────────────────────────────────────────────────────────────────────

def test_spf_records_and_mechanisms():
    with zone({("example.com", "TXT"): ["v=spf1 -all", "v=spf1 include:_spf.example.net -all"]}):
        r = ac.check_spf("example.com")
    check(r.get("record_count") == 2, f"two SPF records should be counted: {r}")

    with zone({("example.com", "TXT"): ["v=spf1 include:gone.example.net mx ptr -all"]}):
        r = ac.check_spf("example.com")
    check(r.get("missing_includes") == ["gone.example.net"], f"include without SPF: {r}")
    check(r.get("void_lookups") == 2, f"the include and the bare mx (no MX) are void lookups: {r}")
    check(r.get("uses_ptr") is True, "ptr should be noticed")

    with zone({("example.com", "TXT"): ["v=spf1 a:x1.example.com a:x2.example.com a:x3.example.com -all"],
               ("example.com", "MX"): ["10 mx.example.com"]}):
        r = ac.check_spf("example.com")
    check(r.get("void_lookups") == 3 and not r.get("missing_includes"), f"three a: names with no address: {r}")

    with zone({("example.com", "TXT"): ["v=spf1 a:x.example.com -all"],
               ("x.example.com", "A"): "ERROR:timeout"}):
        r = ac.check_spf("example.com")
    check(r.get("void_lookups") == 0, "a DNS error is not a void lookup")

    d = sample()
    for spf, want in (({"record_count": 2}, ("SPF single record", "high")),
                      ({"missing_includes": ["x"], "void_lookups": 1}, ("SPF mechanisms", "high")),
                      ({"void_lookups": 3}, ("SPF mechanisms", "medium")),
                      ({"void_lookups": 0, "uses_ptr": True}, ("SPF mechanisms", "low")),
                      ({"void_lookups": 0, "record_count": 1}, ("SPF mechanisms", "pass"))):
        d["spf"] = {"status": "hardfail", "record": "v=spf1 -all", "lookup_count": 1, **spf}
        got = findings(d).get(want[0])
        check(got == want[1], f"{spf}: {want[0]} should be {want[1]}, got {got}")
    d["spf"] = {"status": "hardfail", "record": "v=spf1 -all", "lookup_count": 1, "record_count": 2,
                "void_lookups": 3, "missing_includes": []}
    txt = detail(d)
    check(line(txt, "HIGH", "More than one SPF record, so SPF doesn't work"), "multiple-records line should read HIGH")
    check(line(txt, "MEDIUM", "SPF looks up names that don't exist"), "void-lookup line should read MEDIUM")


def test_dmarc_records_and_external_reports():
    rec = "v=DMARC1; p=reject; rua=mailto:d@reports.vendor.net,mailto:me@example.com"
    with zone({("_dmarc.example.com", "TXT"): [rec, "v=DMARC1; p=none"]}):
        r = ac.check_dmarc("example.com")
    check(r.get("record_count") == 2, f"two DMARC records: {r.get('record_count')}")
    ext = r.get("rua_external") or []
    check([e["domain"] for e in ext] == ["reports.vendor.net"], f"only the outside address is checked: {ext}")
    check(ext and ext[0]["authorized"] is False, "no authorization record → not authorized")

    with zone({("_dmarc.example.com", "TXT"): [rec],
               ("example.com._report._dmarc.reports.vendor.net", "TXT"): ["v=DMARC1"]}):
        r = ac.check_dmarc("example.com")
    check(r["rua_external"][0]["authorized"] is True, "authorization record → authorized")
    check(r.get("record_count") == 1, "one record")

    d = sample()
    d["dmarc"] = {"present": True, "policy": "reject", "pct": 100, "rua": ["mailto:d@reports.vendor.net"],
                  "record_count": 2, "record": rec,
                  "rua_external": [{"address": "d@reports.vendor.net", "domain": "reports.vendor.net",
                                    "authorized": False}]}
    f = findings(d)
    # 3.5.42: all discarded (RFC 9989 §4.10), so Critical and nothing else scored.
    check(f.get("DMARC single record") == "critical", f"multiple DMARC → critical, got {f.get('DMARC single record')}")
    check("DMARC external reports" not in f, "not scored when the records are discarded")
    d["dmarc"]["record_count"] = 1
    f = findings(d)
    check(f.get("DMARC external reports") == "low", "unauthorized reports → low")
    txt = detail(d)
    check(line(txt, "LOW", "DMARC reports go to a domain that hasn't agreed to receive them"), "unauthorized line should read LOW")



def test_mx_cname_from_address_answer():
    """3.5.31: an MX host that is a CNAME is found from its A/AAAA answer;
    no CNAME query. Measured on the server, Microsoft 365's mail hosts never
    answer a CNAME query properly (2.1 s timeout)."""
    import time
    import dns.message
    import dns.name
    import dns.rdataclass
    import dns.rdatatype
    import dns.resolver

    # resolve(): the canonical name dnspython reports for a real answer.
    def answer(qname, chain):
        # Parsed from text, as a real answer is from the wire (a section
        # appended to directly isn't indexed, and chaining finds nothing).
        r = dns.message.from_text("id 1\nopcode QUERY\nrcode NOERROR\nflags QR RD RA\n;QUESTION\n"
                                  f"{qname}. IN A\n;ANSWER\n" + "\n".join(" ".join(map(str, rr)) for rr in chain))
        return dns.resolver.Answer(dns.name.from_text(qname), dns.rdatatype.A, dns.rdataclass.IN, r)

    class R:
        lifetime = 5.0

        def __init__(self, ans):
            self.ans = ans

        def resolve(self, *a, **k):
            return self.ans
    for what, ans, want_ip, want_name in (
        ("a CNAME", answer("mx.example.com", [("mx.example.com.", 300, "IN", "CNAME", "mail.provider.net."),
                                              ("mail.provider.net.", 300, "IN", "A", "192.0.2.5")]),
         ["192.0.2.5"], "mail.provider.net"),
        ("an address", answer("mx.example.com", [("mx.example.com.", 300, "IN", "A", "192.0.2.6")]),
         ["192.0.2.6"], "mx.example.com"),
    ):
        names = []
        with mock.patch.object(ac, "_get_resolver", return_value=R(ans)):
            got = ac.resolve("mx.example.com", "A", canonical=names)
        check(got == want_ip and names == [want_name], f"{what}: {got}, canonical {names}")

    # check_mx: the CNAME is caught, nothing asks for type CNAME, and a
    # provider that never answers one costs nothing.
    asked = []
    z = {("example.com", "MX"): ["10 mx1.example.com.", "20 mx2.example.com."],
         ("mx1.example.com", "CNAME"): ["mail.provider.net."],
         ("mx1.example.com", "A"): ["192.0.2.10"],
         ("mx2.example.com", "A"): ["192.0.2.11"]}
    with zone(z):
        real = ac.resolve

        def watch(name, rtype, lifetime=None, canonical=None):
            asked.append(rtype)
            if rtype == "CNAME":
                time.sleep(2.0)
            return real(name, rtype, lifetime=lifetime, canonical=canonical)
        with mock.patch.object(ac, "resolve", side_effect=watch):
            t0 = time.monotonic()
            r = ac.check_mx("example.com")
            took = time.monotonic() - t0
    check(r["mx_targets_cname"] == ["mx1.example.com"], f"the CNAME host is flagged: {r['mx_targets_cname']}")
    check("CNAME" not in asked, f"no CNAME query: {asked}")
    check(took < 0.5, f"a provider that never answers CNAME queries costs nothing: {took:.2f}s")


def test_mx_hosts_and_reverse_dns():
    z = {("example.com", "MX"): ["10 mx1.example.com.", "20 gone.example.com."],
         ("mx1.example.com", "A"): ["192.0.2.10"],
         ("10.2.0.192.in-addr.arpa", "PTR"): ["mail.example.net."],
         ("mail.example.net", "A"): ["192.0.2.99"]}
    with zone(z):
        r = ac.check_mx("example.com")
    hosts = r.get("mx_hosts") or {}
    check(hosts.get("gone.example.com", {}).get("resolves") is False, f"host with no address: {hosts}")
    check(hosts.get("mx1.example.com", {}).get("resolves") is True, "host with an address")
    ptr = (hosts.get("mx1.example.com") or {}).get("ptr") or [{}]
    check(ptr[0].get("name") == "mail.example.net" and ptr[0].get("confirmed") is False,
          f"reverse name that resolves elsewhere is not confirmed: {ptr}")
    z[("mail.example.net", "A")] = ["192.0.2.10"]
    with zone(z):
        r = ac.check_mx("example.com")
    check(r["mx_hosts"]["mx1.example.com"]["ptr"][0]["confirmed"] is True, "matching reverse DNS is confirmed")

    d = sample()
    d["mx"] = {"entries": [{"priority": 10, "host": "mx1.example.com"}, {"priority": 20, "host": "gone.example.com"}],
               "null_mx": False, "mx_targets_ip": [], "mx_targets_cname": [],
               "mx_hosts": {"mx1.example.com": {"v4": ["192.0.2.10"], "v6": [], "resolves": True,
                                                "ptr": [{"address": "192.0.2.10", "name": None, "confirmed": False}]},
                            "gone.example.com": {"v4": [], "v6": [], "resolves": False, "ptr": []}}}
    f = findings(d)
    # 3.5.43: a dead host beside a working one is Medium (senders use the other).
    check(f.get("MX hosts resolve") == "medium", f"missing MX host → medium, got {f.get('MX hosts resolve')}")
    check(f.get("MX reverse DNS") == "low", "missing reverse DNS → low")
    txt = detail(d)
    check(line(txt, "MEDIUM", "An MX host has no address (A or AAAA record)"), "missing host line reads MEDIUM")
    check(line(txt, "LOW", "A mail server address has no reverse DNS"), "reverse DNS line reads LOW")
    check("MX reverse DNS matches" not in f, "3.5.10: an address with no PTR is not rated again under matches")


def test_null_mx():
    d = sample()
    d["mx"] = {"entries": [], "null_mx": False, "mx_targets_ip": [], "mx_targets_cname": []}
    check(findings(d).get("Null MX on no-mail domain") == "medium", "no MX at all → medium")
    check(line(detail(d), "MEDIUM", "No MX records and no null MX"), "null MX line reads MEDIUM")
    d["mx"] = {"entries": [], "null_mx": True}
    # 3.5.47: the sample's SPF lists senders, so a null MX there is Medium (RFC 7505 §4.2).
    check(findings(d).get("Null MX on no-mail domain") == "medium", "null MX on a sending domain → medium")
    check(line(detail(d), "MEDIUM", "Null MX published, but your domain sends email"), "sends-mail line")
    d["spf"] = dict(d["spf"], status="null_sender", record="v=spf1 -all")
    d["dkim"] = {"checked": ["default"], "found": [], "keys": {}}
    check(findings(d).get("Null MX on no-mail domain") == "pass", "null MX on a no-mail domain → pass")
    d["dkim"] = {"checked": ["s1"], "found": ["s1"], "keys": {"s1": {"strength": "good"}}}
    check(findings(d).get("Null MX on no-mail domain") == "medium", "a DKIM key means it sends → medium")
    d = sample()
    check("Null MX on no-mail domain" not in findings(d), "a domain with MX is not rated")


def test_caa_without_issue_tag():
    """3.5.49: CAA records with no issue tag (only iodef= or issuewild=)
    restrict no ordinary certificate (RFC 8659 §4.2): Medium, as no CAA is."""
    d = sample()
    d["caa"] = {"present": True, "issue": [], "issue_wild": ["letsencrypt.org"], "iodef": ["mailto:s@example.com"]}
    check(findings(d).get("CAA records") == "medium", f"issuewild only: {findings(d).get('CAA records')}")
    check(line(detail(d), "MEDIUM", "but none limits who can issue ordinary certificates"), "report line")
    d["caa"] = {"present": True, "issue": [";"], "iodef": []}
    check(findings(d).get("CAA records") == "pass", "issue \";\" (no CA) passes")
    d["caa"] = {"present": True, "issue": ["letsencrypt.org"], "iodef": []}
    check(findings(d).get("CAA records") == "pass", "an issue record passes")


def test_bimi_needs_full_dmarc_enforcement():
    """3.5.47: the BIMI draft (-15 §1, §7.1) needs p=quarantine or reject,
    no sp=none, no pct under 100 with quarantine, and one DMARC record."""
    b = ac.bimi_dmarc_blocker
    check(b({"present": True, "policy": "reject", "record_count": 1}) is None, "reject is fine")
    check(b({"present": True, "policy": "reject", "pct": 50, "record_count": 1}) is None, "reject with any pct")
    check(b({"present": True, "policy": "quarantine", "pct": 50, "record_count": 1}) == "DMARC is p=quarantine with pct=50",
          "quarantine with pct<100 blocks")
    check(b({"present": True, "policy": "reject", "sp": "none", "record_count": 1}) == "DMARC has sp=none", "sp=none blocks")
    check(b({"present": True, "policy": "none", "record_count": 1}) == "DMARC is p=none", "p=none blocks")
    check("more than one" in b({"present": True, "policy": "reject", "record_count": 2}), "discarded records block")
    d = sample()
    d["mx"] = d.get("mx") or {}
    d["bimi"] = {"present": True, "has_logo": True, "logo_url": "https://example.com/l.svg"}
    d["dmarc"] = {"present": True, "policy": "reject", "sp": "none", "rua": ["mailto:d@example.com"], "record_count": 1}
    check(findings(d).get("BIMI") == "low", f"BIMI with sp=none: {findings(d).get('BIMI')}")
    check("Why it doesn't display: DMARC has sp=none" in detail(d), "report names the reason")


def test_mail_cert_invalid_split_by_mta_sts():
    """3.5.47: an invalid mail server certificate stops email only where
    senders must refuse it, under MTA-STS in enforce mode (RFC 8461 §5):
    High there (4.1.26), Medium otherwise."""
    st = {"results": {"mx1.example.com": {"tls_version": "TLSv1.3", "cert_verified": False,
                                          "cert_verify_reason": "self-signed certificate"}}}
    check(ac._mail_cert_outcome(st, {}, True) == "invalid", "enforce → invalid")
    check(ac._mail_cert_outcome(st, {}, False) == "invalid_unenforced", "no enforce → invalid_unenforced")
    check(ac._mail_cert_outcome(st, {"with_tlsa": ["mx1.example.com"]}, False) == "valid", "DANE host is fine")
    res = {"mta_sts": {"present": True}, "mta_sts_policy": {"fetched": True, "mode": "enforce"}}
    check(ac.mta_sts_enforcing(res), "enforce policy read")
    res["mta_sts_policy"]["mode"] = "testing"
    check(not ac.mta_sts_enforcing(res), "testing is not enforcing")
    check(not ac.mta_sts_enforcing({"mta_sts": {"present": True}, "mta_sts_policy": {}}), "unread is not enforcing")
    r = ac.RUBRIC["findings"]["Mail server certificates"]
    check(r["invalid"][0] == "high" and r["invalid_unenforced"][0] == "medium", "ratings")


def test_mta_sts_mx_match_and_max_age():
    m = ac._mx_pattern_match
    check(m("*.example.com", "mx1.example.com"), "wildcard covers one label")
    check(not m("*.example.com", "a.b.example.com"), "wildcard covers only one label")
    check(not m("*.example.com", "example.com"), "wildcard does not cover the bare name")
    check(m("MX.Example.com.", "mx.example.com"), "match ignores case and the trailing dot")

    d = sample()
    d["mx"] = {"entries": [{"priority": 10, "host": "mx1.example.com"}, {"priority": 20, "host": "backup.other.net"}],
               "null_mx": False}
    d["mta_sts"] = {"present": True, "id": "1"}
    for mode, sev in (("enforce", "high"), ("testing", "medium")):
        d["mta_sts_policy"] = {"fetched": True, "mode": mode, "max_age": 86400, "mx": ["*.example.com"], "problems": []}
        f = findings(d)
        check(f.get("MTA-STS policy MX match") == sev, f"{mode}: uncovered MX → {sev}, got {f.get('MTA-STS policy MX match')}")
        check(f.get("MTA-STS max_age") == "low", "a one-day max_age → low")
    txt = detail(d)
    check(line(txt, "MEDIUM", "MTA-STS policy doesn't name every MX host"), "MX match line reads MEDIUM")
    check(line(txt, "LOW", "MTA-STS max_age is under a week"), "max_age line reads LOW")
    d["mta_sts_policy"] = {"fetched": True, "mode": "enforce", "max_age": 1209600,
                           "mx": ["*.example.com", "backup.other.net"], "problems": []}
    f = findings(d)
    check(f.get("MTA-STS policy MX match") == "pass" and f.get("MTA-STS max_age") == "pass", f"covered policy: {f}")
    d["mta_sts_policy"] = {"fetched": True, "mode": "none", "max_age": 60, "mx": [], "problems": []}
    check("MTA-STS policy MX match" not in findings(d), "mode none: nothing to match")


# ── DNS and routing ──────────────────────────────────────────────────────────

class _FakeResolver:
    """resolve(name, rtype) from {(name, TYPE): target | "NXDOMAIN" | "ERROR"}."""
    def __init__(self, table):
        self.table = table

    def resolve(self, name, rtype, raise_on_no_answer=True):
        import dns.resolver
        val = self.table.get((name.rstrip(".").lower(), rtype))
        if val == "NXDOMAIN":
            raise dns.resolver.NXDOMAIN()
        if val == "ERROR":
            raise dns.resolver.Timeout()

        class _T:
            def __init__(self, t):
                self.target = mock.Mock(to_text=lambda: t + ".")

        class _A:
            rrset = [_T(val)] if (val and rtype == "CNAME") else ([val] if val else None)
        return _A()


def test_dangling_cname():
    table = {("example.com", "CNAME"): None, ("example.com", "A"): "192.0.2.1",
             ("www.example.com", "CNAME"): "old-site.azurewebsites.net",
             ("old-site.azurewebsites.net", "CNAME"): None,
             ("old-site.azurewebsites.net", "A"): "NXDOMAIN"}
    with mock.patch.object(ac, "_get_resolver", return_value=_FakeResolver(table)):
        r = ac.check_dangling_cname("example.com")
    check(r["dangling"] == ["www.example.com"], f"www → deleted target is dangling: {r}")
    table[("old-site.azurewebsites.net", "A")] = "192.0.2.5"
    with mock.patch.object(ac, "_get_resolver", return_value=_FakeResolver(table)):
        r = ac.check_dangling_cname("example.com")
    check(not r["dangling"] and r["names"]["www.example.com"]["end"] == "ok", "existing target is fine")
    table[("old-site.azurewebsites.net", "A")] = "ERROR"
    with mock.patch.object(ac, "_get_resolver", return_value=_FakeResolver(table)):
        r = ac.check_dangling_cname("example.com")
    check(not r["dangling"], "a timeout is not dangling")

    d = sample()
    d["dangling_cname"] = {"names": {"www.example.com": {"chain": ["old-site.azurewebsites.net"], "end": "nxdomain"},
                                     "example.com": {"chain": [], "end": "none"}},
                           "dangling": ["www.example.com"]}
    check(findings(d).get("Dangling CNAME") == "high", "dangling → high")
    check(line(detail(d), "HIGH", "A CNAME on your domain points at a name that no longer exists")
          and "old-site.azurewebsites.net (target does not exist)" in " ".join(detail(d).split()), "dangling line reads HIGH")


def test_dnssec_algorithm_and_soa():
    d = sample()
    d["dnssec"] = {"tld": {"signed": True, "tld": "com"},
                   "domain": {"dnskey": True, "ad_flag": True, "algorithms": [5]}}
    check(findings(d).get("DNSSEC algorithm") == "medium", "SHA-1 only → medium")
    check(line(detail(d), "MEDIUM", "DNSSEC signs only with a SHA-1 algorithm")
          and "DNSKEY algorithms: 5 (RSASHA1)" in detail(d), "algorithm line reads MEDIUM")
    d["dnssec"]["domain"]["algorithms"] = [5, 14]
    check(findings(d).get("DNSSEC algorithm") == "pass", "a rollover to 14 validates")
    d["dnssec"]["domain"]["algorithms"] = [5, 13]
    check(findings(d).get("DNSSEC algorithm") == "low", "a rollover to 13 is P-256 → low (3.5.65)")
    d["dnssec"]["domain"]["algorithms"] = [10]
    check(findings(d).get("DNSSEC algorithm") == "low", "RSASHA512 → low")

    with zone({("example.com", "DNSKEY"): ["257 3 13 AAAA", "256 3 13 BBBB"]}), \
         mock.patch.object(ac, "udp_query", return_value=None):
        r = ac.check_dnssec("example.com")
    check(r["domain"].get("algorithms") == [13], f"algorithms read from DNSKEY: {r['domain']}")

    soa = {"primary": "ns1", "admin": "h", "serial": 1, "refresh": 3600, "retry": 7200,
           "expire": 259200, "minimum": 172800}
    issues = ac._soa_issues(soa)
    check(len(issues) == 3, f"retry ≥ refresh, short expire, long minimum: {issues}")
    d["ns_soa"] = {"nameservers": ["ns1.example.com", "ns2.example.com"], "ns_count": 2, "soa": soa}
    check(findings(d).get("SOA timers") == "info", "SOA outside guidance → info")
    d["ns_soa"]["soa"] = {**soa, "retry": 900, "expire": 1209600, "minimum": 3600}
    check(findings(d).get("SOA timers") == "pass", "Route 53-style SOA passes")


def test_infra_routing():
    z = {("example.com", "NS"): ["ns1.dns.net.", "ns2.dns.net."],
         ("example.com", "MX"): ["10 mx1.mail.net."],
         ("ns1.dns.net", "A"): ["192.0.2.1"], ("ns1.dns.net", "AAAA"): ["2001:db8::1"],
         ("ns2.dns.net", "A"): ["192.0.2.2"],
         ("mx1.mail.net", "A"): ["198.51.100.7"]}
    def ripe(ip):
        asn = 64500 if ip.startswith("192.0.2") or ip.startswith("2001") else 64511
        return {"address": ip, "prefix": ip + "/24", "asn": asn,
                "rpki_status": "not-found" if ip == "198.51.100.7" else "valid", "error": None}
    with zone(z), mock.patch.object(ac, "_ripe_prefix_rpki", side_effect=ripe):
        r = ac.check_infra_routing("example.com")
    check(set(r["ns"]["hosts"]) == {"ns1.dns.net", "ns2.dns.net"}, f"nameserver hosts: {r['ns']['hosts']}")
    check(len(r["ns"]["lookups"]) == 3 and len(r["mx"]["lookups"]) == 1, f"one v4 + one v6 per host: {r}")

    d = sample()
    d["infra_routing"] = r
    f = findings(d)
    check(f.get("Nameservers on IPv6") == "low", "one of two nameservers on IPv6 → low")
    check(f.get("Nameserver networks") == "info", "one network → info")
    check(f.get("Nameserver RPKI") == "pass", "valid nameserver routes pass")
    check(f.get("Mail servers on IPv6") == "low", "mail server without IPv6 → low")
    check(f.get("Mail server RPKI") == "medium", "mail route without ROA → medium")
    txt = detail(d)
    check("mx1.mail.net 198.51.100.7: AS64511 198.51.100.7/24, RPKI not-found" in " ".join(txt.split()), "mail RPKI line reads MEDIUM")
    check(line(txt, "INFO", "All nameservers checked are in one network"), "network line reads INFO")

    # the cap keeps RIPEstat lookups bounded
    many = {("example.com", "NS"): [f"ns{i}.dns.net." for i in range(9)],
            ("example.com", "MX"): [f"{i} mx{i}.mail.net." for i in range(9)]}
    for i in range(9):
        many[(f"ns{i}.dns.net", "A")] = [f"10.{i}.0.1"]                 # a different /24 each
        many[(f"ns{i}.dns.net", "AAAA")] = [f"2001:db8:{i}::1"]          # a different /48 each
        many[(f"mx{i}.mail.net", "A")] = [f"10.{100 + i}.0.1"]
    with zone(many), mock.patch.object(ac, "_ripe_prefix_rpki", side_effect=ripe) as rp:
        r = ac.check_infra_routing("example.com")
    check(rp.call_count == ac._INFRA_MAX_LOOKUPS, f"lookups capped at {ac._INFRA_MAX_LOOKUPS}, made {rp.call_count}")
    check(r["mx"]["lookups"], "mail servers still get lookups when nameservers are many")

    # 3.4.4: one lookup per /24 or /48 — loopsofzen.uk's eight addresses sit
    # in four blocks. Each address still gets its own row.
    loz = {("example.com", "NS"): ["primary-dns.uk.", "secondary-dns.uk."],
           ("example.com", "MX"): ["20 secondary-mx.uk.", "30 tertiary-mx.co.uk."],
           ("primary-dns.uk", "A"): ["81.187.30.41"], ("primary-dns.uk", "AAAA"): ["2001:8b0:0:30::51bb:1e29"],
           ("secondary-dns.uk", "A"): ["81.187.81.32"], ("secondary-dns.uk", "AAAA"): ["2001:8b0:0:81::51bb:5120"],
           ("secondary-mx.uk", "A"): ["90.155.62.28"], ("secondary-mx.uk", "AAAA"): ["2001:8b0:0:62::29"],
           ("tertiary-mx.co.uk", "A"): ["81.187.30.29"], ("tertiary-mx.co.uk", "AAAA"): ["2001:8b0:0:30::29"]}
    with zone(loz), mock.patch.object(ac, "_ripe_prefix_rpki", side_effect=ripe) as rp:
        r = ac.check_infra_routing("example.com")
    check(rp.call_count == 4, f"four blocks → four lookups, made {rp.call_count}")
    rows = r["ns"]["lookups"] + r["mx"]["lookups"]
    check(len(rows) == 8 and len({x["address"] for x in rows}) == 8, f"each address keeps its own row: {rows}")
    check(all(x["rpki_status"] for x in rows), "every row has the block's result")


def test_https_rr():
    with zone({("example.com", "HTTPS"): ['1 . alpn="h3,h2" ech=AEX+']}):
        r = ac.check_https_rr("example.com")
    check(r["present"] and r["alpn"] == ["h2", "h3"] and r["ech"], f"HTTPS record parsed: {r}")
    d = sample()
    d["https_rr"] = {"present": False, "records": [], "alpn": [], "ech": False, "error": None}
    check(findings(d).get("HTTPS DNS record") == "info", "missing HTTPS record → info")


# ── TLS ──────────────────────────────────────────────────────────────────────

def _make_cert(tmp, name, key_args, digest="sha256"):
    """Self-signed certificate made with the openssl command; None without it."""
    import shutil
    import subprocess
    if not shutil.which("openssl"):
        return None
    key, crt = os.path.join(tmp, name + ".key"), os.path.join(tmp, name + ".crt")
    subprocess.run(["openssl", "req", "-x509", "-newkey", *key_args, "-nodes", "-keyout", key, "-out", crt,
                    "-days", "2", "-subj", "/CN=localhost", f"-{digest}"],
                   check=True, capture_output=True)
    return key, crt


@contextlib.contextmanager
def tls_server(cert, min_v, max_v, ciphers):
    import socket
    import ssl
    import threading
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version, ctx.maximum_version = min_v, max_v
        ctx.set_ciphers(ciphers)
    ctx.load_cert_chain(cert[1], cert[0])
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    srv.settimeout(0.2)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            try:
                conn.settimeout(2)
                with ctx.wrap_socket(conn, server_side=True) as t:
                    t.recv(1)
            except Exception:
                pass
    th = threading.Thread(target=serve, daemon=True)
    th.start()
    try:
        yield srv.getsockname()[1]
    finally:
        stop.set()
        th.join(2)
        srv.close()


def test_cert_key_parser():
    import ssl
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        cases = [("rsa2048", ["rsa:2048"], "sha256", ("RSA", 2048, "sha256WithRSAEncryption")),
                 ("rsa1024", ["rsa:1024"], "sha1", ("RSA", 1024, "sha1WithRSAEncryption")),
                 ("ec384", ["ec", "-pkeyopt", "ec_paramgen_curve:P-384"], "sha384", ("EC", 384, "ecdsa-with-SHA384")),
                 ("ed25519", ["ed25519"], "sha256", ("Ed25519", 256, "Ed25519"))]
        for name, args, digest, want in cases:
            made = _make_cert(tmp, name, args, digest if name != "ed25519" else "sha512")
            if made is None:
                print("    (skipped: no openssl command)")
                return
            der = ssl.PEM_cert_to_DER_cert(open(made[1]).read())
            got = ac._cert_key_info(der)
            check((got["cert_key_type"], got["cert_key_bits"], got["cert_sig_alg"]) == want, f"{name}: {got}")
    # 3.5.10: key size and signature are two checks.
    for tls, key, sig in (({"cert_key_type": "RSA", "cert_key_bits": 1024, "cert_sig_alg": "sha256WithRSAEncryption"},
                           "weak_key", "strong"),
                          ({"cert_key_type": "RSA", "cert_key_bits": 2048, "cert_sig_alg": "sha1WithRSAEncryption"},
                           "strong", "weak_signature"),
                          ({"cert_key_type": "RSA", "cert_key_bits": 1024, "cert_sig_alg": "md5WithRSAEncryption"},
                           "weak_key", "weak_signature"),
                          ({"cert_key_type": "EC", "cert_key_bits": 256, "cert_sig_alg": "ecdsa-with-SHA256"},
                           "strong", "strong")):
        check(ac._cert_key_outcome(tls) == key, f"{tls}: key → {key}")
        check(ac._cert_sig_outcome(tls) == sig, f"{tls}: signature → {sig}")


def _expired_cert(tmp):
    """(ca.crt, (leaf.key, leaf.crt)): a CA, and a leaf it signed that
    expired in 2020. None without the openssl command."""
    import shutil
    import subprocess
    if not shutil.which("openssl"):
        return None
    j = lambda n: os.path.join(tmp, n)                          # noqa: E731
    run = lambda *a: subprocess.run(a, check=True, capture_output=True, cwd=tmp)  # noqa: E731
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", j("ca.key"), "-out", j("ca.crt"),
        "-days", "2", "-subj", "/CN=Test CA", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", j("leaf.key"), "-out", j("leaf.csr"),
        "-subj", "/CN=localhost")
    open(j("index.txt"), "w").close()
    open(j("serial"), "w").write("01\n")
    open(j("ca.cnf"), "w").write(
        "[ca]\ndefault_ca=d\n[d]\ndir=.\ndatabase=index.txt\nserial=serial\nnew_certs_dir=.\n"
        "default_md=sha256\npolicy=p\nunique_subject=no\n[p]\ncommonName=supplied\n")
    run("openssl", "ca", "-batch", "-config", "ca.cnf", "-cert", "ca.crt", "-keyfile", "ca.key",
        "-in", "leaf.csr", "-out", "leaf.crt", "-startdate", "20200101000000Z", "-enddate", "20200201000000Z")
    return j("ca.crt"), (j("leaf.key"), j("leaf.crt"))


def test_certificate_failures_named():
    """An expired or self-signed certificate is named as such, with the
    certificate's own dates and issuer, and explained as a certificate
    problem rather than a TLS-version one."""
    import ssl
    import tempfile
    from vendor_audit import audit_records as ar
    V = ssl.TLSVersion
    with tempfile.TemporaryDirectory() as tmp:
        made = _expired_cert(tmp)
        if made is None:
            print("    (skipped: no openssl command)")
            return
        ca, leaf = made
        trusting = ssl.create_default_context(cafile=ca)
        trusting.check_hostname = False
        with tls_server(leaf, V.TLSv1_2, V.TLSv1_3, "DEFAULT") as port, \
             mock.patch.object(ac, "_TLS_CTX", trusting):
            expired = ac.check_tls("127.0.0.1", port)
        selfsigned = _make_cert(tmp, "self", ["rsa:2048"])
        with tls_server(selfsigned, V.TLSv1_2, V.TLSv1_3, "DEFAULT") as port:
            selfs = ac.check_tls("127.0.0.1", port)
    check(expired.get("cert_error_reason") == "expired", f"expired cert reason: {expired.get('cert_error_reason')} {expired.get('error')}")
    c = expired.get("cert_failed_details") or {}
    check(c.get("not_after", "").startswith("2020-02-01") and c.get("issuer_cn") == "Test CA"
          and c.get("subject_cn") == "localhost", f"details read from the untrusted cert: {c}")
    check(selfs.get("cert_error_reason") == "self_signed", f"self-signed reason: {selfs.get('cert_error_reason')}")

    d = sample()
    d["tls"] = expired
    rows = {f["label"]: f for f in ac.assess_results(d)}
    check(rows["TLS connection"]["outcome"] == "cert_expired" and rows["TLS connection"]["severity"] == "critical",
          f"expired → cert_expired critical: {rows['TLS connection']}")
    what, why, fix = ar.explanation_for("TLS connection", "cert_expired")
    check("expiry" in what and "TLS 1.3" not in fix and "Renew" in fix, f"explained as a certificate problem: {fix}")
    check(ar.explanation_for("TLS connection", "ok") == ar.explanation_for("TLS connection"),
          "a working connection keeps the general TLS text")
    ev = ar.evidence_for("TLS connection", d)
    flat = str(ev)
    check("2020-02-01" in flat and "days ago" in flat and "Test CA" in flat, f"evidence shows when and who: {ev}")
    txt = detail(d)
    check(line(txt, "CRITICAL", "Your TLS certificate has expired — browsers block your site") and "2020-02-01" in txt,
          "the .txt names the cause and date")
    from vendor_audit.web import render_html
    page = render_html.render_result({"ok": True, "domain": "example.com", "audit_domain": "example.com",
                                      "results": d, "timestamp": "2026-11-20T00:00:00Z", "duration_ms": 1})
    check("Expired " in page and "days ago" in page, "the certificate card says how long ago it expired")
    check("Enable TLS 1.3 in your web server" not in page[page.index('id="check-tls-connection"'):][:4000],
          "the drawer no longer gives TLS-version advice for an expired certificate")


def test_legacy_tls_probes():
    import ssl
    import tempfile
    V = ssl.TLSVersion
    with tempfile.TemporaryDirectory() as tmp:
        cert = _make_cert(tmp, "srv", ["rsa:2048"])
        if cert is None:
            print("    (skipped: no openssl command)")
            return
        with tls_server(cert, V.TLSv1, V.TLSv1_2, "DEFAULT:@SECLEVEL=0") as port:
            old = ac.check_tls_legacy("127.0.0.1", port)
        with tls_server(cert, V.TLSv1_2, V.TLSv1_3, "ECDHE+AESGCM") as port:
            new = ac.check_tls_legacy("127.0.0.1", port)
    if old.get("tls1_0") == "unprobed":
        print("    (TLS 1.0 not available in this OpenSSL; outcome checked as unprobed)")
        check(ac._legacy_tls_outcome(old) == "unprobed", f"unprobed client: {old}")
    else:
        check(old["tls1_0"] == "accepted" and old["tls1_1"] == "accepted", f"old server accepts 1.0/1.1: {old}")
        check(old["static_rsa"] == "accepted", f"old server accepts static RSA: {old}")
    check(new["tls1_0"] in ("refused", "unprobed") and new["tls1_1"] in ("refused", "unprobed"),
          f"modern server refuses 1.0/1.1: {new}")
    check(new["static_rsa"] == "refused" and new["null_cipher"] in ("refused", "unprobed"),
          f"modern server requires forward secrecy: {new}")
    closed = ac.check_tls_legacy("127.0.0.1", 9)        # discard port: nothing listening
    check(set(closed.values()) <= {"unreachable", "unprobed"}, f"nothing listening is not a pass: {closed}")
    check(ac._legacy_tls_outcome(closed) in (None, "unprobed"), "unreachable is not rated")

    d = sample()
    d["tls_legacy"] = {"tls1_0": "accepted", "tls1_1": "accepted", "static_rsa": "accepted", "null_cipher": "refused"}
    f = findings(d)
    check(f.get("Legacy TLS disabled") == "high" and f.get("Forward secrecy") == "medium", f"old server rated: {f}")
    txt = detail(d)
    check(line(txt, "HIGH", "Your site still accepts TLS 1.0"), "legacy line reads HIGH")
    check(line(txt, "MEDIUM", "Your site accepts static RSA key exchange"), "forward secrecy line reads MEDIUM")
    d["tls_legacy"] = {"tls1_0": "refused", "tls1_1": "refused", "static_rsa": "refused", "null_cipher": "refused"}
    f = findings(d)
    check(f.get("Legacy TLS disabled") == "pass" and f.get("Forward secrecy") == "pass", f"modern server: {f}")


# ── Website ──────────────────────────────────────────────────────────────────

def test_csp_subchecks():
    d = sample()
    csp = "default-src 'self'; script-src 'self' 'nonce-abc'"
    d["server_header"] = dict(d["server_header"], csp=csp, csp_report_only=None, csp_quality="present")
    d["csp_analysis"] = ac.analyze_csp(csp)
    f = findings(d)
    check(f.get("CSP object-src") == "pass", f"default-src 'self' restricts object-src: {f.get('CSP object-src')}")
    check(f.get("CSP base-uri") == "low", "no base-uri → low")
    check(line(detail(d), "LOW", "Your CSP doesn't restrict base-uri"), "base-uri line reads LOW")

    d["server_header"] = dict(d["server_header"], csp=None, csp_report_only=csp, csp_quality=None)
    d["csp_analysis"] = ac.analyze_csp(None, csp_report_only=True)
    f = findings(d)
    check(f.get("CSP script-src safety") == ac.RUBRIC["findings"]["CSP script-src safety"]["missing"][0],
          "Report-Only only rates like a missing CSP")
    check("report-only mode" in [x for x in ac.assess_results(d) if x["label"] == "CSP script-src safety"][0]["text"],
          "and says Report-Only")
    check("CSP object-src" not in f and "CSP base-uri" not in f, "no CSP enforced: sub-checks not rated twice")
    check(line(detail(d), "MEDIUM", "Your Content Security Policy is in report-only mode"), "Report-Only line reads MEDIUM")


def test_security_txt_subchecks():
    d = sample()
    base = {"present": True, "contact": ["mailto:s@example.com"], "policy": None, "error": None}
    d["security_txt"] = {**base, "expires": "2020-01-01T00:00:00Z", "expired": True,
                         "found_at": "https://example.com/security.txt",
                         "final_url": "https://example.com/security.txt",
                         "canonical": ["https://example.com/.well-known/security.txt"]}
    f = findings(d)
    text = {x["label"]: x["text"] for x in ac.assess_results(d)}
    # 3.5.33: both Low (were Info), per RFC 9116.
    check(f.get("security.txt") == "low"
          and text["security.txt"].startswith("Your security.txt has expired — RFC 9116 says its contents shouldn't be used"),
          f"expired gets its own wording: {f.get('security.txt')}, {text.get('security.txt')}")
    check(f.get("security.txt location") == "low", "legacy path → low")
    check(f.get("security.txt Canonical") == "low", "Canonical mismatch → low")
    txt = detail(d)
    check(line(txt, "LOW", "Your security.txt Canonical field doesn't list where the file was found"), "Canonical line reads LOW")
    d["security_txt"] = {**base, "expires": "2030-01-01T00:00:00Z", "expired": False,
                         "found_at": "https://example.com/.well-known/security.txt",
                         "final_url": "https://example.com/.well-known/security.txt",
                         "canonical": ["https://example.com/.well-known/security.txt"]}
    f = findings(d)
    check(f.get("security.txt location") == "pass" and f.get("security.txt Canonical") == "pass", f"good file: {f}")


def test_deprecated_headers_and_lang():
    d = sample()
    d["server_header"] = dict(d["server_header"], public_key_pins='pin-sha256="x"; max-age=5184000', expect_ct="max-age=0")
    f = findings(d)
    check(f.get("HPKP absent") == "low" and f.get("Expect-CT absent") == "info",
          f"3.5.10: both headers sent → both findings: {f.get('HPKP absent')}, {f.get('Expect-CT absent')}")
    check(line(detail(d), "LOW", "Your site sends Public-Key-Pins (HPKP)"), "HPKP line reads LOW")
    d["server_header"] = dict(d["server_header"], public_key_pins=None, expect_ct="max-age=86400")
    f = findings(d)
    check(f.get("HPKP absent") == "pass" and f.get("Expect-CT absent") == "info", "Expect-CT only → info")
    d["server_header"] = dict(d["server_header"], public_key_pins=None, expect_ct=None)
    f = findings(d)
    check(f.get("HPKP absent") == "pass" and f.get("Expect-CT absent") == "pass", "neither → pass")
    old = sample()
    old["server_header"].pop("public_key_pins", None)
    f = findings(old)
    check("HPKP absent" not in f and "Expect-CT absent" not in f, "scans saved before 3.4 are not rated")

    d["page_signals"] = {"parsed": True, "sri_outcome": "none_needed", "mixed_outcome": "none",
                         "a11y": {"html_lang_set": False, "html_lang": None, "images_total": 0,
                                  "images_missing_alt": 0, "inputs_total": 0, "inputs_unlabeled": 0}}
    check(findings(d).get("Page language declared") == "low", "no lang → low (3.5.33; WCAG Level A, as alt text and labels)")


def test_slow_upstreams_are_bounded():
    """A hanging RIPEstat or a server that never finishes the handshake
    costs a bounded time and is reported as unknown, not as a pass."""
    import socket
    import threading
    import time
    z = {("example.com", "NS"): ["ns1.dns.net."], ("ns1.dns.net", "A"): ["192.0.2.1"]}
    with zone(z), mock.patch.object(ac, "_ripe_prefix_rpki", side_effect=lambda ip: time.sleep(10)):
        t = time.monotonic()
        r = ac.check_infra_routing("example.com")
        took = time.monotonic() - t
    check(took < ac._INFRA_RIPE_BUDGET + 1, f"hanging RIPEstat held the check {took:.1f}s")
    check(r["ns"]["lookups"] and r["ns"]["lookups"][0]["rpki_status"] is None, f"reported as failed: {r['ns']}")

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    held = []
    stop = threading.Event()

    def accept_and_hold():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                held.append(srv.accept()[0])     # never answers the ClientHello
            except OSError:
                pass
    th = threading.Thread(target=accept_and_hold, daemon=True)
    th.start()
    try:
        t = time.monotonic()
        r = ac.check_tls_legacy("127.0.0.1", srv.getsockname()[1])
        took = time.monotonic() - t
    finally:
        stop.set()
        th.join(1)
        for c in held:
            c.close()
        srv.close()
    check(took < ac._LEGACY_PROBE_TIMEOUT + 0.5, f"silent server held the probes {took:.1f}s")
    check(ac._legacy_tls_outcome(r) in (None, "unprobed"), f"silent server is not a pass: {r}")


def test_slow_ripestat_routing():
    """3.4.3 (seen 2026-11-21): a slow RIPEstat ran the
    routing check past the audit deadline, and IPv6 was then reported as
    missing. Now the check is bounded, keeps the DNS addresses, and a
    check that is cut off anyway is not rated."""
    import time
    from vendor_audit import audit as audit_mod

    class Slow:
        # 3.5.7: API calls stream their body (under the size cap).
        def stream(self, *a, **k):
            time.sleep(10)
    z = {("example.com", "A"): ["192.0.2.1"], ("example.com", "AAAA"): ["2001:db8::1"]}
    # 3.5.30: every RIPEstat copy goes over a kept connection (_ripe_borrow),
    # so that is what is slow here; not cached from another test either.
    ac.ripe_cache_clear()
    with zone(z), mock.patch.object(ac, "_ripe_borrow", return_value=Slow()), \
         mock.patch.object(ac, "_ripe_return"), \
         mock.patch.object(ac, "_IP_ROUTING_RIPE_BUDGET", 1.0):
        t = time.monotonic()
        r = ac.check_ip_routing("example.com")
        took = time.monotonic() - t
    check(took < 2.5, f"slow RIPEstat held the routing check {took:.1f}s")
    check(r["v6"]["address"] == "2001:db8::1" and r["v4"]["address"] == "192.0.2.1",
          f"addresses kept from DNS: {r}")
    d = sample()
    d["ip_routing"] = r
    f = findings(d)
    check(f.get("IPv6") == "info", f"IPv6 present but unverified (slow RIPEstat) → info: {f.get('IPv6')}")
    check(f.get("IPv6 RPKI") == "info" and f.get("IPv4 RPKI") == "info", "RPKI not determined → info")
    check(line(detail(d), "INFO", "RPKI for your website's IPv4 (legacy IP) route couldn't be checked")
          and "Lookup error: RIPEstat did not answer in time" in detail(d), "the .txt says why")

    d["ip_routing"] = {"error": "Skipped: audit deadline (15s) reached"}
    f = findings(d)
    check("IPv6" not in f, f"a cut-off routing check is not rated: IPv6 = {f.get('IPv6')}")
    check(not any(k.startswith("IPv4 ") or k.startswith("IPv6 ") for k in f), "nor its RPKI")
    check("Routing lookup did not finish in time" in detail(d), "the .txt explains the gap")

    reason = audit_mod._partial_reason(["ip_routing"], 25, 15)
    check("routing lookup (RIPEstat)" in reason and "audited host was fine" in reason,
          f"banner names the check and the cause: {reason}")
    reason = audit_mod._partial_reason(["tls", "server_header"], 25, 15)
    check("TLS connection" in reason and "host may be unreachable" in reason, f"host cause: {reason}")


def _v6_only_site(auditor_ipv6):
    """loopsofzen.uk as audited on 2026-11-21: IPv6-only, routed and
    RPKI-valid, scanned from a host without IPv6."""
    d = sample()
    unreachable = "[Errno 101] Network is unreachable"
    d["ip_routing"] = {"error": None,
                       "v4": {"address": None, "error": "no A record", "prefix": None, "asn": None,
                              "rpki_status": None, "irr_in_ris": False},
                       "v6": {"address": "2001:8b0:0:30::666:102", "prefix": "2001:8b0::/48", "asn": 20712,
                              "asn_name": "Andrews & Arnold Ltd", "rpki_status": "valid", "irr_in_ris": True,
                              "error": None, "all_addresses": ["2001:8b0:0:30::666:102"]}}
    d["tls"] = {"error": unreachable, "tls_cert_error": False}
    d["hsts"] = {"present": False, "error": unreachable}
    d["http_version"] = {"error": unreachable}
    d["server_header"] = {"error": unreachable}
    d["_scan"] = {"deep": True, "version": "3.4.3", "auditor_ipv6": auditor_ipv6}
    return d


def test_slow_mail_server_bounded():
    """3.4.4 (loopsofzen.uk): one mail server slow to greet no longer runs
    the STARTTLS probe past its deadline; it alone is unprobed."""
    import time

    class SlowSMTP:
        # 3.5.4: the probe connects separately, to keep the greeting.
        def __init__(self, host="", port=0, timeout=None):
            pass
        def connect(self, host, port):
            if host == "slow.example.net":
                time.sleep(10)
            raise OSError("connection refused")
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
    with mock.patch.object(ac.smtplib, "SMTP", SlowSMTP), mock.patch.object(ac, "_STARTTLS_BUDGET", 1.0):
        t = time.monotonic()
        r = ac.check_starttls_mx([{"priority": 10, "host": "fast.example.net"},
                                  {"priority": 20, "host": "slow.example.net"}])
        took = time.monotonic() - t
    check(took < 2.0, f"slow mail server held the probe {took:.1f}s")
    check("no answer within" in (r["results"]["slow.example.net"]["error"] or ""), f"slow host reported: {r}")
    check("refused" in (r["results"]["fast.example.net"]["error"] or ""), "the other host keeps its own result")

    from vendor_audit import audit as audit_mod
    reason = audit_mod._partial_reason(["starttls_mx"], 3, 7, follow_up=True)
    check("follow-up checks" in reason and "mail server was slow" in reason and "packets dropped" not in reason,
          f"banner wording for a slow mail server: {reason}")


def test_ipv6_only_site_from_ipv4_only_auditor():
    from vendor_audit import audit_txt_report as t
    from vendor_audit.web import render_html
    d = _v6_only_site(False)
    f = findings(d)
    cats = {x["category"] for x in ac.assess_results(d) if x["label"] not in ac._DNS_BASED_WEB_CHECKS}
    check(not cats & {"TLS", "HTTP", "Website"}, f"no website/TLS/HTTP findings when the auditor can't reach: {cats}")
    check(f.get("IPv6") == "pass" and f.get("IPv6 RPKI") == "pass", "DNS and routing still rated")
    check(f.get("TLS connection") is None, "the false 'No HTTPS' critical is gone")
    txt = t.render_markdown(Report("example.com", "example.com", d, "2026-11-21T00:00:00Z", "3.4.3"))
    check("**IPv6-only site:** this site has only IPv6 addresses" in txt, "the text report explains why")
    page = render_html.render_result({"ok": True, "domain": "example.com", "audit_domain": "example.com",
                                      "results": d, "timestamp": "2026-11-21T00:00:00Z", "duration_ms": 1})
    check("IPv6-only site:" in page, "the page explains why")
    check(re.search(r"^\| TLS \| not checked \(site unreachable from this audit server\) \| — \|$", txt, re.M),
          "the summary row says not checked, not 'no issues'")
    check("Site unreachable from this audit server (no IPv6)" in page, "the page's category card too")

    d = _v6_only_site(True)
    check(findings(d).get("TLS connection") == "critical", "an auditor with IPv6 still rates a real failure")
    old = _v6_only_site(None)
    check(findings(old).get("TLS connection") == "critical", "scans saved before 3.4.3 are rated as before")

    with mock.patch.object(ac.socket, "socket") as sock:
        sock.return_value.__enter__.return_value.connect.side_effect = OSError(101, "Network is unreachable")
        check(ac.auditor_has_ipv6() is False, "no IPv6 route → False")
    check(isinstance(ac.auditor_has_ipv6(), bool), "this machine's answer is a bool")


def test_unrouted_ipv6():
    d = sample()
    d["ip_routing"] = {"error": None,
                       "v4": {"address": "192.0.2.1", "prefix": "192.0.2.0/24", "asn": 64500, "rpki_status": "valid",
                              "irr_in_ris": True, "error": None},
                       "v6": {"address": "2001:db8::1", "prefix": None, "asn": None, "rpki_status": None,
                              "irr_in_ris": False, "error": ac._UNROUTED, "all_addresses": ["2001:db8::1"]}}
    f = findings(d)
    check(f.get("IPv6") == "medium", f"AAAA with no route → medium, got {f.get('IPv6')}")
    check("IPv6 RPKI" not in f and "IPv6 IRR/RIS" not in f, "nothing to protect: RPKI/IRR not rated")
    check(f.get("IPv4 RPKI") == "pass", "IPv4 unaffected")
    check(line(detail(d), "MEDIUM", "Your website's IPv6 address isn't routed"), "the .txt says not routed")
    d["ip_routing"]["v6"] = dict(d["ip_routing"]["v4"], address="2001:db8::1", prefix="2001:db8::/32")
    text = {x["label"]: x["text"] for x in ac.assess_results(d)}
    check(text.get("IPv6") == "Your website has an IPv6 address, and it's routed", f"routed wording: {text.get('IPv6')}")
    d["ip_routing"]["v4"]["error"] = ac._UNROUTED
    d["ip_routing"]["v4"]["rpki_status"] = None
    f = findings(d)
    check("IPv4 RPKI" not in f, "unrouted IPv4: RPKI not rated either")


# ── Every new check, end to end ──────────────────────────────────────────────

NEW_LABELS = [
    "SPF single record", "SPF mechanisms", "DMARC single record", "DMARC external reports",
    "MX hosts resolve", "MX reverse DNS", "MTA-STS policy MX match", "MTA-STS max_age",
    "Dangling CNAME", "DNSSEC algorithm", "SOA timers", "Nameservers on IPv6", "Nameserver networks",
    "Nameserver RPKI", "Mail servers on IPv6", "Mail server RPKI", "HTTPS DNS record",
    "Legacy TLS disabled", "Forward secrecy", "Certificate key size",
    "CSP object-src", "CSP base-uri", "security.txt location", "security.txt Canonical",
    "HPKP absent", "Page language declared",
]


def everything():
    """The sample scan with data for every check added in 3.4 (Null MX
    excluded: it applies only to a domain without MX, see test_null_mx)."""
    d = sample()
    d["spf"] = {"status": "hardfail", "record": "v=spf1 include:gone.example.net ptr -all", "lookup_count": 2,
                "record_count": 2, "void_lookups": 1, "uses_ptr": True, "missing_includes": ["gone.example.net"]}
    d["dmarc"] = {"present": True, "policy": "reject", "pct": 100, "sp": None, "ruf": [],
                  "rua": ["mailto:d@reports.vendor.net"], "record_count": 1, "inherited_from": None,
                  "record": "v=DMARC1; p=reject; rua=mailto:d@reports.vendor.net",
                  "rua_external": [{"address": "d@reports.vendor.net", "domain": "reports.vendor.net", "authorized": False}]}
    d["mx"] = {"entries": [{"priority": 10, "host": "mx1.example.com"}, {"priority": 20, "host": "gone.example.com"}],
               "null_mx": False, "mx_targets_ip": [], "mx_targets_cname": [],
               "mx_hosts": {"mx1.example.com": {"v4": ["192.0.2.10"], "v6": [], "resolves": True,
                                                "ptr": [{"address": "192.0.2.10", "name": None, "confirmed": False}]},
                            "gone.example.com": {"v4": [], "v6": [], "resolves": False, "ptr": []}}}
    d["mta_sts"] = {"present": True, "id": "1", "record": "v=STSv1; id=1"}
    d["mta_sts_policy"] = {"fetched": True, "mode": "enforce", "max_age": 86400, "mx": ["*.example.com"], "problems": []}
    d["dangling_cname"] = {"names": {"www.example.com": {"chain": ["old.azurewebsites.net"], "end": "nxdomain"}},
                           "dangling": ["www.example.com"]}
    d["dnssec"] = {"tld": {"signed": True, "tld": "com"}, "domain": {"dnskey": True, "ad_flag": True, "algorithms": [5]}}
    d["ns_soa"] = {"nameservers": ["ns1.dns.net", "ns2.dns.net"], "ns_count": 2,
                   "soa": {"primary": "ns1.dns.net", "admin": "h", "serial": 1, "refresh": 3600, "retry": 7200,
                           "expire": 259200, "minimum": 172800}}
    d["infra_routing"] = {
        "ns": {"hosts": {"ns1.dns.net": {"v4": ["192.0.2.1"], "v6": []}, "ns2.dns.net": {"v4": ["192.0.2.2"], "v6": []}},
               "lookups": [{"host": "ns1.dns.net", "address": "192.0.2.1", "prefix": "192.0.2.0/24", "asn": 64500,
                            "rpki_status": "not-found", "error": None}], "error": None},
        "mx": {"hosts": {"mx1.example.com": {"v4": ["192.0.2.10"], "v6": []}},
               "lookups": [{"host": "mx1.example.com", "address": "192.0.2.10", "prefix": "192.0.2.0/24",
                            "asn": 64500, "rpki_status": "invalid", "error": None}], "error": None}}
    d["https_rr"] = {"present": False, "records": [], "alpn": [], "ech": False, "error": None}
    d["tls_legacy"] = {"tls1_0": "accepted", "tls1_1": "accepted", "static_rsa": "accepted", "null_cipher": "refused"}
    d["tls"] = dict(d["tls"], cert_key_type="RSA", cert_key_bits=1024, cert_sig_alg="sha256WithRSAEncryption")
    csp = "default-src https:; script-src 'self'"
    d["server_header"] = dict(d["server_header"], csp=csp, csp_report_only=None, csp_quality="present",
                              public_key_pins='pin-sha256="x"; max-age=1', expect_ct=None)
    d["csp_analysis"] = ac.analyze_csp(csp)
    d["security_txt"] = {"present": True, "contact": ["mailto:s@example.com"], "policy": None, "error": None,
                         "expires": "2020-01-01T00:00:00Z", "expired": True,
                         "found_at": "https://example.com/security.txt", "final_url": "https://example.com/security.txt",
                         "canonical": ["https://example.com/.well-known/security.txt"]}
    d["page_signals"] = dict(d.get("page_signals") or {}, parsed=True,
                             a11y={"html_lang_set": False, "html_lang": None, "images_total": 0,
                                   "images_missing_alt": 0, "inputs_total": 0, "inputs_unlabeled": 0})
    d.setdefault("_scan", {"deep": True, "version": "3.4.0"})
    return d


def test_every_new_check_end_to_end():
    _end_to_end(everything(), NEW_LABELS)

    from vendor_audit.web import render_html
    d = everything()
    d["dmarc"]["record_count"] = 2
    page = render_html.render_result({"ok": True, "domain": "example.com", "audit_domain": "example.com",
                                      "results": d, "timestamp": "2026-11-20T00:00:00Z", "duration_ms": 1})
    card = page[page.index("Email authentication"):][:600]
    check("Broken" in card and "ignored (more than one record)" in card,
          "the email card should not say Enforced when email systems discard the records")


def _end_to_end(d, labels):
    """Each label: rated from d, in rubric.json and one category, with a
    topic, standard, explanation, evidence, a .txt status line and a drawer
    on the page."""
    from vendor_audit import audit_records as ar
    f = findings(d)
    data = Report("example.com", "example.com", d, "2026-11-20T00:00:00Z", "3.4.0")
    by_label = {}
    for r in ar.build_records(data):
        by_label.setdefault(r.get("label") or r.get("id"), r)
    tagged = atr.render_detail_sections(data)
    flat = " ".join(atr.strip_tags(tagged).split())
    checked = {r["label"] for r in data.finding_rows if f"{r['severity'].upper()} {r['display']}" in flat}
    known = set(ac.RUBRIC["findings"])
    for label in labels:
        check(label in known, f"{label}: not in rubric.json")
        check(label in f, f"{label}: no finding from the sample data")
        check(ar.topic_for(label) in ar.TOPIC_TITLES, f"{label}: topic {ar.topic_for(label)!r} has no title")
        check(ar.standard_for(label), f"{label}: no standard")
        what, why, fix = ar.explanation_for(label)
        check(what and why and fix, f"{label}: explanation incomplete")
        check(ar.evidence_for(label, d), f"{label}: no evidence for the page's detail drawer")
        check(label in checked, f"{label}: no .txt status line names it")
        cats = [c for c, labels in ac.RUBRIC["categories"].items() if label in labels]
        check(len(cats) == 1, f"{label}: should be in exactly one category, is in {cats}")
    check("\x1e" not in atr.strip_tags(tagged), "no tags leak")

    from vendor_audit.web import render_html
    page = render_html.render_result({"ok": True, "domain": "example.com", "audit_domain": "example.com",
                                      "results": d, "timestamp": "2026-11-20T00:00:00Z", "duration_ms": 1})
    for label in labels:
        check(f'id="check-{ar.slug(label)}"' in page or ar.slug(label) in page, f"{label}: no drawer on the page")


# ── 3.4.5: report polish found on a badssl.com scan ─────────────────────────

def test_report_polish():
    # A self-run proxy that prints its version discloses it like any origin;
    # managed CDNs and load balancers still pass.
    for value, kind in (("nginx/1.10.3 (Ubuntu)", "origin_with_version"), ("nginx", "good_proxy"),
                        ("cloudflare", "good_proxy"), ("cloudflare-nginx", "good_proxy"),
                        ("awselb/2.0", "good_proxy"), ("Varnish/6.0", "origin_with_version"),
                        ("Apache/2.4.62", "origin_with_version")):
        check(ac.classify_server(value) == kind, f"classify_server({value!r}) -> {ac.classify_server(value)}, want {kind}")
    d = sample()
    d["server_header"] = {**d["server_header"], "server": "nginx/1.10.3 (Ubuntu)"}
    check(findings(d).get("Server header") == "low", "nginx with a version is a disclosure (low)")
    txt = detail(d)
    check("reverse proxy / CDN" not in txt, "versioned nginx is not called a proxy")
    check(line(txt, "LOW", "Your Server header reveals your web server software and version")
          and "Server header: nginx/1.10.3 (Ubuntu)" in txt, "server line reads LOW")

    # Mail servers: say when only the first few were checked, and when the
    # lookup cap left addresses out.
    z = {("example.com", "NS"): ["ns1.dns.net."],
         ("example.com", "MX"): [f"{10 * i} mx{i}.mail.net." for i in range(5)]}
    z[("ns1.dns.net", "A")] = ["192.0.2.1"]
    for i in range(5):
        z[(f"mx{i}.mail.net", "A")] = [f"10.{i}.0.1"]
        z[(f"mx{i}.mail.net", "AAAA")] = [f"2001:db8:{i}::1"]
    def ripe(ip):
        return {"address": ip, "prefix": ip + "/24", "asn": 64500, "rpki_status": "valid", "error": None}
    with zone(z), mock.patch.object(ac, "_ripe_prefix_rpki", side_effect=ripe), \
            mock.patch.object(ac, "_INFRA_MAX_LOOKUPS", 4):
        r = ac.check_infra_routing("example.com")
    check(r["mx"]["total"] == 5 and len(r["mx"]["hosts"]) == 3, f"5 MX, first 3 checked: {r['mx']}")
    check(r["mx"]["unchecked"] == 3, f"lookup cap leaves 3 mail addresses out: {r['mx']['unchecked']}")
    d = sample()
    d["infra_routing"] = r
    txt = detail(d)
    check(line(txt, "PASS", "Every mail server checked has an IPv6 address"), "mail IPv6 line says 'checked'")
    check("Hosts checked: first 3 of 5, by priority" in txt, "sample size is stated")
    check("3 more not looked up (at most 4 routing lookups per scan)" in " ".join(txt.split()),
          "capped addresses are stated")
    check(ac._finding_entry("Mail servers on IPv6", "all")[1] == "Every mail server checked has an IPv6 address",
          "summary wording says 'checked'")

    # Port 80 closed: the detail no longer repeats the headline.
    d = sample()
    d["http_redirect"] = {"status": "unreachable", "detail": "HTTP port 80 not reachable"}
    txt = detail(d)
    check(txt.count("HTTP port 80 not reachable") <= 1, "port 80 line printed once")

    # Probe errors in plain words.
    for raw, words in (("[Errno 104] Connection reset by peer", "the server reset the connection"),
                       ("timed out", "timed out"), ("[Errno 111] Connection refused", "the server refused the connection"),
                       ("[Errno -2] Name or service not known", "the name did not resolve"),
                       ("[Errno 99] Cannot assign requested address", "Cannot assign requested address")):
        check(ac._plain_error(raw) == words, f"_plain_error({raw!r}) -> {ac._plain_error(raw)!r}")
    d = sample()
    d["security_txt"] = {"present": False, "error": ac._plain_error(ConnectionResetError(104, "Connection reset by peer"))}
    txt = detail(d)
    check("Error: the server reset the connection" in txt and "Errno" not in txt,
          "security.txt error in plain words")


def test_spf_no_mail_guidance():
    # 3.4.6: SPF's background text covers domains that send no mail, and a
    # domain with no SPF and no MX is told v=spf1 -all is all it needs.
    from vendor_audit import audit_records as ar
    from vendor_audit.web import render_html
    what, why, fix = ar.explanation_for("SPF policy", "missing")
    check("v=spf1 -all" in fix and "sends no mail" in fix, f"SPF fix covers no-mail domains: {fix}")
    d = sample()
    d["spf"] = {"status": "missing", "record": None, "error": None}
    d["mx"] = {"entries": [], "null_mx": False, "error": None}
    page = render_html.render_result({"ok": True, "domain": "example.com", "audit_domain": "example.com",
                                      "results": d, "timestamp": "2026-11-20T00:00:00Z", "duration_ms": 1})
    check("<strong>Domains that don&#x27;t send email.</strong>" in page
          or "<strong>Domains that don't send email.</strong>" in page, "no-mail section in SPF background reading")
    check("v=spf1 -all is all it needs" in page, "no-MX evidence note on the SPF card")
    d["mx"] = {"entries": [{"priority": 10, "host": "mx.example.com"}], "null_mx": False, "error": None}
    page = render_html.render_result({"ok": True, "domain": "example.com", "audit_domain": "example.com",
                                      "results": d, "timestamp": "2026-11-20T00:00:00Z", "duration_ms": 1})
    check("v=spf1 -all is all it needs" not in page, "no note when the domain has MX records")


def test_bare_name_certificate_mismatch():
    # 3.4.6: the bare name serves a CDN's default certificate
    # but redirects to www, so a browser looks fine. The report says why.
    d = sample()
    d["tls"] = {**d["tls"], "cert_names_match": False, "cert_san_names": ["*.cloudfront.net", "cloudfront.net"]}
    d["www_apex_unified"] = {"outcome": "unified", "apex_host": "example.com", "www_host": "www.example.com",
                             "apex_resolves": True, "www_resolves": True,
                             "apex_final": "www.example.com", "www_final": "www.example.com"}
    txt = detail(d)
    check(line(txt, "CRITICAL", "Your TLS certificate doesn't cover your domain"), "mismatch still Critical")
    check("presents a certificate for *.cloudfront.net, cloudfront.net" in txt, "names the wrong certificate")
    check("The site itself is at www.example.com" in txt, "names where the site lives")
    check("usually start on http://" not in txt, "no browser explanation unless http:// redirects")
    d["http_redirect"] = {"status": "https_only", "detail": "http:// redirects to HTTPS"}
    txt = detail(d)
    check("usually start on http://" in " ".join(txt.split()), "browser explanation when http:// redirects")
    from vendor_audit.web import render_html
    page = render_html.render_result({"ok": True, "domain": "example.com", "audit_domain": "example.com",
                                      "results": d, "timestamp": "2026-11-20T00:00:00Z", "duration_ms": 1})
    check("Why a browser may look fine" in page, "web card explains why the browser looks fine")

    # One mail server: no "All 1 mail servers".
    d = sample()
    d["infra_routing"] = {"ns": {"hosts": {}, "lookups": [], "error": None},
                          "mx": {"hosts": {"mx.example.com": {"v4": ["192.0.2.9"], "v6": ["2001:db8::9"]}},
                                 "lookups": [], "error": None, "total": 1, "unchecked": 0}}
    txt = detail(d)
    check(line(txt, "PASS", "Every mail server checked has an IPv6 address"), "one mail server, on IPv6")
    check("All 1 mail servers" not in txt, "no 'All 1 mail servers'")


def test_dkim_rotation_pair():
    # 3.4.6: RSA-1024 on selector1 beside RSA-2048 on
    # selector2 is a rotation leftover (Low); 1024-bit only is Medium.
    from vendor_audit import audit_records as ar
    def dkim(*strengths):
        keys = {f"selector{i + 1}": {"algorithm": "rsa", "bits": 1024 if st == "weak" else 2048, "strength": st}
                for i, st in enumerate(strengths)}
        return {"checked": ["selector1", "selector2"], "found": list(keys), "keys": keys,
                "worst_strength": "weak" if "weak" in strengths else "good"}
    d = sample()
    d["dkim"] = dkim("weak", "good")
    check(findings(d).get("DKIM key strength") == "low", "1024 beside 2048 → low")
    txt = detail(d)
    check(line(txt, "LOW", "A 1024-bit DKIM key is still published beside a 2048-bit one"), "rotation line reads LOW")
    check("Key at selector1: RSA-1024 · Key at selector2: RSA-2048" in " ".join(txt.split()), "names both keys")
    check(ar.explanation_for("DKIM key strength", "weak_rotation")[2].startswith("Rotate once more"), "rotation fix text")
    d["dkim"] = dkim("weak")
    check(findings(d).get("DKIM key strength") == "medium", "1024 only → medium")
    txt = detail(d)
    flat = " ".join(txt.split())
    check(line(txt, "MEDIUM", "A DKIM key is RSA 1024-bit"), "1024-only line reads MEDIUM")
    check("below the 2048 bits RFC 8301 recommends" in flat, "cites RFC 8301")
    check("RFC 8301" in findings_text(d, "DKIM key strength"), "summary text cites RFC 8301")
    check("deprecated by RFC 8301" not in txt, "no claim that RFC 8301 deprecated 1024")


def test_results_page_layout():
    # 3.4.8: categories come straight after the overview, "Fix these first"
    # is gone, and the table has Findings / Passed / All (3.5.8) instead of
    # severity buttons, a category dropdown and a search box.
    from vendor_audit.web import render_html
    page = render_html.render_result({"ok": True, "domain": "example.com", "audit_domain": "example.com",
                                      "results": sample(), "timestamp": "2026-11-20T00:00:00Z", "duration_ms": 1})
    check('id="fix-first"' not in page and "Fix these first" not in page, "no Fix these first section")
    check(page.index('id="categories"') < page.index('id="checks"'), "categories above the checks table")
    chips = re.findall(r'class="filter-chip" data-sev="(\w+)"', page)
    check(chips == ["issues", "pass", "all"], f"3.5.8: buttons are Findings, Passed, All: {chips}")
    check('id="filter-cat"' not in page and 'id="filter-q"' not in page, "no dropdown or search box")
    check('href="#checks-issues">Findings' in page, "side nav links to Findings")
    # 3.5.21: Findings / Passed / All are the only filters. No category
    # filter, severity filter or filter tag; links that set one go to Findings.
    check('id="filter-tag"' not in page and "data-cats" not in page and "data-cat=" not in page,
          "no filter tag or category data")
    check(">Categories</div>" not in page, "no Categories group in the side nav")
    links = set(re.findall(r'href="#checks-([\w-]+)"', page))
    check(links <= {"issues", "pass", "all"}, f"every #checks- link is a view: {sorted(links)}")
    check(re.findall(r'class="cat-card" href="([^"]+)"', page) and
          set(re.findall(r'class="cat-card" href="([^"]+)"', page)) == {"#checks-issues"},
          "category cards link to Findings")
    check(set(re.findall(r'class="(?:tile|sev-row)" href="([^"]+)"', page)) <= {"#checks-issues", "#checks-pass"},
          "severity tiles link to Findings (the Passed tile to Passed)")
    anchors = re.findall(r'<span class="anchor" id="checks-(\w+)">', page)
    check(anchors == ["issues", "pass", "all"], f"anchors: {anchors}")
    js = render_html._RESULT_JS
    check("filter-cat" not in js and "filter-q" not in js and "state.cat" not in js and "state.only" not in js
          and "filter-tag" not in js, "script has only the three views")


def test_spf_on_subdomain_covered_by_dmarc():
    # 3.4.10: staging.docs.example.co.uk — no SPF, no MX, parent's DMARC at
    # reject → Info, not Critical. The registered domain keeps Critical.
    from vendor_audit import audit_records as ar
    def case(name, dmarc, mx_entries=()):
        d = sample()
        d["spf"] = {"status": "missing", "record": None, "lookup_count": None, "redirect_target": None,
                    "record_count": 0, "domain": name}
        d["dmarc"] = {"present": True, "pct": None, "sp": None, "rua": ["mailto:d@example.co.uk"], "ruf": [],
                      "record_count": 1, "record": "v=DMARC1; p=reject", "inherited_from": None, **dmarc}
        d["mx"] = {"entries": list(mx_entries), "null_mx": False, "error": None}
        return d
    sub = "staging.docs.example.co.uk"
    d = case(sub, {"policy": "reject", "inherited_from": "example.co.uk"})
    check(findings(d).get("SPF policy") == "info", f"covered subdomain → info: {findings(d).get('SPF policy')}")
    txt = detail(d, sub)
    check(line(txt, "INFO", "No SPF on this subdomain, which sends no mail"),
          "covered wording names the parent")
    check("(p=reject)" in txt, "policy tag shown")
    check(ar.explanation_for("SPF policy", "missing_covered")[2].startswith("Nothing is required"), "covered fix text")
    d = case(sub, {"policy": "reject", "sp": "quarantine", "inherited_from": "example.co.uk"})
    check(findings(d).get("SPF policy") == "info" and "(sp=quarantine)" in " ".join(detail(d, sub).split()),
          "sp= wins over p=")
    for label, dd in (("parent p=none", case(sub, {"policy": "none", "inherited_from": "example.co.uk"})),
                      ("parent sp=none", case(sub, {"policy": "reject", "sp": "none", "inherited_from": "example.co.uk"})),
                      ("pct=50", case(sub, {"policy": "reject", "pct": 50, "inherited_from": "example.co.uk"})),
                      ("subdomain receives mail", case(sub, {"policy": "reject", "inherited_from": "example.co.uk"},
                                                       [{"priority": 10, "host": "mx.example.co.uk"}])),
                      ("registered domain", case("example.co.uk", {"policy": "reject"}))):
        check(findings(dd).get("SPF policy") == "critical", f"{label} → still critical: {findings(dd).get('SPF policy')}")
    d = case(sub, {"policy": "quarantine"})
    check(findings(d).get("SPF policy") == "info"
          and "DMARC policy (p=quarantine)" in " ".join(detail(d, sub).split()),
          "subdomain with its own enforcing DMARC → info")


def test_email_card_names_every_spf_break():
    # 3.4.11: 12 lookups AND an include with no SPF. The
    # overview card names both and opens the first one the findings list shows.
    from vendor_audit.web import render_html
    d = sample()
    d["spf"] = {**d["spf"], "status": "hardfail", "record": "v=spf1 include:a include:b -all", "lookup_count": 12,
                "record_count": 1, "void_lookups": 1, "uses_ptr": False, "missing_includes": ["www.other-vendor.example"]}
    # DMARC enforcing, so the two SPF breaks are the card's worst findings
    # (3.5.1: the card opens the most serious one).
    d["dmarc"] = {"present": True, "policy": "reject", "pct": 100, "rua": ["mailto:d@example.com"], "record_count": 1}
    page = render_html.render_result({"ok": True, "domain": "example.com", "audit_domain": "example.com",
                                      "results": d, "timestamp": "2026-11-20T00:00:00Z", "duration_ms": 1})
    card = page[page.index("Email authentication") - 200:][:900]
    check("Broken" in card and "invalid (12 lookups, limit 10; includes a domain with no SPF)" in card,
          f"card names both SPF breaks: {card}")
    rows = re.findall(r'<tr data-sev="\w+" data-id="([\w-]+)">', page)
    breaks = [i for i in rows if i in ("spf-lookup-count", "spf-mechanisms")]
    href = re.search(r'<a class="stat-card" href="#check-([\w-]+)">\s*<span class="stat-title">Email authentication', page)
    check(breaks and href and href.group(1) == breaks[0],
          f"card opens the first SPF break in the list: {href and href.group(1)} vs {breaks}")


def test_email_card_opens_worst_finding():
    """3.5.1: no SPF (critical) and DMARC p=none (high): the email card
    opens the SPF finding, not the DMARC one."""
    from vendor_audit import audit_records as ar
    from vendor_audit.web import render_html
    d = sample()
    d["spf"] = {"status": "missing", "record": None, "lookup_count": None, "domain": "example.com"}
    d["dmarc"] = {"present": True, "policy": "none", "pct": 100, "rua": ["mailto:d@example.com"], "record_count": 1}
    f = findings(d)
    check(f.get("SPF policy") == "critical" and f.get("DMARC policy") == "high", f"setup: {f.get('SPF policy')}, {f.get('DMARC policy')}")
    page = render_html.render_result({"ok": True, "domain": "example.com", "audit_domain": "example.com",
                                      "results": d, "timestamp": "2026-11-20T00:00:00Z", "duration_ms": 1})
    href = re.search(r'<a class="stat-card" href="#check-([\w-]+)">\s*<span class="stat-title">Email authentication', page)
    check(href and href.group(1) == ar.slug("SPF policy"), f"card opens {href and href.group(1)}")
    # 3.5.38: ~all is the recommended ending beside DMARC (-all there is Low).
    d["spf"] = {**sample()["spf"], "status": "softfail", "record": "v=spf1 include:_spf.example.net ~all", "lookup_count": 1}
    d["dmarc"] = {"present": True, "policy": "reject", "pct": 100, "rua": ["mailto:d@example.com"], "record_count": 1}
    page = render_html.render_result({"ok": True, "domain": "example.com", "audit_domain": "example.com",
                                      "results": d, "timestamp": "2026-11-20T00:00:00Z", "duration_ms": 1})
    href = re.search(r'<a class="stat-card" href="#check-([\w-]+)">\s*<span class="stat-title">Email authentication', page)
    check(href and href.group(1) == ar.slug("DMARC policy"), f"nothing to fix: card opens DMARC policy, got {href and href.group(1)}")


def test_spf_fix_line_break():
    """3.5.1: the no-mail SPF fix is on its own line, in quotes."""
    from vendor_audit.web import render_html
    d = sample()
    # 3.5.38: a finding that shows the general SPF text (the sample's ~all
    # now passes, and the new SPF outcomes have explanations of their own).
    d["spf"] = {**d["spf"], "status": "neutral", "record": "v=spf1 include:_spf.example.net ?all"}
    page = render_html.render_result({"ok": True, "domain": "example.com", "audit_domain": "example.com",
                                      "results": d, "timestamp": "2026-11-20T00:00:00Z", "duration_ms": 1})
    check("then switch to ~all.<br>A domain that sends no mail needs &quot;v=spf1 -all&quot;.</p>" in page,
          "the page breaks the line before the no-mail fix")
    md = atr.render_markdown(Report("example.com", "example.com", d, "2026-11-20T00:00:00Z", "3.5.1"))
    check("**Fix:** Publish a v=spf1 record that lists your senders. End it with -all until you sign your email "
          "with DKIM and DMARC is at quarantine or reject, then switch to ~all.\n\n"
          "A domain that sends no mail needs \"v=spf1 -all\".\n" in md, "the text report gives it its own line")


def test_findings_view_lists_informational():
    """3.5.6: the Findings view lists the informational rows after Low,
    under a divider, without counting them."""
    from vendor_audit.web import render_html
    d = sample()
    page = render_html.render_result({"ok": True, "domain": "example.com", "audit_domain": "example.com",
                                      "results": d, "timestamp": "2026-11-20T00:00:00Z", "duration_ms": 1})
    table = page[page.index('id="checks"'):]                 # 4.1.38: the overview has a table before it
    body = table[table.index("<tbody>"):table.index("</tbody>")]
    sevs = re.findall(r'<tr (?:class="sev-divider" id="info-divider"|data-sev="(\w+)")', body)
    i = sevs.index("")
    check(sevs.count("") == 1 and sevs[i + 1] == "info" and "info" not in sevs[:i]
          and all(s in ("critical", "high", "medium", "low") for s in sevs[:i]),
          f"one divider, right before the first informational row: {sevs}")
    n_issues = sum(1 for s in sevs if s in ("critical", "high", "medium", "low"))
    check(f'data-sev="issues" aria-pressed="false">Findings <span>{n_issues}</span>' in page,
          "the Findings count is still only the counted issues")
    check("!(ISSUE[sev] || sev === 'info')" in render_html._RESULT_JS, "the script shows info rows under Findings")
    d["dane"] = {"status": "present"}
    d.pop("bimi", None)
    page = render_html.render_result({"ok": True, "domain": "example.com", "audit_domain": "example.com",
                                      "results": d, "timestamp": "2026-11-20T00:00:00Z", "duration_ms": 1})
    if 'data-sev="info"' not in page:
        check('id="info-divider"' not in page, "no informational rows, no divider")


def test_spf_lookup_tree():
    """3.5.8: the SPF lookup count comes with a breakdown by term, nested
    includes indented, so a record over the limit shows what to trim."""
    z = {("example.com", "TXT"): ["v=spf1 a mx include:_spf.google.com include:servers.mcsv.net "
                                  "include:old.example.com exists:%{i}.spf.example.net -all"],
         ("example.com", "A"): ["192.0.2.1"], ("example.com", "MX"): ["10 mx.example.com"],
         ("_spf.google.com", "TXT"): ["v=spf1 include:_netblocks.google.com include:_netblocks2.google.com "
                                      "include:_netblocks3.google.com ~all"],
         ("_netblocks.google.com", "TXT"): ["v=spf1 ip4:35.190.247.0/24 ~all"],
         ("_netblocks2.google.com", "TXT"): ["v=spf1 ip6:2001:4860:4000::/36 ~all"],
         ("_netblocks3.google.com", "TXT"): ["v=spf1 ip4:172.217.0.0/19 ~all"],
         ("servers.mcsv.net", "TXT"): ["v=spf1 ip4:205.201.128.0/20 -all"]}
    with zone(z), mock.patch.object(ac, "_spf_void", return_value=False):
        spf = ac.check_spf("example.com")
    check(spf["lookup_count"] == 9, f"9 lookups: {spf['lookup_count']}")
    lines = atr.spf_lookup_lines(spf["lookup_tree"])
    want = [("a", 1, None), ("mx", 1, None), ("include:_spf.google.com", 4, None),
            ("  include:_netblocks.google.com", 1, None), ("include:servers.mcsv.net", 1, None),
            ("include:old.example.com", 1, "no SPF record"), ("exists:%{i}.spf.example.net", 1, "not followed")]
    for term, n, note in want:
        check(any(ln.startswith(term + " ") and f" {n}" in ln and (note is None or note in ln) for ln in lines),
              f"tree line for {term}: {lines}")
    check(sum(1 for ln in lines if not ln.startswith(" ")) == 6, "six top-level terms")

    d = sample()
    d["spf"] = spf
    md = atr.render_markdown(Report("example.com", "example.com", d, "2026-11-20T00:00:00Z", "3.5.8"))
    check("Lookups by term, with those inside included records (9 of 10 allowed):\n\n```\na " in md, "the text report shows the breakdown as a code block")
    from vendor_audit import audit_records as ar
    ev = [e for e in ar._ev_spf(lambda k: d.get(k) or {}) if e[0] == "code" and e[1] == "DNS lookups by term"]
    check(ev and "include:_spf.google.com" in ev[0][2], "and the page's evidence for the check")

    z[("example.com", "TXT")] = ["v=spf1 a redirect=_spf.example.com"]
    z[("_spf.example.com", "TXT")] = ["v=spf1 include:_spf.google.com -all"]
    with zone(z), mock.patch.object(ac, "_spf_void", return_value=False):
        spf = ac.check_spf("example.com")
    check(spf["lookup_count"] == 6, f"a redirect counts the terms before it too (a 1 + redirect 1 + include 4; was 5): {spf['lookup_count']}")
    lines = atr.spf_lookup_lines(spf["lookup_tree"])
    check(lines[1].startswith("redirect=_spf.example.com") and lines[2].startswith("  include:_spf.google.com"),
          f"the redirect's tree is nested under it: {lines}")


def test_www_apex_mdn():
    """3.5.8: cite MDN, and accept what MDN accepts: both forms serving the
    site with rel=canonical naming the same one."""
    import httpx
    from vendor_audit import audit_records as ar
    check(ar._STANDARD["www and apex unified"] == "MDN", "cited to MDN")
    pages = {"example.com": '<link rel="canonical" href="https://www.example.com/">',
             "www.example.com": "<head><link href='/' rel=canonical></head>"}

    def run(pages):
        def h(req):
            return httpx.Response(200, text=pages.get(req.url.host, ""))
        client = httpx.Client(transport=httpx.MockTransport(h))
        with mock.patch.object(ac, "_has_a_or_aaaa", return_value=True), \
             mock.patch.object(ac, "_get_client", return_value=client):
            return ac.check_www_apex_unification("example.com")
    r = run(pages)
    check(r["outcome"] == "canonical" and r["canonical_host"] == "www.example.com",
          f"both pages name www as canonical: {r['outcome']}, {r.get('canonical_host')}")
    d = sample()
    d["www_apex_unified"] = r
    check(findings(d).get("www and apex unified") == "pass", "and that passes")
    check(line(detail(d), "PASS", "Your bare and www names both serve your site, and both pages name the same one"), "the report says why")

    r = run({"example.com": '<link rel="canonical" href="https://example.com/">',
             "www.example.com": '<link rel="canonical" href="https://www.example.com/">'})
    check(r["outcome"] == "split", f"each naming itself is still split: {r['outcome']}")
    d["www_apex_unified"] = r
    check(findings(d).get("www and apex unified") == "low", "split stays low")
    check("Canonical on example.com:" in " ".join(detail(d).split()), "the report shows what each names")
    r = run({})
    check(r["outcome"] == "split" and r.get("apex_canonical") is None, "no canonical links: split")


def test_null_mx_subdomain_wording():
    """3.5.8: a domain with no MX is told what to publish. 4.1.30: a parent's
    wildcard doesn't cover a subdomain that exists, so it isn't suggested."""
    d = sample()
    d["mx"] = {"entries": [], "null_mx": False}
    md = atr.render_markdown(Report("m.example.com", "m.example.com", d, "2026-11-20T00:00:00Z", "3.5.8"))
    check("No MX records and no null MX" in md and "nor a wildcard covers it" in md,
          "the report says that a wildcard doesn't cover a subdomain")
    from vendor_audit import audit_records as ar
    check("M3AAWG" in ar._STANDARD["Null MX on no-mail domain"], "M3AAWG cited")


SPLIT_LABELS = ["MX targets not CNAMEs", "MX targets are hostnames", "MX reverse DNS", "MX reverse DNS matches",
                "Certificate key size", "Certificate signature", "HSTS", "HSTS max-age",
                "HSTS includeSubDomains", "www and apex resolve", "www and apex unified",
                "HPKP absent", "Expect-CT absent"]


def test_composite_checks_split():
    """3.5.10: six checks that could hold two problems in one result are
    split, so each problem is its own finding with its own fix."""
    d = everything()
    d["mx"]["mx_targets_cname"] = ["mx1.example.com"]
    d["mx"]["mx_targets_ip"] = ["192.0.2.25"]
    d["mx"]["mx_hosts"]["mx1.example.com"]["ptr"].append(
        {"address": "192.0.2.11", "name": "host.other.example", "confirmed": False})
    d["tls"] = dict(d["tls"], cert_key_type="RSA", cert_key_bits=1024, cert_sig_alg="sha1WithRSAEncryption")
    d["hsts"] = {"present": True, "includes_subdomains": False, "preloaded": False, "max_age": 3600,
                 "preload_directive": False}
    d["server_header"] = dict(d["server_header"], public_key_pins='pin-sha256="x"; max-age=1', expect_ct="max-age=0")
    d["www_apex_unified"] = {"outcome": "split", "apex_host": "example.com", "www_host": "www.example.com",
                             "apex_resolves": True, "www_resolves": True}
    f = findings(d)
    want = {"MX targets not CNAMEs": "medium", "MX targets are hostnames": "medium",
            "MX reverse DNS": "low", "MX reverse DNS matches": "low",
            "Certificate key size": "high", "Certificate signature": "high",
            "HSTS": "pass", "HSTS max-age": "medium", "HSTS includeSubDomains": "low", "HSTS preload": "info",
            "HPKP absent": "low", "Expect-CT absent": "info",
            "www and apex resolve": "pass", "www and apex unified": "low"}
    for label, sev in want.items():
        check(f.get(label) == sev, f"{label}: {f.get(label)}, want {sev}")
    for gone in ("MX target hygiene", "Certificate key strength", "Deprecated security headers"):
        check(gone not in f and gone not in ac.RUBRIC["findings"], f"{gone} is gone")
    _end_to_end(d, SPLIT_LABELS)
    txt = detail(d)
    check(line(txt, "HIGH", "Your certificate's key is too short")
          and line(txt, "HIGH", "Your certificate is signed with SHA-1 or MD5"),
          "a short key and a SHA-1 signature are two HIGH lines")
    check(line(txt, "MEDIUM", "HSTS max-age is under six months") and line(txt, "LOW", "HSTS doesn't include subdomains"),
          "an HSTS line for each weak part (4.1.3: under a year is Medium)")
    check(line(txt, "LOW", "A mail server address has no reverse DNS")
          and line(txt, "LOW", "A mail server's reverse DNS name doesn't lead back"), "two LOW reverse DNS lines")

    # A missing HSTS header is one finding; its parts are not rated.
    d["hsts"] = {"present": False, "preloaded": False}
    f = findings(d)
    check(f.get("HSTS") == "high" and "HSTS max-age" not in f and "HSTS includeSubDomains" not in f,
          "missing HSTS: one high finding")
    d["hsts"] = {"present": True, "includes_subdomains": True, "preloaded": True, "max_age": 63072000}
    f = findings(d)
    check((f.get("HSTS"), f.get("HSTS max-age"), f.get("HSTS includeSubDomains")) == ("pass", "pass", "pass")
          and "HSTS preload" not in f, "good, preloaded HSTS: three passes, no preload row")

    # One form missing: only "resolve" is rated, there's nothing to unify.
    d["www_apex_unified"] = {"outcome": "half_missing", "missing_side": "www", "apex_host": "example.com",
                             "www_host": "www.example.com", "apex_resolves": True, "www_resolves": False}
    f = findings(d)
    check(f.get("www and apex resolve") == "medium" and "www and apex unified" not in f,
          "half missing: one medium finding")

    # Only a CNAME, only a short key: one finding each, the other passes.
    d["mx"]["mx_targets_ip"] = []
    d["tls"] = dict(d["tls"], cert_sig_alg="sha256WithRSAEncryption")
    f = findings(d)
    check(f.get("MX targets not CNAMEs") == "medium" and f.get("MX targets are hostnames") == "pass", "CNAME only")
    # 3.5.43: every MX record an IP address → High; one beside a host → Medium.
    d["mx"]["mx_targets_ip"] = ["192.0.2.25"]
    d["mx"]["entries"] = [{"priority": 10, "host": "192.0.2.25"}]
    f = findings(d)
    check(f.get("MX targets are hostnames") == "high", f"only MX is an IP: {f.get('MX targets are hostnames')}")
    check(line(detail(d), "HIGH", "Every MX record holds an IP address instead of a host name"), "only-IP report line")
    d["mx"]["entries"].append({"priority": 20, "host": "mx1.example.com"})
    check(findings(d).get("MX targets are hostnames") == "medium", "IP beside a usable host → medium")
    d["mx"]["mx_targets_ip"] = []
    # 3.5.43: a host with no address beside one that works → Medium; none usable → High.
    d["mx"]["entries"] = [{"priority": 10, "host": "mx1.example.com"}, {"priority": 20, "host": "gone.example.com"}]
    check(findings(d).get("MX hosts resolve") == "medium", f"one dead host: {findings(d).get('MX hosts resolve')}")
    d["mx"]["entries"] = [{"priority": 20, "host": "gone.example.com"}]
    d["mx"]["mx_hosts"] = {"gone.example.com": {"v4": [], "v6": [], "resolves": False, "ptr": []}}
    check(findings(d).get("MX hosts resolve") == "high", f"no usable host: {findings(d).get('MX hosts resolve')}")
    check(line(detail(d), "HIGH", "No MX host has an address (A or AAAA record)"), "none-usable report line")
    check(f.get("Certificate key size") == "high" and f.get("Certificate signature") == "pass", "short key only")

    counts = ac.check_counts()
    readme = open(os.path.join(os.path.dirname(__file__), "..", "README.md"), encoding="utf-8").read()
    check(f"Vendor Audit has {counts['total']} checks in six categories: {counts['standard']} run" in readme
          and f"A default run makes {counts['standard']} checks" in readme,
          f"README states the counts ({counts['total']}, {counts['standard']} on every scan)")


def test_user_agent_names_the_project():
    """3.5.11: every request says who is checking: the tool, its version and
    where to read about it."""
    import ast
    import glob
    check(ac.USER_AGENT == f"vendor-audit/{ac.__version__} (+https://vendoraudit.org)", ac.USER_AGENT)
    src = os.path.join(os.path.dirname(ac.__file__))
    for path in glob.glob(os.path.join(src, "**", "*.py"), recursive=True):
        tree = ast.parse(open(path, encoding="utf-8").read())
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "Client"
                    and isinstance(node.func.value, ast.Name) and node.func.value.id == "httpx"):
                hdr = next((k.value for k in node.keywords if k.arg == "headers"), None)
                keys = [k.value for k in getattr(hdr, "keys", []) if isinstance(k, ast.Constant)]
                check("User-Agent" in keys,
                      f"{os.path.relpath(path, src)}:{node.lineno}: httpx.Client without a User-Agent")
    client = ac._get_client()
    check(client.headers.get("user-agent") == ac.USER_AGENT, f"the shared client sends it: {client.headers}")


def test_www_apex_resolve_is_dns_only():
    """3.5.11: whether both forms have DNS records needs no connection, so
    it stays rated when the site can't be reached, and when neither form
    answered HTTPS."""
    d = _v6_only_site(False)
    d["www_apex_unified"] = {"outcome": "not_scored", "apex_host": "example.com", "www_host": "www.example.com",
                             "apex_resolves": True, "www_resolves": True}
    f = findings(d)
    check(f.get("www and apex resolve") == "pass" and "www and apex unified" not in f,
          f"IPv6-only, unreachable: resolve still rated, unified not: {f.get('www and apex resolve')}")
    check(line(detail(d), "PASS", "Both your bare and www names have DNS records"), "and reported")
    d["www_apex_unified"] = {"outcome": "half_missing", "missing_side": "www", "apex_host": "example.com",
                             "www_host": "www.example.com", "apex_resolves": True, "www_resolves": False}
    check(findings(d).get("www and apex resolve") == "medium", "a missing www form is still a medium finding")
    d = sample()
    d["www_apex_unified"] = {"outcome": "not_scored", "apex_resolves": True, "www_resolves": None}
    check("www and apex resolve" not in findings(d), "a failed lookup is not rated")


def test_min_constraints_cover_every_dependency():
    """3.5.11: the "oldest" CI job pins each dependency to its floor."""
    import importlib.util
    root = os.path.join(os.path.dirname(__file__), "..")
    spec = importlib.util.spec_from_file_location("min_constraints", os.path.join(root, "tools", "min_constraints.py"))
    mc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mc)
    lines, bad = mc.constraints(os.path.join(root, "pyproject.toml"))
    check(not bad, f"every dependency has a plain >= floor: {bad}")
    names = {ln.split("==")[0] for ln in lines}
    check({"dnspython", "httpx", "tldextract", "idna", "fastapi", "pytest"} <= names, f"pins: {lines}")
    check("httpx==0.26" in lines, "extras are dropped (a constraints file can't hold them)")
    wf = open(os.path.join(root, ".github", "workflows", "tests.yml"), encoding="utf-8").read()
    check("tools/min_constraints.py" in wf and "schedule:" in wf, "tests.yml runs the oldest job and on a schedule")


def test_delegation_serials_and_ds_digest():
    """3.5.12: the parent's delegation matches the zone's NS records, every
    nameserver serves the same SOA serial, and DS records avoid SHA-1."""
    import dns.flags
    import dns.message
    import dns.rrset
    addr = {"ns1.example.net": "192.0.2.1", "ns2.example.net": "192.0.2.2", "a.gtld.example": "192.0.2.100"}
    serial = {"192.0.2.1": 2026112601, "192.0.2.2": 2026112001}

    def fake_resolve(name, rtype, lifetime=None, **_kw):
        if rtype == "A":
            return [addr[name]] if name in addr else []
        if rtype == "NS" and name == "com":
            return ["a.gtld.example."]
        return []

    def fake_udp(q, where, timeout=None):
        r = dns.message.make_response(q)
        qn, qt = q.question[0].name.to_text(), dns.rdatatype.to_text(q.question[0].rdtype)
        if where == "192.0.2.100":            # the parent: a referral, not authoritative
            r.authority.append(dns.rrset.from_text("example.com.", 172800, "IN", "NS",
                                                   "ns1.example.net.", "ns-old.example.org."))
            return r
        if qn == "example.com." and qt == "NS":
            r.flags |= dns.flags.AA
            r.answer.append(dns.rrset.from_text("example.com.", 3600, "IN", "NS", "ns1.example.net.", "ns2.example.net."))
        elif qn == "example.com." and qt == "SOA":
            r.flags |= dns.flags.AA
            r.answer.append(dns.rrset.from_text("example.com.", 3600, "IN", "SOA",
                                                f"ns1.example.net. h.example.com. {serial[where]} 7200 3600 1209600 3600"))
        return r

    with mock.patch.object(ac, "resolve", side_effect=fake_resolve), \
         mock.patch.object(ac.dns.query, "udp", side_effect=fake_udp), \
         mock.patch.object(ac.dns.query, "tcp", side_effect=fake_udp), \
         mock.patch.object(ac, "_is_public_ip", return_value=True):
        h = ac.check_ns_health("example.com", ns_list=["ns1.example.net", "ns2.example.net"])
    check(h["ns_sets"] == {"ns1.example.net": ["ns1.example.net", "ns2.example.net"],
                           "ns2.example.net": ["ns1.example.net", "ns2.example.net"]}, f"each server's NS set: {h['ns_sets']}")
    check(h["serials"] == {"ns1.example.net": 2026112601, "ns2.example.net": 2026112001}, f"serials: {h['serials']}")
    check(h["parent"] == {"zone": "com", "server": "a.gtld.example", "ns": ["ns-old.example.org", "ns1.example.net"]},
          f"the parent's delegation: {h['parent']}")
    check(not h["lame_ns"] and h["probed"] == 2, "the existing probes still run")

    d = sample()
    d["ns_health"] = h
    f = findings(d)
    check(f.get("Nameserver delegation match") == "medium" and f.get("Nameserver SOA serials") == "low",
          f"mismatch is medium and differing serials low: {f.get('Nameserver delegation match')}, {f.get('Nameserver SOA serials')}")
    txt = detail(d)
    check(line(txt, "MEDIUM", "The nameservers at your registry differ from your zone's own NS records"), "delegation line reads MEDIUM")
    check("Only at the parent: ns-old.example.org · Only in the zone: ns2.example.net" in " ".join(txt.split()),
          "the report names the servers on only one side")
    check(line(txt, "LOW", "Your nameservers serve different SOA serials") and "ns2.example.net: 2026112001" in txt,
          "the serials are listed")
    _end_to_end(d | {"dnssec": {"tld": {"signed": True, "tld": "com"},
                                "domain": {"dnskey": True, "ad_flag": True, "algorithms": [13], "ds_digest_types": [1]}}},
                ["Nameserver delegation match", "Nameserver SOA serials", "DNSSEC DS digest"])

    good = dict(h, parent={"zone": "com", "server": "a.gtld.example", "ns": ["ns1.example.net", "ns2.example.net"]},
                serials={"ns1.example.net": 7, "ns2.example.net": 7})
    d["ns_health"] = good
    f = findings(d)
    check(f.get("Nameserver delegation match") == "pass" and f.get("Nameserver SOA serials") == "pass", "match and same pass")
    check(line(detail(d), "PASS", "Every nameserver serves the same SOA serial"), "pass line")
    d["ns_health"] = dict(good, ns_sets={"ns1.example.net": ["ns1.example.net", "ns2.example.net"],
                                         "ns2.example.net": ["ns2.example.net"]})
    check(findings(d).get("Nameserver delegation match") == "medium", "servers that disagree with each other: medium")
    d["ns_health"] = dict(good, parent={"zone": "com", "error": "parent_unreachable"}, serials={"ns1.example.net": 7})
    f = findings(d)
    check("Nameserver delegation match" not in f and "Nameserver SOA serials" not in f,
          "no parent answer, or one serial: not rated")
    old = dict(h)
    for k in ("ns_sets", "serials", "parent"):
        old.pop(k)
    d["ns_health"] = old
    f = findings(d)
    check("Nameserver delegation match" not in f and "Nameserver SOA serials" not in f, "scans saved before 3.5.12")

    for types, want in (([2], "pass"), ([2, 4], "pass"), ([1, 2], "low"), ([1], "medium"), ([3], "medium"), ([], None), ([8], None)):
        d = sample()
        d["dnssec"] = {"tld": {"signed": True, "tld": "com"},
                       "domain": {"dnskey": True, "ad_flag": True, "algorithms": [13], "ds_digest_types": types}}
        check(findings(d).get("DNSSEC DS digest") == want, f"DS digest {types} → {want}: {findings(d).get('DNSSEC DS digest')}")
    check(ac._ds_digest_outcome({"ds_digest_types": [1, 2]}) == "sha1_extra"
          and ac._ds_digest_outcome({"ds_digest_types": [1]}) == "sha1_only", "two different results")
    d["dnssec"]["domain"].update(dnskey=False, ds_digest_types=[1])
    check("DNSSEC DS digest" not in findings(d), "unsigned zone: not rated")

    with mock.patch.object(ac, "resolve", side_effect=lambda n, t, lifetime=None, **_kw:
                           ["2371 13 2 1F987CC6583E92DF0890718C42", "2371 13 1 AB12"] if t == "DS" else []), \
         mock.patch.object(ac, "udp_query", return_value=None):
        r = ac.check_dnssec("example.com")
    check(r["domain"].get("ds_digest_types") == [1, 2], f"DS digest types read: {r['domain']}")


TESTS = [test_spf_records_and_mechanisms, test_dmarc_records_and_external_reports,
         test_mx_hosts_and_reverse_dns, test_mx_cname_from_address_answer, test_null_mx, test_mta_sts_mx_match_and_max_age,
         test_dangling_cname, test_dnssec_algorithm_and_soa, test_infra_routing, test_https_rr,
         test_cert_key_parser, test_certificate_failures_named, test_legacy_tls_probes,
         test_csp_subchecks, test_security_txt_subchecks, test_deprecated_headers_and_lang,
         test_slow_upstreams_are_bounded, test_slow_ripestat_routing, test_slow_mail_server_bounded,
         test_ipv6_only_site_from_ipv4_only_auditor, test_unrouted_ipv6,
         test_report_polish, test_spf_no_mail_guidance, test_bare_name_certificate_mismatch,
         test_dkim_rotation_pair, test_results_page_layout, test_spf_on_subdomain_covered_by_dmarc,
         test_email_card_names_every_spf_break, test_email_card_opens_worst_finding, test_spf_fix_line_break,
         test_findings_view_lists_informational, test_spf_lookup_tree,
         test_www_apex_mdn, test_null_mx_subdomain_wording,
         test_every_new_check_end_to_end, test_composite_checks_split,
         test_user_agent_names_the_project, test_www_apex_resolve_is_dns_only,
         test_min_constraints_cover_every_dependency, test_delegation_serials_and_ds_digest]


def run():
    for fn in TESTS:
        before = len(_failures)
        fn()
        print(f"  {'ok  ' if len(_failures) == before else 'FAIL'} {fn.__name__}")
    if _failures:
        print("\nNEW-CHECK FAILURES:\n" + "\n".join(_failures))
        return 1
    print("\nAll new-check tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(run())


def test_ipv6_outcome_texts():
    """3.5.57: no IPv6 address and an unrouted one each explain themselves;
    the missing case no longer talks about unrouted records."""
    from vendor_audit import audit_records as ar
    what, why, fix = ar.explanation_for("IPv6", "missing")
    check("no IPv6 address" in what and "NAT64" in why, "missing: what and why")
    check("routed" not in why + fix and "remove" not in fix, "missing: nothing about unrouted records")
    what, why, fix = ar.explanation_for("IPv6", "unrouted")
    check("routing tables" in what and "worse than none" in why and "remove the AAAA record" in fix,
          "unrouted: what, why and fix")
    check(ar.explanation_for("IPv6", "routed") == ar._CHECK_TEXT["IPv6"], "pass keeps the check's own text")


def test_dns_batch_3_5_59():
    """3.5.59: nameservers over TCP (RFC 7766 §5), EDNS (RFC 6891 §6.1.1,
    §6.1.3), DNSSEC signature expiry (RFC 4034 §3.1.5), RSA key length
    (NIST SP 800-131A Rev. 2) and CDS/CDNSKEY (RFC 7344, 8078)."""
    import base64
    import dns.exception
    import dns.flags
    import dns.message
    import dns.rcode
    import dns.rrset
    from test_findings import sample

    # The outcome helpers, cell by cell.
    check(ac.ns_tcp_outcome({}) is None, "TCP: nothing tested, no row")
    check(ac.ns_tcp_outcome({"tcp": {"a": True, "b": True}}) == ("all", []), "TCP: all")
    check(ac.ns_tcp_outcome({"tcp": {"a": True, "b": False}}) == ("some_fail", ["b"]), "TCP: some")
    check(ac.ns_tcp_outcome({"tcp": {"a": False}}) == ("none", ["a"]), "TCP: none")
    check(ac.ns_edns_outcome({"edns": {"a": "ok"}}) == ("compliant", {}), "EDNS: compliant")
    check(ac.ns_edns_outcome({"edns": {"a": "ok", "b": "version_ignored"}})[0] == "version_wrong", "EDNS: version")
    for bad in ("no_answer", "no_edns", "error"):
        check(ac.ns_edns_outcome({"edns": {"a": "version_ignored", "b": bad}})[0] == "broken", f"EDNS: {bad} is broken")
    signed = {"domain": {"dnskey": True, "ad_flag": True}}
    now = 1_800_000_000
    day = 86400
    sig = lambda inc, exp: {"soa_sigs": {"ns1": [now + inc, now + exp]}}
    check(ac.dnssec_sig_outcome(sig(-day, 13 * day), signed, now)[0] == "valid", "sig: plenty left")
    check(ac.dnssec_sig_outcome(sig(-3600, 2 * day), signed, now)[0] == "valid", "sig: online signer, 2-day life")
    check(ac.dnssec_sig_outcome(sig(-29 * day, 2 * day), signed, now)[0] == "overdue", "sig: 2 of 31 days left")
    check(ac.dnssec_sig_outcome(sig(-30 * day, -60), signed, now)[0] == "expired", "sig: expired")
    two = {"soa_sigs": {"ns1": [now - day, now + 20 * day], "ns2": [now - 29 * day, now + day]}}
    check(ac.dnssec_sig_outcome(two, signed, now)[:2] == ("overdue", "ns2"), "sig: the soonest server decides")
    check(ac.dnssec_sig_outcome(sig(-day, 13 * day), {"domain": {"dnskey": False}}, now) is None, "sig: unsigned, no row")

    def rsa_key(bits, e=65537):
        eb = e.to_bytes(3, "big")
        return base64.b64encode(bytes([len(eb)]) + eb + (1 << (bits - 1) | 1).to_bytes(bits // 8, "big")).decode()
    check(ac._rsa_dnskey_bits(rsa_key(2048)) == 2048 and ac._rsa_dnskey_bits(rsa_key(1024)) == 1024, "RSA modulus read")
    long_e = base64.b64encode(b"\x00\x01\x00" + b"\x01" * 256 + (1 << 2047 | 1).to_bytes(256, "big")).decode()
    check(ac._rsa_dnskey_bits(long_e) == 2048, "RSA with a long exponent (RFC 3110 two-byte length)")
    check(ac.dnssec_rsa_outcome({"domain": {"dnskey": True, "rsa_bits": [1024, 2048]}}) == "small", "RSA: small")
    check(ac.dnssec_rsa_outcome({"domain": {"dnskey": True, "rsa_bits": [2048, 4096]}}) == "ok", "RSA: ok")
    check(ac.dnssec_rsa_outcome({"domain": {"dnskey": True}}) is None, "RSA: ECDSA zone, no row")
    for c in ("published", "delete", "missing"):
        check(ac.dnssec_cds_outcome({"domain": {"dnskey": True, "ad_flag": True, "cds": c}}) == c, f"CDS: {c}")
    check(ac.dnssec_cds_outcome({"domain": {"dnskey": True, "ad_flag": False, "cds": "missing"}}) is None,
          "CDS: not rated unless DNSSEC validates")

    # The probes: ns1 answers EDNS and BADVERS and TCP; ns2 drops TCP and
    # answers EDNS queries without EDNS.
    exp = now + 10 * day

    def fake_udp(q, where, timeout=None):
        r = dns.message.make_response(q)
        qn, qt = q.question[0].name.to_text(), dns.rdatatype.to_text(q.question[0].rdtype)
        if qn != "example.com." or q.flags & dns.flags.RD:
            return r
        r.flags |= dns.flags.AA
        if q.edns >= 1 and where == "192.0.2.1":     # RFC 6891 §6.1.3: BADVERS, in an EDNS(0) reply
            r.use_edns(0)
            r.set_rcode(dns.rcode.BADVERS)
            return r
        if where == "192.0.2.2" and q.edns == 0 and not (q.ednsflags & dns.flags.DO):
            r.use_edns(False)
        if qt == "NS":
            r.answer.append(dns.rrset.from_text("example.com.", 3600, "IN", "NS", "ns1.example.net.", "ns2.example.net."))
        elif qt == "SOA":
            r.answer.append(dns.rrset.from_text("example.com.", 3600, "IN", "SOA",
                                                "ns1.example.net. h.example.com. 7 7200 3600 1209600 3600"))
            if q.ednsflags & dns.flags.DO:
                r.answer.append(dns.rrset.from_text(
                    "example.com.", 3600, "IN", "RRSIG",
                    f"SOA 13 2 3600 {exp} {now - day} 12345 example.com. "
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
        return r

    def fake_tcp(q, where, timeout=None):
        if where == "192.0.2.2":
            raise dns.exception.Timeout()
        return fake_udp(q, where, timeout)

    addr = {"ns1.example.net": "192.0.2.1", "ns2.example.net": "192.0.2.2"}
    with mock.patch.object(ac, "resolve", side_effect=lambda n, t, lifetime=None, **_kw: [addr[n]] if t == "A" and n in addr else []), \
         mock.patch.object(ac.dns.query, "udp", side_effect=fake_udp), \
         mock.patch.object(ac.dns.query, "tcp", side_effect=fake_tcp), \
         mock.patch.object(ac, "_is_public_ip", return_value=False), \
         mock.patch.object(ac, "_parent_delegation", return_value={}):
        h = ac.check_ns_health("example.com", ns_list=["ns1.example.net", "ns2.example.net"])
    check(h["tcp"] == {"ns1.example.net": True, "ns2.example.net": False}, f"TCP by server: {h['tcp']}")
    check(h["edns"] == {"ns1.example.net": "ok", "ns2.example.net": "no_edns"}, f"EDNS by server: {h['edns']}")
    check(h["soa_sigs"].get("ns1.example.net") == [now - day, exp], f"SOA signature read: {h['soa_sigs']}")

    # Rated and rendered.
    d = sample()
    d["ns_health"] = {**d["ns_health"], "ns_list": ["ns1.example.net", "ns2.example.net"], "tcp": h["tcp"], "edns": h["edns"],
                      "soa_sigs": {"ns1.example.net": [now - 29 * day, now + day]}}
    d["dnssec"] = {"tld": {"signed": True, "tld": "com"},
                   "domain": {"dnskey": True, "ad_flag": True, "algorithms": [8], "rsa_bits": [1024, 2048], "cds": "missing"}}
    with mock.patch.object(ac.time, "time", return_value=now):
        got = {x["label"]: (x["severity"], x["outcome"]) for x in ac.assess_results(d)}
        t = atr.strip_tags(atr.render_detail_sections(Report("example.com", "example.com", d,
                                                                      "2026-11-29T00:00:00Z", "3.5.59")))
    want = {"Nameservers over TCP": ("medium", "some_fail"), "Nameserver EDNS": ("medium", "broken"),
            "DNSSEC signature expiry": ("high", "overdue"), "DNSSEC RSA key size": ("medium", "small"),
            "DNSSEC CDS/CDNSKEY": ("info", "missing")}
    for label, w in want.items():
        check(got.get(label) == w, f"{label}: {got.get(label)}, want {w}")
    for words in ("Some of your nameservers don't answer over TCP", "ns2.example.net: no",
                  "A nameserver doesn't handle EDNS", "ns2.example.net: answers without EDNS",
                  "DNSSEC signatures are close to expiring", "1024",
                  "No CDS/CDNSKEY (optional)"):
        check(words in t, f"report says: {words}")
    from vendor_audit import audit_records as ar
    for label in want:
        what, why, fix = ar.explanation_for(label)
        check(what and why and fix, f"{label} has what/why/fix")


def test_batch_2_3_5_60():
    """3.5.60: SPF answer size (RFC 7208 §3.4), DMARC failure reports
    (RFC 9991), compression (RFC 9110 §8.4), privacy policy link (CalOPPA)
    and /.well-known/change-password (W3C)."""
    from test_findings import sample

    # SPF answer size.
    check(ac.txt_answer_size("example.com", ["x" * 50]) == 12 + 13 + 4 + 2 + 10 + 50 + 1, "one short record")
    check(ac.txt_answer_size("example.com", ["x" * 300]) == 12 + 13 + 4 + 2 + 10 + 300 + 2, "a record split in two strings")
    spf = {"status": "softfail", "record": "v=spf1 ~all"}
    check(ac.spf_size_outcome({**spf, "txt_size": 512}) == "fits", "512 fits")
    check(ac.spf_size_outcome({**spf, "txt_size": 513}) == "too_large", "513 doesn't")
    check(ac.spf_size_outcome({"status": "missing", "txt_size": 900}) is None, "no SPF record, no row")
    with mock.patch.object(ac, "resolve", return_value=["v=spf1 include:_spf.example.net ~all", "google-site-verification=" + "a" * 400]):
        got = ac.check_spf("example.com")
    check(got["txt_size"] > 450 and got["status"] == "softfail", f"check_spf measures every TXT record: {got.get('txt_size')}")

    # DMARC failure reports.
    with mock.patch.object(ac, "_org_domain", side_effect=lambda x: ".".join(x.split(".")[-2:])):
        check(ac._ruf_outside("example.com", ["mailto:f@example.com", "mailto:f@mail.example.com!10m"]) == [], "own domain")
        check(ac._ruf_outside("example.com", ["mailto:f@example.com", "mailto:x@reports.uriports.com"]) == ["reports.uriports.com"],
              "another organization")
    base = {"present": True, "policy": "reject", "record_count": 1}
    check(ac.dmarc_ruf_outcome({**base, "ruf": [], "ruf_outside": []}) is None, "no ruf=, no row")
    check(ac.dmarc_ruf_outcome({**base, "ruf": ["mailto:f@example.com"], "ruf_outside": []}) == ("own", []), "ruf own")
    check(ac.dmarc_ruf_outcome({**base, "ruf": ["mailto:x@r.example.net"], "ruf_outside": ["r.example.net"]})[0] == "external",
          "ruf external")

    # Compression.
    page = {"status_code": 200, "content_type": "text/html; charset=utf-8", "body_bytes": 20000}
    check(ac.compression_outcome({**page, "content_encoding": "gzip"}) == "compressed", "gzip")
    check(ac.compression_outcome({**page, "content_encoding": "br"}) == "compressed", "brotli")
    check(ac.compression_outcome({**page, "content_encoding": None}) == "uncompressed", "none")
    check(ac.compression_outcome({**page, "body_bytes": 900}) is None, "a tiny page isn't rated")
    check(ac.compression_outcome({**page, "status_code": 404}) is None, "only a 200 page")
    check(ac.compression_outcome({**page, "content_type": "application/json"}) is None, "only HTML")
    check(ac.compression_outcome({**page, "bot_challenge": True}) is None, "not a bot-defence page")

    # Privacy policy link.
    def link(html):
        return ac.check_page_security_signals(html, "https://example.com/", "example.com")["a11y"]["privacy_link"]
    check(link('<a href="/legal/privacy-policy">Legal</a>') == "/legal/privacy-policy", "by address")
    check(link('<a href="/legal">Privacy Policy</a>') == "/legal", "by text")
    check(link('<a href="/datenschutz">Datenschutzerklärung</a>') == "/datenschutz", "German")
    check(link('<a href="/about">About</a><a href="/terms">Terms</a>') is None, "none")
    check("Privacy policy link" in ac.DEEP_ONLY_CHECKS, "deep scans only (it reads the page)")

    # /.well-known/change-password.
    import httpx

    def run(main, control, www=False, full=False):
        """main/control: (status, Location) the site's own answer. www: the bare
        domain first moves every address to www, keeping the path (4.0.1)."""
        def fake_get(url, **kw):
            parts = urllib.parse.urlparse(url)
            if www and parts.netloc == "example.com":
                return httpx.Response(301, headers={"Location": f"https://www.example.com{parts.path}"})
            st, loc = main if "change-password" in url else control
            if st is None:
                raise httpx.ConnectError("refused")
            if loc and "{path}" in loc:
                loc = loc.replace("{path}", parts.path)
            return httpx.Response(st, headers={"Location": loc} if loc else {})
        with mock.patch.object(ac, "_http_get", side_effect=fake_get):
            r = ac.check_change_password("example.com")
            return r if full else r["outcome"]
    check(run((302, "/account/password"), (404, None)) == "present", "redirects")
    check(run((302, "/"), (302, "/")) == "missing", "a redirect to the home page isn't a change-password page (4.1.3)")
    check(run((200, None), (404, None)) == "present", "a page of its own")
    check(run((200, None), (200, None)) is None, "every path answers 200: can't tell")
    check(run((404, None), (404, None)) == "missing", "missing")
    check(run((403, None), (403, None)) is None, "blocked: no outcome")
    check(run((None, None), (None, None)) is None, "unreachable: no outcome")
    # 4.0.1: the bare domain moving every address to www says nothing by itself.
    check(run((404, None), (404, None), www=True) == "missing", "www, then 404: missing (was present)")
    r = run((302, "/account/password"), (404, None), www=True, full=True)
    check(r["outcome"] == "present" and r["url"] == "https://www.example.com/.well-known/change-password"
          and r["location"] == "https://www.example.com/account/password", f"www, then a real redirect: {r}")
    check(run((200, None), (200, None), www=True) is None, "www, then a 200 'not found' page for every path")
    check(run((302, "/login?next={path}"), (302, "/login?next={path}")) is None,
          "every path goes to sign-in with its own return address: can't tell")
    check(run((302, "/404?from={path}"), (302, "/404?from={path}"), www=True) is None, "a not-found page naming the path")
    check(ac._same_path_hop("https://example.com/a", "https://www.example.com/a"), "another host, same path")
    check(ac._same_path_hop("http://example.com/a", "https://example.com/a"), "http to https")
    check(ac._same_path_hop("https://example.com/a", "https://example.com/a/"), "a trailing slash")
    check(not ac._same_path_hop("https://example.com/a", "https://example.com/b"), "another page")
    check(not ac._same_path_hop("https://example.com/a", "https://www.example.com/a?x=1"), "a query added")

    def loop(url, **kw):                # a host that sends every address back and forth
        host = "www.example.com" if "//example.com" in url else "example.com"
        return httpx.Response(301, headers={"Location": f"https://{host}{urllib.parse.urlparse(url).path}"})
    with mock.patch.object(ac, "_http_get", side_effect=loop):
        r = ac.check_change_password("example.com")
    check(r["outcome"] is None, f"a redirect loop: no outcome: {r}")

    # Rated and rendered.
    d = sample()
    d["spf"] = {**d["spf"], "txt_size": 700}
    d["dmarc"] = {**base, "sp": None, "pct": None, "rua": ["mailto:d@example.com"], "ruf": ["mailto:x@r.example.net"],
                  "ruf_outside": ["r.example.net"], "record": "v=DMARC1; p=reject"}
    d["server_header"] = {**d.get("server_header", {}), **page, "content_encoding": None}
    d["change_password"] = {"outcome": "missing", "status": 404}
    d.setdefault("security_txt", {"present": False, "contact": [], "error": None})
    got = {x["label"]: (x["severity"], x["outcome"]) for x in ac.assess_results(d)}
    want = {"SPF record size": ("low", "too_large"), "DMARC failure reports": ("info", "external"),
            "Compression": ("low", "uncompressed"), "Change-password URL": ("info", "missing")}
    for label, w in want.items():
        check(got.get(label) == w, f"{label}: {got.get(label)}, want {w}")
    t = atr.strip_tags(atr.render_detail_sections(Report("example.com", "example.com", d,
                                                                  "2026-11-29T00:00:00Z", "3.5.60")))
    for words in ("700 octets", "r.example.net",
                  "is sent without compression", "No /.well-known/change-password (optional)"):
        check(words in t, f"report says: {words}")
    from vendor_audit import audit_records as ar
    for label in list(want) + ["Privacy policy link"]:
        what, why, fix = ar.explanation_for(label)
        check(what and why and fix, f"{label} has what/why/fix")


def test_batch_3_5_62():
    """3.5.62: SPF syntax (RFC 7208 §4.6.1), DMARC record errors (RFC 9989
    §4.7, §4.10.1), NS names that are CNAMEs (RFC 2181 §10.3), private
    addresses in DNS (RFC 6890), permanent HTTPS redirects (RFC 9110 §15.4),
    debugging headers, character encoding (WHATWG HTML §4.2.5.4), cookies
    with a Domain attribute (RFC 6265), and ruf= authorization (RFC 9991 §5)."""
    from test_findings import sample

    # SPF syntax.
    good = ("v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 Include:_spf.google.com a mx a:mail.example.com/24 "
            "mx/24//64 ptr:example.com exists:%{i}._spf.example.com -ip4:192.0.2.9 exp=explain.example.com "
            "foo=bar ~all")
    check(ac.spf_syntax_errors(good) == [], f"a valid record: {ac.spf_syntax_errors(good)}")
    check(ac.spf_syntax_errors("v=spf1 redirect=_spf.example.net") == [], "redirect alone")
    for bad in ("inclde:_spf.example.net", "ip4:10.0.0/24", "ip4:10.0.0.0/33", "ip4:10.0.0.0/024", "ip6:zz::1",
                "include", "include:", "all:example.com", "mx/40", "-redirect=x.example.com", "ptr/24"):
        got = ac.spf_syntax_errors(f"v=spf1 {bad} ~all")
        check(got == [bad], f"{bad}: {got}")
    check(ac.spf_syntax_errors("v=spf1 redirect=a.example redirect=b.example") == ["redirect=b.example"],
          "two redirect= modifiers")
    with mock.patch.object(ac, "resolve", return_value=["v=spf1 inclde:_spf.example.net ~all"]):
        check(ac.check_spf("example.com").get("syntax_errors") == ["inclde:_spf.example.net"], "check_spf keeps them")

    # DMARC records.
    p = ac._parse_dmarc_record
    addy = "v=DMARC1; p=reject; pct=100; rua=mailto:d@r.example; ruf=mailto:d@r.example; sp=reject; aspf=r; fo=1:d:s"
    check(p(addy)["bad_tags"] == [] and not p(addy).get("policy_error") and p(addy)["rua_valid"], "a valid record")
    r = p("v=DMARC1; p=rejct; rua=mailto:d@example.com")
    check(r["policy_error"] == "p=rejct" and r["policy"] == "none" and r["rua_valid"], f"invalid p: {r}")
    r = p("v=DMARC1; p=reject; sp=quarentine")
    check(r["policy_error"] == "sp=quarentine" and not r["rua_valid"], "invalid sp, no rua")
    r = p("v=DMARC1; p=reject; rua=dmarc@example.com")
    check(not r["rua_valid"] and r["bad_tags"] == [], "rua without mailto: is unusable, counted once")
    r = p("v=DMARC1; p=reject; adkim=x; ruaa=mailto:d@example.com; rua=mailto:d@example.com!10m; ri=86400")
    check(r["bad_tags"] == ["adkim=x", "ruaa=mailto:d@example.com"] and r["rua_valid"], f"ignored tags: {r['bad_tags']}")
    with mock.patch.object(ac, "resolve", side_effect=lambda n, t, lifetime=None, **_kw: ["p=reject; v=DMARC1"] if n == "_dmarc.example.com" else []):
        r = ac.check_dmarc("example.com")
    check(not r["present"] and r.get("not_first") == "p=reject; v=DMARC1", f"v=DMARC1 not first: {r}")

    def rated(dmarc, **more):
        d = sample()
        d["dmarc"] = {"record_count": 1, "pct": None, "sp": None, "np": None, "rua": [], "ruf": [], "inherited_from": None,
                      **dmarc}
        d.update(more)
        return {x["label"]: (x["severity"], x["outcome"]) for x in ac.assess_results(d)}
    got = rated(p("v=DMARC1; p=rejct; rua=mailto:d@example.com"))
    check(got.get("DMARC policy") == ("high", "invalid"), f"invalid policy, reports: {got.get('DMARC policy')}")
    got = rated(p("v=DMARC1; p=rejct"))
    check(got.get("DMARC policy") == ("critical", "invalid_ignored"), f"invalid, no reports: {got.get('DMARC policy')}")
    got = rated({"present": False, "policy": None, "not_first": "p=reject; v=DMARC1", "record_count": 0})
    check(got.get("DMARC policy") == ("critical", "not_first"), f"not first: {got.get('DMARC policy')}")
    got = rated(p("v=DMARC1; p=reject; rua=dmarc@example.com"))
    check(got.get("DMARC rua reporting") == ("low", "unusable"), f"rua unusable: {got.get('DMARC rua reporting')}")
    got = rated(p("v=DMARC1; p=reject; adkim=x; rua=mailto:d@example.com"))
    check(got.get("DMARC tags") == ("medium", "ignored") and got.get("DMARC rua reporting") == ("pass", "present"),
          f"ignored tag: {got.get('DMARC tags')}")

    # ruf= joins rua= in the external-authorization check.
    with mock.patch.object(ac, "resolve", side_effect=lambda n, t, lifetime=None, **_kw:
                           ["v=DMARC1; p=reject; rua=mailto:d@example.com; ruf=mailto:f@reports.example.net"]
                           if n == "_dmarc.example.com" else []), \
         mock.patch.object(ac, "_org_domain", side_effect=lambda x: ".".join(x.split(".")[-2:])):
        r = ac.check_dmarc("example.com")
    check([e["domain"] for e in r["rua_external"]] == ["reports.example.net"], f"ruf destination checked: {r['rua_external']}")

    # NS names that are CNAMEs (read in check_ns_health).
    import dns.flags
    import dns.message

    def fake_udp(q, where, timeout=None):
        resp = dns.message.make_response(q)
        if not q.flags & dns.flags.RD:
            resp.flags |= dns.flags.AA
        return resp
    res = {("ns1.example.net", "A"): ["192.0.2.1"], ("ns1.example.net", "CNAME"): ["ns1.provider.example."]}
    with mock.patch.object(ac, "resolve", side_effect=lambda n, t, lifetime=None, **_kw: res.get((n, t), [])), \
         mock.patch.object(ac.dns.query, "udp", side_effect=fake_udp), \
         mock.patch.object(ac.dns.query, "tcp", side_effect=fake_udp), \
         mock.patch.object(ac, "_is_public_ip", return_value=False), \
         mock.patch.object(ac, "_parent_delegation", return_value={}):
        h = ac.check_ns_health("example.com", ns_list=["ns1.example.net"])
    check(h["ns_cname"] == {"ns1.example.net": "ns1.provider.example"}, f"NS CNAME: {h['ns_cname']}")

    # Private addresses.
    recs = {("example.com", "A"): ["203.0.114.7"], ("www.example.com", "A"): ["10.1.2.3"],
            ("www.example.com", "AAAA"): ["fd00::5"]}
    with mock.patch.object(ac, "resolve", side_effect=lambda n, t, lifetime=None, **_kw: recs.get((n, t), [])):
        pa = ac.check_private_addresses("example.com")
    check(pa["private"] == [["www.example.com", "10.1.2.3"], ["www.example.com", "fd00::5"]], f"private: {pa['private']}")

    # Redirect permanence, charset, debug headers, cookie scope.
    check(ac.redirect_permanence_outcome({"status": "https_only", "redirect_codes": [301]}) == "permanent", "301")
    check(ac.redirect_permanence_outcome({"status": "https_only", "redirect_codes": [301, 302]}) == "temporary", "a 302 hop")
    check(ac.redirect_permanence_outcome({"status": "http_available", "redirect_codes": []}) is None, "no redirect")
    ci = ac._charset_info
    check(ci("text/html; charset=UTF-8", b"")["charset"] == "utf-8", "from Content-Type")
    check(ci("text/html", b'<!doctype html><html><head><meta charset="utf-8">')["charset_source"] == "<meta> tag", "meta")
    check(ci("text/html", b'<meta http-equiv="Content-Type" content="text/html; charset=windows-1252">')["charset"]
          == "windows-1252", "http-equiv meta")
    check(ci("text/html", b" " * 1100 + b'<meta charset="utf-8">')["charset"] is None, "past 1024 bytes doesn't count")
    check(ci("text/html", b"\xef\xbb\xbf<html>")["charset_source"] == "byte order mark", "BOM")
    page = {"status_code": 200, "content_type": "text/html"}
    check(ac.charset_outcome({**page, "charset": None}) == "missing", "missing")
    check(ac.charset_outcome({**page, "charset": "utf-8"}) == "utf8", "utf-8")
    check(ac.charset_outcome({**page, "charset": "iso-8859-1"}) == "not_utf8", "not utf-8")
    check(ac.charset_outcome({**page, "charset": None, "bot_challenge": True}) is None, "not on a challenge page")
    check(ac.cookie_domain_outcome([{"name": "s", "domain": "example.com"}]) == "domain_scoped", "Domain=")
    check(ac.cookie_domain_outcome([{"name": "s", "domain": None}]) == "host_only", "host-only")
    check(ac.cookie_domain_outcome([{"name": "__cf_bm", "domain": "example.com", "infra": True}]) is None,
          "CDN cookies don't count")

    d = sample()
    d["http_redirect"] = {**(d.get("http_redirect") or {}), "status": "https_only", "redirect_codes": [302]}
    d["server_header"] = {**d["server_header"], "debug_headers": {"X-Debug-Token-Link": "https://example.com/_profiler/ab12"},
                          "status_code": 200, "content_type": "text/html", "charset": None, "charset_source": None,
                          "cookies": [{"name": "sid", "secure": True, "httponly": True, "samesite": "Lax", "path": "/",
                                       "domain": "example.com", "infra": False, "issues": []}]}
    d["private_addrs"] = pa
    d["spf"] = {**d["spf"], "syntax_errors": ["inclde:x.example"]}
    got = {x["label"]: (x["severity"], x["outcome"]) for x in ac.assess_results(d)}
    want = {"HTTPS redirect permanent": ("low", "temporary"), "Debug headers": ("high", "exposed"),
            "Character encoding": ("low", "missing"), "Cookie Domain scope": ("low", "domain_scoped"),
            "Private addresses in DNS": ("medium", "private"), "SPF syntax": ("high", "invalid")}
    for label, w in want.items():
        check(got.get(label) == w, f"{label}: {got.get(label)}, want {w}")
    t = atr.strip_tags(atr.render_detail_sections(Report("example.com", "example.com", d, "2026-11-29T00:00:00Z", "x")))
    for words in ("temporary redirect (302, 303 or 307)", "X-Debug-Token-Link: https://example.com/_profiler/ab12",
                  "doesn't declare its character encoding", "sid: Domain=example.com", "www.example.com: 10.1.2.3",
                  "inclde:x.example"):
        check(words in t, f"report says: {words}")
    from vendor_audit import audit_records as ar
    for label in list(want) + ["DMARC tags", "NS targets not CNAMEs"]:
        what, why, fix = ar.explanation_for(label)
        check(what and why and fix, f"{label} has what/why/fix")
    for o in ("invalid", "invalid_ignored", "not_first"):
        check(ar.outcome_explanation("DMARC policy", o), f"DMARC policy {o} explains itself")


def test_retries_and_timeouts_3_5_63():
    """3.5.63: a reset or timed-out HTTPS connection is tried once more
    (measured on badssl.com: 4 of 6 connections worked, 2 were reset);
    DNS failures aren't retried; http:// fallbacks don't follow a redirect
    back to the https:// that failed; security.txt stays within its budget."""
    import httpx
    calls = []

    def once(results):
        def f(*a, **k):
            calls.append(a)
            return results[min(len(calls), len(results)) - 1]
        return f
    with mock.patch.object(ac, "_check_tls_once", side_effect=once([{"error": "[Errno 104] Connection reset by peer"},
                                                                     {"error": None, "version": "TLSv1.3"}])), \
         mock.patch.object(ac, "RETRY_PAUSE_S", 0):
        r = ac.check_tls("example.com")
    check(r.get("version") == "TLSv1.3" and r.get("retried") and len(calls) == 2, f"TLS retried after a reset: {r}")
    calls.clear()
    with mock.patch.object(ac, "_check_tls_once", side_effect=once([{"error": "[Errno -2] Name or service not known"}])), \
         mock.patch.object(ac, "RETRY_PAUSE_S", 0):
        ac.check_tls("example.com")
    check(len(calls) == 1, "a DNS failure isn't retried")
    calls.clear()
    with mock.patch.object(ac, "_check_tls_once", side_effect=once([{"error": "x", "tls_cert_error": True}])), \
         mock.patch.object(ac, "RETRY_PAUSE_S", 0):
        ac.check_tls("example.com")
    check(len(calls) == 1, "a certificate error isn't retried")
    calls.clear()
    with mock.patch.object(ac, "_check_redirect_once", side_effect=once([
            {"error": "unreachable", "_why": "[Errno 104] Connection reset by peer"}, {"redirected": False, "final": "x"}])), \
         mock.patch.object(ac, "RETRY_PAUSE_S", 0):
        r = ac.check_redirect("example.com")
    check(len(calls) == 2 and r.get("retried"), "the home-page fetch is retried after a reset")
    calls.clear()
    with mock.patch.object(ac, "_check_redirect_once", side_effect=once([{"error": "unreachable", "_why": "nodename nor servname"}])), \
         mock.patch.object(ac, "RETRY_PAUSE_S", 0):
        ac.check_redirect("example.com")
    check(len(calls) == 1, "a domain with no web address isn't retried")

    # security.txt: https:// resets, http:// redirects back to https://.
    seen = []

    def fake_get(url, **kw):
        seen.append((url, kw.get("follow_redirects", kw.get("allow_redirects"))))
        if url.startswith("https://"):
            raise httpx.ConnectError("[Errno 104] Connection reset by peer")
        return httpx.Response(301, headers={"Location": url.replace("http://", "https://")},
                              request=httpx.Request("GET", url))
    with mock.patch.object(ac, "_http_get", side_effect=fake_get):
        st = ac.check_security_txt("example.com")
    http_tries = [u for u, follow in seen if u.startswith("http://")]
    check(len(http_tries) == 1 and all(not f for u, f in seen if u.startswith("http://")),
          f"one http:// try, without following its redirect: {seen}")
    check(not st["present"], "nothing found")

    # The report line says what was seen.
    from test_findings import sample
    d = sample()
    d["tls"] = {"error": "[Errno 104] Connection reset by peer", "retried": True, "tls_cert_error": False}
    t = atr.strip_tags(atr.render_detail_sections(Report("example.com", "example.com", d, "x", "x")))
    flat = " ".join(t.split())
    check("The connection was reset during the handshake, by the server or a network in between. · Tries: 2" in flat, "the reset is described as seen")


# 3.5.65: test certificates made with openssl for this test (public certificates only).
_P256_CA_PEM = """-----BEGIN CERTIFICATE-----
MIIBwDCCAUWgAwIBAgIUV9qH5jO7gIG8TaWT1p4/PUxxmlQwCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwOVGVzdCBSb290IFAzODQwHhcNMjYxMjA1MjAyMzM1WhcNMjcw
MTA0MjAyMzM1WjAhMR8wHQYDVQQDDBZUZXN0IEludGVybWVkaWF0ZSBQMjU2MFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAExlao0QmZVc45XveQCNT85qY2R/7FVjJ3
ALKnsJS3mmKzNPBv3Xsg7qEMy9hSnDM+aq0xxp2owu7y6yih0rcq7qNjMGEwDwYD
VR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFC4FQOl81j52
0p8Rmt78EDgoCaN1MB8GA1UdIwQYMBaAFHXNJVSRxyPgD6R3BZ83gt5VMyQbMAoG
CCqGSM49BAMCA2kAMGYCMQCYiHNcjYENFv/mGQcIlNwD/67Db6+CqgydYqLGjuAT
a3S/ILZXDQtQCHcNo4inuZ0CMQDtKGJoUCCEszeRmLICa9RU53WqMNDCQDNPVciI
MC0n7E0iQylgdzeJW0OOFsl0J7g=
-----END CERTIFICATE-----"""
_P384_LEAF_PEM = """-----BEGIN CERTIFICATE-----
MIIBzzCCAVWgAwIBAgIUV9qH5jO7gIG8TaWT1p4/PUxxmlUwCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwOVGVzdCBSb290IFAzODQwHhcNMjYxMjA1MjAyMzM2WhcNMjYx
MjI1MjAyMzM2WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwdjAQBgcqhkjOPQIBBgUr
gQQAIgNiAASciH05/D3Z/XnmAjeZcnUdSvMIfCXMEQIM3Gg4dbYVbfpkjvMHB6Oo
QK/BkAH3hgddYiDDXa373XL/K3tBGSycj1dMMVJrEl4zP8t9qulZFQ4Cs1uXgO5R
VPaUys7GXAujYzBhMBQGA1UdEQQNMAuCCWxvY2FsaG9zdDAJBgNVHRMEAjAAMB8G
A1UdIwQYMBaAFHXNJVSRxyPgD6R3BZ83gt5VMyQbMB0GA1UdDgQWBBTObz3SEkJr
s+csnReI11/TUBkY8jAKBggqhkjOPQQDAgNoADBlAjBUYdnquY+JLcaQ9sh1Kgp8
lSTV5JK+7DFUD/mO1GKycLgQ4XqytpS1NozczkyeDbICMQDXBlSB1tiyiH9SeFhI
js6sDHiZjb9ktF27Vb2A/sNdYvYwkO0EYXJ8YpABYcLwUTA=
-----END CERTIFICATE-----"""


def test_p256_3_5_65():
    """3.5.65: P-256 CA keys in the chain (Chrome distrusts them from March 15,
    2027), and P-256 in the leaf key, DNSSEC algorithm 13 and key exchange."""
    import ssl as _ssl
    from test_findings import sample

    ca = _ssl.PEM_cert_to_DER_cert(_P256_CA_PEM)
    leaf = _ssl.PEM_cert_to_DER_cert(_P384_LEAF_PEM)
    check(ac._cert_key_info(ca)["cert_key_curve"] == "P-256", "the CA key is read as P-256")
    check(ac._cert_key_info(leaf)["cert_key_curve"] == "P-384", "the leaf key is read as P-384")
    check(ac._cert_subject_name(ca) == "Test Intermediate P256", f"CA name: {ac._cert_subject_name(ca)}")
    keys = ac._ca_keys([leaf, ca])
    check(keys == [{"name": "Test Intermediate P256", "key": "EC P-256", "curve": "P-256"}], f"CA keys: {keys}")
    check(ac._ca_keys([leaf]) == [], "a leaf alone has no CA keys")
    check(ac.ca_key_outcome({"ca_keys": keys}, today="2026-12-22") == "p256", "a P-256 CA → p256")
    check(ac.ca_key_outcome({"ca_keys": [{"name": "R12", "key": "RSA 2048-bit", "curve": None}]}) == "ok", "RSA CA → ok")
    check(ac.ca_key_outcome({"ca_keys": None}) is None, "chain not read → no row")

    check(ac._cert_key_outcome({"cert_key_type": "EC", "cert_key_bits": 256, "cert_key_curve": "P-256"}) == "p256", "P-256 leaf")
    check(ac._cert_key_outcome({"cert_key_type": "EC", "cert_key_bits": 384, "cert_key_curve": "P-384"}) == "strong", "P-384 leaf")
    check(ac._cert_key_outcome({"cert_key_type": "EC", "cert_key_bits": 256}) == "strong", "curve unknown: not guessed")
    check(ac._cert_key_outcome({"cert_key_type": "RSA", "cert_key_bits": 2048}) == "strong", "RSA 2048")

    alg = ac.dnssec_alg_outcome
    check(alg({"dnskey": True, "algorithms": [13]}) == "p256", "13 → p256")
    check(alg({"dnskey": True, "algorithms": [13, 14]}) == "modern", "13 with 14 → modern")
    check(alg({"dnskey": True, "algorithms": [8]}) == "modern", "8 → modern")
    check(alg({"dnskey": True, "algorithms": [10]}) == "not_recommended", "10")
    check(alg({"dnskey": False, "algorithms": [13]}) is None, "unsigned → none")

    check(ac._pq_outcome({"pq": "not_offered", "classic": "chosen", "classic_group": "P-256"}) == "not_offered_p256", "no PQ, P-256")
    check(ac._pq_outcome({"pq": "not_offered", "classic": "chosen", "classic_group": "X25519"}) == "not_offered_x25519",
          "no PQ, X25519 (3.5.67)")
    check(ac._pq_outcome({"pq": "not_offered", "classic": "chosen", "classic_group": "P-384"}) == "not_offered", "no PQ, P-384")
    check(ac._pq_outcome({"pq": "offered", "classic": "chosen", "classic_group": "P-256"}) == "offered", "PQ offered")

    # The classic-group probe reads the group a HelloRetryRequest names.
    from vendor_audit import tls_hello as th
    def hrr(group):
        exts = th._ext(0x002B, th._u16(0x0304)) + th._ext(0x0033, th._u16(group))
        return th._u16(0x0303) + th.HRR_RANDOM + b"\x00" + th._u16(0x1301) + b"\x00" + th._vec16(exts)
    for group, name in ((0x0017, "P-256"), (0x0018, "P-384"), (0x001D, "X25519")):
        with mock.patch.object(th, "_exchange", return_value=("reply", "handshake", 2, hrr(group))):
            got = th.classic_probe("example.com")
            check(got.pop("reply").endswith(f"key exchange {name}"), f"the server's answer names {name}")      # 4.1.21
            check(got == {"result": "chosen", "group": name}, f"HRR names {name}")
    with mock.patch.object(th, "_exchange", return_value=("reply", "alert", 70)):
        check(th.classic_probe("example.com")["result"] == "refused", "TLS 1.2-only server: refused")
    sent = th.client_hello("example.com", th.TLS13_SUITES, tls13=True, groups=th.CLASSIC_ORDER)
    check(bytes.fromhex("0006001800 1d0017".replace(" ", "")) in sent, "P-384, X25519, P-256 offered in that order")

    # Rated and reported.
    d = sample()
    d["tls"].update(cert_key_type="EC", cert_key_bits=256, cert_key_curve="P-256", ca_keys_read="2026-12-22",
                    ca_keys=[{"name": "Test Intermediate P256", "key": "EC P-256", "curve": "P-256"},
                             {"name": "Test Root", "key": "EC P-384", "curve": "P-384"}])
    d["tls_legacy"] = {**(d.get("tls_legacy") or {}), "pq": "not_offered", "classic": "chosen", "classic_group": "P-256"}
    d["dnssec"] = {"tld": {"signed": True, "tld": "com"}, "domain": {"dnskey": True, "ad_flag": True, "algorithms": [13]}}
    got = {x["label"]: (x["severity"], x["outcome"]) for x in ac.assess_results(d)}
    check(got.get("Certificate CA key") == ("medium", "p256"), f"CA key: {got.get('Certificate CA key')}")
    check(got.get("Certificate key size") == ("low", "p256"), f"leaf: {got.get('Certificate key size')}")
    check(got.get("DNSSEC algorithm") == ("low", "p256"), f"DNSSEC: {got.get('DNSSEC algorithm')}")
    check(got.get("Post-quantum key exchange") == ("low", "not_offered_p256"), f"kex: {got.get('Post-quantum key exchange')}")
    text = detail(d)
    check(line(text, "MEDIUM", "A certificate authority in your chain uses a P-256 key"), "CA line reads MEDIUM")
    check(line(text, "LOW", "Your certificate key uses P-256, which has a newly reported weakness"), "leaf line reads LOW")
    check(line(text, "LOW", "DNSSEC signs with P-256 (algorithm 13)"), "DNSSEC line reads LOW")
    check(line(text, "LOW", "No post-quantum key exchange, and your server picks P-256"), "kex line reads LOW")
    from vendor_audit import audit_records as ar
    for key in (("Certificate key size", "p256"), ("DNSSEC algorithm", "p256"),
                ("Post-quantum key exchange", "not_offered_p256")):
        check(key in ar._OUTCOME_TEXT and "newly reported weakness" not in ar._OUTCOME_TEXT[key][2], f"text for {key}")
    check("Certificate CA key" in ar._CHECK_TEXT, "CA key check text")


def test_cdn_detection_3_5_66():
    """3.5.66: more CDN and proxy Server values, and CDNs named by their
    own response headers."""
    from test_findings import sample
    for value, kind in (("CloudFront", "good_proxy"), ("Google Frontend", "good_proxy"), ("gws", "good_proxy"),
                        ("GSE", "good_proxy"), ("Vercel", "good_proxy"), ("Netlify", "good_proxy"),
                        ("GitHub.com", "good_proxy"), ("Sucuri/Cloudproxy", "good_proxy"), ("heroku", "good_proxy"),
                        ("BigIP", "good_proxy"), ("Tengine/Aserver", "good_proxy"),
                        ("Tengine/2.3.3", "origin_with_version"), ("BigSearch", "unknown"),
                        ("Server", "unknown")):
        check(ac.classify_server(value) == kind, f"classify_server({value!r}) -> {ac.classify_server(value)}, want {kind}")
    # A CDN named by other headers makes an unrecognized, version-less value the CDN's own.
    check(ac.classify_server("Server", "Amazon CloudFront") == "good_proxy", "a CDN's Server: Server")
    check(ac.classify_server("Apache/2.4.62", "Amazon CloudFront") == "origin_with_version", "origin passed through")
    check(ac.classify_server("Apache", "Cloudflare") == "origin_no_version", "origin name passed through")
    check(ac.classify_server("MyServer/1.2", "Fastly") == "origin_with_version", "an unknown version stays")

    H = lambda **kw: {k.replace("_", "-"): v for k, v in kw.items()}
    for headers, cdn in ((H(**{"CF-Ray": "8a1b2c3d4e5f-SJC"}), "Cloudflare"),
                         ({"X-Amz-Cf-Id": "abc=="}, "Amazon CloudFront"),
                         ({"Via": "1.1 0123abcd.cloudfront.net (CloudFront)"}, "Amazon CloudFront"),
                         ({"X-Served-By": "cache-sjc10043-SJC"}, "Fastly"),
                         ({"X-Served-By": "web-01"}, None),
                         ({"Akamai-GRN": "0.1234"}, "Akamai"), ({"X-Azure-Ref": "0abc"}, "Azure Front Door"),
                         ({"X-Vercel-Id": "sfo1::abc"}, "Vercel"), ({"X-NF-Request-Id": "01H"}, "Netlify"),
                         ({"X-Sucuri-ID": "11004"}, "Sucuri"), ({"X-Iinfo": "1-2-3"}, "Imperva"),
                         ({"X-CDN": "Incapsula"}, "Imperva"), ({"Via": "1.1 google"}, "Google Cloud"),
                         ({"Via": "1.1 varnish (Varnish/6.0)"}, None), ({}, None)):
        import httpx
        got = ac._cdn_from_headers(httpx.Headers(headers))
        check(got == cdn, f"{headers}: {got}, want {cdn}")

    d = sample()
    d["server_header"] = {**d["server_header"], "server": "Server", "cdn": None}
    check(findings(d).get("Server header") == "low", "an unrecognized value with no CDN is unchanged (low)")
    d["server_header"]["cdn"] = "Amazon CloudFront"
    check(findings(d).get("Server header") == "pass", "with a CDN identified it passes")
    check("CDN (from other headers): Amazon CloudFront" in detail(d), "server line names the CDN")


def test_easy_batch_3_5_67():
    """3.5.67: provider DKIM selectors, CAA account binding, ECH, secure
    renegotiation, X25519, link/button/frame names and <h1>, GPC, and
    password forms sent with GET."""
    # ── Page parse ──────────────────────────────────────────────────────────
    html = """<html lang="en"><head><title>T</title></head><body>
      <h1>Welcome</h1>
      <a href="/a">Text</a> <a href="/b"><img src="x.png" alt="Home"></a> <a href="/c"><img src="i.png"></a>
      <a name="anchor"></a>
      <button>Go</button> <button aria-label="Close"><svg></svg></button> <button><svg></svg></button>
      <iframe src="https://maps.example/" title="Map"></iframe> <iframe src="https://video.example/"></iframe>
      <iframe src="https://t.example/" style="display: none"></iframe> <iframe src="https://t.example/" width="0"></iframe>
      <noscript><iframe src="https://www.googletagmanager.com/ns.html"></iframe></noscript>
      <form action="/login"><input type="password" name="p"></form>
      <form method="POST" action="/login2"><input type="password" name="p"></form>
      <form id="f3" method="get"></form><input type="password" form="f3">
      <form action="/x"><input type="password"><button formmethod="post">Sign in</button></form>
      <form action="/search"><input type="text" aria-label="q"></form>
    </body></html>"""
    page = ac.check_page_security_signals(html, "https://example.com/", "example.com")
    a = page["a11y"]
    check((a["links_total"], a["empty_links"]) == (3, 1), f"links {a['links_total']}/{a['empty_links']}")
    check((a["buttons_total"], a["empty_buttons"]) == (4, 1), f"buttons {a['buttons_total']}/{a['empty_buttons']}")
    check((a["iframes_shown"], a["iframes_untitled"]) == (2, 1), f"frames {a['iframes_shown']}/{a['iframes_untitled']}")
    check(a["h1_count"] == 1, "one h1")
    methods = [(f["method"], f["post_button"]) for f in a["password_forms"]]
    check(methods == [(None, False), ("post", False), ("get", False), (None, True)], f"password forms: {methods}")
    check(ac.password_form_outcome(a) == "get", "a GET password form → get")
    check(ac.password_form_outcome({"password_forms": [{"method": "post"}, {"method": None, "post_button": True}]})
          == "post", "POST and a posting button → post")
    check(ac.password_form_outcome({"password_forms": []}) is None, "no password form → not rated")
    bare = ac.check_page_security_signals("<html><body><p>Hi</p></body></html>", "https://example.com/", "example.com")
    check(bare["a11y"]["h1_count"] == 0 and bare["a11y"]["links_total"] == 0, "no h1, no links")

    # ── CAA account binding ────────────────────────────────────────────────
    caa = {"present": True, "issue": ["letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/1"],
           "issue_wild": [";"]}
    check(ac.caa_binding_outcome(caa) == "bound", "accounturi on every allowing record → bound")
    caa["issue"].append("pki.goog")
    check(ac.caa_binding_outcome(caa) == "not_bound", "one record without → not_bound")
    check(ac.caa_binding_outcome({"present": True, "issue": [";"], "issue_wild": []}) is None, "issue ; → not rated")
    check(ac.caa_binding_outcome({"present": False}) is None, "no CAA → not rated")

    # ── DKIM provider selectors ────────────────────────────────────────────
    m365 = {"entries": [{"priority": 0, "host": "example-com.mail.protection.outlook.com."}]}
    dane = {"entries": [{"priority": 0, "host": "example-com.a1b2-v1.mx.microsoft"}]}
    check(ac.dkim_provider(m365)[0] == "Microsoft 365" and ac.dkim_provider(dane)[0] == "Microsoft 365", "M365 MX")
    check(ac.dkim_provider({"entries": [{"host": "in1-smtp.messagingengine.com"}]})[0] == "Fastmail", "Fastmail MX")
    check(ac.dkim_provider({"entries": [{"host": "mail.protonmail.ch"}]})[0] == "Proton Mail", "Proton MX")
    check(ac.dkim_provider({"entries": [{"host": "mx01.mail.icloud.com"}]})[0] is None, "iCloud left out")
    check(ac.dkim_provider({"entries": [{"host": "aspmx.l.google.com"}]})[0] is None, "Google: no fixed selector")
    check(ac.dkim_selector_outcome({"found": ["google"]}, m365) == "provider_missing", "M365 without selector1/2")
    check(ac.dkim_selector_outcome({"found": ["selector2"]}, m365) == "found", "M365 with selector2")
    check(ac.dkim_selector_outcome({"found": []}, {"entries": [{"host": "mx.example.net"}]}) == "not_found", "other")
    check("sig1" in ac.DKIM_COMMON_SELECTORS and "mesmtp" in ac.DKIM_COMMON_SELECTORS, "selectors added")

    # ── Renegotiation probe ────────────────────────────────────────────────
    from vendor_audit import tls_hello as th
    def sh(exts, cipher=0xC02F):
        return th._u16(0x0303) + os.urandom(32) + b"\x00" + th._u16(cipher) + b"\x00" + th._vec16(exts)
    with mock.patch.object(th, "_exchange", return_value=("reply", "handshake", 2, sh(th._ext(0xFF01, b"\x00")))):
        check(th.reneg_probe("example.com")["result"] == "secure", "renegotiation_info answered → secure")
    with mock.patch.object(th, "_exchange", return_value=("reply", "handshake", 2, sh(th._ext(0x0017)))):
        check(th.reneg_probe("example.com")["result"] == "insecure", "no renegotiation_info → insecure")
    with mock.patch.object(th, "_exchange", return_value=("reply", "alert", 70)):
        check(th.reneg_probe("example.com")["result"] == "refused", "TLS 1.3 only → refused")
    check(ac.reneg_outcome({"reneg": "refused"}) is None, "refused → not rated")

    # ── GPC ────────────────────────────────────────────────────────────────
    class R:
        def __init__(self, status, text):
            self.status_code, self.text = status, text
    for status, text, outcome in ((200, '{"gpc": true, "lastUpdate": "2026-01-01"}', "present"),
                                  (200, '{"gpc": false}', "missing"), (200, "<html>home</html>", "missing"),
                                  (404, "", "missing")):
        with mock.patch.object(ac, "_http_get", return_value=R(status, text)):
            got = ac.check_gpc("example.com")["outcome"]
        check(got == outcome, f"gpc {status} {text[:20]!r}: {got}, want {outcome}")
    with mock.patch.object(ac, "_http_get", side_effect=OSError("reset")):
        check(ac.check_gpc("example.com")["outcome"] is None, "request failed → not rated")

    # ── Rated and reported ─────────────────────────────────────────────────
    d = sample()
    d["mx"] = {**(d.get("mx") or {}), "entries": m365["entries"], "null_mx": False, "error": None}
    d["dkim"] = {"checked": ac.DKIM_COMMON_SELECTORS, "found": ["google"], "records": {}, "keys": {},
                 "worst_strength": "good"}
    d["caa"] = {"present": True, "issue": ["letsencrypt.org"], "issue_wild": [], "iodef": [], "records": [],
                "inherited_from": None}
    d["https_rr"] = {"present": True, "records": ['1 . alpn="h2,h3"'], "alpn": ["h2", "h3"], "ech": False, "error": None}
    d["tls_legacy"] = {**(d.get("tls_legacy") or {}), "pq": "not_offered", "classic": "chosen",
                       "classic_group": "X25519", "reneg": "insecure"}
    d["gpc"] = {"outcome": "missing", "status": 404, "gpc": None, "error": None}
    d["page_signals"] = page
    got = {x["label"]: (x["severity"], x["outcome"]) for x in ac.assess_results(d)}
    for label, want in (("DKIM (common selectors)", ("medium", "provider_missing")),
                        ("CAA account binding", ("info", "not_bound")),
                        ("Encrypted Client Hello", ("info", "not_offered")),
                        ("Secure renegotiation", ("high", "insecure")),
                        ("Post-quantum key exchange", ("low", "not_offered_x25519")),
                        ("Global Privacy Control", ("info", "missing")),
                        ("Link names", ("low", "missing")), ("Button names", ("low", "missing")),
                        ("Frame titles", ("low", "missing")), ("Page heading", ("pass", "set")),
                        ("Password form method", ("high", "get"))):
        check(got.get(label) == want, f"{label}: {got.get(label)}, want {want}")
    text = detail(d)
    for word, phrase in (("MEDIUM", "Your email provider's DKIM keys aren't published"),
                         ("INFO", "Your CAA records don't name your ACME account"),
                         ("INFO", "No Encrypted Client Hello key in your HTTPS DNS record"),
                         ("HIGH", "Your server doesn't confirm secure renegotiation in TLS 1.2"),
                         ("LOW", "No post-quantum key exchange, and your server picks"),
                         ("INFO", "No /.well-known/gpc.json (optional)"),
                         ("HIGH", "A password form on your page submits with GET"),
                         ("LOW", "Some links have no text"), ("LOW", "Some buttons have no name"),
                         ("LOW", "Some frames have no title"),
                         ("PASS", "Your page has a top-level heading (<h1>)")):
        check(line(text, word, phrase), f"report line {word}: {phrase}")
    check("No DKIM at common selectors" not in text, "provider line replaces the generic one")
    check(ac.check_counts()["total"] >= 145, f"at least 145 checks: {ac.check_counts()}")


def test_evidence_detail_3_5_68():
    """3.5.68: evidence names what was checked and which elements failed."""
    import copy
    from vendor_audit import audit_records as ar
    from vendor_audit.web import example
    res = example.results()
    del res["transcript"]           # 4.1.21: each check's own rows; the proof has its own tests

    def ev(label, r=res):
        out = {}
        for item in ar.evidence_for(label, r):
            if item[0] == "kv":
                out.update(item[1])
            elif item[0] in ("list", "code"):
                out[item[1]] = item[2]
        return out

    # TLS connection: host, address, what the error means, the other form.
    r = copy.deepcopy(res)
    r["tls"] = {"error": "[SSL: TLSV1_ALERT_INTERNAL_ERROR] tlsv1 alert internal error (_ssl.c:1081)",
                "tls_cert_error": False, "host": "other-vendor.example:443", "address": "192.0.2.10"}
    r["www_apex_unified"] = {"apex_host": "other-vendor.example", "www_host": "www.other-vendor.example",
                             "www_final": "www.other-vendor.example", "www_final_https": True, "apex_error": "TLS error"}
    e = ev("TLS connection", r)
    check(e.get("Host tried") == "other-vendor.example:443 (192.0.2.10)", f"host tried: {e}")
    check("no certificate set up for this name" in e.get("What it means", ""), "error explained")
    check(e.get("www.other-vendor.example") == "works (ends at www.other-vendor.example)", "other form shown")
    check(ev("TLS connection").get("Connected to") == "sample-vendor.example:443 (192.0.2.80)", "connected to")
    # HSTS: the list entry that covers the domain.
    r["hsts"] = {"present": True, "max_age": 31536000, "preloaded": True, "preload_status": "preloaded",
                 "preloaded_via": "dev"}
    check(ev("HSTS preload", r).get("Covered by the list entry for") == "the .dev top-level domain", "TLD entry")
    # Redirect hops and nameservers by host.
    check(ev("HTTPS redirect permanent").get("Redirects (status: from → to)")
          == ["302: http://sample-vendor.example → https://sample-vendor.example/"], "redirect hops")
    check(ev("Authoritative delegation")["By nameserver"][0] == "ns1.dnshost.example: answers authoritatively", "auth")
    check(ev("NS not open resolver")["By nameserver"][0] == "ns1.dnshost.example: refuses recursive queries", "open")
    # Accessibility checks show their own count and which elements.
    check(ev("Image alt text") == {"Images without alt text": "2 of 12", "Images without alt text (up to 5)":
                                   ["/img/team-photo.jpg", "/img/office.jpg"]}, f"alt: {ev('Image alt text')}")
    check("Buttons without a name" not in ev("Link names"), "link card shows only links")
    check(len(ev("Subresource Integrity").get("Without an integrity attribute", [])) == 2, "SRI names the scripts")
    # Passes say what was checked.
    for label in ("SPF syntax", "DMARC tags", "NS targets not CNAMEs", "Debug headers", "Cookie Domain scope"):
        check(ev(label), f"{label}: a pass shows what was checked")
    check(ev("Cookie name prefixes") == {"PHPSESSID": "no prefix", "__Host-csrf": "__Host- prefix"}, "prefixes")
    check(list(ev("Obsolete ciphers")) == ["RC4 ciphers", "3DES ciphers"], "cipher card shows its own rows")

    # The parser keeps up to five examples of each problem.
    html = ("<html><body>" + "".join(f'<img src="/i{n}.png">' for n in range(7))
            + '<a href="/x"></a><button class="icon"></button><input type="email" name="e">'
            + '<input id="q"><iframe src="https://v.example/"></iframe></body></html>')
    ex = ac.check_page_security_signals(html, "https://example.com/", "example.com")["a11y"]["examples"]
    check(ex["images_no_alt"] == [f"/i{n}.png" for n in range(5)], f"five images: {ex['images_no_alt']}")
    check(ex["links_unnamed"] == ["/x"] and ex["buttons_unnamed"] == ['<button class="icon">'], f"{ex}")
    check(ex["inputs_unlabeled"] == ['<input type="email" name="e">', '<input id="q">'], f"{ex['inputs_unlabeled']}")
    check(ex["iframes_untitled"] == ["https://v.example/"], "frame")


def test_kev_3_5_70():
    """3.5.70: versions matched against CISA's Known Exploited Vulnerabilities."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("update_kev", os.path.join(os.path.dirname(__file__), "..",
                                                                             "tools", "update_kev_data.py"))
    up = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(up)

    # The updater reads the version formats CVE records use, and skips what it can't.
    R = lambda versions, default=None: up._ranges(versions, default)
    check(R([{"version": "0", "lessThan": "7.1.2", "status": "affected"}])
          == [{"from": None, "below": (7, 1, 2), "status": "affected"}], "semver range")
    check(R([{"version": ">= 8.0.0, < 8.0.7", "status": "affected"}])
          == [{"status": "affected", "from": (8, 0, 0), "below": (8, 0, 7)}], "comparator string")
    check(R([{"version": "4.0.0-4.2.7", "status": "affected"}])[0]["at_most"] == (4, 2, 7), "span")
    check(len(R([{"version": "Drupal before 7.58, 8.4.x before 8.4.6", "status": "affected"}])) == 2, "prose")
    check(R([{"version": "n/a", "status": "affected"}]) is None, "no versions → skipped")
    check(R([{"version": "6.14.0", "lessThan": "unspecified", "status": "affected"}]) is None, "open-ended → skipped")
    check(R([{"version": "2.442", "lessThan": "*", "status": "unaffected"},
             {"version": "next", "lessThan": "x", "status": "unaffected"}], "affected") is None,
          "an unreadable unaffected range with default affected rejects the list")
    check(R([{"version": "2.426.3", "lessThan": "2.426.*", "status": "unaffected"}], "affected")[0]["below"]
          == (2, 427), "2.426.* is the 2.426 line")

    # Matching, with the rules that keep patched versions out.
    ex = [{"product": "Exchange Server 2016 CU23", "ranges": [{"from": "15.1.0", "below": "15.1.2507.39", "status": "affected"}]},
          {"product": "Exchange Server 2016 CU22", "ranges": [{"from": "15.1.0", "below": "15.1.2375.37", "status": "affected"}]}]
    check(ac._kev_affected("exchange", "15.1.2507.6", ex), "unpatched CU23")
    check(not ac._kev_affected("exchange", "15.1.2375.37", ex), "patched CU22 isn't below CU23's fix")
    check(not ac._kev_affected("exchange", "15.1.2507", ex), "a three-part build can't be judged")
    sp = [{"edition": "2016", "ranges": [{"from": "16.0.0", "below": "16.0.5513.1001", "status": "affected"}]},
          {"edition": "se", "ranges": [{"from": "16.0.0", "below": "16.0.18526.20508", "status": "affected"}]}]
    check(ac._kev_affected("sharepoint", "16.0.0.5500", sp, "2016"), "old 2016 build")
    check(not ac._kev_affected("sharepoint", "16.0.0.5600", sp, "2016"), "patched 2016 isn't below SE's fix")
    check(not ac._kev_affected("sharepoint", "16.0.0.5513", sp, "2016"), "the fix's own build: revision decides")
    jira = [{"ranges": [{"below": "8.5.14", "status": "affected"}, {"below": "8.13.6", "status": "affected"}]}]
    check(ac._kev_affected("jira", "8.13.5", jira) and not ac._kev_affected("jira", "8.5.20", jira),
          "several upper bounds: each for its own release line")
    jen = [{"default": "affected", "ranges": [{"from": "2.442", "status": "unaffected"},
                                               {"from": "2.426.3", "below": "2.427", "status": "unaffected"}]}]
    check(ac._kev_affected("jenkins", "2.440", jen) and not ac._kev_affected("jenkins", "2.426.3", jen),
          "default affected outside the unaffected ranges")

    kev = {"catalog_version": "test", "counts": {"confluence": 3}, "cves": {"CVE-2020-11023": ["2025-01-23", False]},
           "products": {"confluence": [{"cve": "CVE-2023-22527", "name": "Confluence Template Injection",
                                        "added": "2024-01-24", "ransomware": True,
                                        "affected": [{"ranges": [{"from": "8.0.0", "below": "8.5.4",
                                                                  "status": "affected"}]}]}]}}
    from test_findings import sample
    from vendor_audit import audit_records as ar
    with mock.patch.object(ac, "KEV", kev):
        d = sample()
        d["tech_eol"] = {"techs": [{"tech": "confluence", "name": "Confluence", "version": "8.5.3",
                                    "eol_status": "ok", "source": "atlassian_page"}]}
        d["versioned_libs"] = {"libraries": [{"library": "jquery", "version": "3.4.1", "name": "jQuery"}],
                               "vulnerable": {"libraries": [{"library": "jquery", "version": "3.4.1", "worst": "medium",
                                              "vulnerabilities": [{"severity": "medium", "cve": ["CVE-2020-11023"],
                                                                   "summary": "XSS"}]}]}}
        m = ac.kev_matches(d)
        check([(h["kind"], h["cve"]) for h in m["hits"]] == [("server", "CVE-2023-22527"), ("library", "CVE-2020-11023")],
              f"hits: {m['hits']}")
        got = {x["label"]: x["severity"] for x in ac.assess_results(d)}
        check(got.get("Known exploited vulnerabilities") == "critical", "server software → critical")
        d["tech_eol"]["techs"][0]["version"] = "8.5.4"
        check(ac.kev_outcome(d) == "library", "library only → high")
        d["versioned_libs"]["vulnerable"]["libraries"] = []
        check(ac.kev_outcome(d) == "none", "nothing matched → pass")
        check(ac.kev_outcome({"tech_eol": {"techs": []}}) is None, "nothing checked → not rated")
        text = detail({**d, "tech_eol": {"techs": [{"tech": "confluence", "name": "Confluence", "version": "8.5.3",
                                                    "eol_status": "ok"}]}})
        check(line(text, "CRITICAL", "Your site runs a software version with a vulnerability attackers are known")
          and "Confluence 8.5.3: CVE-2023-22527" in text, "report line")
        ev = ar.evidence_for("Known exploited vulnerabilities", {**d, "tech_eol": {"techs": [
            {"tech": "confluence", "name": "Confluence", "version": "8.5.3", "eol_status": "ok"}]}})
        check(any("CVE-2023-22527" in r for item in ev if item[0] == "list" for r in item[2]), f"evidence: {ev}")
        note = ar._kev_eol_note({"tech": "confluence", "name": "Confluence", "eol_status": "eol"})
        check(note and "CISA lists 3 actively exploited vulnerabilities in Confluence" in note[0][1], f"{note}")

    # The bundled data has what the audit reads.
    check(ac.KEV.get("catalog_version") and "cves" in ac.KEV and "products" in ac.KEV, "kev.json loads")


def test_tls_failure_causes_3_5_72():
    """3.5.72: a failed TLS connection says why, and gives the fix for that cause."""
    from test_findings import sample
    alert = "[SSL: TLSV1_ALERT_INTERNAL_ERROR] tlsv1 alert internal error (_ssl.c:1081)"
    d = sample()
    d["tls"] = {"error": alert, "tls_cert_error": False, "host": "example.com:443", "address": "192.0.2.10"}
    d["www_apex_unified"] = {"apex_host": "example.com", "www_host": "www.example.com",
                             "www_final": "www.example.com", "www_final_https": True,
                             "apex_final": None, "apex_error": "TLS error"}
    d["http_redirect"] = {"status": "unreachable"}
    got = lambda r: next((x["severity"], x["outcome"], x["text"]) for x in ac.assess_results(r)
                         if x["label"] == "TLS connection")
    check(got(d)[:2] == ("high", "other_form_works"), f"www works: {got(d)}")
    check(line(detail(d), "HIGH", "HTTPS fails on this name, but the other form (with or without www) works"), "report line")
    d["www_apex_unified"]["www_final"] = None
    check(got(d)[:2] == ("critical", "handshake_refused"), f"refused handshake: {got(d)}")
    check(line(detail(d), "CRITICAL", "Your server refuses HTTPS connections"), "refused report line")
    d["tls"]["error"] = "[Errno 111] Connection refused"
    sev, outcome, text = got(d)
    check(outcome == "no_tls" and "can't reach it securely, or at all" in text, f"nothing on 443, no HTTP: {text}")
    d["http_redirect"] = {"status": "http_available"}
    check("travel unprotected" in got(d)[2], "plain HTTP answers: data travels unprotected")
    from vendor_audit import audit_records as ar
    check("ALIAS, ANAME or flattened CNAME" in ar.explanation_for("TLS connection", "other_form_works")[2], "fix")


def test_connection_reliability_3_5_73():
    """3.5.73: requests the site dropped are counted and rated; a home page
    that never came back says so instead of reading as a clean Website row."""
    import socket as _socket
    import struct
    import threading
    import httpx

    # A dropped request is a reset, a close before answering, or no answer;
    # a TLS alert, a refusal or our own pool limit is not.
    check(ac._dropped_why(httpx.ConnectError("[Errno 104] Connection reset by peer")) == "reset", "reset")
    check(ac._dropped_why(httpx.ConnectTimeout("")) == "no answer", "timeout")
    check(ac._dropped_why(httpx.RemoteProtocolError("Server disconnected without sending a response.")) ==
          "closed without answering", "closed")
    check(ac._dropped_why(httpx.ConnectError("[SSL: TLSV1_ALERT_INTERNAL_ERROR] tlsv1 alert internal error")) is None,
          "an alert is an answer")
    check(ac._dropped_why(httpx.ConnectError("[Errno 111] Connection refused")) is None, "refused")
    check(ac._dropped_why(httpx.PoolTimeout("")) is None, "our own pool limit")

    # The transport notes answered and dropped requests to watched hosts only.
    ac.watch_site({"site.example"}, reset=True)
    t = ac._CountingTransport()
    with mock.patch.object(httpx.HTTPTransport, "handle_request", return_value=httpx.Response(404)):
        t.handle_request(httpx.Request("GET", "https://site.example/missing"))
        t.handle_request(httpx.Request("GET", "https://other.example/"))
        t.handle_request(httpx.Request("GET", "http://site.example/"))
    with mock.patch.object(httpx.HTTPTransport, "handle_request", side_effect=httpx.ReadTimeout("")):
        try:
            t.handle_request(httpx.Request("GET", "https://site.example/"))
        except httpx.ReadTimeout:
            pass
    notes = ac.take_site_requests({"site.example"})
    check(notes == {"site.example": [("https://site.example/missing", None), ("https://site.example/", "no answer")]},
          f"notes: {notes}")

    # A real reset from a local server, through the shared client.
    srv = _socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    def serve():
        c, _ = srv.accept()
        c.setsockopt(_socket.SOL_SOCKET, _socket.SO_LINGER, struct.pack("ii", 1, 0))
        c.recv(1024)
        c.close()
    threading.Thread(target=serve, daemon=True).start()
    ac.watch_site({"127.0.0.1"}, reset=True)
    with mock.patch.dict(os.environ, {"NO_PROXY": "*", "no_proxy": "*"}):
        client = httpx.Client(transport=ac._CountingTransport(verify=False), trust_env=False)
        try:
            client.get(f"https://127.0.0.1:{port}/", timeout=3)
        except httpx.HTTPError:
            pass
    srv.close()
    got = ac.take_site_requests({"127.0.0.1"})["127.0.0.1"]
    check([why for _l, why in got] in (["reset"], ["closed without answering"]), f"local reset: {got}")

    # Ratings: hosts that never answered don't count; few requests aren't rated.
    def notes_for(answered, dropped, dead=0):
        n = {"site.example": [("https://site.example/", None)] * answered + [("https://site.example/", "reset")] * dropped}
        if dead:
            n["www.site.example"] = [("https://www.site.example/", "no answer")] * dead
        return n
    rel = ac.connection_reliability
    check(rel(notes_for(14, 0))["status"] == "ok", "all answered")
    check(rel(notes_for(13, 1))["status"] == "ok", "one dropped is noise")
    check(rel(notes_for(10, 4))["status"] == "some_dropped", "4 of 14")
    check(rel(notes_for(7, 7))["status"] == "most_dropped", "7 of 14")
    check(rel(notes_for(14, 0, dead=5))["status"] == "ok", "a dead other form isn't counted")
    check(rel(notes_for(3, 1))["status"] == "too_few", "4 requests")
    check(rel({"site.example": [("x", "reset")] * 8})["status"] == "unreachable", "nothing answered")
    r = rel(notes_for(5, 9))
    check(r["failed"] == [{"label": "https://site.example/", "why": "reset", "count": 9}], f"grouped: {r['failed']}")

    # Assessment, finding text and report line.
    d = sample()
    d["connection_reliability"] = rel({"site.example": [("https://site.example/", None)] * 5 +
                                                       [("https://site.example/", "reset")] * 7 +
                                                       [("https://site.example/", "no answer")] * 1 +
                                                       [("TLS connection to site.example", "no answer")]})
    f = next(x for x in ac.assess_results(d) if x["label"] == "Connection reliability")
    check((f["severity"], f["text"]) == ("high", "Your site dropped 9 of the audit's 14 HTTPS requests — many "
                                         "visitors may get an error instead of your site"), f"finding: {f}")
    text = detail(d)
    check(line(text, "HIGH", "Your site dropped 9 of the audit's 14"), "report line")
    text = " ".join(text.split())
    check("https://site.example/: reset (7 times), no answer (once)" in text and
          "TLS connection to site.example: no answer (once)" in text, "each address listed once")
    d["connection_reliability"] = rel(notes_for(14, 0))
    f = next(x for x in ac.assess_results(d) if x["label"] == "Connection reliability")
    check((f["severity"], f["text"]) == ("pass", "Your site answered all 14 of the audit's HTTPS requests"), f"{f}")
    from vendor_audit import audit_records as ar
    check("opens up to six at once" in ar.explanation_for("Connection reliability", "some_dropped")[2], "fix text")

    # The TLS check notes each try.
    ac.watch_site({"site.example"}, reset=True)
    tries = iter([{"error": "[Errno 104] Connection reset by peer"}, {"version": "TLSv1.3", "error": None}])
    with mock.patch.object(ac, "_check_tls_once", side_effect=lambda *a: next(tries)), \
            mock.patch.object(ac.time, "sleep"):
        ac.check_tls("site.example")
    check(ac.take_site_requests({"site.example"})["site.example"] ==
          [("TLS connection to site.example", "reset"), ("TLS connection to site.example", None)], "TLS tries noted")

    # The home page retry waits as long to connect as the TLS check.
    calls = []

    def once(domain, body_cap=None, connect_timeout=None):
        calls.append(connect_timeout)
        return {"error": "unreachable", "_https_timed_out": True}
    with mock.patch.object(ac, "_check_redirect_once", side_effect=once), mock.patch.object(ac.time, "sleep"):
        ac.check_redirect("site.example")
    check(calls == [None, ac._http_timeout], f"retry connect timeout: {calls}")

    # Home page never came back while TLS worked: the Website row says so,
    # a notice says so, and the server section doesn't claim the site is down.
    d = sample()
    d["redirect"] = {"redirected": False, "final": "example.com", "error": "unreachable"}
    d["server_header"] = {"error": "Timeout exceeded for https://example.com"}
    for k in list(d):
        if k in ("page_signals", "security_txt", "change_password", "cors", "error_page", "gpc", "hsts", "clock",
                 "csp_analysis", "os_eol", "tech_eol", "versioned_libs"):
            d.pop(k)
    d["security_txt"] = {"error": "http:// redirects to the https:// address that failed"}
    data = Report("example.com", "example.com", d, "2026-12-07T00:00:00Z", "3.5.73")
    md = atr.render_markdown(data)
    check("| Website | not checked (home page couldn't be fetched) | — |" in md, "Website row")
    check("**Home page not fetched:** example.com didn't answer several of the audit's requests" in md, "notice")
    check("Couldn't fetch your home page (timed out), so the server and security headers couldn't be checked." in md
          and "Site unreachable" not in md, "server section wording")


def test_https_redirect_said_once_3_5_73():
    """3.5.73: the HTTP section says "http:// redirects to HTTPS" once."""
    d = sample()
    d["http_redirect"] = {"status": "https_only", "detail": "http:// redirects to HTTPS (final: https://example.com/)",
                          "final_url": "https://example.com/", "first_hop_url": "https://example.com/",
                          "start_host": "example.com", "redirect_codes": [301]}
    text = detail(d)
    check(len(re.findall(r"PASS +Plain HTTP doesn't serve your site", text)) == 1, "said once")
    check(line(text, "PASS", "Plain HTTP doesn't serve your site"), "main line")
    check(line(text, "PASS", "First redirect from http:// goes to HTTPS on the same host"), "first hop")
    check(line(text, "PASS", "http:// redirects to HTTPS permanently (301 or 308)"), "permanent")


def test_names_inside_a_zone_3_5_74():
    """3.5.74: a name inside a zone is checked against the zone's nameservers
    and keys, and no nameservers found is never rated as one."""
    zone_ns = ["ns1.host.example.", "ns2.host.example."]

    def fake(name, rtype, lifetime=None, canonical=None):
        if canonical is not None:
            canonical.append(name)
        if rtype == "NS":
            return zone_ns if name == "hosted-service.example" else []
        if rtype == "SOA" and name == "hosted-service.example":
            return ["ns1.host.example. admin.host.example. 7 3600 900 1209600 300"]
        if rtype == "DNSKEY" and name == "hosted-service.example":
            return ["257 3 13 AAAA"]
        return []
    ac._zone_cache.clear()
    with mock.patch.object(ac, "resolve", side_effect=fake):
        check(ac.zone_apex("tenant.hosted-service.example") == "hosted-service.example", "zone found")
        check(ac.zone_apex("hosted-service.example") == "hosted-service.example", "an apex is its own zone")
        n = ac.check_ns_soa("tenant.hosted-service.example")
    check((n["zone"], n["ns_count"], n["soa"]["serial"]) == ("hosted-service.example", 2, 7), f"ns_soa: {n}")
    from vendor_audit import audit_records as ar
    ev = ar.evidence_for("Nameserver count", {"ns_soa": n})
    flat = json.dumps(ev)
    check("hosted-service.example (tenant.hosted-service.example is a name inside this zone)" in flat
          and "ns1.host.example" in flat and "Nameservers found" in flat, f"evidence: {flat}")
    d = sample()
    d["ns_soa"] = n
    check(line(detail(d), "PASS", "Two or more authoritative nameservers"), "rated on the zone")
    check("hosted-service.example (tenant.hosted-service.example is a name inside this zone)" in " ".join(detail(d).split()), "report says which zone")

    # DNSSEC keys are read at the zone.
    ac._zone_cache.clear()
    with mock.patch.object(ac, "resolve", side_effect=fake), mock.patch.object(ac, "udp_query", return_value=None):
        ds = ac.check_dnssec("tenant.hosted-service.example")
    check(ds["domain"]["dnskey"] and ds["domain"]["zone"] == "hosted-service.example", f"dnssec: {ds}")
    check("hosted-service.example (tenant.hosted-service.example is a name inside this zone)" in
          json.dumps(ar.evidence_for("DNSSEC", {"dnssec": ds})), "DNSSEC evidence names the zone")

    # A CNAME isn't a zone apex, even when its target has NS records.
    def cname(name, rtype, lifetime=None, canonical=None):
        if canonical is not None:
            canonical.append("target.cdn.example" if name == "shop.example.com" else name)
        return zone_ns if rtype == "NS" and name in ("shop.example.com", "example.com") else []
    ac._zone_cache.clear()
    with mock.patch.object(ac, "resolve", side_effect=cname):
        check(ac.zone_apex("shop.example.com") == "example.com", "CNAME skipped")

    # Nothing found: not rated, rather than "only one".
    d = sample()
    d["ns_soa"] = {"nameservers": [], "ns_count": 0, "ns_error": None, "soa": None}
    check(not [f for f in ac.assess_results(d) if f["label"] == "Nameserver count"], "zero isn't rated")
    ac._zone_cache.clear()


def test_starttls_probe_reaches_tls_3_5_79():
    """3.5.79: the STARTTLS probe completes a handshake with a real (local)
    mail server. Since 3.5.4 it failed before TLS on every host and was
    reported as "no answer within 6s"."""
    import socket as _socket
    import ssl
    import tempfile
    import threading
    with tempfile.TemporaryDirectory() as tmp:
        made = _make_cert(tmp, "mx", ["rsa:2048"])
        if made is None:
            print("    (skipped: no openssl command)")
            return
        key, crt = made
        srv = _socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(2)
        port = srv.getsockname()[1]

        def serve():
            for _ in range(2):              # verified try, then the unverified retry
                try:
                    c, _ = srv.accept()
                except OSError:
                    return
                f = c.makefile("rb")
                c.sendall(b"220 mx.test ESMTP Exim 4.97\r\n")
                f.readline()                                    # EHLO
                c.sendall(b"250-mx.test\r\n250 STARTTLS\r\n")
                f.readline()                                    # STARTTLS
                c.sendall(b"220 go ahead\r\n")
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(crt, key)
                try:
                    t = ctx.wrap_socket(c, server_side=True)
                    t.recv(100)                                 # QUIT, or the close
                    t.close()
                except (OSError, ssl.SSLError):
                    c.close()
        threading.Thread(target=serve, daemon=True).start()
        with mock.patch.object(ac, "_SMTP_PORT", port):
            got = ac.check_starttls_mx([{"priority": 10, "host": "127.0.0.1"}])["results"]["127.0.0.1"]
        srv.close()
    check(got["error"] is None and got["tls_version"] in ("TLSv1.2", "TLSv1.3"), f"handshake: {got}")
    check(got["banner"].startswith("220") or "Exim" in got["banner"], f"greeting kept: {got['banner']}")
    check(got["cert_verified"] is False and got["cert_subject"], f"self-signed noted, cert read: {got}")

    # A probe that raises says what failed, not "no answer".
    def boom(*a, **k):
        raise ValueError("server_hostname cannot be an empty string")
    with mock.patch.object(ac, "_bounded_smtp", side_effect=boom):
        err = ac.check_starttls_mx([{"priority": 10, "host": "mx.example"}])["results"]["mx.example"]["error"]
    check(err.startswith("probe failed: ValueError"), f"real error shown: {err}")


def test_other_form_works_from_a_real_probe_3_5_85():
    """3.5.85: the www/apex check records the final host name, not a URL, so
    the 3.5.72 rating never saw the other form working (HTTPS reset on the bare name, www redirecting over HTTPS to another
    domain, rated Critical instead of High). Runs the real check."""
    from unittest import mock
    from test_findings import sample

    class Resp:
        def __init__(self, url):
            self.url = url

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def stream(url, **kw):
        if url == "https://old-name.example":
            raise ConnectionResetError(104, "Connection reset by peer")
        return Resp({"https://www.old-name.example": "https://www.new-name.example/",
                     "https://plain.example": "http://www.plain.example/"}.get(url, url + "/"))

    with mock.patch.object(ac, "_has_a_or_aaaa", return_value=True), \
            mock.patch.object(ac, "_http_stream", side_effect=stream):
        w = ac.check_www_apex_unification("old-name.example")
    check(w["www_final"] == "www.new-name.example" and w["www_final_https"] is True, f"probe: {w}")
    check(w["apex_final"] is None and w["apex_final_https"] is None and w["apex_error"], f"apex failed: {w}")
    d = sample()
    d["tls"] = {"error": "[Errno 104] Connection reset by peer", "tls_cert_error": False,
                "host": "old-name.example:443", "address": "192.0.2.10", "retried": True}
    d["www_apex_unified"] = w
    d["http_redirect"] = {"status": "http_available"}
    tls = next(x for x in ac.assess_results(d) if x["label"] == "TLS connection")
    check((tls["severity"], tls["outcome"]) == ("high", "other_form_works"), f"rated: {tls}")
    # The other form ending on plain http:// doesn't count as working.
    w2 = dict(w, www_final="www.plain.example", www_final_https=False)
    d["www_apex_unified"] = w2
    tls = next(x for x in ac.assess_results(d) if x["label"] == "TLS connection")
    check(tls["outcome"] == "no_tls", f"other form on plain http: {tls}")
