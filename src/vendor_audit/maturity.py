"""vendor_audit.maturity — how well a vendor's IT looks after itself, as seen
from outside (4.1.37). Shown on the results page's overview, under the findings.

It isn't the grade and never changes it: the grade rates how serious the
problems are, and this rates upkeep. No standard defines it, so the rule is
short, fixed and shown on the page:

    signs      each is one check's result, read as good or bad here
    an area    Strong with no bad sign, Weak with more bad than good ones,
               Mixed otherwise. Any end-of-life or flawed software makes
               software upkeep Weak
    the whole  Weak when at least half the areas are Weak; Strong when none
               is and most are Strong; Mixed otherwise

An area needs two signs and the whole three areas, or there is not enough
evidence; one end-of-life product is enough for Weak. (Before 4.1.38, one
supported product was enough for Strong.) What a provider runs for the vendor
doesn't count: the encryption and certificate of a website behind a CDN say
nothing about the vendor's own upkeep.

Every sentence comes from a fixed pattern, so it reads right for all 4,096
combinations of area results (tests/test_4_1_37.py goes through them).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

STRONG, MIXED, WEAK = "Strong", "Mixed", "Weak"
UNKNOWN = "Not enough evidence"
RESULTS = (STRONG, MIXED, WEAK, UNKNOWN)
MIN_AREAS = 3

RULE = ("An area is strong when it shows no bad sign, weak when bad signs outnumber good ones, and mixed otherwise. Any "
        "end-of-life or flawed software makes software upkeep weak. An area with fewer than two signs isn't rated. The result is weak when at least half the areas are, and strong only "
        "when none is and most are strong. Patching inside the network, access control and staff training can't be seen from "
        "outside.")
NOT_THE_GRADE = ("It isn't the grade: the grade rates how serious the problems are, and this rates how well things are looked "
                 "after.")


@dataclass(frozen=True)
class Sign:
    """One fact, short ("TLS 1.3: yes"), whether it speaks for the vendor,
    and the check behind it."""
    text: str
    good: bool
    check: str


@dataclass(frozen=True)
class Area:
    name: str
    result: str
    signs: tuple


@dataclass(frozen=True)
class Maturity:
    result: str
    areas: tuple
    provider: str = ""           # who runs the website's encryption for the vendor, when someone does

    @property
    def headline(self):
        return headline(self.result)

    @property
    def summary(self):
        return summary({a.name: a.result for a in self.areas})

    @property
    def left_out(self):
        """What didn't count because a provider runs it, as a sentence."""
        return (f"{self.provider} runs the website's encryption and certificate, so they don't count here."
                if self.provider else "")

    @property
    def signs(self):
        return sum(len(a.signs) for a in self.areas)


MIN_SIGNS = 2
# (name, how it reads in the middle of a sentence)
AREAS = (("Software upkeep", "software upkeep"), ("Automation", "automation"), ("Key care", "key care"),
         ("Email control", "email control"), ("Current standards", "current standards"), ("Follow-through", "follow-through"))
_IN_TEXT = dict(AREAS)

# Signs that are one check's result: (area, check, {outcome: fact} for good,
# {outcome: fact} for bad). An outcome in neither isn't a sign: it says
# nothing about upkeep, or the check couldn't tell. {braces} are filled in by
# _values(). WEBSITE marks what a CDN or website platform runs for the vendor.
WEBSITE = {"Certificate lifetime", "Certificate renewal", "Certificate key size", "Certificate signature", "TLS connection",
           "Server clock accuracy", "TLS 1.3", "Legacy TLS disabled", "HTTP version", "IPv6", "Post-quantum key exchange"}
NAMESERVERS = {"Nameserver SOA serials"}
SIGNS = (
    ("Automation", "Certificate lifetime", {"short_lived": "Certificate lifetime: {lifetime}"},
     {"long_lived": "Certificate lifetime: {lifetime}, often renewed by hand"}),
    ("Automation", "Certificate renewal", {"on_schedule": "Certificate renewal: on time"}, {"overdue": "Certificate renewal: overdue"}),
    ("Automation", "TLS connection", {}, {"cert_expired": "Certificate: expired"}),
    ("Automation", "Server clock accuracy", {"in_sync": "Server clock: accurate"}, {"bad_skew": "Server clock: wrong"}),
    ("Automation", "Nameserver SOA serials", {"same": "Nameservers: in step with each other"},
     {"differ": "Nameservers: out of step with each other"}),
    ("Automation", "DNSSEC signature expiry", {"valid": "DNSSEC signatures: renewed on time"},
     {"overdue": "DNSSEC signatures: about to expire", "expired": "DNSSEC signatures: expired"}),

    ("Key care", "Certificate key size", {"strong": "Certificate key: {cert_key}", "p256": "Certificate key: {cert_key}"},
     {"weak_key": "Certificate key: {cert_key}, too weak"}),
    ("Key care", "Certificate signature", {}, {"weak_signature": "Certificate signature: out of date"}),
    ("Key care", "DKIM key strength", {"good": "DKIM keys: strong"},
     {"weak": "DKIM keys: too short", "weak_rotation": "DKIM keys: an old, short one still published",
      "broken": "DKIM keys: easily broken"}),
    ("Key care", "CAA records", {"with_iodef": "CAA records: published", "present": "CAA records: published"},
     {"no_issue": "CAA records: incomplete", "missing": "CAA records: none"}),

    ("Email control", "DMARC policy", {"reject": "DMARC policy: reject", "quarantine": "DMARC policy: quarantine"},
     {"none": "DMARC policy: none", "missing": "DMARC: none", "invalid": "DMARC: broken", "invalid_ignored": "DMARC: broken",
      "not_first": "DMARC: broken", "wrong_version": "DMARC: broken"}),
    ("Email control", "DMARC sp", {}, {"none": "DMARC on subdomains: not enforced"}),
    ("Email control", "DMARC rua reporting", {"present": "DMARC reports: requested"},
     {"missing": "DMARC reports: none", "unusable": "DMARC reports: sent to an address that doesn't work"}),
    ("Email control", "SPF policy",
     {o: "SPF: published" for o in ("null_sender", "hardfail", "hardfail_with_dmarc", "softfail", "softfail_no_dmarc",
                                                "softfail_no_mail")},
     {"missing": "SPF: none", "missing_dkim_dmarc": "SPF: none", "pass_all_DANGEROUS": "SPF: lets anyone send",
      "include_pass_all": "SPF: lets anyone send",
      **{o: "SPF: doesn't say what to do with unlisted senders" for o in ("neutral", "no_all_mechanism", "redirect_no_all")},
      "redirect_target_no_spf": "SPF: broken"}),
    ("Email control", "SPF syntax", {}, {"invalid": "SPF: broken"}),
    ("Email control", "SPF lookup count", {}, {"exceeds_limit": "SPF: needs too many lookups"}),
    ("Email control", "MTA-STS", {"enforce": "MTA-STS: enforced"}, {}),
    ("Email control", "TLS-RPT", {"present": "TLS reports: requested"}, {}),

    ("Current standards", "TLS 1.3", {"negotiated": "TLS 1.3: yes"}, {"tls_1_2": "TLS 1.3: no", "older": "TLS 1.3: no"}),
    ("Current standards", "Legacy TLS disabled", {"disabled": "TLS 1.0 and 1.1: off"},
     {"tls1_1_accepted": "TLS 1.1: still on", "tls1_0_accepted": "TLS 1.0: still on"}),
    ("Current standards", "HTTP version", {"http3": "HTTP/3: yes", "http2": "HTTP/2: yes"}, {"http1": "HTTP/2: no"}),
    ("Current standards", "HSTS", {"ok_preloaded": "HSTS: yes", "ok": "HSTS: yes"},
     {o: "HSTS: no" for o in ("missing_login", "missing", "no_max_age_login", "no_max_age")}),
    ("Current standards", "IPv6", {"routed": "IPv6: yes", "present": "IPv6: yes"}, {"missing": "IPv6: no", "unrouted": "IPv6: broken"}),
    ("Current standards", "DNSSEC", {"ok": "DNSSEC: yes"}, {"not_enabled": "DNSSEC: no", "chain_incomplete": "DNSSEC: broken"}),
    ("Current standards", "Post-quantum key exchange", {"offered": "Post-quantum key exchange: yes"},
     {o: "Post-quantum key exchange: no" for o in ("not_offered", "not_offered_p256", "not_offered_x25519")}),

    ("Follow-through", "security.txt", {"present_with_expiry": "security.txt: up to date"},
     {"expired": "security.txt: expired{expired}", **{o: "security.txt: incomplete" for o in
                                                       ("present_no_expiry", "not_rfc9116", "no_contact")}}),
    ("Follow-through", "Default error page", {"custom_404": "Error page: the site's own"},
     {"default_no_version": "Error page: the server's default", "default_with_version": "Error page: the server's default"}),
    ("Follow-through", "X-Powered-By absent", {"absent": "X-Powered-By header: removed"},
     {"present": "X-Powered-By header: still sent"}),
    ("Follow-through", "Server header", {}, {"origin_with_version": "Server version: shown to visitors"}),
    ("Follow-through", "Debug headers", {}, {"exposed": "Debug headers: left on"}),
    ("Follow-through", "Expect-CT absent", {}, {"expect_ct": "Expect-CT header: outdated, still sent"}),
    ("Follow-through", "HPKP absent", {}, {"hpkp": "Public-Key-Pins header: outdated, still sent"}),
    ("Follow-through", "X-XSS-Protection deprecated", {}, {"set_dangerous": "X-XSS-Protection header: outdated, still sent"}),
    ("Follow-through", "Permissions-Policy", {}, {"invalid": "Permissions-Policy: broken", "limits_nothing": "Permissions-Policy: does nothing"}),
    ("Follow-through", "DMARC testing mode", {}, {"testing": "DMARC: left in test mode"}),
    ("Follow-through", "DMARC pct", {}, {"partial": "DMARC: applied to part of the email"}),
    ("Follow-through", "DKIM testing mode", {}, {"testing": "DKIM: left in test mode"}),
    ("Follow-through", "MTA-STS", {}, {"testing": "MTA-STS: left in test mode", "policy_broken": "MTA-STS: broken",
                                       "record_invalid": "MTA-STS: broken"}),
    ("Follow-through", "Dangling CNAME", {"none": "Old DNS aliases: none"}, {"dangling": "Old DNS alias: leads nowhere"}),
    ("Follow-through", "Unregistered domains in records", {},
     {"spf": "SPF: names a domain nobody owns", "reports": "Report address: at a domain nobody owns"}),
    ("Follow-through", "Private addresses in DNS", {}, {"private": "Private addresses: in public DNS"}),
    ("Follow-through", "Nameserver delegation match", {}, {"mismatch": "Nameserver list: differs from the parent zone's"}),
)

# Networks that run the encryption and certificate of the sites on them.
_RUNS_WEBSITES = {13335, 54113, 20940, 16625, 19551, 53831, 58182, 2635}


def _values(f):
    """What fills the {braces}."""
    from .profile import _date
    t, s = f.get("tls"), f.get("security_txt")
    life = t.get("cert_lifetime_days")
    key = " ".join(str(x) for x in (t.get("cert_key_type"), f'{t["cert_key_bits"]}-bit' if t.get("cert_key_bits") else None) if x)
    day = _date(s.get("expires")) if re.match(r"\d{4}-\d\d-\d\d", str(s.get("expires") or "")) else None
    return {"lifetime": f"{life} days" if life else "not known", "cert_key": key or "not known", "expired": f" {day}" if day else ""}


def _website_provider(f):
    """The company that runs the website's encryption for the vendor, or ""."""
    from . import services
    cdn = f.web.get("cdn")
    v = f.get("ip_routing")
    asn = next((x["asn"] for x in (v.get("v4") or {}, v.get("v6") or {}) if x.get("asn")), None)
    return str(cdn) if cdn else services.NETWORKS.get(asn, f"AS{asn}") if asn in _RUNS_WEBSITES else ""


def _runs_own(f, hosts):
    from .profile import _org
    return any(_org(h) == _org(f.domain) for h in hosts if h)


def _software(f):
    """End-of-life and supported software with a version, and known flaws.
    Mail and DNS software counts only on servers under the vendor's own name."""
    from .profile import _date
    own_mail = _runs_own(f, [e.get("host") for e in f.get("mx").get("entries") or []])
    own_dns = _runs_own(f, f.get("ns_health").get("ns_list") or [])
    out = []

    def add(kind, key, x):
        label = f'{kind}: {key} {x.get("version") or ""}'.rstrip()
        name = " ".join(str(v) for v in (x.get("name") or key, x.get("version")) if v)
        if x.get("eol_status") == "eol":
            day = str(x.get("eol_last_release") or "")
            when = f" since {_date(day)}" if re.match(r"\d{4}-\d\d-\d\d$", day) else ""
            out.append(Sign(f"{name}: end of life{when}", False, label if label in f.outcomes else f"{kind}: {key}"))
        elif x.get("eol_status") == "ok" and x.get("version"):
            out.append(Sign(f"{name}: still supported", True, label))
    for t in f.get("tech_eol").get("techs") or []:
        tech = str(t.get("tech") or "?")
        if not (tech == "exim" and not own_mail) and not (tech == "bind" and not own_dns):
            add("EOL tech", tech, t)
    for o in f.get("os_eol").get("os_findings") or []:
        add("EOL OS", str(o.get("os") or "?"), o)
    for x in f.get("versioned_libs").get("libraries") or []:
        add("EOL library", str(x.get("library") or "?"), x)
    if f.outcomes.get("Known-vulnerable libraries") in ("low", "medium", "high"):
        out.append(Sign("Page libraries: known flaws", False, "Known-vulnerable libraries"))
    if f.outcomes.get("Known exploited vulnerabilities") in ("library", "server"):
        out.append(Sign("Software: has flaws attackers already use", False, "Known exploited vulnerabilities"))
    return out


def area_result(name, signs):
    good = sum(1 for s in signs if s.good)
    bad = len(signs) - good
    if bad and name == "Software upkeep":
        return WEAK
    if len(signs) < MIN_SIGNS:
        return UNKNOWN
    return STRONG if not bad else WEAK if bad > good else MIXED


def overall(results):
    """The whole, from the areas' results."""
    seen = [r for r in results if r != UNKNOWN]
    if len(seen) < MIN_AREAS:
        return UNKNOWN
    if seen.count(WEAK) * 2 >= len(seen):
        return WEAK
    if not seen.count(WEAK) and seen.count(STRONG) * 2 > len(seen):
        return STRONG
    return MIXED


def headline(result):
    return "Not enough evidence to judge IT maturity" if result == UNKNOWN else f"IT maturity looks {result.lower()}"


def summary(by_area):
    """"Strong: email control and automation. Weak: software upkeep." """
    out = []
    for result in RESULTS:
        names = [_IN_TEXT[name] for name, _words in AREAS if by_area.get(name) == result]
        if names:
            listed = names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]
            out.append(f"{result}: {listed}.")
    return " ".join(out)


def build(f):
    """The Maturity of one audit, from profile._Facts."""
    provider, values = _website_provider(f), _values(f)
    own_dns = _runs_own(f, f.get("ns_health").get("ns_list") or [])
    signs = {name: [] for name, _words in AREAS}
    signs["Software upkeep"] = _software(f)
    for area, label, good, bad in SIGNS:
        outcome = f.outcomes.get(label)
        if (label in WEBSITE and provider) or (label in NAMESERVERS and not own_dns):
            continue
        if outcome in good:
            signs[area].append(Sign(good[outcome].format(**values), True, label))
        elif outcome in bad:
            signs[area].append(Sign(bad[outcome].format(**values), False, label))
    areas = tuple(Area(name, area_result(name, signs[name]), tuple(sorted(signs[name], key=lambda s: s.good)))
                  for name, _words in AREAS)
    return Maturity(overall([a.result for a in areas]), areas, provider)
