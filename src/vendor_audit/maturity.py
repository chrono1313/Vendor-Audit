"""vendor_audit.maturity — how well a vendor's IT looks after itself, as seen
from outside (4.1.37). Shown on the results page's overview, under the findings.

It isn't the grade and never changes it: the grade rates how serious the
problems are, and this rates upkeep. No standard defines it, so the rule is
short, fixed and shown on the page:

    signs      each is one check's result, read as good or bad here; one the
               report rates High or Critical is serious
    an area    Weak with a serious bad sign, or more bad than good ones;
               Strong with no bad sign; Mixed otherwise. Any end-of-life or
               flawed software makes software upkeep Weak
    the whole  Strong areas score 2, Mixed 1 and Weak 0. The share of the
               possible points sets the result: LEVELS below (4.1.39; before,
               only Strong, Mixed and Weak, and a serious sign counted like
               any other)

An area needs two signs, unless one alone makes it Weak, and the whole needs
three areas, or there is not enough evidence. What a provider runs for the
vendor doesn't count: the encryption and certificate of a website behind a CDN
say nothing about the vendor's own upkeep.

Every sentence comes from a fixed pattern, so it reads right for all 4,096
combinations of area results (tests/test_4_1_37.py goes through them).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

STRONG, GOOD, MIXED, WEAK, POOR = "Strong", "Good", "Mixed", "Weak", "Poor"
UNKNOWN = "Not enough evidence"                     # the whole's
NOT_RATED = "Not rated"                             # an area's (4.1.40)
RESULTS = (STRONG, MIXED, WEAK, NOT_RATED)          # an area's
POINTS = {STRONG: 2, MIXED: 1, WEAK: 0}
# The whole's: the least percent of the possible points for each.
LEVELS = ((85, STRONG), (65, GOOD), (45, MIXED), (26, WEAK), (0, POOR))
MIN_AREAS = 3

RULE = ("An area is weak when a bad sign is rated High or Critical or bad signs outnumber good ones, strong when it shows no bad "
        "sign, and mixed otherwise. Any end-of-life or flawed software makes software upkeep weak. An area with one sign isn't "
        "rated unless that sign makes it weak. A strong area scores 2, a mixed one 1 and a weak one 0. The result is strong from "
        "85% of the possible points, good from 65%, mixed from 45%, weak from 26% and poor below that. Patching inside the "
        "network, access control and staff training can't be seen from outside.")
NOT_THE_GRADE = ("It isn't the grade: the grade rates how serious the problems are, and this rates how well things are looked "
                 "after.")


@dataclass(frozen=True)
class Sign:
    """One fact, short ("TLS 1.3: yes"), whether it speaks for the vendor,
    and the check behind it. serious: a bad one the report rates High or
    Critical."""
    text: str
    good: bool
    check: str
    serious: bool = False


@dataclass(frozen=True)
class Area:
    """why: for an area that isn't rated, the reason."""
    name: str
    result: str
    signs: tuple
    why: str = ""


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
    def score(self):
        """"3 of 12 points (25%)", or "" when there is nothing to score."""
        got, most = points([a.result for a in self.areas])
        return f"{got} of {most} points ({percent(got, most)}%)" if self.result != UNKNOWN else ""

    @property
    def rated(self):
        """"3 of 6 areas rated.", or "" when all are."""
        n = sum(a.result != NOT_RATED for a in self.areas)
        return f"{n} of {len(self.areas)} areas rated." if n < len(self.areas) else ""

    @property
    def left_out(self):
        """What didn't count because a provider runs it, as a sentence."""
        return (f"{self.provider} runs the website's encryption and certificate, so they don't count here."
                if self.provider else "")

    @property
    def how(self):
        """The score, what was left out and the rule, for under the table."""
        return " ".join(x for x in (f"This one has {self.score}." if self.score else "", self.left_out, RULE) if x)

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
           "Server clock accuracy", "TLS 1.3", "Legacy TLS disabled", "HTTP version", "IPv6", "Post-quantum key exchange",
           "Obsolete ciphers", "Forward secrecy", "TLS 1.2 SHA-1 signatures"}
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

    ("Current standards", "Obsolete ciphers", {}, {"3des": "3DES encryption: still on", "rc4": "RC4 encryption: still on"}),
    ("Current standards", "Forward secrecy", {}, {o: "Forward secrecy: not for every connection" for o in
                                                  ("static_rsa", "static_ecdh", "null_cipher")}),
    ("Current standards", "TLS 1.2 SHA-1 signatures", {}, {"accepted": "SHA-1 signatures: still used"}),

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
    ("Follow-through", "Mixed content (in-page)", {}, {"active": "Page files: some loaded without encryption"}),
    ("Follow-through", "www and apex unified", {}, {"split": "www and the bare name: not joined"}),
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
    # Serious or not makes no difference here: any bad sign makes this area weak.
    if f.outcomes.get("Known-vulnerable libraries") in ("low", "medium", "high"):
        out.append(Sign("Page libraries: known flaws", False, "Known-vulnerable libraries"))
    if f.outcomes.get("Known exploited vulnerabilities") in ("library", "server"):
        out.append(Sign("Software: has flaws attackers already use", False, "Known exploited vulnerabilities"))
    return out


def _spf_leftovers(f):
    """An SPF entry that finds nothing: a server or service that's gone."""
    if "SPF mechanisms" in f.outcomes and f.get("spf").get("void_lookups"):
        return [Sign("SPF: an entry leads nowhere", False, "SPF mechanisms")]
    return []


def area_result(name, signs):
    good = sum(1 for s in signs if s.good)
    bad = len(signs) - good
    if bad and name == "Software upkeep" or any(s.serious for s in signs):
        return WEAK
    if len(signs) < MIN_SIGNS:
        return NOT_RATED
    return STRONG if not bad else WEAK if bad > good else MIXED


def why_not_rated(name, signs, provider):
    """Why an area isn't rated, for its place on the page (4.1.40)."""
    if name == "Software upkeep" and not signs:
        return "No software version to check"
    if provider and name in ("Automation", "Key care"):
        return f"{provider} handles the certificate"
    return "One sign isn't enough to rate it" if signs else "Nothing that shows it"


def points(results):
    """(points, the most there could be), from the areas' results."""
    seen = [r for r in results if r != NOT_RATED]
    return sum(POINTS[r] for r in seen), 2 * len(seen)


def percent(got, most):
    return round(100 * got / most) if most else 0


def overall(results):
    """The whole, from the areas' results."""
    got, most = points(results)
    if most < 2 * MIN_AREAS:
        return UNKNOWN
    return next(level for least, level in LEVELS if percent(got, most) >= least)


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
            signs[area].append(Sign(bad[outcome].format(**values), False, label, f.severities[label] in ("high", "critical")))
    signs["Follow-through"] += _spf_leftovers(f)
    areas = []
    for name, _words in AREAS:
        result = area_result(name, signs[name])
        areas.append(Area(name, result, tuple(sorted(signs[name], key=lambda s: (s.good, not s.serious))),
                          why_not_rated(name, signs[name], provider) if result == NOT_RATED else ""))
    return Maturity(overall([a.result for a in areas]), tuple(areas), provider)
