"""vendor_audit.web.stats_facts — what the statistics keep of one audit (4.1.80).

row(domain, results) picks out two things, and nothing else can get in:

  checks   every check's result, by name: {"MTA-STS": "missing"}. "not_checked"
           stands for a lookup that failed, or a site that turned the audit away.
  facts    the FACTS below, each held to its kind: a yes or no, a whole number,
           or a word from a list this program holds. A company, version or word
           that isn't on its list becomes "other", so nothing a site or a DNS
           record says is ever copied.

No domain name, address, URL, page text, email address or record is in a row.
A new fact goes in FACTS and nowhere else; stats.py stores what row() returns.
"""
from __future__ import annotations

import re

from .. import audit_checks as ac
from .. import maturity, profile, services
from ..checks import REGISTRY
from ..report import Report

OTHER, OWN = "other", "its own"
NOT_CHECKED = "not_checked"

# ── The words a fact may use ─────────────────────────────────────────────────

# Certificate authorities: what a certificate's issuer or a CAA record says -> who that is.
_CAS = tuple((re.compile(p, re.I), name) for p, name in (
    (r"let'?s ?encrypt|letsencrypt", "Let's Encrypt"), (r"google trust|pki\.goog", "Google Trust Services"), (r"amazon|awstrust", "Amazon"),
    (r"digicert|geotrust|rapidssl|thawte", "DigiCert"), (r"sectigo|comodo|usertrust", "Sectigo"), (r"zerossl", "ZeroSSL"),
    (r"globalsign", "GlobalSign"), (r"go ?daddy|starfield", "GoDaddy"), (r"entrust", "Entrust"), (r"identrust", "IdenTrust"),
    (r"\bssl\.com|ssl corp", "SSL.com"), (r"microsoft", "Microsoft"), (r"cloudflare", "Cloudflare"), (r"certainly", "Certainly"),
    (r"network ?solutions", "Network Solutions"), (r"certum", "Certum"), (r"harica", "HARICA"), (r"swisssign", "SwissSign"),
    (r"telia", "Telia"), (r"buypass", "Buypass"), (r"actalis", "Actalis"), (r"trustwave", "Trustwave")))
_SERVERS = tuple((re.compile(p, re.I), name) for p, name in (
    (r"cloudflare", "Cloudflare"), (r"nginx", "nginx"), (r"openresty", "OpenResty"), (r"apache", "Apache"), (r"microsoft-iis", "Microsoft IIS"),
    (r"litespeed", "LiteSpeed"), (r"caddy", "Caddy"), (r"envoy", "Envoy"), (r"awselb|amazons3|cloudfront", "Amazon"), (r"akamai", "Akamai"),
    (r"^gws|google|^gse|^esf", "Google"), (r"vercel", "Vercel"), (r"netlify", "Netlify"), (r"squarespace", "Squarespace"), (r"pepyaka", "Wix"),
    (r"varnish", "Varnish"), (r"gunicorn|uvicorn|werkzeug", "Python"), (r"jetty|tomcat|coyote", "Java"), (r"big-?ip", "F5 BIG-IP"),
    (r"imperva|incapsula", "Imperva"), (r"sucuri", "Sucuri")))
_CDNS = {"Cloudflare", "Fastly", "Amazon CloudFront", "Google Cloud", "Imperva"} | {name for _header, name in ac._CDN_HEADERS}
COMPANIES = frozenset(
    {name for table in (services.MX, services.SENDERS, services.REPORTS, services.HOSTING, services.SERVERS, services.CLOUDS)
     for _end, name in table} | {name for _pattern, name in services.NAMESERVERS} | set(services.NETWORKS.values()) | _CDNS
    | {name for name, _rx in ac.CLAIMABLE_NS} | set(services.SELECTORS.values()))
# Endings that many organizations share. A company's own (.google) would name it.
ENDINGS = frozenset("com org net gov edu mil int info biz io ai app dev co us health bank law pro tech online site cloud".split())
_SOFTWARE = frozenset(k for data in (ac.TECH_EOL, ac.OS_EOL, ac.LIBRARY_EOL) for k in data if not k.startswith("_"))
_SPF_ENDINGS = {"hardfail": "-all", "null_sender": "-all, and it sends no email", "softfail": "~all", "neutral": "?all",
                "pass_all_DANGEROUS": "+all", "no_all_mechanism": "no all", "redirect_target_no_spf": "a broken redirect", "missing": "no record"}


def ending(domain):
    """".gov", ".us", any two-letter country code, or "other"."""
    last = domain.rstrip(".").rpartition(".")[2].lower()
    return "." + last if last in ENDINGS or re.fullmatch(r"[a-z]{2}", last) else OTHER


def _named(text, table):
    return next((name for pattern, name in table if pattern.search(str(text))), OTHER) if text else None


def _company(name):
    name = re.sub(r" \(shared hosting\)$", "", str(name))
    return OWN if name == "The vendor itself" else name if name in COMPANIES else OTHER


def _ca(tls):
    if not tls.get("cert_issuer"):
        return None
    name = _named(profile._issuer(tls), _CAS)
    if name == OTHER and tls.get("cert_aki"):
        n = ac.CAA_IDENTIFIERS["by_ski"].get(str(tls["cert_aki"]).upper())
        name = _named(" ".join(ac.CAA_IDENTIFIERS["sets"][n]), _CAS) if n is not None else OTHER
    return name


def _software(key, version):
    """"php 7.4": a product this program knows, and its first two numbers."""
    if key not in _SOFTWARE:
        return None
    m = re.match(r"\d{1,4}(?:\.\d{1,4})?", str(version or ""))
    return f"{key} {m[0]}" if m else key


# ── The facts ────────────────────────────────────────────────────────────────

class _Audit:
    """What the facts read."""

    def __init__(self, domain, results, audit_domain=None):
        self.name = domain
        self.report = Report(domain, audit_domain or domain, results, "")
        self.f = profile._Facts(self.report)
        profile._providers(self.f)                      # fills in f.roles
        self.maturity = maturity.build(self.f)
        self.blocked = self.f.challenged

    def __getitem__(self, key):
        return self.f.r.get(key) or {}

    def role(self, *names):
        return [_company(n) for r in names for n in self.f.roles.get(r) or []]

    def ttl(self, *types):
        """The shortest TTL of the site's own records of these types."""
        names = {self.name, "www." + self.name}
        got = [x["ttl"] for x in self["ns_health"].get("ttls") or [] if x["type"] in types and x["name"] in names]
        return min(got) if got else None


def _dkim_bits(a):
    bits = [k.get("bits") for k in (a["dkim"].get("keys") or {}).values() if k.get("algorithm") == "rsa" and k.get("bits")]
    return min(bits) if bits else None


def _mail_tls(a):
    seen = {str(x.get("tls_version")) for x in (a["starttls_mx"].get("results") or {}).values() if x.get("tls_version")}
    return min(seen) if seen else None


def _algorithms(a):
    names = {5: "RSA/SHA-1 (5)", 7: "RSA/SHA-1 (7)", 8: "RSA/SHA-256 (8)", 10: "RSA/SHA-512 (10)", 13: "ECDSA P-256 (13)",
             14: "ECDSA P-384 (14)", 15: "Ed25519 (15)", 16: "Ed448 (16)"}
    return [names.get(n, OTHER) for n in (a["dnssec"].get("domain") or {}).get("algorithms") or []]


def _page(a):
    p = a["page_signals"] if a["page_signals"].get("parsed") else a["page_contents"]
    return p if p.get("parsed") and not a.blocked else {}


def _language(a):
    said = (_page(a).get("a11y") or {}).get("html_lang")
    return re.split(r"[-_]", said.strip().lower())[0][:3] if said and ac.language_valid(said) else None


def _records(a, key):
    """a[key] when the lookup worked, else None."""
    return a[key] if a[key] and not a[key].get("error") else None


def _has(a, key, field="present"):
    r = _records(a, key)
    return None if r is None else bool(r.get(field))


def _site(a, value):
    return None if a.blocked else value


YES, NUMBER, WORD, WORDS = "yes or no", "a number", "one answer", "any of several"
_POLICY = ("none", "quarantine", "reject")
_ON = ("accepted", "refused")

# name: (kind, what it is, how to read it, the answers allowed: None for a word
# made only from this file's or the program's own lists)
FACTS = {
    # the whole
    "grade": (WORD, "The grade", lambda a: a.report.grade, ("A+", "A", "A-", "B+", "B", "B-", "C+", "C", "C-", "D", "F")),
    "maturity": (WORD, "IT maturity", lambda a: a.maturity.result, tuple(w for _p, w in maturity.LEVELS) + (maturity.UNKNOWN,)),
    **{"maturity_" + re.sub(r"\W", "_", area.lower()): (
        WORD, f"IT maturity: {area}", lambda a, area=area: next(x.result for x in a.maturity.areas if x.name == area), maturity.RESULTS)
       for area, _words in maturity.AREAS},
    **{f"findings_{sev}": (NUMBER, f"Findings rated {sev.capitalize()}", lambda a, sev=sev: a.report.counts.get(sev), None)
       for sev in ("critical", "high", "medium", "low")},
    "site_blocked": (YES, "The site turned the audit away", lambda a: a.blocked, None),
    "redirects": (YES, "The website is at another organization's name", lambda a: bool(a["redirect_target_ns_health"]), None),
    # email
    "gets_email": (YES, "It receives email", lambda a: None if _records(a, "mx") is None else bool(a["mx"].get("entries")) and not a["mx"].get("null_mx"), None),
    "mail_servers": (NUMBER, "Mail servers", lambda a: None if _records(a, "mx") is None else len(a["mx"].get("entries") or []), None),
    "email_provider": (WORDS, "Who receives its email", lambda a: a.role("Receives email"), None),
    "email_senders": (WORDS, "Who can send its email", lambda a: a.role("Can send email"), None),
    "spf_ending": (WORD, "How the SPF record ends", lambda a: _SPF_ENDINGS.get(a["spf"].get("status")), tuple(_SPF_ENDINGS.values())),
    "spf_lookups": (NUMBER, "DNS lookups the SPF record needs", lambda a: a["spf"].get("lookup_count"), None),
    "spf_ipv4_addresses": (NUMBER, "IPv4 addresses the SPF record allows", lambda a: a["spf"].get("ipv4_addresses"), None),
    "dkim_keys": (NUMBER, "DKIM keys found", lambda a: None if _records(a, "dkim") is None else len(a["dkim"].get("found") or []), None),
    "dkim_rsa_bits": (NUMBER, "Size of the smallest RSA DKIM key", _dkim_bits, None),
    "dmarc_policy": (WORD, "DMARC policy (p=)", lambda a: a["dmarc"].get("policy"), _POLICY),
    "dmarc_subdomain_policy": (WORD, "DMARC policy for subdomains (sp=)", lambda a: a["dmarc"].get("sp"), _POLICY),
    "dmarc_pct": (NUMBER, "DMARC pct=", lambda a: a["dmarc"].get("pct"), None),
    "dmarc_spf_alignment": (WORD, "DMARC SPF alignment", lambda a: {"r": "relaxed", "s": "strict"}.get(a["dmarc"].get("aspf")), ("relaxed", "strict")),
    "dmarc_dkim_alignment": (WORD, "DMARC DKIM alignment", lambda a: {"r": "relaxed", "s": "strict"}.get(a["dmarc"].get("adkim")), ("relaxed", "strict")),
    "dmarc_reports": (YES, "It asks for DMARC reports (rua=)", lambda a: bool(a["dmarc"].get("rua")) if a["dmarc"].get("present") else None, None),
    "dmarc_failure_reports": (YES, "It asks for DMARC failure reports (ruf=)", lambda a: bool(a["dmarc"].get("ruf")) if a["dmarc"].get("present") else None, None),
    "dmarc_report_reader": (WORDS, "Who reads its DMARC reports", lambda a: a.role("Reads DMARC reports"), None),
    "mta_sts_mode": (WORD, "MTA-STS mode", lambda a: ac.mta_sts_mode(a.f.r), ("enforce", "testing", "none")),
    "mta_sts_max_age": (NUMBER, "MTA-STS max_age, in seconds", lambda a: a["mta_sts_policy"].get("max_age"), None),
    "bimi_certificate": (YES, "Its BIMI record has a mark certificate", lambda a: bool(a["bimi"].get("has_vmc")) if a["bimi"].get("present") else None, None),
    "mail_tls_version": (WORD, "Oldest TLS version its mail servers chose", _mail_tls, ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")),
    # DNS
    "dns_provider": (WORDS, "Who runs its DNS", lambda a: a.role("DNS"), None),
    "nameservers": (NUMBER, "Nameservers", lambda a: a["ns_soa"].get("ns_count"), None),
    "dnssec_signed": (YES, "DNSSEC is on", lambda a: None if _records(a, "dnssec") is None or (a["dnssec"].get("domain") or {}).get("error")
                      else bool((a["dnssec"].get("domain") or {}).get("dnskey")), None),
    "dnssec_algorithms": (WORDS, "DNSSEC algorithms", _algorithms, None),
    "website_ttl": (NUMBER, "TTL of the website's records, in seconds", lambda a: a.ttl("A", "AAAA", "CNAME"), None),
    "mail_ttl": (NUMBER, "TTL of the MX records, in seconds", lambda a: a.ttl("MX"), None),
    **{f"soa_{k}": (NUMBER, f"SOA {k}, in seconds", lambda a, k=k: (a["ns_soa"].get("soa") or {}).get(k), None)
       for k in ("refresh", "retry", "expire", "minimum")},
    "caa": (YES, "It has CAA records", lambda a: _has(a, "caa"), None),
    "caa_allows": (WORDS, "Certificate authorities its CAA records allow", lambda a: [_named(x, _CAS) for x in a["caa"].get("issue") or [] if x.strip("; ")], None),
    # certificate and encryption
    "certificate_from": (WORD, "Who issued its certificate", lambda a: _ca(a["tls"]), None),
    "certificate_days": (NUMBER, "How long its certificate lasts, in days", lambda a: a["tls"].get("cert_lifetime_days"), None),
    "certificate_key": (WORD, "Its certificate's key", lambda a: {"EC": f'ECDSA {a["tls"].get("cert_key_bits")}', "RSA": f'RSA {a["tls"].get("cert_key_bits")}'}.get(
        a["tls"].get("cert_key_type")), ("ECDSA 256", "ECDSA 384", "ECDSA 521", "RSA 1024", "RSA 2048", "RSA 3072", "RSA 4096")),
    "certificate_type": (WORD, "How its owner was checked", lambda a: a["tls"].get("cert_checked"), ("DV", "OV", "EV", "IV")),
    "certificate_names": (NUMBER, "Names on its certificate", lambda a: len(a["tls"].get("cert_san_names") or []) or None, None),
    "tls_version": (WORD, "TLS version", lambda a: a["tls"].get("version"), ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")),
    "tls_1_0": (WORD, "TLS 1.0", lambda a: a["tls_legacy"].get("tls1_0"), _ON),
    "tls_1_1": (WORD, "TLS 1.1", lambda a: a["tls_legacy"].get("tls1_1"), _ON),
    "tls_cbc": (WORD, "TLS 1.2 CBC ciphers", lambda a: a["tls_legacy"].get("cbc"), _ON),
    "post_quantum": (YES, "Post-quantum key exchange", lambda a: {"not_offered": False, "offered": True}.get(a["tls_legacy"].get("pq")), None),
    # website
    "website_host": (WORDS, "Whose network the website is on", lambda a: a.role("Website", "Website hosting"), None),
    "cdn": (WORDS, "Content delivery network", lambda a: a.role("Content delivery (CDN)"), None),
    "web_server": (WORD, "Web server, from the Server header", lambda a: _site(a, _named(a["server_header"].get("server"), _SERVERS)), None),
    "software": (WORDS, "Software and versions it shows", lambda a: [_software(x.get("tech"), x.get("version")) for x in a["tech_eol"].get("techs") or []]
                 + [_software(x.get("os"), x.get("version")) for x in a["os_eol"].get("os_findings") or []], None),
    "libraries": (WORDS, "JavaScript and CSS libraries", lambda a: _site(a, [_software(x.get("library"), x.get("version")) for x in
                                                                              a["versioned_libs"].get("libraries") or []]), None),
    "http_version": (WORD, "HTTP version", lambda a: a["http_version"].get("version"), ("HTTP/1.0", "HTTP/1.1", "HTTP/2", "HTTP/3")),
    "http3": (YES, "It offers HTTP/3", lambda a: _site(a, a["server_header"].get("http3_advertised")), None),
    "hsts_max_age": (NUMBER, "HSTS max-age, in seconds", lambda a: _site(a, a["hsts"].get("max_age")), None),
    "hsts_subdomains": (YES, "HSTS covers subdomains", lambda a: _site(a, a["hsts"].get("includes_subdomains")) if a["hsts"].get("present") else None, None),
    "hsts_preloaded": (YES, "It's on the HSTS preload list", lambda a: a["hsts"].get("preloaded"), None),
    "csp": (WORD, "Content-Security-Policy", lambda a: None if a.blocked or not a["server_header"] else "on" if a["server_header"].get("csp") else
            "report only" if a["server_header"].get("csp_report_only") else "none", ("on", "report only", "none")),
    "cookies": (NUMBER, "Cookies the home page sets", lambda a: _site(a, len(a["server_header"]["cookies"]) if a["server_header"].get("cookies") is not None else None), None),
    "scripts": (NUMBER, "Scripts on the home page", lambda a: _page(a).get("scripts_total"), None),
    "third_parties": (NUMBER, "Other sites the home page loads from", lambda a: len(_page(a)["third_party_origins"]) if _page(a).get("third_party_origins") is not None else None, None),
    "language": (WORD, "The home page's language", _language, None),
}

# What only a Deep audit reads: a normal one later in the month leaves these alone.
DEEP_CHECKS = frozenset(c.label for c in REGISTRY.values() if c.deep_only)
DEEP_FACTS = frozenset({"mail_tls_version"})
# Results that say the check couldn't be made, not what it found.
_NOT_MADE = frozenset({"unchecked", "unprobed", "lookup_failed", "error"})
_ERROR_PAGE_NOT_MADE = frozenset({"spa_or_2xx", "blocked"})


def _held_to(kind, value, allowed):
    """`value` if it's what the fact may hold, else None."""
    if kind == YES:
        return value if isinstance(value, bool) else None
    if kind == NUMBER:
        return value if type(value) is int and 0 <= value < 10**12 else None
    if kind == WORDS:
        return sorted({v for v in value or [] if v}) or None
    return value if value and (allowed is None or value in allowed) else None


def _checks(report):
    out, table = {}, report.rubric["findings"]
    for x in report.findings:
        entry = (table.get(x["label"]) or {}).get(x["outcome"])
        if not entry:
            continue                                    # end-of-life items (facts), and a redirect target's
        rated = entry[0] if isinstance(entry, (list, tuple)) else entry.get("severity")
        failed = x["outcome"] in _NOT_MADE or x["label"] == "Default error page" and x["outcome"] in _ERROR_PAGE_NOT_MADE or rated != "info" and x["severity"] == "info"
        out[x["label"]] = NOT_CHECKED if failed else x["outcome"]
    return out


def row(domain, results, audit_domain=None):
    """{"checks": {...}, "facts": {...}} for one audit."""
    a = _Audit(domain, results, audit_domain)
    facts = {name: _held_to(kind, read(a), allowed) for name, (kind, _what, read, allowed) in FACTS.items()}
    return {"checks": _checks(a.report), "facts": {k: v for k, v in facts.items() if v is not None}}
