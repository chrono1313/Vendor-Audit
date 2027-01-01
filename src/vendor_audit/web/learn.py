"""Explainer pages: /learn/ and /learn/<page>.

One page per topic (SPF, DMARC, HSTS, …), built from text the audit
already has, so the pages can't drift from what the audit checks and says:

  - the topic explanation behind the report's "What this means" section
    (audit_txt_report.EXPLANATIONS: what, why, fix, details)
  - every check in that topic, in rubric order (audit_records.topic_for),
    with its what / why / fix (audit_records.explanation_for, the text the
    report's detail panel shows, and each result's own text), the standard it
    cites (audit_records._STANDARD, linked), and every result it can give
    with its rating and the exact wording the report uses (rubric.json)

Nothing on these pages runs an audit, so they are safe for search engines
to crawl (robots.txt only closes /audit). Pages are built once and kept.

PAGES below holds only what isn't in the audit's data: the page's address,
its title and description for search results, and its group on /learn/.
A test checks that every rated check appears on exactly one page.
"""

import json
import os
import re
from functools import lru_cache
from pathlib import Path

from markupsafe import Markup, escape

from .. import audit_checks, audit_records, audit_txt_report, checks, maturity

SITE = os.environ.get("VENDOR_AUDIT_SERVICE_URL", "https://vendoraudit.org").rstrip("/")

GROUPS = ["Email", "DNS", "TLS", "HTTP", "Website", "Routing", "End of life", "Vulnerabilities"]

# slug → page. "topics" are audit topic keys (audit_records.topic_for);
# by default the one named like the slug.
# Pages that moved: old address → new one (4.0.3: security.txt became part
# of the well-known addresses page). /learn/<old> redirects there.
MOVED = {"security-txt": "well-known"}

# A sentence every end-of-life finding has. Its guide says it once, in its opening.
_NOT_TESTED = ("Vulnerabilities found in newer versions often work against this one too, but vendors don't test end-of-life "
               "versions for them, so it usually isn't even listed as affected.")

PAGES = {
    # ── Email ──
    "spf": {
        "group": "Email", "name": "SPF",
        "title": "SPF records: how they work, the 10-lookup limit, and how to fix them",
        "h1": "SPF (Sender Policy Framework)",
        "description": ("How SPF records work, ~all versus -all, the 10 DNS lookup limit, and the SPF checks "
                        "Vendor Audit runs, each with the RFC behind it and how to fix what fails."),
        "related": ["dmarc", "dkim", "mx"],
    },
    "dmarc": {
        "group": "Email", "name": "DMARC",
        "title": "DMARC: moving from p=none to p=reject, subdomains, alignment and reports",
        "h1": "DMARC (Domain-based Message Authentication, Reporting and Conformance)",
        "description": ("How DMARC uses SPF and DKIM to stop spoofed mail, how to move from p=none to p=reject, "
                        "subdomain policy and reporting, and the DMARC checks Vendor Audit runs."),
        "related": ["spf", "dkim", "bimi"],
    },
    "dkim": {
        "group": "Email", "name": "DKIM",
        "title": "DKIM: selectors, key length, and why signatures survive forwarding",
        "h1": "DKIM (DomainKeys Identified Mail)",
        "description": ("How DKIM signs outgoing mail, how selectors work, why keys should be 2048 bits, and the "
                        "DKIM checks Vendor Audit runs, with the standard behind each."),
        "related": ["spf", "dmarc"],
    },
    "mta-sts": {
        "group": "Email", "name": "MTA-STS", "topics": ["mta_sts"],
        "title": "MTA-STS: asking senders to deliver your mail only over TLS",
        "h1": "MTA-STS (SMTP MTA Strict Transport Security)",
        "description": ("How MTA-STS stops STARTTLS downgrade attacks, how to publish the DNS record and policy "
                        "file, testing versus enforce mode, and the MTA-STS checks Vendor Audit runs."),
        "related": ["tls-rpt", "starttls-dane", "mx"],
    },
    "tls-rpt": {
        "group": "Email", "name": "TLS-RPT", "topics": ["tls_rpt"],
        "title": "TLS-RPT: reports of failed TLS when mail is sent to you",
        "h1": "TLS-RPT (SMTP TLS Reporting)",
        "description": ("How SMTP TLS Reporting tells you when mail to your domain failed TLS or MTA-STS, how to "
                        "publish the _smtp._tls record, and what Vendor Audit checks."),
        "related": ["mta-sts", "starttls-dane"],
    },
    "starttls-dane": {
        "group": "Email", "name": "STARTTLS and DANE", "topics": ["mail_transport"],
        "title": "STARTTLS and DANE: encrypting mail between servers",
        "h1": "Mail transport security: STARTTLS and DANE",
        "description": ("Why STARTTLS on its own can be stripped, how DANE TLSA records and MTA-STS make TLS "
                        "mandatory for mail, and the mail transport checks Vendor Audit runs."),
        "related": ["mta-sts", "tls-rpt", "dnssec"],
    },
    "mx": {
        "group": "Email", "name": "MX records",
        "title": "MX records: null MX, reverse DNS, and hostname targets",
        "h1": "MX records",
        "description": ("How MX records route mail, null MX for domains that take no mail, why MX targets must "
                        "be hostnames and not CNAMEs, reverse DNS, and the MX checks Vendor Audit runs."),
        "related": ["spf", "starttls-dane", "mta-sts"],
    },
    "bimi": {
        "group": "Email", "name": "BIMI",
        "title": "BIMI: brand logos in the inbox, and why DMARC comes first",
        "h1": "BIMI (Brand Indicators for Message Identification)",
        "description": ("How BIMI shows your logo beside authenticated mail, why it needs DMARC at quarantine or "
                        "reject, mark certificates, and what Vendor Audit checks."),
        "related": ["dmarc"],
    },
    # ── DNS ──
    "dnssec": {
        "group": "DNS", "name": "DNSSEC",
        "title": "DNSSEC: the chain of trust, DS records, and algorithms",
        "h1": "DNSSEC (DNS Security Extensions)",
        "description": ("How DNSSEC's chain of trust works, what goes wrong with DS records, which signing "
                        "algorithms and DS digests to use, and the DNSSEC checks Vendor Audit runs."),
        "related": ["nameservers", "starttls-dane", "caa"],
    },
    "nameservers": {
        "group": "DNS", "name": "Nameservers", "topics": ["nameservers", "us_locality"],
        "title": "Nameservers: redundancy, lame delegation, open resolvers and SOA",
        "h1": "Nameservers",
        "description": ("Why a domain needs more than one authoritative nameserver, lame delegations, open "
                        "resolvers, matching NS and glue records at the registry, SOA serials and timers, record TTLs, and network "
                        "spread."),
        "related": ["dnssec", "rpki", "ipv6"],
    },
    "caa": {
        "group": "DNS", "name": "CAA",
        "title": "CAA records: limiting which CAs can issue your certificates",
        "h1": "CAA (Certification Authority Authorization)",
        "description": ("How CAA records restrict certificate issuance to the CAs you use, the issue and "
                        "issuewild tags, binding issuance to an ACME account, and what Vendor Audit checks."),
        "related": ["tls", "dnssec"],
    },
    "dangling-dns": {
        "group": "DNS", "name": "Dangling DNS", "topics": ["dangling_dns"],
        "title": "Dangling CNAME records and subdomain takeover",
        "h1": "Dangling DNS records",
        "description": ("How a CNAME left pointing at a deleted cloud resource lets someone else take over the "
                        "subdomain, how to find and fix it, and what Vendor Audit checks."),
        "related": ["nameservers", "tls"],
    },
    # ── TLS ──
    "tls": {
        "group": "TLS", "name": "TLS and certificates",
        "title": "TLS and certificates: TLS 1.3, forward secrecy, keys and lifetimes",
        "h1": "TLS and certificates",
        "description": ("TLS versions, forward secrecy, certificate name match, key size, signature, chain and "
                        "the shrinking maximum certificate lifetime, and the TLS checks Vendor Audit runs."),
        "related": ["hsts", "caa", "https-redirect"],
    },
    "hsts": {
        "group": "TLS", "name": "HSTS",
        "title": "HSTS: max-age, includeSubDomains, and the preload list",
        "h1": "HSTS (HTTP Strict Transport Security)",
        "description": ("How HSTS stops SSL stripping, what max-age and includeSubDomains should be, what to do "
                        "before preloading, and the HSTS checks Vendor Audit runs."),
        "related": ["https-redirect", "tls", "cookies"],
    },
    # ── HTTP ──
    "https-redirect": {
        "group": "HTTP", "name": "HTTP to HTTPS redirect", "topics": ["http_redirect"],
        "title": "Redirecting HTTP to HTTPS the right way",
        "h1": "HTTP to HTTPS redirect",
        "description": ("Why every http:// request should get a 301 to https:// on the same host, what happens "
                        "without it, and what Vendor Audit checks."),
        "related": ["www-and-apex", "hsts"],
    },
    "www-and-apex": {
        "group": "HTTP", "name": "www and apex", "topics": ["http"],
        "title": "www and apex: one canonical site, and the first redirect",
        "h1": "www, apex and the first redirect",
        "description": ("Why the bare domain and www should both resolve and lead to one site, MDN's guidance on "
                        "a canonical hostname, first-hop redirect hygiene, and the checks Vendor Audit runs."),
        "related": ["https-redirect", "hsts", "tls"],
    },
    "http-versions": {
        "group": "HTTP", "name": "HTTP/2 and HTTP/3", "topics": ["http_version"],
        "title": "HTTP/2, HTTP/3, request smuggling, and the HTTPS DNS record",
        "h1": "HTTP versions",
        "description": ("Why HTTP/1.1 behind a proxy invites request smuggling, how to enable HTTP/2 and HTTP/3, the HTTPS DNS "
                        "record (RFC 9460), and what Vendor Audit checks."),
        "related": ["tls", "www-and-apex"],
    },
    # ── Website ──
    "security-headers": {
        "group": "Website", "name": "Security headers", "topics": ["security_headers"],
        "title": "Browser security headers: framing, nosniff, Referrer-Policy and more",
        "h1": "Browser security headers",
        "description": ("Clickjacking protection, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, "
                        "COOP and CORP, which old headers to remove, and the header checks Vendor Audit runs."),
        "related": ["csp", "cookies", "hsts"],
    },
    "csp": {
        "group": "Website", "name": "Content Security Policy",
        "title": "Content Security Policy: script-src, object-src and base-uri",
        "h1": "Content Security Policy (CSP)",
        "description": ("How CSP limits the damage of cross-site scripting, what makes script-src safe, why "
                        "object-src and base-uri matter, how to roll a policy out, and the CSP checks."),
        "related": ["security-headers", "page-content"],
    },
    "cookies": {
        "group": "Website", "name": "Cookies",
        "title": "Cookie security: Secure, HttpOnly, SameSite and __Host- prefixes",
        "h1": "Cookie security",
        "description": ("What the Secure, HttpOnly and SameSite cookie attributes protect against, the __Host- "
                        "and __Secure- name prefixes, and the cookie checks Vendor Audit runs."),
        "related": ["hsts", "security-headers"],
    },
    "server-headers": {
        "group": "Website", "name": "Server headers", "topics": ["server_disclosure"],
        "title": "Server and X-Powered-By headers: version disclosure and clocks",
        "h1": "Server disclosure",
        "description": ("Why Server and X-Powered-By headers that name exact versions help attackers, how to "
                        "hide them, why IIS needs a firewall in front of it, why the server's clock matters, and the checks."),
        "related": ["error-pages", "end-of-life"],
    },
    "error-pages": {
        "group": "Website", "name": "Error pages", "topics": ["error_page"],
        "title": "Default error pages and server version disclosure",
        "h1": "Default error pages",
        "description": ("How the default 404 and 500 pages from Apache, nginx, IIS and Tomcat reveal the server "
                        "and its version, how to replace them, and what Vendor Audit checks."),
        "related": ["server-headers", "end-of-life"],
    },
    "cors": {
        "group": "Website", "name": "CORS",
        "title": "CORS misconfigurations: wildcards, null, and reflected origins",
        "h1": "CORS (Cross-Origin Resource Sharing)",
        "description": ("How CORS relaxes the same-origin policy, the dangerous patterns (wildcard with "
                        "credentials, null, reflected origins, broad wildcards), and what Vendor Audit checks."),
        "related": ["cookies", "security-headers"],
    },
    "well-known": {
        "group": "Website", "name": "Well-known addresses", "topics": ["well_known"],
        "title": "Well-known addresses: security.txt, change-password and gpc.json",
        "h1": "Well-known addresses (/.well-known/, RFC 8615)",
        "description": ("The files sites publish under /.well-known/: security.txt for vulnerability "
                        "reports, change-password for password managers, gpc.json for privacy signals."),
        "related": ["security-headers", "page-content"],
    },
    "page-content": {
        "group": "Website", "name": "Page content", "topics": ["page_analysis"],
        "title": "Subresource Integrity, mixed content, and page language",
        "h1": "Page content checks",
        "description": ("Why third-party scripts need Subresource Integrity, how mixed content undermines HTTPS, "
                        "file listings and retired plugins, declaring the page language, and the page checks "
                        "a deep scan runs."),
        "related": ["csp", "end-of-life"],
    },
    # ── Routing ──
    "rpki": {
        "group": "Routing", "name": "RPKI",
        "title": "RPKI and ROAs: protecting your IP prefixes from BGP hijacks",
        "h1": "RPKI (Resource Public Key Infrastructure)",
        "description": ("How Route Origin Authorizations stop BGP origin hijacks, the valid, not-found and "
                        "invalid states, and the RPKI checks for the website, nameservers and mail servers."),
        "related": ["bgp-routing", "ipv6", "nameservers"],
    },
    "bgp-routing": {
        "group": "Routing", "name": "BGP routing", "topics": ["routing"],
        "title": "BGP routing visibility for your site's addresses",
        "h1": "BGP routing visibility",
        "description": ("Whether the global routing table shows your site's IPv4 and IPv6 prefixes announced by "
                        "their own network, as RIPE's route collectors see it, and what Vendor Audit checks."),
        "related": ["rpki", "ipv6"],
    },
    "ipv6": {
        "group": "Routing", "name": "IPv6",
        "title": "IPv6: AAAA records for the website, nameservers and mail servers",
        "h1": "IPv6",
        "description": ("Why IPv4-only sites are slower and less reliable for IPv6-first users, how to add AAAA "
                        "records, and the IPv6 checks for the website, nameservers and mail servers."),
        "related": ["rpki", "bgp-routing", "nameservers"],
    },
    # ── End of life ──
    "end-of-life": {
        "group": "End of life", "name": "End-of-life software",
        "topics": ["eol_tech", "eol_os", "eol_mail", "eol_dns", "eol_libraries"],
        # 4.1.72: its own opening, in place of the first finding's text.
        "intro": ("Software reaches end of life when its maker stops releasing security fixes for it. A flaw found after that "
                  "date stays open. Flaws in newer versions often affect older ones too, but makers don't test the versions "
                  "they've ended, so those usually aren't even listed as affected. Vendor Audit compares every version a site "
                  "shows with the date its support ended."),
        "checks_title": "A related check: Software updates",
        "title": "End-of-life software: servers, operating systems, and libraries",
        "h1": "End-of-life software",
        "description": ("How Vendor Audit spots unsupported operating systems, web servers, applications, mail "
                        "and DNS servers and JavaScript libraries from what servers volunteer, and what to do."),
        "related": ["server-headers", "error-pages", "page-content", "known-exploited-vulnerabilities"],
    },
    # 3.5.70
    "known-exploited-vulnerabilities": {
        "group": "Vulnerabilities", "name": "CISA KEV", "topics": ["kev"],
        "title": "Known exploited vulnerabilities: checking a site against CISA's KEV catalog",
        "h1": "Known exploited vulnerabilities (CISA KEV)",
        "description": ("How Vendor Audit compares the software versions a site shows with CISA's catalog of "
                        "vulnerabilities attackers are exploiting, what it can and can't see, and what to do."),
        "related": ["end-of-life", "server-headers", "page-content"],
    },
    # 4.1.60
    "broken-keys": {
        "group": "Vulnerabilities", "name": "Broken keys", "topics": ["broken_keys"],
        "title": "Known-broken RSA keys in DKIM, DNSSEC and certificates",
        "h1": "Known-broken keys",
        "description": ("How Vendor Audit finds RSA keys whose private half anyone can work out: the 2008 Debian "
                        "OpenSSL keys, close or shared primes, and ROCA, and how to replace one."),
        "related": ["dkim", "tls", "dnssec"],
    },
}

_SEVERITY_ORDER = ["pass", "critical", "high", "medium", "low", "info"]
_SEVERITY_LABEL = {"pass": "PASS", "critical": "Critical", "high": "High", "medium": "Medium",
                   "low": "Low", "info": "Info"}

# Standards that aren't RFCs, by the name the report cites them under.
_STANDARD_URLS = {
    "CVE-2008-0166": "https://nvd.nist.gov/vuln/detail/CVE-2008-0166",
    "CIS Controls": "https://cas.docs.cisecurity.org/en/latest/source/Controls7/",
    "NIST SP 800-81": "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-81r3.pdf",
    "NIST SP 800-40": "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-40r4.pdf",
    "CVE-2017-15361": "https://nvd.nist.gov/vuln/detail/CVE-2017-15361",
    "M3AAWG": "https://www.m3aawg.org/published-documents",
    "MDN": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Choosing_between_www_and_non-www_URLs",
    "hstspreload.org": "https://hstspreload.org/",
    "IANA name server requirements": "https://www.iana.org/help/nameserver-requirements",
    "CA/B Forum BR": "https://cabforum.org/working-groups/server/baseline-requirements/",
    "BIMI Group draft": "https://bimigroup.org/",
    "CSP Level 3": "https://www.w3.org/TR/CSP3/",
    "OWASP ASVS": "https://asvs.owasp.org/",
    "OWASP Top 10": "https://owasp.org/Top10/2025/",
    "OWASP Secure Headers": "https://owasp.org/www-project-secure-headers/",
    "OWASP WSTG-CONF-10": "https://owasp.org/www-project-web-security-testing-guide/",
    "OWASP WSTG": "https://owasp.org/www-project-web-security-testing-guide/",
    "SSL Labs": "https://www.ssllabs.com/",
    "Microsoft, Secure internet-facing applications":
        "https://learn.microsoft.com/en-us/security/saf/scenarios/minimize-damage/"
        "ai-enabled-attacks-secure-internet-facing-applications",
    "NIST SP 800-41 Rev. 1": "https://tsapps.nist.gov/publication/get_pdf.cfm?pub_id=901083",
    "W3C Mixed Content": "https://www.w3.org/TR/mixed-content/",
    "W3C Permissions Policy": "https://www.w3.org/TR/permissions-policy/",
    "W3C Referrer Policy": "https://www.w3.org/TR/referrer-policy/",
    "W3C SRI": "https://www.w3.org/TR/SRI/",
    "WCAG 2.1 SC 3.1.1": "https://www.w3.org/TR/WCAG21/#language-of-page",
    "WHATWG Fetch": "https://fetch.spec.whatwg.org/",
    "CISA Known Exploited Vulnerabilities catalog": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    "WHATWG HTML": "https://html.spec.whatwg.org/",
    "RFC 6265bis": "https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/",
}

_RFC_RE = re.compile(r"RFC (\d{3,5})(?!\d|bis)((?: §[\d.]+)?)")


def standard_html(text):
    """The cited standard, with each RFC (and its first § if given) and
    each known non-RFC standard linked."""
    if not text:
        return Markup("")
    out, pos = [], 0
    for m in _RFC_RE.finditer(text):
        out.append(_link_names(text[pos:m.start()]))
        section = m.group(2).strip(" §")
        url = f"https://www.rfc-editor.org/rfc/rfc{m.group(1)}.html" + (f"#section-{section}" if section else "")
        out.append(Markup('<a href="{}">{}</a>').format(url, m.group(0)))
        pos = m.end()
    out.append(_link_names(text[pos:]))
    return Markup("").join(out)


def _link_names(text):
    html = str(escape(text))
    for name, url in sorted(_STANDARD_URLS.items(), key=lambda kv: -len(kv[0])):
        n = str(escape(name))
        m = re.search(rf"(?<![\w/>]){re.escape(n)}(?![\w<])", html)
        if m:
            html = html[:m.start()] + str(Markup('<a href="{}">{}</a>').format(url, name)) + html[m.end():]
    return Markup(html)


# Record syntax in running text, shown as code. Matched on the escaped text;
# none of these patterns contain characters that escaping changes.
_CODE_RE = re.compile(
    # 3.5.86: a whole SPF record in an example is one piece of code.
    r"(v=spf1(?: [-~?+]?(?:(?:include|ip4|ip6|a|mx|ptr|exists):[\w.:/-]+|(?:redirect|exp)=[\w.-]+|a|mx|ptr))*"
    r" [-~?+]all\b|v=spf1|v=DMARC1(?:; p=reject)?|v=STSv1|v=TLSRPTv1|v=BIMI1|(?<![\w-])[-~?+]all\b"
    r"|\b(?:include|ip4|ip6|a|mx|ptr|exists):|\bredirect=|\b(?:p|sp|pct|rua|ruf|adkim|aspf)=(?:none|quarantine|reject|\d+)?"
    r"|\bmode=(?:none|testing|enforce)|\bmax-age=\d*|\b0 \.(?=\s|\)|$)"
    r"|_dmarc\.&lt;domain&gt;|&lt;selector&gt;\._domainkey\.&lt;domain&gt;|_mta-sts\.&lt;domain&gt;"
    r"|_smtp\._tls\.&lt;domain&gt;|default\._bimi\.&lt;domain&gt;|/\.well-known/[\w.-]*\w)")


def codeify(text):
    """Escape text and set record syntax in <code>."""
    html = _CODE_RE.sub(lambda m: f"<code>{m.group(0)}</code>", str(escape(text)))
    # A quoted record ("v=spf1 -all") needs no quotes once it is code.
    return Markup(re.sub(r"&#34;(<code>[^<]*</code>)&#34;", r"\1", html))


# 3.5.87: a paragraph longer than this many words is split in two at the
# sentence break nearest its middle, so learn pages read in shorter blocks.
LONG_PARAGRAPH_WORDS = 90
# A sentence break: ". ", "? " or "! " (after any closing quote, bracket or
# </code>) followed by a capital, a quote or a digit; not after e.g. or i.e.
_SENTENCE_BREAK = re.compile(r'(?<!\be\.g)(?<!\bi\.e)([.?!](?:&#34;|&quot;|"|\)|</code>)*)\s+(?=[A-Z0-9"&<])')


def split_paragraph(text, limit=LONG_PARAGRAPH_WORDS):
    """3.5.87: `text` (plain or Markup) as a list of paragraphs of at most
    about `limit` words, split only at sentence breaks."""
    html = str(text)
    words = len(re.sub(r"<[^>]+>", "", html).split())
    if words <= limit:
        return [text]
    mid = len(html) / 2
    cuts = [m.end(1) for m in _SENTENCE_BREAK.finditer(html)
             if html.count("<code>", 0, m.end(1)) == html.count("</code>", 0, m.end(1))]
    if not cuts:
        return [text]
    cut = min(cuts, key=lambda c: abs(c - mid))
    wrap = Markup if isinstance(text, Markup) else str
    first, rest = wrap(html[:cut].rstrip()), wrap(html[cut:].lstrip())
    return split_paragraph(first, limit) + split_paragraph(rest, limit)


def _results(label, general):
    """Each distinct result, with the text written for it where it has its
    own (3.5.23): only the parts that differ from the check's general text."""
    seen, when = [], {}
    for outcome, (severity, text) in audit_checks.RUBRIC["findings"][label].items():
        if (severity, text) not in seen:
            seen.append((severity, text))
        own = audit_records.outcome_explanation(label, outcome)
        if own and (severity, text) not in when:
            when[(severity, text)] = [(word, codeify(part)) for word, part, gen in
                                      zip(("What it means", "Why it matters", "How to fix it"), own, general)
                                      if part and part != gen]
    seen.sort(key=lambda r: _SEVERITY_ORDER.index(r[0]))
    return [{"severity": s, "label": _SEVERITY_LABEL[s], "text": t, "when": when.get((s, t))} for s, t in seen]


def _topics(slug):
    return PAGES[slug].get("topics") or [slug]


def checks_by_page():
    """{slug: [check label, …]} in rubric order."""
    labels = [label for checks in audit_checks.RUBRIC["categories"].values() for label in checks]
    return {slug: [lb for lb in labels if audit_records.topic_for(lb) in _topics(slug)] for slug in PAGES}


@lru_cache(maxsize=None)
def _topic_index():
    return {topic: slug for slug in PAGES for topic in _topics(slug)}


def url_for_check(label):
    """The address of a check's section on its explainer page, or None."""
    topic = audit_records.topic_for(label)
    slug = _topic_index().get(topic)
    if not slug:
        return None
    # 4.1.72: an end-of-life finding names a product, which has no section of
    # its own, so it goes to its kind's. The domain a site redirects to has
    # the same checks as the site.
    base = audit_records._base_label(label)
    return f"{SITE}/learn/{slug}#{_part_anchor(topic) if base.startswith('EOL ') else audit_records.slug(base)}"


def _part_anchor(topic):
    """The address, on its page, of one of a page's topics."""
    return "about-" + audit_records.slug(topic)


def url_for_topic(topic):
    slug = _topic_index().get(topic)
    return f"{SITE}/learn/{slug}" if slug else None


def _check(label):
    # 3.5.23: the same text the report's detail panel shows, plus each
    # result's own text under it. A check with no text of its own uses its
    # topic's, which the page already shows above the checks.
    what, why, fix = audit_records.check_explanation(label) or (None, None, None)
    # 4.1.24: who had to fix it by when (checks/deadlines.py).
    why = " ".join(t for t in (why, checks.deadlines_for(label)) if t) or None
    return {"name": label, "anchor": audit_records.slug(label),
            "standard": standard_html(audit_records._STANDARD.get(label)),
            "what": codeify(what) if what else None, "why": codeify(why) if why else None,
            "fix": codeify(fix) if fix else None,
            "sources": checks.sources_for(label),
            "results": _results(label, audit_records.explanation_for(label))}


def _product_lists():
    """For the end-of-life page: what the audit can recognise and judge."""
    here = Path(audit_checks.__file__).parent

    def names(fname):
        data = json.loads((here / fname).read_text(encoding="utf-8"))
        return sorted({v.get("name", k) for k, v in data.items() if not k.startswith("_") and isinstance(v, dict)},
                      key=str.lower)
    return [("Server software and applications", names("tech_eol.json")),
            ("Operating systems (and IIS, whose version identifies its Windows release)", names("os_eol.json")),
            ("JavaScript libraries and CMSes", names("library_eol.json"))]


@lru_cache(maxsize=None)
def page(slug):
    """Everything learn_topic.html needs, or None."""
    meta = PAGES.get(slug)
    if meta is None:
        return None
    topics = [t for t in _topics(slug) if t in audit_txt_report.EXPLANATIONS]
    if not topics:
        return None
    first = audit_txt_report.EXPLANATIONS[topics[0]]
    details, fixes = [], []
    intro = meta.get("intro")
    parts = {}
    for t in topics:
        e = audit_txt_report.EXPLANATIONS[t]
        if len(topics) > 1:                       # one heading per part
            title, text = audit_records.TOPIC_TITLES.get(t, t), f"{e['what']} {e['why']}"
            parts[title] = _part_anchor(t)
            if intro:
                text = text.replace(_NOT_TESTED, "").strip()
            # 4.1.72: the page opens with the first part's text, unless it has an opening of its own.
            details.append((title, codeify(text) if intro or t != topics[0] else ""))
            fixes.append((audit_records.TOPIC_TITLES.get(t, t), [codeify(x) for x in e["fix"].split("\n")]))
        else:
            fixes.append((None, [codeify(x) for x in e["fix"].split("\n")]))
        for d in e.get("details") or []:
            if isinstance(d, tuple):
                details.append((d[0].rstrip("."), codeify(d[1])))
            elif isinstance(d, dict):                 # 3.5.69: a lead-in and a bulleted list
                details.append((None, {"lead": codeify(d["lead"]), "items": [codeify(x) for x in d["items"]]}))
            else:
                details.append((None, codeify(d)))
    return {
        "slug": slug,
        "url": f"{SITE}/learn/{slug}",
        "meta": meta,
        "multi": len(topics) > 1,
        "what": codeify(intro or first["what"]),
        "why": "" if intro else codeify(first["why"]),
        "parts": parts,
        "fixes": fixes,
        "details": details,
        "checks": [_check(lb) for lb in checks_by_page()[slug]],
        "lists": _product_lists() if slug == "end-of-life" else [],
        "related": [(s, PAGES[s]["name"]) for s in meta["related"] if s in PAGES],
    }


CHECKS_PATH = "/learn/checks-and-ratings"
MATURITY_PATH = "/learn/it-maturity"
PRIVACY_PATH = "/privacy"                # 4.1.73

# What each area is about. The signs under it come from maturity.SIGNS.
_AREA_NOTES = {
    "Software upkeep": ("Whether the software the site shows is still supported. It reads every version the site gives away: server "
                        "software, the operating system and the page's JavaScript libraries. Each one past its end of life, or with "
                        "a known flaw, counts against, and each supported one counts for. One of the first kind is enough to make "
                        "the area weak. Microsoft IIS 10.0 counts for neither: it comes with four Windows Server releases, and "
                        "their support ends on different dates. A site that shows no version isn't rated here: hiding it is good practice."),
    "Automation": "Whether routine jobs, such as renewing certificates and signatures, happen by themselves and on time.",
    "Key care": "Whether certificates and signing keys are strong, valid and issued only by the right authority.",
    "Email control": "Whether the vendor decides who may send email in its name, and protects email sent to it.",
    "Current standards": "Whether the site has moved to current protections and dropped the old ones.",
    "Follow-through": "Whether things get finished: no test modes, leftovers, dead ends or half-done setups.",
}


@lru_cache(maxsize=None)
def it_maturity():
    """4.1.46: how the IT maturity result is worked out, built from
    maturity.py's own rule and signs so it can't fall behind."""
    areas = []
    for name, _words in maturity.AREAS:
        rows = {}
        for area, label, good, bad in maturity.SIGNS:
            if area != name:
                continue
            severity = {o: x.severity for o, x in checks.REGISTRY[label].outcomes.items()}
            row = rows.setdefault(label, {"name": label, "for": [], "against": [], "dash": []})
            url = url_for_check(label)
            row["url"] = url[len(SITE):] if url and url.startswith(SITE) else url
            for outcome, text in [*good.items(), *bad.items()]:
                kind = "against" if outcome in bad else "for" if severity[outcome] == "pass" else "dash"
                words = {**_SIGN_WORDS, **{"against": _BAD_SIGN_WORDS, "dash": {"cert_key": "EC 256-bit"}}.get(kind, {})}
                text = _SIGN_VALUES.sub(lambda m, words=words: words[m[1]], text)
                if text not in row[kind]:
                    row[kind].append(text)
        areas.append({"name": name, "anchor": audit_records.slug(name), "note": _AREA_NOTES[name], "checks": list(rows.values())})
    levels, above = [], None
    for least, level in maturity.LEVELS:
        levels.append((level, f"{least}% of the points or more" if above is None
                       else f"{least}% to {above - 1}%" if least else f"under {above}%"))
        above = least
    return {"url": f"{SITE}{MATURITY_PATH}", "areas": areas, "levels": levels}


# A sign's {braces} hold the audited site's own value; the guide says what goes there.
_SIGN_VALUES = re.compile(r"\{(\w+)\}")
_SIGN_WORDS = {"lifetime": "90 days", "cert_key": "EC 384-bit", "left": ", 60 days left"}
_BAD_SIGN_WORDS = {"lifetime": "200 days", "cert_key": "RSA 1024-bit", "left": ", 5 days left", "expired": " March 20, 2026"}


@lru_cache(maxsize=None)
def checks_and_ratings():
    """3.5.69: every check, the standard it cites and every result with its
    rating and the report's wording, by category: the same table as the
    Checks and Ratings doc, built from rubric.json so it can't drift."""
    rubric = audit_checks.RUBRIC
    every = [l for ls in rubric["categories"].values() for l in ls]
    extra = audit_checks.DEEP_ONLY_CHECKS | audit_checks.SSL_ONLY_CHECKS
    standard = [l for l in every if l not in extra]

    def tally(labels):
        outcomes = [o for l in labels for o in rubric["findings"][l].values()]
        return len(labels), len(outcomes), sum(1 for sev, _t in outcomes if sev != "pass")

    cats = []
    for cat, labels in rubric["categories"].items():
        checks = []
        for label in labels:
            url = url_for_check(label)
            checks.append({
                "name": label, "anchor": audit_records.slug(label),
                "url": url[len(SITE):] if url and url.startswith(SITE) else url,
                "standard": standard_html(audit_records._STANDARD.get(label)),
                "when": ("Deep checks" if label in audit_checks.DEEP_ONLY_CHECKS
                         else "command line version only" if label in audit_checks.SSL_ONLY_CHECKS else None),
                "results": [{"severity": sev, "label": _SEVERITY_LABEL[sev], "text": text}
                            for sev, text in rubric["findings"][label].values()],
            })
        cats.append({"name": cat, "anchor": cat.lower(), "checks": checks})
    total, every_scan = tally(every), tally(standard)
    return {"url": f"{SITE}{CHECKS_PATH}", "version": rubric.get("rubric_version"),
            "checks": total[0], "results": total[1], "findings": total[2],
            "scan_checks": every_scan[0], "scan_results": every_scan[1], "scan_findings": every_scan[2],
            "grades": grade_rows(), "categories": cats}


def _span(lo, hi):
    if hi is None:
        return f"{lo} or more"
    if lo == hi:
        return str(lo)
    return f"{lo} or {hi}" if hi == lo + 1 else f"{lo} to {hi}"


def grade_rows():
    """4.1.0: the grade scale (report.GRADE_SCALE) as lines for the checks
    and ratings page, worst severity first: (severity, its label, text)."""
    from ..report import GRADE_NONE, GRADE_SCALE
    rows = []
    for sev, steps in GRADE_SCALE:
        parts, lo = [], 1
        for limit, grade in steps:
            parts.append(f"{grade} with {_span(lo, limit)}")
            lo = (limit or lo) + 1
        rows.append((sev, _SEVERITY_LABEL[sev], f"{'; '.join(parts)} {sev} findings"))
    rows.append(("pass", "None", f"{GRADE_NONE}: no findings"))
    return rows


@lru_cache(maxsize=None)
def index():
    """The /learn/ page: every page, by group."""
    groups = []
    for g in GROUPS:
        items = [(slug, m["name"], m["description"], 0 if m.get("checks_title") else len(checks_by_page()[slug]))
                 for slug, m in PAGES.items() if m["group"] == g]
        groups.append((g, items))
    return {"url": f"{SITE}/learn/", "groups": groups}


def sitemap_xml(more=()):
    """sitemap.xml: the front page, every explainer page and the example
    report (web/example.py). /audit pages
    stay out: they run audits and robots.txt closes them."""
    urls = ([f"{SITE}/", f"{SITE}/learn/", f"{SITE}/learn/example-report", f"{SITE}{CHECKS_PATH}", f"{SITE}{MATURITY_PATH}",
             f"{SITE}{PRIVACY_PATH}", *(SITE + path for path in more)]
            + [f"{SITE}/learn/{slug}" for slug in PAGES])
    rows = "".join(f"<url><loc>{u}</loc></url>" for u in urls)
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{rows}</urlset>\n')
