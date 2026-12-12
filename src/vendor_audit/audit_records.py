"""vendor_audit.audit_records — one structured record per check.

A record is everything a report needs to show one check:

    id         stable slug, used as the anchor ("dmarc-policy")
    label      the check's name in rubric.json
    title      the finding sentence
    severity   critical | high | medium | low | info | pass
    category   Email | DNS | Routing | TLS | HTTP | Website
    outcome    the outcome code the check resolved to
    standard   the document the practice comes from ("RFC 9989")
    topic      key into audit_txt_report.EXPLANATIONS
    what, why, fix   one sentence each, from EXPLANATIONS
    evidence   what was observed, as a list of items:
                 ("kv",   [(name, value), ...])
                 ("code", caption, text)
                 ("list", caption, [text, ...])
                 ("note", text)

Records are built from the findings (audit_checks.assess_results) and the
raw results dict. Nothing here decides a severity or runs a check; it only
gathers what the checks already found into one shape, so a renderer never
has to parse another renderer's output.

The evidence builders read the results dict defensively. A builder that
meets an unexpected shape yields no evidence rather than an error.
"""
from __future__ import annotations

import re

from . import audit_txt_report as _t

SEVERITY_ORDER = _t.SEVERITY_ORDER
ISSUE_SEVERITIES = _t.ISSUE_SEVERITIES

_REDIRECT_PREFIX = "redirect target: "


# ── Label → explanation topic ────────────────────────────────────────────────

_TOPIC = {
    "SPF policy": "spf", "SPF lookup count": "spf",
    "DMARC policy": "dmarc", "DMARC sp": "dmarc", "DMARC np": "dmarc", "DMARC pct": "dmarc",
    "DMARC testing mode": "dmarc",                         # 3.5.87
    "DMARC rua reporting": "dmarc", "DMARC alignment": "dmarc",
    "MX targets not CNAMEs": "mx", "MX targets are hostnames": "mx",
    "MTA-STS": "mta_sts", "TLS-RPT": "tls_rpt",
    "DANE TLSA on MX": "mail_transport", "STARTTLS-MX": "mail_transport",
    "Mail server certificates": "mail_transport",
    "Mail server password login": "mail_transport",        # 3.5.86
    "Mail client settings": "mail_transport",              # 3.5.86
    "DKIM (common selectors)": "dkim", "DKIM key strength": "dkim",
    "BIMI": "bimi",
    "DNSSEC": "dnssec", "DNSSEC TLD signed": "dnssec",
    "CAA records": "caa", "CAA account binding": "caa",
    # 3.5.67
    "Encrypted Client Hello": "http_version", "Secure renegotiation": "tls",
    "Password form method": "page_analysis", "Global Privacy Control": "page_analysis",
    "Link names": "page_analysis", "Button names": "page_analysis", "Frame titles": "page_analysis",
    "Page heading": "page_analysis",
    "Nameserver count": "nameservers", "Authoritative delegation": "nameservers",
    "NS not open resolver": "nameservers",
    "IPv6": "ipv6",
    "IPv4 RPKI": "rpki", "IPv6 RPKI": "rpki",
    "ROA maxLength": "rpki",                                # 3.5.87
    # 3.5.90
    "Unregistered domains in records": "dangling_dns", "Certificate trusted by Chrome": "tls",
    "Wildcard certificate": "tls", "DHE key exchange": "tls", "Mail server legacy TLS": "mail_transport",
    "Mail server certificate key": "mail_transport", "Mail server software": "mail_transport",
    "Mail server version shown": "mail_transport", "CSP form-action": "csp", "CSP delivery": "csp",
    "Password paste allowed": "page_analysis", "Source maps": "page_analysis",
    "DNSSEC zone listing": "dnssec", "CAA wildcard rule": "caa",
    "IPv4 IRR/RIS": "routing", "IPv6 IRR/RIS": "routing",
    "TLS connection": "tls", "TLS 1.3": "tls", "Certificate lifetime": "tls",
    "Certificate renewal": "tls", "Certificate name match": "tls",
    "Cert covers www variant": "tls", "Cert chain completeness": "tls",
    "SSL Labs grade": "tls",
    "HSTS": "hsts", "HSTS max-age": "hsts", "HSTS includeSubDomains": "hsts", "HSTS preload": "hsts",
    "HSTS on www and apex": "hsts",                        # 3.5.86
    "HTTP version": "http_version", "HTTP→HTTPS redirect": "http_redirect",
    "HTTP→HTTPS on www and apex": "http_redirect",          # 3.5.87
    "Redirect first-hop hygiene": "http", "www and apex resolve": "http", "www and apex unified": "http",
    "Server header": "server_disclosure", "X-Powered-By absent": "server_disclosure",
    "Server clock accuracy": "server_disclosure",
    "Clickjacking protection": "security_headers",
    "X-Content-Type-Options": "security_headers", "Referrer-Policy": "security_headers",
    "Permissions-Policy": "security_headers",
    "Cross-Origin-Opener-Policy": "security_headers",
    "Cross-Origin-Resource-Policy": "security_headers",
    "X-XSS-Protection deprecated": "security_headers",
    "CSP script-src safety": "csp", "CSP Trusted Types": "csp",           # 3.5.93
    "Cookie Secure": "cookies", "Cookie HttpOnly": "cookies",
    "Cookie SameSite": "cookies", "Cookie name prefixes": "cookies",
    "Cache-Control on cookie responses": "cookies",
    "security.txt": "security_txt",
    "Default error page": "error_page",
    "CORS configuration": "cors",
    "Subresource Integrity": "page_analysis", "Mixed content (in-page)": "page_analysis",
    "Known-vulnerable libraries": "page_analysis", "Third-party scripts": "page_analysis",
    "Known exploited vulnerabilities": "kev",                                     # 3.5.70
    "Image alt text": "page_analysis", "Form labels": "page_analysis",
    # 3.5.35
    "SPF address ranges": "spf", "DKIM testing mode": "dkim", "DKIM hash algorithm": "dkim",
    "NSEC3 parameters": "dnssec", "Forms submit over HTTPS": "page_analysis",
    "Script source domains": "page_analysis", "Page zoom allowed": "page_analysis",
    "Page title": "page_analysis",
    "SPF single record": "spf",
    "SPF mechanisms": "spf",
    "DMARC single record": "dmarc",
    "DMARC external reports": "dmarc",
    "SPF record size": "spf", "DMARC failure reports": "dmarc", "Compression": "http_version",
    "Connection reliability": "http",   # 3.5.73
    "SPF syntax": "spf", "DMARC tags": "dmarc", "NS targets not CNAMEs": "nameservers",
    "Private addresses in DNS": "dangling_dns", "HTTPS redirect permanent": "http_redirect",
    "Debug headers": "server_disclosure", "Character encoding": "security_headers", "Cookie Domain scope": "cookies",
    "Privacy policy link": "page_analysis", "Change-password URL": "security_txt",
    "MX hosts resolve": "mx",
    "MX reverse DNS": "mx", "MX reverse DNS matches": "mx",
    "Null MX on no-mail domain": "mx",
    "MTA-STS policy MX match": "mta_sts",
    "MTA-STS max_age": "mta_sts",
    "Dangling CNAME": "dangling_dns", "Wildcard DNS": "dangling_dns",
    "CAA allows current CA": "caa",
    "DNSSEC algorithm": "dnssec", "DNSSEC DS digest": "dnssec",
    "DNSSEC signature expiry": "dnssec", "DNSSEC RSA key size": "dnssec", "DNSSEC CDS/CDNSKEY": "dnssec",
    "Nameservers over TCP": "nameservers", "Nameserver EDNS": "nameservers",
    "Nameserver delegation match": "nameservers", "Nameserver SOA serials": "nameservers",
    "SOA timers": "nameservers",
    "Nameservers on IPv6": "ipv6",
    "Nameserver networks": "nameservers",
    "Nameserver RPKI": "rpki",
    "Mail servers on IPv6": "ipv6",
    "Mail server RPKI": "rpki",
    "HTTPS DNS record": "http_version",
    "Legacy TLS disabled": "tls",
    "Forward secrecy": "tls", "Obsolete ciphers": "tls", "TLS 1.2 CBC ciphers": "tls",
    "Post-quantum key exchange": "tls",
    "Certificate key size": "tls", "Certificate signature": "tls", "Certificate CA key": "tls",
    "CSP object-src": "csp",
    "CSP base-uri": "csp",
    "security.txt location": "security_txt",
    "security.txt Canonical": "security_txt",
    "HPKP absent": "security_headers", "Expect-CT absent": "security_headers",
    "Page language declared": "page_analysis",
}

# Short display names for topics, used to title the background reading.
TOPIC_TITLES = {
    "kev": "Known exploited vulnerabilities",
    "spf": "SPF", "dmarc": "DMARC", "dkim": "DKIM", "mta_sts": "MTA-STS",
    "tls_rpt": "TLS-RPT", "bimi": "BIMI", "mx": "MX records",
    "mail_transport": "Mail transport security", "dnssec": "DNSSEC", "caa": "CAA",
    "nameservers": "Nameservers", "tls": "TLS and certificates", "hsts": "HSTS",
    "http_redirect": "HTTP to HTTPS redirect", "http": "HTTP transport",
    "http_version": "HTTP versions", "server_disclosure": "Server disclosure",
    "csp": "Content Security Policy", "security_headers": "Browser security headers",
    "cookies": "Cookies", "security_txt": "security.txt",
    "eol_os": "End-of-life operating systems", "eol_libraries": "End-of-life libraries",
    "eol_tech": "End-of-life server software", "eol_mail": "End-of-life mail server software",
    "eol_dns": "End-of-life DNS server software",
    "error_page": "Default error pages",
    "cors": "CORS", "rpki": "RPKI", "routing": "Routing", "ipv6": "IPv6",
    "page_analysis": "Page analysis",
    "dangling_dns": "Dangling DNS records", "infra_routing": "Nameserver and mail server addresses",
}


# ── Label → standard ─────────────────────────────────────────────────────────

_STANDARD = {
    "SPF policy": "RFC 7208", "SPF lookup count": "RFC 7208 §4.6.4",
    "DMARC policy": "RFC 9989 §4.7", "DMARC sp": "RFC 9989 §4.7", "DMARC np": "RFC 9989 §4.7", "DMARC pct": "RFC 9989 Appendix A.6",
    "DMARC testing mode": "RFC 9989 §4.7",                 # 3.5.87
    "DMARC rua reporting": "RFC 9989 §4.7, RFC 9990", "DMARC alignment": "RFC 9989 §4.4, §4.7",
    "MX targets not CNAMEs": "RFC 2181 §10.3", "MX targets are hostnames": "RFC 5321 §5.1",
    "MTA-STS": "RFC 8461", "TLS-RPT": "RFC 8460",
    "DANE TLSA on MX": "RFC 7672", "STARTTLS-MX": "RFC 3207; RFC 8996",
    "Mail server certificates": "RFC 8461 §4; RFC 7672",
    "Mail server password login": "RFC 4954 §4",            # 3.5.86
    "Mail client settings": "RFC 6186; RFC 8314 §4.5.2",    # 3.5.86
    "DKIM (common selectors)": "RFC 6376", "DKIM key strength": "RFC 8301",
    "BIMI": "draft-brand-indicators-for-message-identification (IETF Internet-Draft)",
    "DNSSEC": "RFC 4033", "DNSSEC TLD signed": "RFC 4033",
    "CAA records": "RFC 8659",
    # 3.5.67
    "CAA account binding": "RFC 8657 §3", "Encrypted Client Hello": "RFC 9849; RFC 9848",
    "Secure renegotiation": "RFC 5746", "Password form method": "CWE-598; OWASP ASVS V8.3.1",
    "Global Privacy Control": "W3C Global Privacy Control §4", "Link names": "WCAG 2.2 SC 2.4.4, 4.1.2",
    "Button names": "WCAG 2.2 SC 4.1.2", "Frame titles": "WCAG 2.2 SC 4.1.2", "Page heading": "WCAG 2.2 SC 1.3.1, 2.4.1",
    "Nameserver count": "RFC 1034 §4.1; RFC 2182", "Authoritative delegation": "RFC 1034 §4.2",
    "NS not open resolver": "RFC 5358",
    "IPv6": "RFC 8200",
    "IPv4 RPKI": "RFC 6480", "IPv6 RPKI": "RFC 6480",
    "ROA maxLength": "RFC 9319 (BCP 185)",                  # 3.5.87
    # 3.5.90
    "Unregistered domains in records": "RFC 7208 §5; RFC 9989 §4.7; RFC 8460 §3",
    "Certificate trusted by Chrome": "Chrome Root Program Policy",
    "Wildcard certificate": "NSA, Avoid Dangers of Wildcard TLS Certificates (2021)",
    "DHE key exchange": "RFC 9325 §4.5; RFC 7919",
    "Mail server legacy TLS": "RFC 8996; RFC 7465", "Mail server certificate key": "RFC 9325 §4.5",
    "Mail server software": "Microsoft Lifecycle Policy", "Mail server version shown": "OWASP WSTG-INFO-02",
    "CSP form-action": "CSP Level 3", "CSP delivery": "CSP Level 3",
    "Password paste allowed": "NIST SP 800-63B §3.1.1.2", "Source maps": "OWASP WSTG-INFO-05",
    "DNSSEC zone listing": "RFC 5155; RFC 9276", "CAA wildcard rule": "RFC 8659 §4.3",
    "IPv4 IRR/RIS": "RFC 7454", "IPv6 IRR/RIS": "RFC 7454",
    "TLS connection": "RFC 8446", "TLS 1.3": "RFC 8446",
    "Certificate lifetime": "CA/B Forum BR", "Certificate renewal": "CA/B Forum BR",
    "Certificate name match": "RFC 9110 §4.3", "Cert covers www variant": "RFC 9110 §4.3",
    "Cert chain completeness": "RFC 8446 §4.4.2", "SSL Labs grade": "SSL Labs",
    "HSTS": "RFC 6797", "HSTS max-age": "RFC 6797 §6.1.1",
    "HSTS includeSubDomains": "RFC 6797 §6.1.2", "HSTS preload": "hstspreload.org",
    "HSTS on www and apex": "RFC 6797 §8.1",               # 3.5.86
    "HTTP version": "RFC 9113, 9114", "HTTP→HTTPS redirect": "RFC 6797 §7.2",
    "HTTP→HTTPS on www and apex": "RFC 6797 §7.2",          # 3.5.87
    "Redirect first-hop hygiene": "RFC 6797", "www and apex resolve": "MDN",
    "Connection reliability": "RFC 9293 §3.5.2",   # 3.5.73: what a reset is; no standard sets a limit
    "www and apex unified": "MDN",
    "Server header": "RFC 9110 §10.2.4", "X-Powered-By absent": "OWASP Secure Headers",
    "Server clock accuracy": "RFC 9110 §6.6.1",
    "Clickjacking protection": "CSP Level 3", "X-Content-Type-Options": "WHATWG Fetch",
    "Referrer-Policy": "W3C Referrer Policy", "Permissions-Policy": "W3C Permissions Policy",
    "Cross-Origin-Opener-Policy": "WHATWG HTML", "Cross-Origin-Resource-Policy": "WHATWG Fetch",
    "X-XSS-Protection deprecated": "OWASP Secure Headers",
    "CSP script-src safety": "CSP Level 3", "CSP Trusted Types": "W3C Trusted Types",   # 3.5.93
    "Cookie Secure": "RFC 6265", "Cookie HttpOnly": "RFC 6265",
    "Cookie SameSite": "RFC 6265bis", "Cookie name prefixes": "RFC 6265bis",
    "Cache-Control on cookie responses": "RFC 9111 §3, §5.2.2",
    "security.txt": "RFC 9116",
    "Default error page": "OWASP WSTG",
    "CORS configuration": "WHATWG Fetch",
    "Subresource Integrity": "W3C SRI", "Mixed content (in-page)": "W3C Mixed Content",
    "Known-vulnerable libraries": "OWASP Top 10 A06:2021; retire.js",
    "Known exploited vulnerabilities": "CISA Known Exploited Vulnerabilities catalog",
    "Third-party scripts": "W3C SRI; OWASP Third-Party JavaScript Management",
    "Image alt text": "WCAG 2.2 SC 1.1.1", "Form labels": "WCAG 2.2 SC 1.3.1, 4.1.2",
    # 3.5.35
    "SPF address ranges": "RFC 7208 §5.6", "DKIM testing mode": "RFC 6376 §3.6.1",
    "DKIM hash algorithm": "RFC 8301 §3.1", "NSEC3 parameters": "RFC 9276",
    "Forms submit over HTTPS": "OWASP ASVS V9.1.1", "Script source domains": "OWASP Third-Party JavaScript Management",
    "Page zoom allowed": "WCAG 2.2 SC 1.4.4", "Page title": "WCAG 2.2 SC 2.4.2",
    "SPF single record": "RFC 7208 §3.2",
    "SPF mechanisms": "RFC 7208 §4.6.4, §5.5",
    "DMARC single record": "RFC 9989 §4.10",
    "DMARC external reports": "RFC 9990 §4",
    "SPF record size": "RFC 7208 §3.4", "DMARC failure reports": "RFC 9991",
    "SPF syntax": "RFC 7208 §4.6.1", "DMARC tags": "RFC 9989 §4.7, §4.8", "NS targets not CNAMEs": "RFC 2181 §10.3",
    "Private addresses in DNS": "RFC 6890; RFC 1918", "HTTPS redirect permanent": "RFC 9110 §15.4",
    "Debug headers": "Symfony, Laravel Debugbar and ASP.NET documentation", "Character encoding": "WHATWG HTML §4.2.5.4",
    "Cookie Domain scope": "RFC 6265 §4.1.2.3; OWASP Session Management Cheat Sheet",
    "Compression": "RFC 9110 §8.4", "Privacy policy link": "Cal. Bus. & Prof. Code §22577 (CalOPPA)",
    "Change-password URL": "W3C A Well-Known URL for Changing Passwords",
    "MX hosts resolve": "RFC 5321 §5.1",
    "MX reverse DNS": "M3AAWG; RFC 1912 §2.1",
    "MX reverse DNS matches": "M3AAWG; RFC 1912 §2.1",
    "Null MX on no-mail domain": "RFC 7505; M3AAWG",
    "MTA-STS policy MX match": "RFC 8461 §4.1, §5",
    "MTA-STS max_age": "RFC 8461 §3.2",
    "Dangling CNAME": "RFC 1034; OWASP WSTG-CONF-10",
    "Wildcard DNS": "RFC 4592",
    "CAA allows current CA": "RFC 8659 §4.2; CCADB CAA identifiers",
    "DNSSEC algorithm": "RFC 9904; RFC 9905 §2",
    "DNSSEC DS digest": "RFC 9904; RFC 9905",
    "Nameserver delegation match": "RFC 1034 §4.2.2",
    "Nameserver SOA serials": "RFC 1996; IANA name server requirements",
    "DNSSEC signature expiry": "RFC 4034 §3.1.5", "DNSSEC RSA key size": "NIST SP 800-131A Rev. 2",
    "DNSSEC CDS/CDNSKEY": "RFC 7344, 8078", "Nameservers over TCP": "RFC 7766 §5",
    "Nameserver EDNS": "RFC 6891",
    "SOA timers": "RFC 1912 §2.2; RFC 2308 §5",
    "Nameservers on IPv6": "RFC 3901",
    "Nameserver networks": "RFC 2182 §3.1",
    "Nameserver RPKI": "RFC 6480; RFC 6811",
    "Mail servers on IPv6": "RFC 8200",
    "Mail server RPKI": "RFC 6480; RFC 6811",
    "HTTPS DNS record": "RFC 9460",
    "Legacy TLS disabled": "RFC 8996",
    "Forward secrecy": "RFC 9325 §4.1",
    "Obsolete ciphers": "RFC 7465; RFC 9325 §4.1",
    "TLS 1.2 CBC ciphers": "RFC 9325 §4.2; RFC 7366",
    "Post-quantum key exchange": "RFC 10024; NIST FIPS 203",
    "Certificate key size": "CA/B Forum BR §6.1.5",
    "Certificate signature": "CA/B Forum BR §7.1.3.2",
    "Certificate CA key": "Chrome Root Program, December 3, 2026",
    "CSP object-src": "CSP Level 3",
    "CSP base-uri": "CSP Level 3",
    "security.txt location": "RFC 9116 §3",
    "security.txt Canonical": "RFC 9116 §2.5.2",
    "HPKP absent": "RFC 7469 (obsolete)",
    "Expect-CT absent": "RFC 9163",
    "Page language declared": "WCAG 2.1 SC 3.1.1",
}


# ── Per-check explanation ────────────────────────────────────────────────────
# EXPLANATIONS is written per topic, and a topic often spans several checks
# ("TLS" covers protocol versions and five certificate checks). Where the
# topic text would not describe a check, the check gets its own three
# sentences here: what it is, why it matters, how to fix it.

_CHECK_TEXT = {
    "SPF lookup count": (
        "Evaluating an SPF record may trigger at most 10 DNS lookups, and the lookups inside included records count too: an include: whose record includes other domains in turn uses a lookup for each of them.",
        "Email systems stop checking an SPF record that needs more than 10 DNS lookups and give it a permanent error (permerror, RFC 7208 §4.6.4), which DMARC (RFC 9989) counts as an SPF failure. Email you send then has to pass on DKIM alone; without DKIM it's more likely to land in spam or be rejected, and email pretending to be from you is harder to tell apart.",
        "Remove include: entries that are no longer used, or replace them with the provider's IP ranges (which you then have to keep up to date). Check what each include: pulls in, since one provider's record often includes several more."),
    # 3.5.48
    "Nameserver count": (
        "How many authoritative nameservers your domain lists. RFC 1034 §4.1: \"we require every zone to be available on at least two servers\".",
        "With one nameserver, any outage of that server, its network or its provider makes your domain disappear: your website, email and everything else stop working until it's back.",
        "Add a second nameserver, ideally on a different network. Managed DNS providers give you several; list them all at your registrar."),
    "Authoritative delegation": (
        "Each nameserver listed for your domain at the registry must answer authoritatively for it (RFC 1034 §4.2).",
        "Resolvers pick among your listed nameservers, so lookups that reach one that doesn't answer for your domain fail or are delayed, and some visitors can't reach your website or send you email. This usually happens after a move to a new DNS provider, when the old servers stay listed at the registrar.",
        "At your registrar, list only the nameservers that serve your zone now, or set up the zone again on the server that's missing it."),
    "NS not open resolver": (
        "An authoritative nameserver should answer only for your own domains. One that also looks up any domain for anyone is an open resolver (RFC 5358, BCP 140).",
        "Attackers send it small lookups with a forged source address, and it sends much larger answers to their victim (DNS amplification), so your server takes part in attacks on others and its network may block or limit it. An open resolver is also a target for cache poisoning.",
        "Turn off recursion on the nameserver, or limit it to your own network (in BIND, recursion no; or allow-recursion { your networks; };). Managed DNS providers don't offer recursion on their authoritative servers."),
    # 3.5.49
    "IPv6": (
        "Your website's domain should have an IPv6 address (an AAAA record) that is routed on the internet, as well as an IPv4 one.",
        "More and more networks, mobile ones especially, give users IPv6 first, and some reach IPv4-only sites only through translation (NAT64), which is slower and less reliable. An AAAA record whose address isn't routed is worse than none: clients that try IPv6 first wait for it to fail before falling back to IPv4, or don't reach you at all.",
        "Turn on IPv6 with your hosting or CDN provider and publish the AAAA record it gives you, for both yourdomain.com and www. If an AAAA record points at an address that isn't routed, remove it until IPv6 works."),
    # 3.5.50
    "TLS 1.3": (
        "The highest TLS version your site agrees to. TLS 1.3 (RFC 8446) is current; TLS 1.2 is still acceptable.",
        "TLS 1.3 removed the older ciphers and key exchanges with known weaknesses, makes forward secrecy mandatory and connects faster, in one round trip. With TLS 1.2 those protections depend on how the server is configured, and TLS 1.0 and 1.1 \"MUST NOT be used\" (RFC 8996).",
        "Turn on TLS 1.3 in your web server or CDN; current nginx, Apache, IIS (Windows Server 2022 or later), Caddy and the major CDNs support it."),
    # 3.5.51
    "Server header": (
        "The Server response header names your web server software, and sometimes its version. RFC 9110 §10.2.4 says servers \"SHOULD NOT generate a Server header field containing needlessly fine-grained detail\".",
        "A version number tells anyone scanning the internet which known vulnerabilities apply to your server, so attackers can pick their tools without probing. A CDN or proxy naming itself (Server: cloudflare) is fine; your own server's name and version are what help an attacker.",
        "Turn off the version: ServerTokens Prod in Apache, server_tokens off in nginx, removeServerHeader in IIS 10 or later."),
    "X-Powered-By absent": (
        "X-Powered-By names the framework or language behind your site, often with its version, such as PHP/8.1.2 or ASP.NET.",
        "It tells attackers which known vulnerabilities to try, and does nothing for your visitors. Most frameworks send it by default.",
        "Remove it: expose_php = Off in php.ini, app.disable('x-powered-by') in Express, or remove it under HTTP Response Headers in IIS."),
    "CSP script-src safety": (
        "The script-src directive of your Content-Security-Policy (CSP Level 3) lists which scripts browsers may run on your pages.",
        "If an attacker finds a way to inject a script into your page (cross-site scripting), a strict script-src stops the browser running it. Without one, the script can steal your visitors' sessions, read what they type and act as them. 'unsafe-inline', wildcards and report-only policies leave that open. It only matters once a page has an injection bug, which a passive audit can't see, so this is Medium.",
        "Use a nonce or hash for each script, with 'strict-dynamic', for example script-src 'nonce-<random per page>' 'strict-dynamic'; object-src 'none'; base-uri 'none'. Test with Content-Security-Policy-Report-Only first, then switch to enforcing."),
    # 3.5.93
    "CSP Trusted Types": (
        "require-trusted-types-for 'script' in a Content-Security-Policy turns on Trusted Types: the page's own "
        "scripts can no longer pass plain text to the browser features that turn text into HTML or script "
        "(innerHTML, eval and the like), only values made by a policy the site defines.",
        "Many injection bugs are in a page's own scripts: a script copies text from the address or a message "
        "into the page as HTML. A script-src policy doesn't stop those, because the script doing it is allowed "
        "to run. Trusted Types does, which is why Google requires it on its sign-in pages. It takes work to "
        "adopt, so it's optional.",
        "Add require-trusted-types-for 'script' to a Content-Security-Policy-Report-Only header first, fix what "
        "the reports show, then move it to the enforcing header."),
    # 3.5.52
    "Cookie Secure": (
        "The Secure attribute tells browsers to send a cookie only over HTTPS (RFC 6265 §4.1.2.5).",
        "Without it, a browser sends the cookie on any plain-HTTP request to your site, for example when a visitor types your name before HSTS is cached, and anyone on the network can copy it. A copied session cookie lets them use the visitor's account.",
        "Add Secure to every Set-Cookie header; most frameworks have a setting for it, such as session.cookie_secure in PHP or SESSION_COOKIE_SECURE in Django."),
    "Cookie HttpOnly": (
        "HttpOnly hides a cookie from JavaScript on the page (RFC 6265 §4.1.2.6).",
        "Without it, a script injected into your page (cross-site scripting) can read the cookie and send it to an attacker, who can then use the visitor's session. Session and login cookies should always have it; only a cookie your own scripts must read can go without.",
        "Add HttpOnly to session and login cookies, for example session.cookie_httponly in PHP; Django's SESSION_COOKIE_HTTPONLY is on by default."),
    "Cookie SameSite": (
        "SameSite tells browsers whether to send a cookie on requests that start on other sites: Strict (never), Lax (only when a visitor follows a link) or None (always, and Secure is then required) (RFC 6265bis).",
        "Without a usable value, browsers that don't default to Lax send the cookie with requests another site triggers, so a page elsewhere can make a visitor's browser act on your site as them (cross-site request forgery).",
        "Set SameSite=Lax on session cookies, or Strict where links from other sites never need the session; use None, with Secure, only for cookies that must work inside other sites."),
    "Cookie name prefixes": (
        "A cookie named __Host- must have Secure, Path=/ and no Domain; one named __Secure- must have Secure (RFC 6265bis).",
        "Browsers refuse to set a prefixed cookie that breaks these rules, so whatever relies on it, such as a login, may not work. Set correctly, the prefix stops a sibling subdomain or a plain-HTTP page from overwriting the cookie.",
        "Add the missing attributes, or rename the cookie without the prefix."),
    "Default error page": (
        "Vendor Audit requests a made-up address on your site to see the error page your server returns.",
        "Web servers' built-in error pages name the software, and often its exact version, so anyone can learn which known vulnerabilities apply to your server without sending an attack.",
        "Set a custom error page: error_page 404 /404.html in nginx, ErrorDocument 404 /404.html in Apache, httpErrors in IIS, <error-page> in Tomcat. Also hide the version in the Server header."),
    # 3.5.52
    "CORS configuration": (
        "CORS headers (Access-Control-Allow-Origin and Access-Control-Allow-Credentials, WHATWG Fetch) tell browsers which other sites may read your site's responses.",
        "If your site trusts any origin, the 'null' origin, or echoes back whatever origin asks, a page on an attacker's site can read what your site returns to a visitor, and with credentials allowed, what it returns to a logged-in one: account details, messages, tokens. Browsers refuse a wildcard with credentials, but sending it shows the server is set up to share logged-in data with other sites.",
        "List the exact origins that need access, check each request's Origin against that list, and send it back only on a match, with Vary: Origin. Never trust null, and never combine * with credentials."),
    "MX targets not CNAMEs": (
        "Each MX record must point to a host name with its own A or AAAA records, not to an alias (a CNAME). RFC 2181 §10.3 says the name in an MX record \"must not be an alias\".",
        "Most mail servers follow the CNAME anyway, but not all do, so some email sent to you can be delayed or bounced back to its sender, and you won't see it happen. RFC 2181 §10.3 also notes that a CNAME costs extra DNS lookups on every delivery, because the server's address can't come back with the MX answer.",
        "Change the MX record to point at the name the CNAME leads to, which dig CNAME mail.yourdomain.com shows. For example, if mail.yourdomain.com is a CNAME for yourdomain-com.mail.protection.outlook.com, use the second name as the MX target. Your email provider's setup page gives the exact host name."),
    "MX targets are hostnames": (
        "Each MX record must name a host, not hold an IP address. RFC 5321 §5.1 says the MX record \"MUST contain a domain name\" that returns at least one address record (A or AAAA) when looked up.",
        "Mail servers treat what's in the MX record as a host name, so an IP address such as 192.0.2.10 is looked up as one, nothing is found, and that MX record can't be used. If it's your only MX record, sending servers must treat that as an error (RFC 5321 §5.1), so email sent to you bounces back to its senders, and you aren't told.",
        "Give the mail server a host name, such as mail.yourdomain.com, with an A record for its address (or AAAA for IPv6), and point the MX record at that name. If your email provider runs the server, use the host name from its setup page."),
    "DANE TLSA on MX": (
        "DANE (RFC 7672) publishes a fingerprint of each mail server's certificate in a TLSA record, in DNS signed with DNSSEC.",
        "A sending server that checks DANE \"MUST NOT deliver mail via the corresponding host unless a TLS session is negotiated\" (RFC 7672 §2.2.3), and checks the certificate against your TLSA record, so email sent to you can't be downgraded to an unencrypted connection or handed to an impostor server. It only works with DNSSEC (RFC 7672 §10). MTA-STS covers the same risk without DNSSEC, which is why no TLSA record is only Info.",
        "Sign your zone with DNSSEC, then publish a TLSA record for each MX host at _25._tcp.<mx host>, usually 3 1 1 (a SHA-256 hash of the server's public key). If a provider such as Microsoft 365 runs your email, check whether it supports DANE; otherwise use MTA-STS."),
    "Mail server certificates": (
        "Each mail server presents a certificate when a sending server starts STARTTLS. With a deep scan, Vendor Audit checks that it validates against the public certificate authorities and isn't near expiry.",
        "Most sending servers accept any certificate, but under MTA-STS in enforce mode they must refuse delivery when it doesn't validate (RFC 8461 §5), so email sent to you is delayed and then bounced. A server with a DANE TLSA record is checked against that record instead (RFC 7672), so a self-signed certificate is fine there.",
        "Install a certificate from a public certificate authority on each mail server and renew it automatically, as for your website. If a provider runs your email, this is its responsibility."),
    "DMARC alignment": (
        "DMARC alignment (RFC 9989 §4.4) decides how closely the domain that passed SPF or DKIM must match the domain in the visible From address. Relaxed, the default, accepts any subdomain of your domain: email signed by mail.yourdomain.com passes for yourdomain.com. Strict (adkim=s, aspf=s) requires the exact domain.",
        "Relaxed alignment suits most domains. Its risk is that anyone who controls DNS for one of your subdomains, such as a vendor you've handed a subdomain to or someone who takes over a forgotten one, can send email from your main domain that passes DMARC (RFC 9989 §11.8). Strict alignment closes that gap. The cost is that services sending email for you often use a subdomain, for bounces (bounce.yourdomain.com) or for DKIM signing (em.yourdomain.com); under strict alignment that half of the check fails for email you send through them, and if neither half passes, DMARC fails and the email can land in spam or be rejected.",
        "Nothing to fix for most domains. Keep control of your subdomains' DNS: don't hand a subdomain's DNS to a vendor unless you need to, and remove records for subdomains you no longer use. If you want strict alignment, first read your DMARC reports to confirm that every service sending your email passes SPF or DKIM for your exact domain, then add adkim=s, aspf=s, or both, to your DMARC record."),
    # 3.5.86
    "Mail server password login": (
        "A mail server lists the ways it accepts a login in its reply to EHLO. With a deep scan, Vendor Audit "
        "records the ones each MX host offers before STARTTLS has encrypted the connection.",
        "PLAIN and LOGIN send the password itself. Offered before encryption, an email app set up to connect "
        "without TLS sends it where anyone on the network can read it. RFC 4954 §4: server sites \"SHOULD NOT "
        "use any configuration which permits a plaintext password mechanism without such a protection mechanism "
        "against password snooping\".",
        "Set the mail server to offer login only after STARTTLS (in Postfix, smtpd_tls_auth_only = yes; in "
        "Exchange, offer basic authentication only after TLS on the receive connector). Email apps should send "
        "through the submission ports, 465 or 587, not port 25. If a provider runs your email, this is its "
        "setting."),
    "Mail client settings": (
        "SRV records such as _imaps._tcp and _submissions._tcp tell email apps which servers and ports to use "
        "for your domain's mail (RFC 6186). Most domains have none: their provider's own setup does this job.",
        "Ports encrypted from the start (Implicit TLS: 465 for sending, 993 for IMAP, 995 for POP) can't be "
        "talked into an unencrypted connection. Ports that start unencrypted and switch with STARTTLS (587, 143, "
        "110) can, if an attacker on the network blocks the switch and the app carries on. RFC 8314 §4.5.2: "
        "providers \"SHOULD advertise servers that support Implicit TLS in preference to servers that support "
        "cleartext and/or STARTTLS operation\".",
        "Publish SRV records for the encrypted ports, for example _submissions._tcp (port 465) and _imaps._tcp "
        "(port 993), pointing at your mail server. If you keep records for 587 or 143, give the encrypted ones "
        "the lower priority number."),
    "STARTTLS-MX": (
        "STARTTLS (RFC 3207) upgrades the connection between mail servers to an encrypted (TLS) one. With a deep scan, Vendor Audit connects to each MX host on port 25 and records the TLS version it negotiates.",
        "Without STARTTLS, email sent to you crosses the internet unencrypted, so anyone on the path can read or change it. TLS 1.0 and 1.1 are retired: RFC 8996 says they \"MUST NOT be used\". TLS 1.3 (RFC 8446) is the current version.",
        "Turn on STARTTLS with TLS 1.2 and 1.3 on every MX host, and turn off TLS 1.0 and 1.1. If a provider runs your email, this is its setting, not yours; a host that fails this may be an old server still listed in your MX records."),
    "DKIM (common selectors)": (
        "DKIM keys are published at <selector>._domainkey.yourdomain.com, and each sending service picks its own selector name. Vendor Audit looks up the names common services use, such as google (Google Workspace), selector1 and selector2 (Microsoft 365) and k1 (Mailchimp).",
        "There's no way to list a domain's selectors from outside, so a key that isn't found may just use another name. If you don't sign with DKIM at all, email you send that is forwarded fails DMARC, because SPF doesn't survive forwarding, and can be sent to spam or rejected. RFC 9989 §7.4 says a domain at p=reject must sign its email with DKIM for this reason.",
        "Check each service that sends email for you (your mailbox provider, newsletter, CRM, helpdesk, billing) and turn on DKIM signing in its settings; it shows the selector and key to publish. Your DMARC reports show which selectors sign your email."),
    "DKIM key strength": (
        "A DKIM signing key should be RSA of at least 2048 bits, or Ed25519 (RFC 8463). RFC 8301 §3.2 says signers \"SHOULD use RSA keys of at least 2048 bits\".",
        "Anyone who factors your RSA key can sign email that passes DKIM as yours. Keys of 512 bits have been factored in practice, and mail servers \"MUST NOT consider signatures using RSA keys of less than 1024 bits as valid\" (RFC 8301 §3.2), so email signed with one fails DKIM. 1024-bit keys are still accepted but are below the recommendation, and NIST SP 800-131A has disallowed them for new signatures since 2014.",
        "Generate a 2048-bit RSA key under a new selector, switch signing to it, then remove the old selector's record. If a provider signs for you, use its option for a 2048-bit key. Use an Ed25519 key only alongside an RSA one: many large email providers, Microsoft 365 among them, don't check Ed25519 signatures yet."),
    "IPv4 IRR/RIS": (
        "RIPE's Routing Information Service (RIS) collects route announcements from hundreds of networks. This checks that it sees your website's address prefix announced by the network that holds it. The Internet Routing Registry (IRR) isn't consulted; the RPKI checks cover route origin.",
        "A prefix that route collectors don't see announced by its own network is either badly announced, so parts of the internet can't reach your site, or announced by someone else, so traffic for your site can go astray.",
        "Ask your hosting or network provider to check how the prefix is announced. If the addresses are yours, check your BGP configuration and route objects."),
    "Certificate lifetime": (
        "How long the site's TLS certificate is valid, from issue to expiry.",
        "A long-lived certificate usually means renewal is done by hand, and a stolen key stays useful for longer. The maximum lifetime public CAs may issue drops to 100 days on March 15, 2027 and to 47 days on March 15, 2029 (CA/Browser Forum Ballot SC081v3), so manual renewal will soon mean doing it every few weeks, and one missed renewal makes browsers block your site.",
        "Issue certificates through an automated client (ACME) with a lifetime of 90 days or less, or put your "
        "site behind a CDN or managed hosting provider that issues and renews certificates for you. If one "
        "already serves your site, switch to its managed certificates instead of one you uploaded."),
    "Certificate renewal": (
        "How much of the certificate's lifetime is left.",
        "Automated renewal replaces a certificate well before it expires. One that is nearly spent suggests renewal is manual or has failed, and once it expires, browsers block your site with a full-page warning.",
        "Renew the certificate now, then automate renewal so it happens well before expiry, or put your site "
        "behind a CDN or managed hosting provider that renews certificates for you."),
    "Certificate name match": (
        "The certificate must list the name the visitor asked for.",
        "When it doesn't, browsers show a full-page warning in place of your site, and apps and scripts refuse to connect, unless the certificate covers the other form of the name (www or bare), which browsers quietly accept.",
        "Reissue the certificate with every name the site answers on."),
    "Cert covers www variant": (
        "The certificate should cover both the bare domain and its www form.",
        "A visitor who types the form that isn't covered gets a certificate warning before your redirect can run, because the encrypted connection is set up first.",
        "Reissue the certificate with both names."),
    "Cert chain completeness": (
        "The server should send its certificate together with the intermediate certificates that link it to a trusted root.",
        "Browsers usually fetch or remember a missing intermediate, so your site looks fine in them, but apps, scripts, API clients and some devices can't, and refuse to connect. RFC 8446 §4.4.2 has the server send the chain itself.",
        "Install the full chain file from the certificate authority, not only the site's own certificate."),
    "SSL Labs grade": (
        "Qualys SSL Labs grades a server's TLS setup from A+ to F.",
        "The grade reflects protocol versions, cipher suites and known weaknesses that this audit does not test one by one.",
        "Open the SSL Labs report and work through the items it lists, starting with anything that caps the grade."),
    "Redirect first-hop hygiene": (
        "The first redirect from http:// should go to https:// on the same host.",
        "HSTS is remembered per host name, and a browser only sees it on an HTTPS response from that host. If http://yourdomain.com goes straight to https://www.yourdomain.com, browsers never get HSTS for yourdomain.com, so the next visitor who types it starts over plain HTTP again, unprotected. hstspreload.org also requires the same-host redirect first.",
        "Redirect http://<domain> to https://<domain> first, then on to the final address."),
    # 3.5.8: Low, with what has to be true before submitting.
    # 3.5.86
    "HSTS on www and apex": (
        "A browser applies HSTS to the host name that sent the header (RFC 6797 §8.1), and to its subdomains "
        "only with includeSubDomains. So yourdomain.com and www.yourdomain.com each need it, on their first "
        "HTTPS response, even when that response is a redirect to the other.",
        "A visitor who types the form that doesn't send HSTS, or follows an old link to it, gets no protection "
        "on that name: their first plain-HTTP request can be intercepted on the network and they can be kept on "
        "an unencrypted copy of your site.",
        "Send the same Strict-Transport-Security header from both forms, including on the redirect from one to "
        "the other. Adding includeSubDomains on the bare domain also covers www, once a visitor has been there."),
    "HSTS preload": (
        "The HSTS preload list is built into Chrome, Firefox, Safari and Edge: a domain on it is HTTPS-only from a browser's very first visit.",
        "Without it, the first visit, and any visit after the HSTS header has expired, can be intercepted before the header is ever seen.",
        "First make sure every subdomain, including internal and legacy names, works over HTTPS. Then send Strict-Transport-Security: max-age=31536000 or more; includeSubDomains; preload, redirect http:// to https:// on the same host, and submit at hstspreload.org. Leaving the list takes months, so don't submit while any subdomain still needs plain HTTP."),
    "www and apex resolve": (
        "The bare domain and its www form should both have DNS records.",
        "Visitors who type the missing form, or follow a link or business card that uses it, get a DNS error, as if your site didn't exist.",
        "Publish A or AAAA records (or a CNAME for www) for the missing form, and redirect it to the other with a 301 (MDN, Choosing between www and non-www URLs)."),
    "www and apex unified": (
        "The bare domain and its www form should end at the same site: MDN's guidance is to pick one as canonical.",
        "When both serve your site separately, search engines see two copies and split your ranking between them, visitors' logins and cookies don't carry over from one to the other, and a change made on one may not show on the other.",
        "Redirect one form to the other with a 301, or serve both with <link rel=\"canonical\"> naming the same one on each (MDN, Choosing between www and non-www URLs)."),
    "HSTS max-age": (
        "max-age tells browsers how many seconds to keep using HTTPS only for the site.",
        "A short value lapses between visits, and the first visit after it lapses can be intercepted before the header is seen again. 180 days is the common minimum, and the preload list asks for at least a year.",
        "Set max-age to at least 31536000 (one year); 63072000 (two years) is common."),
    "HSTS includeSubDomains": (
        "includeSubDomains applies the HSTS policy to every subdomain as well.",
        "Without it, an attacker on the network can use a plain-HTTP subdomain to plant cookies for your main site, for example to fix a visitor's session, and your domain can't join the preload list.",
        "Add includeSubDomains once every subdomain, including internal and legacy names, works over HTTPS."),
    "Server clock accuracy": (
        "The Date header shows the server's clock.",
        "A clock that is far off breaks signed tokens such as OAuth and SAML sign-ins, which expire within minutes, as well as certificate checks and the matching of logs between systems, so an incident is harder to piece together.",
        "Run a time-synchronization service (NTP or chrony) on the server."),
    "Clickjacking protection": (
        "X-Frame-Options, or the frame-ancestors directive of a Content-Security-Policy, tells browsers which sites may show this one inside a frame.",
        "Without it another site can load yours invisibly over its own page and trick a visitor into clicking on it: approving a payment, changing a setting or granting a permission while logged in to your site.",
        "Send Content-Security-Policy: frame-ancestors 'none' (or 'self'), and X-Frame-Options: DENY for older browsers."),
    "X-Content-Type-Options": (
        "X-Content-Type-Options: nosniff tells browsers to trust the declared content type of a response.",
        "Without it a browser may guess a response's type, and treat a file someone uploaded to your site (a profile picture, an attachment) as a script or page, which then runs with your site's access.",
        "Send X-Content-Type-Options: nosniff on every response."),
    "Referrer-Policy": (
        "Referrer-Policy controls how much of the current address is sent along when a visitor follows a link to another site.",
        "Full addresses can carry session tokens, password-reset links or search terms; with a weak policy, or none in older browsers, they leak to every site your pages link to or load from. Current browsers default to strict-origin-when-cross-origin.",
        "Send Referrer-Policy: strict-origin-when-cross-origin, or no-referrer."),
    "Permissions-Policy": (
        "Permissions-Policy states which browser features, such as camera, microphone and location, the page and its frames may use.",
        "A feature left open can be requested by any script or embedded frame on your pages, so a compromised ad or widget can ask your visitors for their camera, microphone or location under your site's name.",
        "Send a Permissions-Policy that turns off what the site does not use, for example geolocation=(), camera=(), microphone=()."),
    "Cross-Origin-Opener-Policy": (
        "Cross-Origin-Opener-Policy separates this page from windows that other sites open or that open it.",
        "Without it a site that opens yours, or that yours opens, keeps a handle to the window, which cross-site leak attacks use to learn things about your visitors, such as whether they're logged in.",
        "Send Cross-Origin-Opener-Policy: same-origin."),
    "Cross-Origin-Resource-Policy": (
        "Cross-Origin-Resource-Policy states which sites may load this site's resources.",
        "Without it any site can load your pages and files into its own, and side-channel attacks such as Spectre can then read data from them in the visitor's browser.",
        "Send Cross-Origin-Resource-Policy: same-origin, or same-site when subdomains share resources."),
    "X-XSS-Protection deprecated": (
        "X-XSS-Protection switched on an old browser filter for cross-site scripting. Browsers have since removed that filter.",
        "Where the header is still honored, its filtering mode has itself been used to attack pages, for example to switch off a page's own scripts or leak information from it.",
        "Remove the header or send X-XSS-Protection: 0, and rely on a Content-Security-Policy instead."),
    "Cache-Control on cookie responses": (
        "Whether the response that sets your site's cookies lets shared caches (CDNs, corporate proxies) store it.",
        "A Set-Cookie header does not stop caching (RFC 9111 §7.3). If a shared cache stores the response, it can hand one visitor's session cookie to the next.",
        "Send Cache-Control: private or no-store on responses that set cookies."),
    "Known exploited vulnerabilities": (
        "Whether a software version the site shows is affected by a vulnerability on CISA's Known Exploited "
        "Vulnerabilities (KEV) list: flaws attackers are using against real systems, not just ones that exist.",
        "A version on this list is being attacked now, usually by automated scans of the whole internet, often "
        "within days of the flaw being published. Many are used to break in and install ransomware. U.S. federal "
        "agencies must patch them by a set date; for anyone else, they're the patches to do first.",
        "Update to the fixed version the vendor names for each listed CVE. If you can't update right away, take "
        "the service off the internet or put it behind a VPN until you can."),
    "Known-vulnerable libraries": (
        "The version of each JavaScript library the page loads, read from the script addresses and the page itself, checked against retire.js's list of known vulnerabilities. Scripts are not downloaded, so a library bundled into the site's own files is not seen.",
        "Most of these are cross-site scripting flaws: with the right input, an attacker runs code in visitors' browsers on the site. They are public, with fixes, so they are among the first things attackers try.",
        "Upgrade the library to a version past the listed vulnerabilities, or remove it if nothing uses it."),
    "Third-party scripts": (
        "The other sites your page runs JavaScript from: analytics, tag managers, chat widgets, CDNs.",
        "A script runs with your page's full access: it can read what visitors type and change what they see. Each site listed is part of your supply chain, and a compromise there reaches every visitor to your site.",
        "Remove scripts you don't need, host the rest on your own domain where possible, and pin what stays external with Subresource Integrity and a Content-Security-Policy."),
    # 3.5.67
    "CAA account binding": (
        "CAA records can name the ACME account a CA may issue for, with accounturi= (RFC 8657).",
        "Without it, anyone who controls your DNS or your web server for a few minutes can get a certificate "
        "from a CA your records allow, using their own account, and then impersonate your site. With it, the CA "
        "refuses every account but yours. It's optional, and works only with CAs that support RFC 8657.",
        "Only if you get certificates yourself through ACME: add accounturi=<your account URL> to each issue "
        "record, for example 0 issue \"letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/"
        "12345\". Leave it out where a CDN or hosting provider gets your certificates, or their renewals fail."),
    "Encrypted Client Hello": (
        "Encrypted Client Hello (ECH, RFC 9849) encrypts the start of a TLS connection, including the site's name. "
        "Browsers find its key in the HTTPS DNS record (RFC 9848).",
        "Without it, your visitors' internet provider and any network in between can see which site they open, "
        "even over HTTPS. It's optional.",
        "Turn it on at your CDN or hosting provider if it offers ECH. Running it yourself means publishing an ECH "
        "key in the HTTPS record and serving it from your TLS server."),
    "Secure renegotiation": (
        "Whether the server confirms secure renegotiation (RFC 5746) when a client connects with TLS 1.2.",
        "Servers without it can be open to a 2009 attack (CVE-2009-3555) that lets someone in the network path "
        "add their own data to the start of a visitor's connection, such as a request sent with the visitor's "
        "cookies. Every TLS library has supported the fix since 2010, so a server without it runs very old software.",
        "Update the server's TLS library, or the load balancer or appliance in front of it. TLS 1.3 has no "
        "renegotiation, so connections that use it aren't affected."),
    "Password form method": (
        "A form's method decides how what's typed is sent: POST sends it in the request body, GET puts it in "
        "the address. A form with no method attribute uses GET.",
        "A password sent with GET ends up in server, proxy and CDN logs, in the browser's history, and in the "
        "Referer header sent to other sites the next page loads. HTTPS doesn't prevent any of that.",
        "Add method=\"post\" to the form. If a script sends the form, set method=\"post\" anyway, so a visitor "
        "who submits before the script loads doesn't send the password in the address."),
    "Global Privacy Control": (
        "A site can publish /.well-known/gpc.json with {\"gpc\": true} to state that it honors Global Privacy "
        "Control, a browser signal asking sites not to sell or share a visitor's personal information.",
        "California's privacy regulations and Colorado's privacy law require businesses they cover to honor "
        "opt-out signals like GPC. The file is optional: it doesn't make a site honor GPC, but it tells "
        "visitors and regulators that it does.",
        "If your site honors GPC, publish /.well-known/gpc.json containing {\"gpc\": true, \"lastUpdate\": "
        "\"YYYY-MM-DD\"}."),
    "Link names": (
        "Each link (<a href>) needs text a screen reader can announce: words inside it, an image with alt text, "
        "or aria-label.",
        "A link with none, such as an icon on its own, is announced only as \"link\", so visitors who use a "
        "screen reader can't tell where it goes. WCAG 2.2 requires a name (success criteria 2.4.4 and 4.1.2).",
        "Add text, alt text on the image inside, or aria-label=\"…\" to each link."),
    "Button names": (
        "Each <button> needs a name: text inside it, an image with alt text, or aria-label.",
        "A button with none, such as an icon on its own, is announced only as \"button\", so visitors who use "
        "a screen reader can't tell what it does. WCAG 2.2 requires a name (success criterion 4.1.2).",
        "Add text, or aria-label=\"…\" for an icon button."),
    "Frame titles": (
        "Each <iframe> a visitor can reach needs a title describing what's in it. Hidden frames, such as a tag "
        "manager's, don't count.",
        "Screen readers announce a frame by its title; without one, visitors who use one can't tell a video "
        "from a map or a form before entering it. WCAG 2.2 requires a name (success criterion 4.1.2).",
        "Add title=\"…\" to each iframe."),
    "Page heading": (
        "A top-level heading (<h1>) names the page's main content.",
        "Visitors who use screen readers often move through a page by its headings; without an <h1>, there's "
        "no heading to jump to the main content. WCAG 2.2 doesn't require one, but it lists headings as a way to "
        "meet success criteria 1.3.1 and 2.4.1.",
        "Mark the page's main title as <h1>."),
    "Image alt text": (
        "The alt attribute on <img> describes the image for people who can't see it. An image that is only decoration takes an empty alt=\"\".",
        "Screen readers read the file name, or nothing, for an image without one, so visitors who use one miss what it shows. WCAG 2.2 requires a text alternative (success criterion 1.1.1), and accessibility laws in many places point to WCAG.",
        "Give each meaningful image an alt describing it, and decorative ones alt=\"\"."),
    "Form labels": (
        "Each form field should have a label: a <label> element, or aria-label or aria-labelledby.",
        "Without one, a screen reader announces only \"edit text\", so visitors who use one can't tell what to enter, and voice control can't name the field. WCAG 2.2 requires it (success criteria 1.3.1 and 4.1.2).",
        "Add a <label for=\"…\"> for each field, or an aria-label where a visible label doesn't fit. A placeholder is not a label."),
    "Subresource Integrity": (
        "Subresource Integrity adds a hash to a script or stylesheet tag so the browser can check the file it downloads.",
        "Without it, whoever can change the file on the other host (the provider, or an attacker who breaks into it) can run their code on your pages, with access to everything your visitors type, card details included. The 2018 Ticketmaster breach came through a modified third-party script.",
        "Add integrity= and crossorigin= attributes to tags that load from other origins, or host the files on the site itself."),
    "Mixed content (in-page)": (
        "A page served over HTTPS should load every resource over HTTPS.",
        "A resource loaded over plain HTTP can be read or changed in transit: a replaced script takes over your page, and a replaced image can mislead or track visitors. Browsers block scripts and styles loaded this way, which can break your page, and warn about the rest.",
        "Change the http:// addresses to https://, or host the resource on the site itself."),
    "DMARC rua reporting": (
        "rua= gives an address where email systems send daily DMARC reports: which servers sent email using your "
        "domain, and whether each passed SPF, DKIM and DMARC.",
        "rua= (RFC 9989 §4.7) asks email providers for aggregate reports (RFC 9990): XML summaries, usually sent "
        "once a day, "
        "of who sent email in your name and whether it passed. Without them you're working blind: you can't see "
        "someone sending email in your name, or your own services (a CRM, a helpdesk, a billing system) whose "
        "email is failing and being sent to spam or rejected. That also makes it hard to move safely from p=none "
        "to p=reject, because you can't tell what would break.",
        "Add rua=mailto:<address> to your DMARC record. A DMARC reporting service turns the XML into readable "
        "summaries; many have a free tier. If the address is at another domain, that domain must authorize it "
        "(see \"DMARC external reports\")."),
    # 3.5.58
    # 3.5.62
    "SPF syntax": (
        "Each term in an SPF record is a mechanism (include:, a, mx, ip4:, ip6:, exists:, ptr, all) or a "
        "modifier (redirect=, exp=), written to the syntax RFC 7208 defines.",
        "One misspelled mechanism (inclde:), a malformed address (ip4:10.0.0/24) or a doubled redirect= makes "
        "the whole record invalid. RFC 7208 §4.6.1: \"If there are any syntax errors anywhere in the record, "
        "check_host() returns immediately with the result \"permerror\"\", so SPF fails for every email you send, "
        "and email you send relies on DKIM alone to pass DMARC.",
        "Correct the terms listed under What Vendor Audit found, then check the record with an SPF validator "
        "before publishing it."),
    "DMARC tags": (
        "A DMARC record is a list of tags (p=, sp=, rua=, adkim= and others), each with a fixed set of values "
        "(RFC 9989 §4.7).",
        "Email systems ignore any tag they don't recognize and any value they can't read (RFC 9989 §4.7: "
        "\"unknown tags MUST be ignored\"; §4.8: syntax errors are \"discarded in favor of default values\"). A "
        "misspelled tag or value doesn't cause an error, it just silently doesn't apply, so the record does less "
        "than you think.",
        "Correct or remove the tags listed under What Vendor Audit found. The valid tags are v, p, sp, np, psd, t, "
        "adkim, aspf, rua, ruf and fo."),
    "NS targets not CNAMEs": (
        "Each NS record names a nameserver for your domain. RFC 2181 §10.3: \"The domain name used as the value "
        "of a NS resource record ... must not be an alias.\"",
        "A nameserver name that is a CNAME breaks that rule, and DNS resolvers handle it inconsistently: some "
        "follow the alias, some don't, and some fail the lookup. Lookups for your domain can then fail or be slow "
        "for some visitors, which affects your website, email and everything else on the domain.",
        "List each nameserver by its real name (the target of the CNAME) at your registrar and in your zone's NS "
        "records."),
    "Private addresses in DNS": (
        "Your website's public DNS records (A and AAAA for the domain and www) should point only to addresses "
        "reachable on the internet.",
        "Private-use (10.x, 172.16-31.x, 192.168.x, fc00::/7), loopback and link-local addresses aren't routed on "
        "the internet (RFC 6890 lists them as not global). A public record pointing at one reveals part of your "
        "internal network to anyone who looks, and visitors who get that address can't reach your site. It "
        "usually means an internal record was copied to public DNS by mistake.",
        "Remove the private address from your public DNS, and keep internal names in an internal DNS zone "
        "(split DNS)."),
    "HTTPS redirect permanent": (
        "How http:// sends visitors to HTTPS: a permanent redirect (301 or 308) or a temporary one (302, 303 or "
        "307; RFC 9110 §15.4).",
        "A permanent redirect tells browsers and search engines that the HTTPS address replaces the old one, so "
        "they remember it and go there directly next time. With a temporary one, they keep starting at http://, "
        "and every first request travels unencrypted until HSTS takes over. Google recommends permanent redirects "
        "(301 or 308) for moved addresses.",
        "Change the redirect from http:// to HTTPS to a 301 (or 308) in your web server or CDN settings."),
    "Debug headers": (
        "Debugging tools add headers to every response: Symfony's profiler sends X-Debug-Token and "
        "X-Debug-Token-Link, Laravel Debugbar sends phpdebugbar-id, and ASP.NET debug builds send X-SourceFiles.",
        "These tools are for development. Symfony's documentation says: \"Never enable the profiler in production "
        "environments as it will lead to major security vulnerabilities\". The profiler can show the requests it "
        "recorded, with their headers, cookies and form data, and details of the application's configuration, "
        "which can include secrets. X-SourceFiles reveals the path of files on your server.",
        "Turn off debug mode in production (APP_ENV=prod in Symfony, APP_DEBUG=false in Laravel, a Release build "
        "for ASP.NET), or restrict the debugging tool to your own network."),
    "Character encoding": (
        "A web page should say which character encoding it uses, in the Content-Type header or a <meta charset> "
        "tag within its first 1024 bytes, and that encoding must be UTF-8 (WHATWG HTML §4.2.5.4).",
        "Without a declaration, browsers have to guess the encoding, and a wrong guess garbles accented letters "
        "and other non-ASCII text, including what visitors type into forms. The HTML standard requires a "
        "declaration \"even when all characters are in the ASCII range\", and requires UTF-8.",
        "Add <meta charset=\"utf-8\"> as the first element inside <head>, or send Content-Type: text/html; "
        "charset=utf-8, and save the page as UTF-8."),
    "Cookie Domain scope": (
        "A cookie without a Domain attribute goes only to the host that set it. With Domain=yourdomain.com, the "
        "browser sends it to every subdomain too (RFC 6265 §4.1.2.3).",
        "A cookie shared with all subdomains can be read or overwritten by any of them, so one compromised or "
        "taken-over subdomain (an old marketing site, a forgotten test server) can steal or replace your users' "
        "sessions. OWASP's Session Management Cheat Sheet: \"the Domain attribute should not be set\". Hosting "
        "your site at the bare domain is fine: the problem is only the Domain attribute.",
        "Remove the Domain attribute from your cookies unless they must be shared across subdomains, and name "
        "session cookies with the __Host- prefix, which browsers only accept without one."),
    # 3.5.60
    "SPF record size": (
        "Email systems look up your SPF record with a DNS query for your domain's TXT records, and the answer "
        "holds every TXT record there, including verification codes for other services. RFC 7208 §3.4 says it "
        "\"SHOULD remain small enough\" to fit in one 512-octet DNS packet.",
        "A larger answer needs a fallback to TCP or EDNS. RFC 7208 §3.4 warns that where that fails, because of a "
        "firewall or old software, SPF \"may be silently ignored\", so email you send can fail SPF and is more "
        "likely to land in spam or be rejected.",
        "Remove TXT records you no longer need, such as old domain-verification codes. Then move your ip4: and "
        "ip6: addresses out of your SPF record into a TXT record of their own, and include it, for example: "
        "v=spf1 include:_spf.yourdomain.com include:spf.protection.outlook.com include:thirdpartyservice.com ~all. "
        "Here _spf.yourdomain.com is a TXT record that holds your addresses, for example: "
        "v=spf1 ip4:192.0.2.10 ip4:198.51.100.0/24 ip6:2001:db8::/32 ~all. Each include: counts toward "
        "SPF's limit of 10 DNS lookups."),
    "DMARC failure reports": (
        "ruf= asks email systems to send a failure report for each message that fails DMARC (RFC 9991).",
        "RFC 9991 §7.1: failure reports \"may include PII and non-public information (NPI) from messages that fail "
        "to authenticate\", and can expose the whole message. Sent to another organization, such as a DMARC "
        "reporting service, they hand it the addresses and content of email from your customers and partners, "
        "and of forged email too. Many large providers no longer send them, and aggregate reports (rua=) are the "
        "recommended way to see your DMARC results.",
        "Remove ruf= unless you need message-level reports, or send them to a mailbox in your own domain. If a "
        "service receives them for you, check that its contract covers that data."),
    "Compression": (
        "Web servers can compress pages before sending them (gzip, Brotli or Zstandard, RFC 9110 §8.4), and every "
        "current browser asks for it.",
        "An HTML page usually shrinks to a quarter of its size or less, so an uncompressed page takes longer to "
        "arrive, most noticeably on mobile and slow connections, and uses more of your bandwidth. Google's "
        "Lighthouse flags it as \"Enable text compression\".",
        "Turn on gzip or Brotli for text responses (HTML, CSS, JavaScript, JSON) in your web server or CDN: in "
        "nginx, gzip on; in Apache, mod_deflate; most CDNs have a setting."),
    # 3.5.73
    "Connection reliability": (
        "How many of the audit's ordinary HTTPS requests to your site were reset or got no answer. The audit "
        "makes about a dozen of these, spread over a few seconds.",
        "If your site drops the audit's requests, it probably drops some visitors' too: they see slow pages, or "
        "an error until they reload. It can mean the server, or a firewall or load balancer in front of it, is "
        "overloaded, or is limiting how many connections one address may open.",
        "Check your server's or CDN's error logs around the time of the audit for resets, timeouts or a "
        "connection limit. If you limit connections per address on purpose, leave room for a browser, which "
        "opens up to six at once to one site."),
    "Privacy policy link": (
        "A link from your home page to your privacy policy, found by the word \"privacy\" (or its translation) in "
        "the link's text or address.",
        "California's Online Privacy Protection Act (CalOPPA) requires a commercial website that collects "
        "personal information from California residents to \"conspicuously post\" a privacy policy, which "
        "includes a text link on the home page containing the word \"privacy\" (Cal. Bus. & Prof. Code "
        "§22577(b)). Other privacy laws, such as the GDPR, also expect the policy to be easy to find. Vendor "
        "Audit reads only your home page, so a policy linked from elsewhere isn't seen.",
        "Add a link with the word \"Privacy\" to your home page, usually in the footer, pointing to your privacy "
        "policy."),
    "Change-password URL": (
        "/.well-known/change-password is a standard address that redirects to the page where users change their "
        "password (W3C, \"A Well-Known URL for Changing Passwords\", an Editor's Draft).",
        "Password managers, including those built into Safari, Chrome and Firefox, use it to send users straight "
        "to your change-password page when a password is weak, reused or found in a breach. Without it, users "
        "have to find the page themselves, and fewer of them change the password. It only matters for sites "
        "with accounts.",
        "Redirect /.well-known/change-password (302 or 303) to your change-password page, or to your sign-in "
        "page if users must sign in first."),
    "DMARC np": (
        "np= sets the DMARC policy for subdomains that don't exist in your DNS, such as invoices.yourdomain.com "
        "when you never created it (RFC 9989 §4.7). Without it, they follow sp=, or p= when sp= isn't set.",
        "Made-up subdomains are a favorite for spoofing: they look official, and nobody watches them. An np= "
        "weaker than your other policy lets their email through: np=none delivers it, and np=quarantine sends it "
        "to spam where reject would refuse it.",
        "Remove np=, so subdomains that don't exist follow sp= or p=, or set np=reject."),
    # 3.5.87
    "ROA maxLength": (
        "A Route Origin Authorization (ROA) says which network may announce an address range, and its maxLength "
        "how long a prefix within it that network may announce. This checks the ROAs behind your website's "
        "routes, as RIPEstat reports them.",
        "A maxLength longer than the prefix actually announced authorizes more-specific prefixes nobody "
        "announces. Someone can announce one of them with your network's number as the origin: route checks "
        "pass it, and because the more-specific prefix wins, your traffic goes to them (a forged-origin "
        "sub-prefix hijack). RFC 9319 (BCP 185): operators \"SHOULD use 'minimal ROAs' that authorize only those "
        "IP prefixes that are actually originated in BGP\".",
        "Ask whoever manages your addresses' ROAs (often the hosting or network provider) to set maxLength to "
        "the announced prefix length, or to issue one ROA per prefix announced. A DDoS protection service that "
        "announces more-specific prefixes during an attack is the usual exception; RFC 9319 describes how to "
        "cover it."),
    # 3.5.90
    "Unregistered domains in records": (
        "The domains your SPF record names (include:, a:, mx:, exists:, redirect=) and the domains of the report "
        "addresses in your DMARC, TLS-RPT and CAA records. This looks up whether each one exists. Your MX hosts "
        "and nameservers are checked the same way, under their own checks.",
        "A domain that doesn't exist was never registered, or has expired, and anyone can register it. Whoever "
        "registers a domain your SPF record names can list their own servers in it, and their email then passes "
        "SPF, and DMARC, as yours. Whoever registers a report address's domain receives your reports, which list "
        "the servers that send email in your name.",
        "Remove the name from the record, or correct a mistyped one. If it belongs to a service you still use, "
        "ask the service for its current name."),
    "Certificate trusted by Chrome": (
        "Chrome trusts a certificate only when its chain ends at a root in the Chrome Root Store, and for some "
        "roots only when the certificate was issued before a set date (by its earliest Certificate "
        "Transparency timestamp). Chrome distrusts a CA this way, or removes its roots, after it fails to meet "
        "the Chrome Root Program Policy, and phases old roots out the same way. This checks your certificate's "
        "chain against a copy of the Chrome Root Store that ships with Vendor Audit.",
        "Chrome, Edge and other Chromium browsers show a full-page warning instead of your site. Other "
        "browsers may still trust it, so it can look fine when you test in one of them.",
        "Get a new certificate from a CA that Chrome trusts. If a CDN or hosting provider issues your "
        "certificate, ask it to reissue from a current root."),
    "Wildcard certificate": (
        "A wildcard certificate (*.example.com) is valid for every name one level under your domain.",
        "Every server that holds the certificate's private key can pose as any of those names, so one "
        "compromised server, such as a test or marketing site, can impersonate your login or mail pages. The "
        "NSA advises against wildcards for this reason. They're common and often the practical choice, which "
        "is why this is Info.",
        "Where you can, use certificates that list each host name, issued automatically (ACME), and keep "
        "wildcard keys on as few servers as possible."),
    "DHE key exchange": (
        "Finite-field Diffie-Hellman (DHE) is an older TLS 1.2 key exchange. Its strength depends on the size of "
        "the group the server sends. This asks the server, in one connection, for a DHE cipher suite and reads "
        "the group's size; no keys are exchanged.",
        "RFC 9325 §4.5: \"DH key lengths of at least 2048 bits are REQUIRED.\" Groups of 1024 bits or less can be "
        "broken by an attacker with nation-state computing power, which then decrypts recorded connections "
        "that used them (Logjam, 2015). Clients that offer DHE are mostly old software.",
        "Offer only ECDHE key exchange, as Mozilla's intermediate configuration does, or set a 2048-bit or "
        "larger group from RFC 7919 (ffdhe2048)."),
    "Mail server legacy TLS": (
        "Whether your mail servers accept TLS 1.0 or 1.1, or the RC4 and 3DES ciphers, over STARTTLS. With a "
        "deep scan, Vendor Audit asks each of up to three MX hosts in two connections.",
        "TLS 1.0 and 1.1 \"MUST NOT be used\" (RFC 8996), and RC4 is forbidden (RFC 7465). Current mail "
        "servers don't need them, so the senders that still use them protect email sent to you poorly. Senders "
        "fall back to no encryption when TLS fails, so this is Low.",
        "Set the mail server's minimum TLS version to 1.2 and remove RC4 and 3DES from its cipher list. If a "
        "provider runs your email, this is its responsibility."),
    "Mail server certificate key": (
        "The key size and signature of the certificate each MX host presents over STARTTLS, judged as for "
        "your website's certificate.",
        "A sending server that checks the certificate, under MTA-STS or DANE, relies on it to know it reached "
        "your mail server. A short RSA key can be factored and a SHA-1 or MD5 signature forged, so an attacker "
        "can pose as your mail server and read email sent to you.",
        "Install a certificate with an ECDSA P-384 key or an RSA key of 3072 bits or more, signed with SHA-256 "
        "or stronger. If a provider runs your email, this is its responsibility."),
    "Mail server software": (
        "The mail server software your MX hosts name in their SMTP greeting. Exchange Server and Exchange "
        "Online both greet with \"Microsoft ESMTP MAIL Service\"; one outside Microsoft's own Exchange Online "
        "hosts is Exchange Server run on your own servers.",
        "Exchange Server 2016 and 2019 reached end of support on October 14, 2025, and their paid extended "
        "updates ended November 1, 2026, so new vulnerabilities in them stay open. Exchange servers are a "
        "frequent target. The greeting doesn't say which version runs, so this is Info.",
        "Check the version on the server. If it's 2016 or 2019, upgrade to Exchange Server Subscription "
        "Edition or move to Exchange Online."),
    "Mail server version shown": (
        "Whether your MX hosts name their software's version in the SMTP greeting, as some (Exim, Sendmail) do "
        "by default.",
        "The version tells attackers which known vulnerabilities to try, without any probing.",
        "Set the greeting to leave the version out: in Exim, smtp_banner = $smtp_active_hostname ESMTP; in "
        "Sendmail, the SmtpGreetingMessage option. If a provider runs your email, this is its "
        "responsibility."),
    "CSP form-action": (
        "form-action limits where forms on your pages may send what's typed into them. It doesn't fall back to "
        "default-src.",
        "Without it, an attacker who can inject HTML into a page can add a form, or change an existing form's "
        "address, so that what visitors type, passwords included, goes to the attacker's server, even under a "
        "strict script-src.",
        "Add form-action 'self' to the policy, plus any other site your forms send to."),
    "CSP delivery": (
        "A Content Security Policy can be sent as a header, or in a <meta http-equiv> tag in the page.",
        "Browsers ignore frame-ancestors, report-uri and sandbox in a <meta> tag, and the policy covers only what "
        "comes after the tag, so a meta-only CSP doesn't stop other sites framing yours (clickjacking).",
        "Send the policy in the Content-Security-Policy header. Most web servers and CDNs can add a header "
        "without changing the page."),
    "Password paste allowed": (
        "Whether the password fields on your page let visitors paste into them. With a deep scan, Vendor Audit "
        "looks for an onpaste handler that cancels the paste.",
        "NIST SP 800-63B §3.1.1.2 asks sites to allow pasting and password managers. Blocking paste stops "
        "people who copy a long, unique password from a password manager, and pushes them toward short, reused "
        "ones; it doesn't stop an attacker.",
        "Remove the onpaste handler (and any script that cancels paste events) from password fields."),
    "Source maps": (
        "A source map links a minified script back to its original source. A script that ends with "
        "//# sourceMappingURL=, or comes with a SourceMap header, tells anyone where its map is. With a deep "
        "scan, Vendor Audit reads up to five of the page's own scripts, as a browser does; it doesn't fetch the "
        "maps.",
        "The map usually holds the original source with its comments, which can show internal addresses, "
        "endpoints that aren't linked anywhere, and how your code checks input. It's often harmless, which is "
        "why this is Info.",
        "Don't publish source maps for production builds, or serve them only to your own network or your error "
        "tracking service."),
    "DNSSEC zone listing": (
        "A DNSSEC-signed zone proves that a name doesn't exist with NSEC or NSEC3 records. NSEC names the next "
        "name in the zone; NSEC3 names a hash of it.",
        "Anyone can follow NSEC records from name to name and list every name in your zone, including hosts you "
        "don't link to. RFC 9276 still prefers NSEC unless hiding names matters, and NSEC3 hashes can often be "
        "guessed, so this is Info.",
        "If listing your names matters to you, switch the zone to NSEC3 with 0 iterations and no salt "
        "(RFC 9276); most DNS providers have a setting for it."),
    "CAA wildcard rule": (
        "A CAA issuewild record sets which CAs may issue wildcard certificates (*.example.com) for your domain. "
        "Without one, your issue records apply to wildcards too (RFC 8659 §4.3).",
        "The CAs you allow can then issue a wildcard certificate for your domain, which is valid for every name "
        "under it. If you don't use wildcards, ruling them out narrows what someone who briefly controls your "
        "DNS or website could get issued.",
        "If you don't use wildcard certificates, add 0 issuewild \";\". If you do, add an issuewild record "
        "for the CA that issues them."),
    "HTTP→HTTPS on www and apex": (
        "Whether the other form of your domain, with or without www, also sends visitors who use plain http:// "
        "to HTTPS.",
        "Visitors type either form, and old links use both. A form that serves your site over plain HTTP "
        "gives those visitors a page anyone on the network can read or change, and HSTS can't protect a name "
        "until it has been reached over HTTPS once.",
        "Set the other form to answer http:// with a 301 redirect to https://, on the same host first "
        "(RFC 6797 §7.2), then to your main form."),
    "DMARC testing mode": (
        "t=y in a DMARC record says the domain is testing its policy (RFC 9989 §4.7). It replaces pct=, which "
        "RFC 9989 removed.",
        "Email systems that follow RFC 9989 apply the policy one step weaker than written: p=reject is treated as "
        "quarantine, so email pretending to be from you goes to spam instead of being refused, and p=quarantine "
        "is treated as none, so it is delivered. Reports are still sent, and older email systems ignore the tag.",
        "Remove t=y, or set t=n, once your DMARC reports show that all the email you send passes DMARC."),
    "DMARC pct": (
        "pct= was meant to apply your DMARC policy to only a percentage of the email that fails DMARC. RFC 9989, "
        "the current DMARC standard (May 2026), removed it.",
        "Email systems applied pct unpredictably: values other than 0 and 100 were usually not applied accurately, "
        "and results varied widely from one email system to another (RFC 9989 Appendix A.6). Systems that follow "
        "RFC 9989 ignore the tag and apply your full policy; older ones may give some of the email pretending to "
        "be from you the next policy down, sending it to spam instead of rejecting it under p=reject, or "
        "delivering it to the inbox under p=quarantine. Either way, you can't tell how much of it gets the policy "
        "you set.",
        "Remove pct= from your DMARC record. If you were using it to try out a stricter policy, RFC 9989 replaces "
        "it with t=y (testing mode): email systems then apply the policy one level below the one you set (reject "
        "becomes quarantine, quarantine becomes none). Remove t=y once your DMARC reports show your own email "
        "passes."),
    "DMARC sp": (
        "sp= sets the DMARC policy for your subdomains; without it they follow p=.",
        "sp= sets the DMARC policy for subdomains (RFC 9989 §4.7), and sp=none turns it off for all of them, even "
        "with p=reject. Your main domain is protected, but email that pretends to come from any subdomain, real "
        "or made up (invoices.yourdomain.com, it.yourdomain.com), is still delivered, and it looks just as "
        "convincing to the people who receive it.",
        "Remove sp= so subdomains follow p=, or set sp=reject. If one subdomain sends email that doesn't pass "
        "DMARC yet, fix that subdomain's SPF and DKIM rather than leaving every subdomain unprotected."),
    "SPF single record": (
        "A domain may publish only one TXT record that starts with v=spf1.",
        "A domain may publish only one SPF record (RFC 7208 §3.2). With two or more, email systems give SPF a permanent error (permerror, §4.5), which DMARC counts as a failure, so SPF fails for every email you send. Your email then has to pass on DKIM alone; without DKIM it's more likely to land in spam or be rejected, and email pretending to be from you is harder to tell apart.",
        "Combine them into one record that lists every sender, for example v=spf1 include:spf.protection.outlook.com include:servers.mcsv.net ~all. A second record often appears when a new email service's setup instructions are followed by adding its record instead of adding its include: to the existing one."),
    "SPF mechanisms": (
        "Each name an SPF record looks up should exist, and the ptr mechanism should not be used.",
        "If an include: points at a domain with no SPF record (RFC 7208 §5.2), or more than two of the record's lookups return nothing (void lookups, §4.6.4), email systems give your SPF a permanent error (permerror) and it fails for every email you send. Your email then has to pass on DKIM alone, or risk spam folders and rejection. ptr is slow and unreliable, so it can make SPF fail for your email at random; RFC 7208 §5.5 says not to publish it.",
        "Remove include:, a: and mx: entries for names that no longer exist, and replace ptr with ip4:, ip6: or include: entries. Names that return nothing are usually left over from an email service or a server you no longer use; the report lists them."),
    "DMARC single record": (
        "A domain may publish only one DMARC record: a TXT record starting v=DMARC1 at _dmarc.yourdomain.com.",
        "With more than one, email systems discard them all, as if you had no DMARC record (RFC 9989 §4.10). Email that pretends to be from you, such as fake invoices or password-reset links, is then likely to be delivered, whatever policy your records set, and you get no DMARC reports, so you can't see it happening.",
        "Merge them into one record. Keep the policy you want and combine the rua= addresses into one comma-separated list, for example v=DMARC1; p=reject; rua=mailto:dmarc@yourdomain.com,mailto:abc@reports.vendor.com. A second record usually appears when someone follows a reporting service's setup instructions by adding its record instead of editing the existing one."),
    "DMARC external reports": (
        "Your rua= address can be at another organization, such as a DMARC reporting service. That organization must then publish a TXT record saying it accepts reports for your domain: yourdomain.com._report._dmarc.<their domain>, starting v=DMARC1 (RFC 9990 §4).",
        "Without that record, email systems ignore the address and send it no reports. If it's your only rua= address, you get no DMARC reports at all, so you can't see someone sending email in your name, or your own services whose email is failing. The rule exists so that nobody can point DMARC reports at someone else's mailbox and flood it.",
        "Ask the reporting service to publish yourdomain.com._report._dmarc.<their domain> TXT \"v=DMARC1\", or send reports to an address in your own domain. The report lists each address that isn't authorized."),
    "MX hosts resolve": (
        "Every host an MX record names must have an address: an A record (IPv4) or an AAAA record (IPv6). RFC 5321 §5.1 says the name in an MX record \"MUST return at least one address record\".",
        "Sending servers can't connect to a host with no address, so they skip it and try your next MX host, which costs time on every delivery. If none of your MX hosts has an address, RFC 5321 §5.1 says senders must treat that as an error, so email sent to you bounces back to its senders, and you aren't told. This usually happens after a move to a new email provider, when the old provider's host names are deleted but their MX records are left behind.",
        "Remove MX records for hosts that no longer exist, or give the host its address records back. If you changed email provider, your MX records should list only the new provider's host names, from its setup page."),
    "MX reverse DNS": (
        "Reverse DNS maps an IP address back to a host name, using a PTR record. Each address of your mail servers (the hosts your MX records name) should have one. RFC 1912 §2.1 says: \"For every IP address, there should be a matching PTR record.\"",
        "Large email providers check reverse DNS on every server that sends email to them, and mark email from a server without it as spam or don't deliver it. This check looks at the servers that receive your email; many organizations' mail servers send email too, so a missing PTR record often means email you send lands in spam or is refused. If a provider such as Microsoft 365 or Google Workspace runs your email, it manages these records for you.",
        "Ask whoever controls the IP address to set a PTR record for each mail server address: usually your hosting or internet provider, since you can't set it in your own DNS. The name should be a host whose A or AAAA record is that same address, such as mail.yourdomain.com. If these servers only receive email and never send it, this matters less, but it's still expected (RFC 1912 §2.1)."),
    "MX reverse DNS matches": (
        "The name a mail server's PTR record gives should have an A or AAAA record with that same address (forward-confirmed reverse DNS). RFC 1912 §2.1 says: \"Make sure your PTR and A records match.\"",
        "Whoever controls an IP address can set its PTR record to any name, including one in your domain, so email providers that check reverse DNS look the name up again to confirm it. A name that doesn't lead back fails that check, so if this server also sends your email, it can be marked as spam or not delivered. RFC 1912 §2.1 warns that mismatched PTR and A records \"can cause loss of Internet services similar to not being registered in the DNS at all.\"",
        "Either change the PTR record to a name whose A or AAAA record is that address (whoever controls the IP address makes this change), or add an A or AAAA record for the address to the name the PTR record already gives. The report lists each address with its PTR name."),
    "Null MX on no-mail domain": (
        "A domain that receives no email should say so with a null MX record: one MX record with priority 0 and the target \".\" (RFC 7505 §3).",
        "With no MX record, sending servers fall back to your domain's web address (RFC 5321 §5.1), so email meant for you queues against your web server and is retried for days before bouncing. With a null MX they \"discover on the first sending attempt that an address is not deliverable\" (RFC 7505 §4.1). It also tells mail servers that email claiming to come from the domain isn't real.",
        "Publish MX 0 . together with v=spf1 -all and a DMARC record with p=reject. A subdomain that only serves a website needs its own MX 0 ., or the parent can publish *.example.com MX 0 . to cover every subdomain without an MX of its own (M3AAWG, Protecting Parked Domains)."),
    "MTA-STS policy MX match": (
        "Each MX host must match an mx: line in your MTA-STS policy. A pattern such as *.yourdomain.com matches exactly one label: mx1.yourdomain.com, but not a.b.yourdomain.com (RFC 8461 §4.1).",
        "In enforce mode, sending servers \"MUST NOT deliver the message to hosts that fail MX matching\" (RFC 8461 §5). They skip an MX host your policy doesn't name, and if none matches, email sent to you is delayed and then bounced back to its senders. You aren't told unless you receive TLS-RPT reports.",
        "Add an mx: line for each MX host your MX records name (the report lists the ones not covered), then change the id in the _mta-sts TXT record so sending servers fetch the new policy."),
    "MTA-STS max_age": (
        "max_age tells sending servers how long, in seconds, to keep your MTA-STS policy after fetching it; the maximum is 31557600, one year (RFC 8461 §3.2).",
        "Sending servers apply your policy only while they hold a copy. With a short max_age they refetch it often, and an attacker who blocks the refetch when their copy runs out can make them deliver as if you had no policy, unencrypted. RFC 8461 §3.2 expects the value to be \"in the range of weeks or greater\".",
        "Set max_age in the policy file to at least 604800 (one week); 1209600 (two weeks) or longer is common. Change the id in the _mta-sts TXT record whenever you update the file."),
    "CAA allows current CA": (
        "Whether the domain's CAA records name the CA that issued the certificate the site serves now. The CA is identified from the certificate itself (its Authority Key Identifier) and CCADB's list of the names each CA recognizes in CAA.",
        "A CA must check CAA before every issuance (RFC 8659 §4.2), so when your records no longer name the current CA, often after a move to a new CDN or CA, the next renewal is refused and visitors get certificate errors once the current certificate expires.",
        "Add an issue record for the current CA (for example 0 issue \"letsencrypt.org\"), or finish moving the site to a CA the records already allow."),
    "Wildcard DNS": (
        "A wildcard record (*.example.com) answers for every name under the domain that has no record of its own. This looks up one random name.",
        "Every mistyped or made-up name then reaches a server, and a wildcard that points at a service the domain no longer controls hands every name to whoever claims it. Some hosting platforms rely on wildcards on purpose.",
        "Remove the wildcard record unless something needs it, and publish records only for the names in use."),
    "Dangling CNAME": (
        "A CNAME on the domain or its www form should point at a name that still exists.",
        "When the target was a deleted cloud resource (a storage bucket, app or CDN endpoint), anyone who re-creates it at the provider can serve their own content on your domain, often with a valid certificate: phishing pages, malware, or pages that read your site's cookies.",
        "Delete the CNAME, or re-create the resource it points at."),
    "DNSSEC algorithm": (
        "The algorithm your zone's DNSSEC keys sign with. Since RFC 9904 (2025), the recommended algorithms are listed in IANA's DNS Security Algorithm Numbers registry.",
        "RFC 9905 §2 says the SHA-1 algorithms, RSASHA1 (5) and RSASHA1-NSEC3-SHA1 (7), \"MUST NOT be used\" for signing, and that validating resolvers must treat them \"as unsupported, rendering responses insecure\". A zone signed only with one gets no DNSSEC protection, so forged answers for your domain can't be detected. RSASHA512 (10) still works but is \"NOT RECOMMENDED\" for signing.",
        "Roll the keys over to ECDSAP384SHA384 (algorithm 14), or RSASHA256 (8) with a key of 3072 bits or more. Most DNS providers do this with a setting change; if your registrar holds a DS record, it changes with the keys."),
    "SOA timers": (
        "The SOA record's timers tell secondary nameservers how often to refresh the zone, when to give up on the primary, and how long resolvers keep a 'does not exist' answer.",
        "An expire under a week means secondary nameservers stop answering for your domain if the primary is down that long, and a long negative TTL (the minimum field) keeps a name you just added \"not found\" for a day or more for resolvers that looked it up before.",
        "Keep retry shorter than refresh, expire at two weeks or more, and the minimum (negative TTL) at one to three hours."),
    "Nameservers on IPv6": (
        "Nameservers should have IPv6 addresses, at least two of them.",
        "Resolvers that only have IPv6 can't look up your domain if no nameserver has an IPv6 address, and with only one, that server is a single point of failure for them.",
        "Ask the DNS provider for IPv6 on its nameservers, or move to a provider that offers it."),
    "Nameserver networks": (
        "The networks (ASNs) the nameservers' addresses sit in.",
        "Nameservers in one network (ASN) share its outages and routing problems, so one failure there can make your domain unresolvable. RFC 2182 §3.1 asks for diversity, though a large anycast network is resilient in practice, which is why this is Info.",
        "Add a secondary DNS provider on a different network, or accept the risk of a well-run anycast provider."),
    "Nameserver RPKI": (
        "RPKI lets the holder of an IP address range publish a Route Origin Authorization (ROA) saying which network may announce it (RFC 6480). This checks the routes to your nameservers' addresses against those ROAs (RFC 6811).",
        "Whoever answers DNS for your domain controls where your website, email and certificate checks go. Without a ROA, a network that announces your nameservers' addresses can answer those lookups itself, and other networks have no way to reject the false route; it could even get a valid certificate issued for your domain, since CAs check domain control through DNS. With a ROA, networks that check RPKI drop routes from any other origin.",
        "Ask your DNS provider whether it publishes ROAs for its nameserver addresses; most large managed DNS providers do. If it doesn't, that's worth weighing when you choose one."),
    "Mail servers on IPv6": (
        "Each mail server (the hosts your MX records name) should have an IPv6 address, an AAAA record, as well as an IPv4 one.",
        "A sending server that has only IPv6 can't connect to a mail server that has only IPv4, so its email to you can't be delivered. Few sending servers are IPv6-only today, which is why this is Low, but IPv6-only networks are growing as IPv4 addresses run out.",
        "Add AAAA records for your mail servers once they accept connections over IPv6, or ask your email provider; many hosted email providers already support it."),
    "Mail server RPKI": (
        "RPKI lets the holder of an IP address range publish a Route Origin Authorization (ROA) saying which network may announce it (RFC 6480). This checks the routes to your mail servers' addresses against those ROAs (RFC 6811).",
        "Without a ROA, a network that announces your mail servers' addresses, by mistake or on purpose, can draw email sent to you to itself, and other networks have no way to reject the false route. With a ROA, networks that check RPKI drop routes from any other origin. A route that is itself RPKI-invalid is dropped too, so some senders can't reach your mail servers at all.",
        "Ask whoever holds the IP addresses (your hosting, internet or email provider) to publish ROAs for them through its regional internet registry. If a provider runs your email and won't, that's worth weighing when you choose one."),
    "HTTPS DNS record": (
        "An HTTPS DNS record (RFC 9460) tells browsers, before they connect, that the site speaks HTTPS and which protocols it offers.",
        "It lets browsers go straight to HTTPS and HTTP/3 on a visitor's first connection, and it can carry the key for Encrypted ClientHello, which hides from the network which site a visitor is opening. It's optional.",
        "Many DNS providers publish it automatically; otherwise add an HTTPS record with alpn=\"h2,h3\"."),
    "Legacy TLS disabled": (
        "Whether the server still accepts TLS 1.0 or 1.1 when a client asks for them.",
        "Both \"MUST NOT be used\" (RFC 8996), and accepting them fails PCI DSS. Current browsers no longer offer them, so the clients still connecting this way are old devices and software, and their traffic gets weak protection.",
        "Set the server's minimum TLS version to 1.2."),
    "Obsolete ciphers": (
        "RC4 and 3DES are old ciphers. This asks the server, in one connection each, whether it will use either.",
        "RC4 has practical attacks and RFC 7465 forbids it. 3DES has 64-bit blocks, so the Sweet32 attack recovers data from long connections, and it offers 112-bit security, under the 128 bits RFC 9325 asks for. No current browser offers either, so the only clients left using them are ones an attacker steers there.",
        "Remove RC4 and 3DES from the server's cipher list. Mozilla's intermediate configuration is a good starting point."),
    "TLS 1.2 CBC ciphers": (
        "CBC cipher suites encrypt and then authenticate in a way that has allowed padding-oracle attacks (Lucky 13 and its successors). AEAD suites, AES-GCM and ChaCha20-Poly1305, do both at once. This asks, in one connection, whether the server accepts a CBC suite in TLS 1.2.",
        "RFC 9325 §4.2 says not to use CBC suites unless encrypt-then-MAC is negotiated, and Mozilla's intermediate configuration leaves them out. Every browser released since 2016 supports AEAD suites. TLS 1.3 has only AEAD suites, so this concerns TLS 1.2 connections.",
        "Offer only ECDHE suites with AES-GCM or ChaCha20-Poly1305 in TLS 1.2, as in Mozilla's intermediate configuration."),
    "Post-quantum key exchange": (
        "Hybrid key exchange (X25519MLKEM768, RFC 10024) combines classic elliptic-curve key agreement with ML-KEM, a post-quantum algorithm (NIST FIPS 203). This asks, in one connection, whether the server offers it in TLS 1.3.",
        "Traffic recorded today can be decrypted later, once its key exchange is broken: by a large quantum computer, or by an advance against elliptic curves. Hybrid key exchange protects it now, and stays as strong as today's key exchange if ML-KEM is ever broken. Current Chrome, Firefox and Safari offer it by default, and OpenSSL 3.5 supports it.",
        "Upgrade to a TLS library that supports it (OpenSSL 3.5 or later, BoringSSL, recent Go and Java), or enable it at the CDN. Most turn it on by default."),
    "Forward secrecy": (
        "Whether the server accepts TLS 1.2 key exchanges without forward secrecy, or ciphers without encryption.",
        "With static RSA key exchange, anyone who later obtains your server's private key, from a breach or an old backup, can decrypt traffic recorded today, including passwords and session cookies. RFC 9325 §4.1 says these cipher suites should not be used.",
        "Allow only ECDHE (or DHE) key exchange with AES-GCM or ChaCha20-Poly1305 for TLS 1.2, and remove NULL ciphers."),
    "Certificate key size": (
        "The size of the certificate's public key.",
        "An attacker who factors a short RSA key can impersonate your site with a certificate browsers accept. Public CAs stopped issuing keys under 2048 bits years ago (CA/Browser Forum Baseline Requirements §6.1.5), so one usually means a private CA or a very old certificate.",
        "Issue a new certificate with an ECDSA P-384 key, or an RSA key of 3072 bits or more."),
    "Certificate signature": (
        "The hash the certificate authority signed the certificate with.",
        "A SHA-1 or MD5 signature can be forged, and browsers reject both, so visitors see a warning in place of your site. Public CAs stopped using them years ago, so one usually means a private CA or a very old certificate.",
        "Get a new certificate from a CA that signs with SHA-256 or stronger."),
    # 3.5.65
    "Certificate CA key": (
        "The keys of the certificate authorities (CAs) in your certificate's chain: the intermediate that "
        "signed your certificate, and the certificates above it. From March 15, 2027, Chrome blocks any "
        "certificate whose chain includes a CA key on the P-256 elliptic curve.",
        "After that date, Chrome visitors see a full-page security warning instead of your site, even if your "
        "certificate hasn't expired. Chrome is moving this fast because of a newly reported weakness in P-256. "
        "In December 2026 the NSA told U.S. national security systems to stop using every elliptic curve "
        "except P-384 and P-521, after AI companies disclosed \"discoveries that impact the security of some "
        "cryptography currently in use\". Mozilla said it is evaluating ways to move away from \"weaker "
        "cryptosystems like P-256\". The weakness hasn't been published.",
        "Before March 15, 2027, get a replacement certificate whose chain has no P-256 CA key, from a CA that "
        "uses P-384 or RSA. If a CDN or managed hosting provider issues your certificate, check whether it has "
        "already switched."),
    "CSP object-src": (
        "object-src controls what <object> and <embed> elements may load.",
        "Left open, an attacker who can inject HTML can load script through them and get around script-src.",
        "Add object-src 'none' to the policy."),
    "CSP base-uri": (
        "base-uri controls which <base> element a page may use.",
        "Without it, an injected <base href> makes every relative script and link on the page load from the attacker's server, even under a nonce-based script-src.",
        "Add base-uri 'none' (or 'self' if the site uses a <base> element)."),
    "security.txt location": (
        "RFC 9116 requires web services to place security.txt at /.well-known/security.txt; /security.txt is allowed only as a legacy fallback.",
        "Tools and researchers look in /.well-known/ first, and some look only there, so a file only at /security.txt may never be found and a report may never reach you.",
        "Serve the file at /.well-known/security.txt; the root copy can stay as a redirect."),
    "security.txt Canonical": (
        "The Canonical field names the URLs where the file is meant to be found.",
        "When it does not list the URL the file was served from, readers can't tell whether the file is the owner's or a stale copy, and RFC 9116 says to treat its contents with caution.",
        "Make Canonical list the file's real URL, for example https://example.com/.well-known/security.txt."),
    "HPKP absent": (
        "Public-Key-Pins (HPKP) told browsers to accept only certificates with the listed keys. Browsers dropped it.",
        "In browsers that still honor a cached pin, losing or rotating the pinned keys locks visitors out of your site for the pin's lifetime.",
        "Remove the Public-Key-Pins header."),
    "Expect-CT absent": (
        "Expect-CT asked browsers to require Certificate Transparency. Browsers now require it anyway and ignore the header.",
        "It's harmless, but does nothing.",
        "Remove the Expect-CT header."),
    "DNSSEC DS digest": (
        "The DS record at your registrar holds a hash of your zone's signing key and names the hash algorithm used (the digest type). It links your domain into the DNSSEC chain of trust.",
        "SHA-1 is no longer considered safe, and RFC 9905 lists it as \"MUST NOT\" for DS records. Resolvers still accept SHA-1 DS records today; replacing them now means your domain doesn't drop out of DNSSEC when they stop, which would leave forged answers undetected.",
        "Publish a SHA-256 (digest type 2) DS record through the registrar, then remove the SHA-1 one."),
    "Nameserver delegation match": (
        "The parent zone (for most domains, the registry) and the zone itself each list the domain's nameservers, and the two lists should match.",
        "When they differ, resolvers use whichever list they saw, so a server on only one list gets some of the lookups or none of them. One left on a list after a move to a new DNS provider can keep answering with old records, so some visitors get out-of-date answers.",
        "Change the nameservers at the registrar, or the NS records in the zone, so both list the same servers."),
    # 3.5.59
    "DNSSEC signature expiry": (
        "Every DNSSEC signature has an expiry date (RFC 4034 §3.1.5), so the zone has to be signed again before "
        "the signatures run out. Vendor Audit reads the signature each of your nameservers serves.",
        "An expired signature \"MUST NOT be used for authentication\" (RFC 4034 §3.1.5), so DNS resolvers that "
        "check DNSSEC treat your answers as forged and return an error instead. Your website, email and anything "
        "else on your domain stop working for their users, which includes most mobile and ISP networks. A "
        "signature this close to expiring means the re-signing that should have happened hasn't, often because "
        "a signing job stopped or a secondary nameserver stopped updating.",
        "Check that your DNS provider or signing software is re-signing the zone, and that every nameserver "
        "serves the current copy. If you can't fix it before the signatures expire, turn DNSSEC off at your "
        "registrar first (remove the DS record), and wait for it to take effect."),
    "DNSSEC RSA key size": (
        "DNSSEC signs your records with RSA or elliptic-curve keys. An RSA key's strength depends on its length.",
        "NIST SP 800-131A Rev. 2 (Table 2) lists RSA keys under 2048 bits as \"Disallowed\" for creating "
        "signatures, because breaking them is within reach of a well-funded attacker. Someone who breaks your "
        "key can sign forged DNS answers for your domain that every DNSSEC-checking resolver accepts.",
        "Roll to a new key of 3072 bits or more, or move to ECDSA P-384 (algorithm 14), which is shorter "
        "and faster. Most DNS providers do this with one setting."),
    "DNSSEC CDS/CDNSKEY": (
        "CDS and CDNSKEY records (RFC 7344, RFC 8078) let your zone tell your registry which DS record it should "
        "publish, so DS updates can happen automatically.",
        "When your DNSSEC keys change, the DS record at your registry has to change with them. Done by hand, a "
        "missed or mistyped update breaks the chain of trust, and DNS resolvers that check DNSSEC stop "
        "answering for your domain. With CDS/CDNSKEY, registries that support them make the change for you. "
        "Not every registry does, so this is optional.",
        "Turn on CDS/CDNSKEY publishing with your DNS provider (many do it automatically), and check whether "
        "your registry or registrar reads them."),
    "Nameservers over TCP": (
        "DNS answers normally travel over UDP, and an answer too large for one packet is sent over TCP instead. "
        "RFC 7766 §5: \"Authoritative server implementations MUST support TCP\".",
        "DNSSEC-signed answers, large TXT records and long lists of records often don't fit in one UDP packet. "
        "A nameserver that doesn't answer over TCP can't deliver them, so lookups for your domain slow down "
        "while resolvers try another server, or fail. A firewall that blocks TCP port 53 is the usual cause.",
        "Allow TCP port 53 to your nameservers alongside UDP, and check that the DNS software listens on TCP. "
        "Managed DNS providers support TCP already."),
    "Nameserver EDNS": (
        "EDNS (RFC 6891) extends DNS with larger answers and the flag that asks for DNSSEC records. Vendor "
        "Audit sends each nameserver an EDNS query, which must get an EDNS answer (§6.1.1), and one for an "
        "unknown EDNS version, which must get the error BADVERS (§6.1.3).",
        "Since DNS Flag Day 2019, major DNS resolvers no longer work around nameservers that mishandle EDNS. "
        "One that ignores EDNS or doesn't answer EDNS queries may be treated as down, and DNSSEC and larger "
        "answers fail through it. One that mishandles the version test works today, but will fail when DNS "
        "software starts using a new EDNS version.",
        "Update the nameserver software, or check that a firewall or load balancer in front of it doesn't drop "
        "or rewrite EDNS queries. Managed DNS providers handle EDNS correctly."),
    "Nameserver SOA serials": (
        "The SOA serial is the zone's version number, and every nameserver should serve the same one.",
        "A server with a different serial is serving a different copy of your zone, so some visitors get out-of-date records, for example an old address for your website or mail server. A difference can be momentary while an update spreads.",
        "Check that zone transfers (or the provider's sync) reach every server, and that no secondary is failing to refresh."),
    # 3.5.35
    "SPF address ranges": (
        "SPF's ip4: and ip6: terms list the addresses allowed to send mail for the domain.",
        "Email from any address in an ip4: or ip6: range (RFC 7208 §5.6) passes your SPF check. A range of /8 or "
        "wider for IPv4 (16.7 million addresses) or /32 or wider for IPv6 (a provider's whole allocation), "
        "usually a typo or copied from somewhere, covers millions of servers that aren't yours, so they can send "
        "email that passes as yours: SPF looks in place, but barely protects your domain. The DMARC standard "
        "calls this out: it asks domain owners to review their SPF records for overly broad ranges before "
        "publishing DMARC, and periodically after (RFC 9989 §7.1).",
        "List only the addresses and providers that actually send your email. For a provider, use its include: "
        "instead of a range; it keeps the list current for you."),
    "DKIM testing mode": (
        "The t=y flag in a DKIM key record says the domain is still testing DKIM.",
        "RFC 6376: verifiers \"MUST NOT treat messages from Signers in testing mode differently from unsigned "
        "email\". Mail signed with the key gets no credit for its signature, so DKIM gives the domain no "
        "protection, and DMARC has only SPF to go on, which breaks when mail is forwarded.",
        "Remove t=y from the key record once signing works."),
    "DKIM hash algorithm": (
        "The h= tag in a DKIM key record lists the hash algorithms the key may be used with; without it, all are allowed.",
        "A key limited to h=sha1 can only make rsa-sha1 signatures, and RFC 8301 says rsa-sha1 \"MUST NOT be used "
        "for signing or verifying\". Mail servers that follow it ignore those signatures, so email signed with the key "
        "fails DKIM.",
        "Remove the h= tag, or set h=sha256, and sign with rsa-sha256. An Ed25519 signature (RFC 8463) can be "
        "added alongside it under its own selector, but not instead of it: many large email providers, "
        "Microsoft 365 among them, don't check Ed25519 signatures yet."),
    "NSEC3 parameters": (
        "A DNSSEC-signed zone proves that a name doesn't exist with NSEC or NSEC3 records; NSEC3 hashes the names, "
        "with an iteration count and a salt.",
        "RFC 9276: iterations \"MUST\" be 0 and operators \"SHOULD NOT\" use a salt, since neither hides names much "
        "and extra iterations cost resolvers work. Validating resolvers may treat a zone with many iterations as unsigned (RFC 9276 gives 100 as an example), so forged answers go undetected, or return an error (SERVFAIL) in place of its \"no such name\" answers (500), which breaks lookups that expect one. Plain NSEC is preferred "
        "when NSEC3's features aren't needed.",
        "Set NSEC3PARAM to 1 0 0 - (SHA-1, no opt-out, 0 iterations, no salt), or switch the zone to NSEC; most DNS "
        "providers have a setting for it."),
    "Forms submit over HTTPS": (
        "A form's action is the address what's typed into it is sent to.",
        "A form on an https page that sends to an http:// address sends logins, card numbers and contact details "
        "unencrypted, where anyone on the network path can read or change them. Browsers warn before submitting it.",
        "Change the form's action to https://, or to a relative address."),
    "Script source domains": (
        "The other sites your page loads scripts from, checked in DNS, and against domains run by the operator "
        "behind the 2024 polyfill.io supply-chain attack.",
        "A script runs with your page's full power. If its domain no longer exists, whoever registers it next can serve their own code to every visitor to your site. polyfill.io did serve malware to over 100,000 sites in 2024; its "
        "operator's other CDNs (polyfill.com, bootcdn.net, bootcss.com, staticfile.net, staticfile.org) shared its "
        "account, so they can't be trusted either.",
        "Remove the script, or serve a copy from your own site (with Subresource Integrity if it stays external)."),
    "Page zoom allowed": (
        "The viewport meta tag tells phones how to scale the page.",
        "user-scalable=no, or a maximum-scale under 2, stops people enlarging the text, which many need to read "
        "it. WCAG 2.2 success criterion 1.4.4 asks for text that can be resized to 200%.",
        "Remove user-scalable=no and maximum-scale from the viewport tag, for example "
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">."),
    "Page title": (
        "The <title> element names the page.",
        "Screen readers announce it first, and browsers show it in tabs, history and bookmarks. WCAG 2.2 success "
        "criterion 2.4.2 (Level A) requires one that describes the page.",
        "Add a <title> to the page's <head>, for example <title>Products — Example Inc.</title>."),
    "Page language declared": (
        "The lang attribute on <html> names the page's language.",
        "Screen readers use it to pick a voice and pronunciation, so without it visitors who rely on one may hear your page read in the wrong language. Browsers use it to offer translation. WCAG 2.1 requires it (success criterion 3.1.1).",
        "Add lang to the <html> element, for example <html lang=\"en\">."),
}
_CHECK_TEXT["IPv6 IRR/RIS"] = _CHECK_TEXT["IPv4 IRR/RIS"]


# Outcomes whose cause differs from the check's usual subject, with text of
# their own. A failed certificate is not a TLS-version problem, so it should
# not be explained as one.
_CERT_BLOCKED = ("Browsers show a full-page warning and most visitors cannot continue. Visitors who click "
                 "through, and apps and scripts that skip the check, lose the protection a certificate gives "
                 "against someone on the network impersonating the site.")
# 3.5.65: why a P-256 key matters, shared by the three Low findings.
_P256_WHY = ("P-256 was approved by NIST until 2035 (NIST IR 8547). In December 2026 it was dropped on months' "
             "notice: the NSA told U.S. national security systems to stop using every elliptic curve except "
             "P-384 and P-521, after AI companies disclosed \"discoveries that impact the security of some "
             "cryptography currently in use\"; Chrome set a date to stop trusting P-256 certificate authorities, "
             "citing \"emerging attacks\"; and Mozilla said it is evaluating ways to move away from \"weaker "
             "cryptosystems like P-256\". The weakness hasn't been published, so how hard it is to exploit "
             "isn't known.")
_OUTCOME_TEXT = {
    # 3.5.90
    ("Authoritative delegation", "unregistered"): (
        "A nameserver listed for your domain has a name under a domain that doesn't exist.",
        "Anyone can register that domain and run a nameserver with that name. Resolvers that ask it get "
        "whatever answers they set, so they can send your visitors and your email to their own servers, and get "
        "certificates issued for your domain. This is how many expired-nameserver hijacks happen.",
        "Remove the nameserver from your domain's NS records at your registrar, or correct its name. If it "
        "belongs to a DNS provider you still use, ask for its current name."),
    ("Authoritative delegation", "claimable"): (
        "A nameserver listed for your domain doesn't answer for it (a lame delegation), and it belongs to a DNS "
        "provider where anyone can create a zone for any domain.",
        "Someone can open an account at that provider and create your domain's zone, and the nameserver then "
        "answers for your domain with their records: your website, your email, and certificates issued in your "
        "name. Attacks like this (\"Sitting Ducks\") have taken over many thousands of domains since 2019.",
        "Remove the provider's nameservers from your domain's NS records at your registrar, or create the zone "
        "at the provider again if you still use it."),
    ("MX hosts resolve", "unregistered"): (
        "An MX record names a mail server under a domain that doesn't exist.",
        "Anyone can register that domain and run a mail server with that name. Sending servers then deliver "
        "email to you there, so they can read it, including password-reset email for your accounts.",
        "Remove the MX record, or correct the host name. If it belongs to a mail provider you still use, ask "
        "for its current MX host names."),
    ("HSTS", "missing_login"): (
        "This page has a password field, and your site doesn't send HSTS.",
        "A visitor's first request often goes over plain HTTP, from a typed address or an old link. An attacker "
        "on the same network (public Wi-Fi, for example) can answer it, keep the visitor on an unencrypted copy "
        "of your site, and read the password they type (SSL stripping). HSTS makes browsers use HTTPS from the "
        "start.",
        "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on your HTTPS responses."),
    # 3.5.67
    ("DKIM (common selectors)", "provider_missing"): (
        "Your MX records show a mail provider that always uses the same DKIM selectors (Microsoft 365: "
        "selector1 and selector2; Fastmail: fm1 to fm3; Proton: protonmail to protonmail3), and none of them "
        "has a key.",
        "Mail the provider sends for you isn't signed with your domain, so it can only pass DMARC through SPF, "
        "and fails whenever it's forwarded. With a DMARC policy of quarantine or reject, that mail can be lost.",
        "Turn on DKIM for your domain in the provider's admin center, and publish the CNAME records it gives "
        "you. In Microsoft 365: in the Microsoft Defender portal, go to Email & collaboration > Policies & rules "
        "> Threat policies > Email authentication settings and open the DKIM tab "
        "(security.microsoft.com/authentication). Select your domain and copy the two CNAME records under "
        "Publish CNAMEs, for selector1._domainkey and selector2._domainkey. Create both at your DNS host (in "
        "Cloudflare, set them to DNS only). Once they're found, turn on Sign messages for this domain with DKIM "
        "signatures."),
    ("Post-quantum key exchange", "not_offered_x25519"): (
        "Your server doesn't offer hybrid post-quantum key exchange, and when offered P-384, X25519 and P-256, "
        "in the order Firefox now uses, it picks X25519.",
        "Traffic recorded today can be decrypted once its key exchange is broken. The NSA's December 2026 "
        "advisory asks for P-384 or P-521 among the classic curves, leaving X25519 out, and Firefox now prefers "
        "P-384 when hybrid key exchange isn't available.",
        "Turn on hybrid post-quantum key exchange (X25519MLKEM768). Where that isn't available, make P-384 the "
        "server's first choice."),
    # 3.5.65
    ("Certificate key size", "p256"): (
        "Your certificate's key uses the P-256 elliptic curve. Browsers still accept it, but they and the NSA "
        "are moving away from it.",
        "If P-256's newly reported weakness lets someone recover your private key, they can impersonate "
        "your site. " + _P256_WHY,
        "Request your next certificate with a P-384 or RSA 3072-bit key. If a provider manages your "
        "certificate, check its key setting."),
    ("DNSSEC algorithm", "p256"): (
        "Your zone's DNSSEC keys sign with ECDSAP256SHA256 (algorithm 13), which uses the P-256 elliptic curve.",
        "If P-256's newly reported weakness lets someone recover your signing key, they can forge DNS answers "
        "for your domain, and DNS resolvers that check DNSSEC will accept them. " + _P256_WHY,
        "Roll your keys to ECDSAP384SHA384 (algorithm 14), or RSASHA256 (algorithm 8) with a 3072-bit key. If "
        "your registrar holds a DS record, it changes with the keys. If your DNS provider doesn't offer "
        "algorithm 14, ask when it will."),
    ("Post-quantum key exchange", "not_offered_p256"): (
        "Your server doesn't offer hybrid post-quantum key exchange, and when offered P-384, X25519 and P-256, "
        "in the order Firefox now uses, it picks P-256.",
        "If P-256's newly reported weakness can be exploited, traffic recorded today can be decrypted, "
        "including passwords and session cookies. " + _P256_WHY,
        "Turn on hybrid post-quantum key exchange (X25519MLKEM768). Where that isn't available, make P-384 "
        "the server's first choice."),
    # 3.5.51
    ("CSP script-src safety", "report_only"): (
        "Your site sends Content-Security-Policy-Report-Only and no enforcing Content-Security-Policy.",
        "In report-only mode browsers check every page against the policy and report what it would have blocked, but block nothing, so a script injected into your page still runs in your visitors' browsers.",
        "Once the reports show your own scripts pass, send the same policy as Content-Security-Policy. You can keep a Report-Only header alongside it to try out a stricter version."),
    # 3.5.49
    ("CAA records", "no_issue"): (
        "Your CAA records have no issue tag: only iodef= (a reporting address) or issuewild= (which covers only wildcard certificates such as *.yourdomain.com).",
        "Without an issue tag, CAA puts no limit on ordinary certificates (RFC 8659 §4.2), so any of the hundreds of publicly trusted CAs can still issue one for your domain, and one CA that is fooled or compromised is enough for an attacker to impersonate your website. The records look like protection but give none.",
        "Add an issue record for each CA you use, for example 0 issue \"letsencrypt.org\", or 0 issue \";\" on a domain that needs no certificates. Keep the issuewild and iodef records you have."),
    # 3.5.47
    ("Null MX on no-mail domain", "sends_mail"): (
        "Your domain publishes a null MX, which says it receives no email, but it also sends email: its SPF record lists servers allowed to send for it, or it publishes a DKIM key.",
        "RFC 7505 §4.2 says domains used to send email \"SHOULD NOT publish a null MX record\", and that one which does \"risks having its mail rejected\": mail servers can refuse email from a domain that says it can't receive replies or bounces.",
        "If the domain sends email, replace the null MX with MX records for the servers that receive your email. If it doesn't, keep the null MX and change SPF to v=spf1 -all, and remove any DKIM keys you no longer use."),
    ("Mail server certificates", "invalid_unenforced"): (
        "A mail server presented a certificate that didn't validate against the public certificate authorities: expired, self-signed or from an unknown authority.",
        "Without an MTA-STS policy in enforce mode, most sending servers accept any certificate, so email is still delivered, but encrypted to a server they can't confirm is yours. If you switch MTA-STS to enforce, they must refuse it (RFC 8461 §5) and email sent to you is delayed and then bounced.",
        "Install a certificate from a public certificate authority on each mail server and renew it automatically, before you enforce MTA-STS. If a provider runs your email, this is its responsibility."),
    # 3.5.41: pct= was removed in RFC 9989.
    ("DMARC pct", "obsolete_100"): (
        "Your DMARC record sets pct=100. pct= was removed from the DMARC standard in RFC 9989 (May 2026).",
        "pct=100 was the default, so your policy already applies in full and the tag changes nothing. It can "
        "mislead, though: someone may lower it later expecting a gradual rollout, which email systems never "
        "applied reliably (RFC 9989 Appendix A.6).",
        "Remove pct=100 from your DMARC record. Nothing else changes."),
    # 3.5.57: the IPv6 check's own text covers both failures; each has its own.
    ("IPv6", "missing"): (
        "Your website has an IPv4 address but no IPv6 address (AAAA record).",
        "More and more networks, mobile ones especially, give users IPv6 first. Some reach IPv4-only sites only "
        "through translation (NAT64), which is slower and less reliable.",
        "Turn on IPv6 with your hosting or CDN provider, and publish the AAAA record it gives you for both "
        "yourdomain.com and www."),
    ("IPv6", "unrouted"): (
        "Your website has an IPv6 address (AAAA record), but the internet's routing tables don't show that "
        "address as reachable.",
        "Devices that try IPv6 first wait for it to fail before falling back to IPv4, so your site loads slowly "
        "for those visitors, or not at all. A broken AAAA record is worse than none.",
        "Ask your hosting provider to fix IPv6 routing, or remove the AAAA record until IPv6 works."),
    # 3.5.38
    # 3.5.62: DMARC records email systems can't read.
    ("DMARC policy", "invalid"): (
        "Your DMARC record has a p=, sp= or np= value email systems can't read.",
        "RFC 9989 §4.10.1: a record that \"does not contain a valid \"p\" tag, or contains an \"sp\" or \"np\" "
        "tag that is not valid\" is acted on as if it said p=none, as long as it has a valid rua= address. Your "
        "policy is then monitoring only, so email that pretends to be from you is delivered.",
        "Correct the value: each of p=, sp= and np= must be none, quarantine or reject."),
    ("DMARC policy", "invalid_ignored"): (
        "Your DMARC record has a p=, sp= or np= value email systems can't read, and no rua= address they can use.",
        "RFC 9989 §4.10.1: without a valid policy and without a valid reporting address, the email system "
        "\"applies no DMARC processing to this message\". It's as if you had no DMARC record at all, so email "
        "that pretends to be from you is likely to be delivered.",
        "Correct the value (none, quarantine or reject), and add a valid rua=mailto: address."),
    ("DMARC policy", "not_first"): (
        "Your DMARC record doesn't start with v=DMARC1.",
        "RFC 9989 §4.7: the v tag \"MUST be the first tag in the list\", and otherwise \"the entire record MUST "
        "be ignored\". Email systems treat your domain as having no DMARC record, so email that pretends to be "
        "from you is likely to be delivered, and you get no reports.",
        "Move v=DMARC1 to the start of the record, for example v=DMARC1; p=reject; rua=mailto:dmarc@yourdomain.com."),
    ("DMARC rua reporting", "unusable"): (
        "Your rua= tag has no address email systems can use.",
        "Aggregate reports are sent to a mailto: address (or https:), and RFC 9989 §4.7 says URIs email systems "
        "don't support \"MUST be ignored\". A bare address without mailto:, or a malformed one, means no reports "
        "are sent, so you can't see who sends email in your name or which of your own email fails.",
        "Write the address as rua=mailto:dmarc@yourdomain.com."),
    # 3.5.55/3.5.56: see audit_checks.spf_policy_outcome for the table.
    ("SPF policy", "hardfail_with_dmarc"): (
        "Your SPF record ends in -all, you sign email with DKIM, and DMARC is at quarantine or reject.",
        "With DMARC at quarantine or reject, ~all is just as strong as -all. Email systems that check DMARC "
        "don't treat a failed SPF check as a soft fail: the email fails DMARC, and your DMARC policy decides "
        "what happens to it. The difference is forwarded email. It comes from the forwarder's server, not "
        "yours, so it fails SPF. Some email systems check SPF before DMARC, and with -all they reject it "
        "without checking your DKIM signature, which would have passed (RFC 9989 §7.1). You never see these "
        "rejections, and they don't appear in your DMARC reports. M3AAWG recommends ~all as part of a setup "
        "that signs all email with DKIM and keeps DMARC at reject.",
        "Change the ending of your SPF record from -all to ~all. Keep -all on any domain that doesn't sign its "
        "email with DKIM."),
    ("SPF policy", "softfail_no_dmarc"): (
        "Your SPF record ends in ~all, and DMARC isn't at quarantine or reject.",
        "With ~all, email sent in your name from servers you haven't authorized is usually still delivered, "
        "often only marked as suspicious: RFC 7208 §8.5 says email systems shouldn't reject on a soft fail "
        "alone. Until DMARC is at quarantine or reject, your SPF ending is the only instruction email systems "
        "get, and -all tells them to reject that email (RFC 7208 §8.4). M3AAWG notes that some email systems "
        "are more likely to reject unauthenticated email with -all.",
        "Change the ending of your SPF record from ~all to -all, and move DMARC to quarantine or reject (see the "
        "DMARC finding). Once you sign your email with DKIM and DMARC enforces, you can switch to ~all."),
    ("SPF policy", "softfail_no_mail"): (
        "The record lists no server that may send for the domain, and ends in ~all.",
        "A domain that sends no email should say so firmly: -all tells email systems that every message "
        "claiming to come from it is fake. An ending of ~all only says it probably is, and RFC 7208 §8.5 says "
        "email systems shouldn't reject on that alone, so email pretending to be from your domain is more likely "
        "to get through.",
        "Publish \"v=spf1 -all\" (M3AAWG and GOV.UK guidance for domains that send no email)."),
    # 3.5.33: rated Low (were Info).
    ("DANE TLSA on MX", "some_mx"): (
        "DANE publishes a mail server's certificate fingerprint in DNSSEC-signed TLSA records, one MX host at a time.",
        "A sending server that checks DANE protects only the email it delivers to hosts with TLSA records. An attacker who blocks those hosts pushes email sent to you to one without them, where encryption can be stripped and the email read or changed in transit.",
        "Publish a TLSA record for every MX host, or remove the hosts that can't have one from your MX records."),
    # 3.5.87
    ("security.txt", "expires_far"): (
        "The Expires field says until when the file's contents may be relied on.",
        "RFC 9116 §2.5.5: \"It is RECOMMENDED that the value of this field be less than a year into the future to "
        "avoid staleness.\" A date further out lets the file outlive the people and addresses it names.",
        "Set Expires to a date less than a year ahead, and renew it before it passes."),
    ("security.txt", "expired"): (
        "The Expires field says until when the file's contents may be relied on.",
        "RFC 9116 says that after that date the contents are considered stale and should not be used, so "
        "researchers may treat the site as having no security contact.",
        "Update the file and set Expires to a date less than a year ahead; renew it before it passes."),
    ("security.txt", "present_no_expiry"): (
        "The Expires field says until when the file's contents may be relied on.",
        "RFC 9116 requires it in every security.txt. Without it, researchers can't tell whether the contact "
        "details are still current, and tools that check the file report it as invalid.",
        "Add an Expires line, for example Expires: 2027-11-30T23:59:59Z, less than a year ahead."),
    ("SPF policy", "missing_covered"): (
        "SPF lists the servers allowed to send mail for one exact name; subdomains don't inherit it.",
        "A subdomain that sends no mail rarely has its own SPF record. Its parent's DMARC policy still "
        "applies to it, and email pretending to come from the subdomain fails DMARC, so mail servers send it to spam or reject it.",
        "Nothing is required. To make the intent explicit, publish v=spf1 -all on the subdomain."),
    ("DKIM key strength", "weak_rotation"): (
        "Every DKIM key a domain publishes can verify mail signed with it.",
        "A 1024-bit key beside a 2048-bit one is usually left over from a key rotation, but mail servers "
        "still accept signatures made with it, so anyone who factors it can sign email as you.",
        "Rotate once more so the old selector also gets a 2048-bit key, or remove the old key once nothing signs with it."),
    ("TLS connection", "cert_expired"): (
        "The site's TLS certificate has passed its expiry date.",
        _CERT_BLOCKED,
        "Renew the certificate and install it together with its intermediate certificate. Automate renewal "
        "(ACME, for example Let's Encrypt or the CDN's managed certificates) so it can't lapse again."),
    ("TLS connection", "cert_not_yet_valid"): (
        "The certificate's start date is still in the future.",
        _CERT_BLOCKED + " Usually the server's clock is wrong, or a new certificate was installed before it became valid.",
        "Check the server's clock (NTP), and install a certificate that is already valid."),
    ("TLS connection", "cert_self_signed"): (
        "The certificate was signed by the server itself, not by a certificate authority browsers trust.",
        "Browsers block the site, and anyone on the network path can present a self-signed certificate of "
        "their own — visitors who click through cannot tell it from the real one.",
        "Install a certificate from a public certificate authority; Let's Encrypt issues them free."),
    ("TLS connection", "cert_untrusted"): (
        "The certificate does not chain to a certificate authority browsers trust. Usually the server leaves "
        "out its intermediate certificate, or the certificate comes from a private CA.",
        "Browsers, apps and scripts that can't complete the chain refuse to connect, so visitors see a warning in place of your site. Some browsers fill in a missing intermediate certificate themselves, which can hide the problem from you.",
        "Configure the server to send the full chain (certificate plus intermediates). Replace a certificate "
        "from a private CA with one from a public CA."),
    ("TLS connection", "cert_error"): (
        "The site's TLS certificate failed verification.",
        _CERT_BLOCKED,
        "Check the certificate and its chain (SSL Labs shows exactly what fails), then install a valid "
        "certificate from a public CA with its intermediates."),
    ("Certificate name match", "other_form_only"): (
        "The certificate must list every name the site answers on. This one lists the other form of the "
        "name, www or bare, but not the one the visitor asked for.",
        "Chrome and Firefox hide this error. When a certificate covers only the other form of the name, they "
        "switch to it without telling the visitor. They added that as a workaround for sites that put only one "
        "of the two names on their certificate, usually when they first set up HTTPS. Everything that isn't a "
        "browser still gets a certificate error: curl, scripts, API and webhook clients, link checkers, email "
        "security scanners and many apps.",
        "Reissue the certificate with both the bare name and the www name."),
    ("TLS connection", "no_tls"): (
        "The server does not complete an HTTPS (TLS) connection on port 443.",
        # 3.5.72: true whether or not the site still answers over plain HTTP.
        "If the site still answers over plain HTTP, every page, password and cookie travels readable and "
        "changeable by anyone on the network path, and browsers mark it Not Secure. If it doesn't, visitors "
        "can't reach it at all.",
        "Enable HTTPS on port 443 with a certificate from a public CA, then redirect HTTP to HTTPS."),
    # 3.5.72
    # 3.5.86
    ("TLS-RPT", "bad_address"): (
        "A TLS-RPT record names where reports go with rua=: a mailto: address or an https: address (RFC 8460 §3).",
        "A record with no rua=, or an address in another form, gives sending servers nowhere to send their "
        "reports, so you won't hear when email sent to you can't be encrypted, as if there were no record.",
        "Set rua= to an address that reads the reports, for example "
        "v=TLSRPTv1; rua=mailto:tlsrpt@yourdomain.com. Separate two addresses with a comma."),
    ("TLS connection", "other_form_works"): (
        "HTTPS fails on this name, while the other form of your domain (with or without www) serves your site.",
        "Visitors who type this form, or follow a link that uses it, get a browser error instead of your site. "
        "Usually this name's DNS points at a server or service that isn't set up for it.",
        "Serve this name from the same place as the one that works: point its DNS there (an ALIAS, ANAME or "
        "flattened CNAME at the bare domain), and have that service redirect it, with a certificate that covers "
        "both names. If this name is meant to point where it does, add a certificate and a site for it on that "
        "server."),
    # 3.5.88
    ("TLS connection", "intermittent"): (
        "HTTPS to this name failed on both of the TLS check's tries, while another request during the same audit "
        "reached it over HTTPS.",
        "Your site answers some HTTPS connections and refuses or drops others, so some visitors get an error "
        "instead of your site, and reloading may or may not help. The usual causes are an overloaded server, a "
        "firewall or DDoS protection that limits connections from one address, or one of several servers behind "
        "the name that is down.",
        "Check the server's and any firewall's logs for refused or reset connections, and whether every server "
        "behind this name serves HTTPS. If a firewall limits connections per address, raise the limit."),
    ("TLS connection", "handshake_refused"): (
        "Your server answers on port 443 but refuses the HTTPS handshake.",
        "Browsers show an error instead of your site. A server or CDN usually refuses the handshake this way when "
        "it has no certificate or site set up for the name it was asked for.",
        "Set up a certificate for this name on the server or CDN that answers for it, then redirect HTTP to "
        "HTTPS."),
}


def check_explanation(label):
    """3.5.23: (what, why, fix) written for this check, or None when it uses
    its topic's text."""
    return _CHECK_TEXT.get(_base_label(label))


def outcome_explanation(label, outcome):
    """3.5.23: (what, why, fix) written for one result of a check, or None
    when the result uses the check's own text. The report panel and the
    learn pages both go through this and explanation_for()."""
    return _OUTCOME_TEXT.get((_base_label(label), outcome))


def explanation_for(label, outcome=None):
    """(what, why, fix) for a check: text for its outcome where that has its
    own, else the check's own text, else its topic's."""
    by_outcome = _OUTCOME_TEXT.get((_base_label(label), outcome))
    if by_outcome:
        return by_outcome
    own = _CHECK_TEXT.get(_base_label(label))
    if own:
        return own
    expl = _t.EXPLANATIONS.get(topic_for(label)) or {}
    return expl.get("what", ""), expl.get("why", ""), expl.get("fix", "")


def _base_label(label):
    return label[len(_REDIRECT_PREFIX):] if label.startswith(_REDIRECT_PREFIX) else label


def topic_for(label):
    base = _base_label(label)
    if base.startswith("EOL OS"):
        return "eol_os"
    if base.startswith("EOL library"):
        return "eol_libraries"
    if base.startswith("EOL tech: exim "):
        return "eol_mail"
    if base.startswith("EOL tech: bind "):
        return "eol_dns"
    if base.startswith("EOL "):
        return "eol_tech"
    return _TOPIC.get(base)


def standard_for(label):
    base = _base_label(label)
    if base.startswith("EOL "):
        return "endoflife.date"
    return _STANDARD.get(base, "")


def slug(label):
    """'DMARC policy' → 'dmarc-policy'; 'HTTP→HTTPS redirect' → 'http-https-redirect'."""
    return re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")


# ── Evidence builders ────────────────────────────────────────────────────────
# Each takes G, a getter for result blocks (G("spf") → dict), and returns a
# list of evidence items. For a redirect-target email check, G reads the
# redirect_target_* blocks instead.

def _yn(value):
    return "yes" if value else "no"


def _kv(*pairs):
    """A kv item holding only the pairs that have a value."""
    rows = [(k, str(v)) for k, v in pairs if v not in (None, "", [], {})]
    return [("kv", rows)] if rows else []


def _code(caption, text):
    return [("code", caption, str(text))] if text else []


def _list(caption, items):
    items = [str(i) for i in (items or []) if i not in (None, "")]
    return [("list", caption, items)] if items else []


_SPF_ENDING = {
    "hardfail": "-all (hard fail)", "null_sender": "-all (the domain sends no mail)",
    "hardfail_with_dmarc": "-all (hard fail)", "softfail_no_mail": "~all (soft fail)",
    "softfail_no_dmarc": "~all (soft fail)",
    "softfail": "~all (soft fail)", "neutral": "?all (neutral)",
    "pass_all_DANGEROUS": "+all (anyone may send)", "missing": "no SPF record",
    "no_all_mechanism": "no 'all' mechanism", "redirect_no_all": "redirect with no 'all'",
    "redirect_target_no_spf": "redirect to a domain with no SPF record",
}


def _ev_spf(G):
    spf = G("spf")
    mx = G("mx")
    # 3.4.6: a domain with no SPF and no MX most likely sends no mail at all.
    no_mail = ("no MX records, so the domain appears to send no mail: v=spf1 -all is all it needs"
               if spf.get("status") == "missing" and not spf.get("record") and "entries" in mx
               and not mx["entries"] and not mx.get("null_mx") and not mx.get("error") else None)
    # 3.4.10: a subdomain covered by an enforcing DMARC policy.
    from .audit_checks import _spf_covered_by_dmarc
    covered = _spf_covered_by_dmarc(spf, G("dmarc"), mx)
    covered_by = f"{covered[0]}'s DMARC policy ({covered[1]})" if covered else None
    if covered:
        no_mail = None
    return (_kv(("Ends with", _SPF_ENDING.get(spf.get("status"), spf.get("status"))),
                ("DNS lookups", None if spf.get("lookup_count") is None
                 else f'{spf["lookup_count"]} of 10 allowed'),
                ("Redirects to", spf.get("redirect_target")),
                ("Lookup error", spf.get("error")),
                ("Mail", no_mail),
                ("Spoofing covered by", covered_by))
            + _code("SPF record published", spf.get("record"))
            # 3.5.8: each term with the lookups it costs, nested ones indented.
            + _code("DNS lookups by term", "\n".join(_t.spf_lookup_lines(spf.get("lookup_tree")))))


def _ev_dmarc(G):
    from .audit_checks import NO_MAIL_DMARC, sends_and_receives_no_mail
    d = G("dmarc")
    # 3.5.34: what a domain that sends and receives no mail should publish.
    note = ([("note", f"This domain sends and receives no mail (SPF is v=spf1 -all, no DKIM key, no mail servers): "
                      f"publish {NO_MAIL_DMARC}")]
            if d.get("policy") != "reject" and sends_and_receives_no_mail(G("spf"), G("dkim"), G("mx")) else [])
    if not d.get("present"):
        return note + _kv(("DMARC record", "none published"), ("Lookup error", d.get("error")))
    return note + (_kv(("Policy", f'p={d.get("policy")}' if d.get("policy") else None),
                ("Subdomain policy", f'sp={d["sp"]}' if d.get("sp") else "not set (subdomains follow p=)"),
                ("Policy for subdomains that don't exist",
                 f'np={d["np"]}' if d.get("np") else "not set (they follow sp=, or p=)"),
                ("pct= (obsolete)", None if d.get("pct") is None else f'pct={d["pct"]}'),
                ("Test mode", "t=y" if d.get("testing") else None),           # 3.5.87
                ("Aggregate reports", ", ".join(d.get("rua") or []) or "no rua= address"),
                ("Failure reports", ", ".join(d.get("ruf") or [])),
                ("Inherited from", d.get("inherited_from")),
                # 3.5.87: RFC 9989 §4.10's DNS Tree Walk, when it went past the domain itself.
                ("Names queried (DNS Tree Walk)",
                 " → ".join(f"_dmarc.{n}" for n in d["walked"]) if len(d.get("walked") or []) > 1 else None))
            + _code("DMARC record published", d.get("record")))


def _ev_mx(G):
    mx = G("mx")
    if mx.get("null_mx"):
        return [("note", "Null MX published (RFC 7505): the domain accepts no mail.")]
    hosts = [f'{e.get("priority")}  {e.get("host")}' for e in (mx.get("entries") or [])]
    return (_list("MX records (priority, host)", hosts)
            + _list("MX targets that are IP addresses", mx.get("mx_targets_ip"))
            + _list("MX targets that are CNAMEs", mx.get("mx_targets_cname"))
            + _kv(("Lookup error", mx.get("error"))))


def _ev_mta_sts(G):
    rec, pol = G("mta_sts"), G("mta_sts_policy")
    out = _kv(("TXT record at _mta-sts", rec.get("record") or "none published"),
              ("Policy id", rec.get("id")))
    if pol.get("fetched"):
        out += _kv(("Policy mode", pol.get("mode")), ("Policy max_age", pol.get("max_age")),
                   ("Problems", "; ".join(pol.get("problems") or []) or None))
        out += _list("MX hosts named in the policy", pol.get("mx"))
    elif rec.get("present"):
        out += _kv(("Policy file", f'could not be fetched ({pol.get("error")})'
                    if pol.get("error") else "not fetched"))
    return out


def _ev_tls_rpt(G):
    t = G("tls_rpt")
    if not t.get("present"):
        return _kv(("TXT record at _smtp._tls", "none published"))
    from .audit_checks import tls_rpt_addresses
    rua, bad = tls_rpt_addresses(t)          # 3.5.86
    return (_kv(("Reports go to", ", ".join(rua) or "no rua= address"),
                ("Not a mailto: or https: address", ", ".join(bad) or None))
            + _code("TLS-RPT record published", t.get("record")))


def _ev_dane(G):
    d = G("dane")
    # 3.5.74: how many MX hosts were checked, even when there were none.
    count = d.get("mx_count")
    return (_kv(("MX hosts checked", "none (the domain has no MX records)" if count == 0 else count))
            + _list("MX hosts with TLSA records", d.get("with_tlsa"))
            + _list("MX hosts without TLSA records", d.get("without_tlsa")))


def _ev_starttls(G):
    s = G("starttls_mx")
    rows = []
    for host, r in (s.get("results") or {}).items():
        r = r or {}
        from .audit_checks import cached_text
        cached = cached_text(r["cached_at"], "probed") if r.get("cached_at") else None   # 3.5.80
        if r.get("error"):
            rows.append((host, f'not reached ({r["error"]})' + (f" · {cached}" if cached else "")))
        else:
            bits = [r.get("tls_version"), _t._expand_cert_issuer(r.get("cert_issuer")),
                    f'certificate expires {r["cert_expires"]}' if r.get("cert_expires") else None, cached]
            rows.append((host, " · ".join(b for b in bits if b)))
    out = [("kv", rows)] if rows else []
    if not rows:
        out.append(("note", "Mail servers are probed on port 25 only with the Deep option. "
                            "Many networks block outbound port 25, so an empty result is common."))
    return out


def _ev_hsts_other_form(G):
    """3.5.86: the HSTS headers of the audited name and of its other form."""
    from .audit_checks import hsts_other_form
    other, header = hsts_other_form(G("__all__"))
    h = G("hsts")
    host = (G("tls").get("host") or "").rsplit(":", 1)[0] or "this name"
    return _kv((f"{host} sends", h.get("header") or "no header"),
               (f"{other} sends" if other else None, (header or "no header") if other else None))


def _ev_mail_srv(G):
    """3.5.86: the mail client SRV records found."""
    from .audit_checks import MAIL_SRV_IMPLICIT
    rows = []
    for label, recs in (G("mail_srv").get("services") or {}).items():
        kind = "encrypted from the start" if label in MAIL_SRV_IMPLICIT else "starts unencrypted"
        rows.append((label, ", ".join(f'{r["target"]}:{r["port"]}' for r in recs) + f" ({kind})"))
    return [("kv", rows)] if rows else []


def _ev_mail_login(G):
    """3.5.86: the login methods each mail server offered before STARTTLS."""
    rows = []
    for host, r in (G("starttls_mx").get("results") or {}).items():
        mechs = (r or {}).get("auth_before_tls")
        if mechs is None:
            continue
        rows.append((host, ", ".join(mechs) if mechs else "no login offered"))
    if not rows:
        return []
    return [("kv", [(f"{h}, before STARTTLS", v) for h, v in rows]),
            ("note", "PLAIN and LOGIN send the password itself; methods such as CRAM-MD5, NTLM or XOAUTH2 don't.")]


def _ev_dkim(G):
    d = G("dkim")
    keys = d.get("keys") or {}
    strengths = [(sel, f'{str(k.get("algorithm", "")).upper()}-{k.get("bits")}'
                  if k.get("bits") else str(k.get("algorithm", "")).upper())
                 for sel, k in keys.items()]
    out = _kv(("Selectors checked", ", ".join(d.get("checked") or [])),
              ("Keys found at", ", ".join(d.get("found") or []) or "none of them"))
    if strengths:
        out.append(("kv", [(f"Key at {sel}", val) for sel, val in strengths]))
    if not d.get("found"):
        out.append(("note", "A selector is a name the mail provider chooses, so a domain can sign "
                            "mail with a key this probe never looks for."))
    return out


def _ev_bimi(G):
    b = G("bimi")
    if not b.get("present"):
        return _kv(("TXT record at default._bimi", "none published"))
    return (_kv(("Logo", b.get("logo_url")), ("Mark certificate", b.get("vmc_url") or "none"))
            + _code("BIMI record published", b.get("record")))


def _zone_row(name, zone):
    """3.5.74: ("Zone checked", ...) when the audited name is inside a zone."""
    if zone and name and zone != name:
        return ("Zone checked", f"{zone} ({name} is a name inside this zone)")
    return ("Zone checked", None)


def _ev_dnssec(G):
    d = G("dnssec")
    tld, dom = d.get("tld") or {}, d.get("domain") or {}
    return _kv(_zone_row(d.get("name"), dom.get("zone")),
               ("Parent zone", f'.{tld.get("tld")} is {"signed" if tld.get("signed") else "not signed"}'
                if tld.get("tld") else None),
               ("DNSKEY published", None if dom.get("error") else _yn(dom.get("dnskey"))),
               ("Answers validate (AD flag)", None if dom.get("error") else _yn(dom.get("ad_flag"))),
               ("Lookup error", dom.get("error") or tld.get("error")))


def _ev_caa(G):
    c = G("caa")
    if not c.get("present"):
        return _kv(("CAA records", "none published"), ("Lookup error", c.get("error")))
    return (_kv(("Inherited from", c.get("inherited_from")),
                ("Violation reports go to", ", ".join(c.get("iodef") or [])))
            + _list("CAA records published", c.get("records")))


def _ev_nameservers(G):
    n = G("ns_soa")
    soa = n.get("soa") or {}
    # 3.5.74: the zone, and how many were found, always; then the names.
    return (_kv(_zone_row(n.get("name"), n.get("zone")),
                ("Nameservers found", n.get("ns_count") if "ns_count" in n else None))
            + _list("Authoritative nameservers", n.get("nameservers"))
            + _kv(("SOA primary", soa.get("primary")), ("SOA serial", soa.get("serial")),
                  ("Lookup error", n.get("ns_error"))))


def _ev_ns_health(G):
    h = G("ns_health")
    return (_kv(("Nameservers probed", h.get("probed")), ("Lookup error", h.get("error")))
            + _list("Not answering authoritatively (lame)", h.get("lame_ns"))
            + _list("Answering recursive queries from anyone", h.get("open_resolver_ns"))
            + _list("Could not be probed", h.get("unprobed")))


def _ns_by_host(kind):
    """3.5.68: each nameserver and its own result."""
    def build(G):
        h = G("ns_health")
        lame, opened, unprobed = (set(h.get(k) or []) for k in ("lame_ns", "open_resolver_ns", "unprobed"))
        rows = []
        for ns in h.get("ns_list") or []:
            if ns in unprobed:
                rows.append(f"{ns}: could not be probed")
            elif kind == "auth":
                from .audit_checks import claimable_provider
                prov = claimable_provider(ns) if ns in lame else None
                rows.append(f"{ns}: {'not authoritative (lame)' if ns in lame else 'answers authoritatively'}"
                            + (f" — at {prov}, where anyone can create the zone" if prov else ""))
            else:
                rows.append(f"{ns}: {'answers recursive queries from anyone' if ns in opened else 'refuses recursive queries'}"
                            + _cached_suffix(h, ns))
        # 3.5.90: nameservers under a domain that doesn't exist.
        missing = ((G("unregistered_domains").get("missing") or {}).get("ns") or []) if kind == "auth" else []
        return (_list("By nameserver", rows) + _list("Under a domain that doesn't exist", missing)
                + _kv(("Lookup error", h.get("error")))) or _ev_ns_health(G)
    return build


def _ev_family(family):
    def build(G):
        af = (G("ip_routing").get(family) or {})
        if not af.get("address"):
            return _kv(("Address", af.get("error") or "none"))
        asn = f'AS{af.get("asn")}' + (f' ({af.get("asn_name")})' if af.get("asn_name") else "") \
            if af.get("asn") else None
        extra = [a for a in (af.get("all_addresses") or []) if a != af.get("address")]
        if af.get("error") == "no BGP prefix announced for this IP":
            return _kv(("Address", af.get("address")),
                       ("Routing", "not announced in BGP — no route to this address on the internet"))
        from .audit_checks import ripe_source_text
        ipr = G("ip_routing")
        rpki = af.get("rpki_status")
        if rpki and af.get("rpki_detail"):          # 3.5.78: why it's invalid
            rpki = f'{rpki}: {af["rpki_detail"]}'
        return _kv(("Address", af.get("address")), ("Other addresses", ", ".join(extra)),
                   ("Announced prefix", af.get("prefix")), ("Origin network", asn),
                   ("RPKI status", rpki),
                   ("Seen in the RIS routing table", _yn(af.get("irr_in_ris"))),
                   ("Routing data", ripe_source_text(ipr.get("ripe_cached_at"), ipr.get("ripe_fresh"))
                    if af.get("prefix") else None),
                   ("Lookup error", af.get("error")))
    return build


_CERT_REASON_WORDS = {
    "expired": "the certificate has expired", "not_yet_valid": "the certificate is not valid yet",
    "self_signed": "the certificate is self-signed", "untrusted": "the issuer is not trusted (missing intermediate or private CA)",
}


def _days_from_now(iso):
    from datetime import datetime, timezone
    try:
        when = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except (TypeError, ValueError, AttributeError):
        return None
    if when.tzinfo is None:                 # 3.5.74: a date without a zone is UTC
        when = when.replace(tzinfo=timezone.utc)
    return (when - datetime.now(timezone.utc)).days


# 3.5.68: what common handshake errors usually mean, by the OpenSSL text in them.
_TLS_ERROR_WORDS = (
    ("TLSV1_ALERT_INTERNAL_ERROR", "The server ended the handshake with an \"internal error\" alert. This often "
                                   "means it has no certificate set up for this name."),
    ("TLSV1_UNRECOGNIZED_NAME", "The server doesn't recognize this name. It has no site set up for it."),
    ("UNRECOGNIZED_NAME", "The server doesn't recognize this name. It has no site set up for it."),
    ("SSLV3_ALERT_HANDSHAKE_FAILURE", "The server refused the handshake. It may share no TLS version or cipher with "
                                      "current browsers, or have no certificate for this name."),
    ("TLSV1_ALERT_PROTOCOL_VERSION", "The server accepts none of the TLS versions current browsers offer."),
    ("WRONG_VERSION_NUMBER", "Something answered on port 443 that doesn't speak TLS, often a plain HTTP server."),
    ("UNEXPECTED_EOF", "The server closed the connection during the handshake."),
    ("EOF occurred", "The server closed the connection during the handshake."),
    ("reset by peer", "The connection was reset during the handshake, by the server or a network in between."),
    ("timed out", "No answer within the time limit."),
    ("Connection refused", "Nothing accepts connections on port 443."),
    ("Name or service not known", "The name doesn't resolve to an address."),
    ("No address associated", "The name doesn't resolve to an address."),
    ("Network is unreachable", "The address can't be reached from the audit server."),
)


def _tls_error_words(err):
    for needle, words in _TLS_ERROR_WORDS:
        if needle.lower() in (err or "").lower():
            return words
    return None


def _ev_tls(G):
    t = G("tls")
    # 3.5.68: where it connected, what the error means, and how the other
    # form of the name (www, or the bare domain) fared.
    other = None
    # 3.5.88: another request that got through to this name.
    from .audit_checks import https_got_through
    got = https_got_through(G("__all__")) if t.get("error") and not t.get("tls_cert_error") else None
    if t.get("error") and not t.get("tls_cert_error"):
        w = G("www_apex_unified")
        host = (t.get("host") or "").rsplit(":", 1)[0].lower()
        for side in ("www", "apex"):
            name = w.get(f"{side}_host")
            if name and name.lower() != host:
                final, err = w.get(f"{side}_final"), w.get(f"{side}_error")
                other = (name, f"works (ends at {final})" if final else (f"fails too ({err})" if err else None))
    host = t.get("host")
    if host and t.get("address"):
        host = f'{host} ({t["address"]})'
    out = _kv(("Negotiated", t.get("version")), ("ALPN protocol", t.get("alpn_protocol")),
              ("Why verification failed", _CERT_REASON_WORDS.get(t.get("cert_error_reason"))),
              ("Connection error", t.get("error")),
              ("What it means", _tls_error_words(t.get("error")) if not t.get("tls_cert_error") else None),
              ("Connected to" if t.get("version") else "Host tried", host),
              ("Tries", "2 (the first was reset or timed out)" if t.get("retried") else None),
              other or (None, None),
              ("Got through over HTTPS", got))
    c = t.get("cert_failed_details") or {}
    if c:
        days = _days_from_now(c.get("not_after"))
        if days is not None and days < 0:
            ends = f'{c["not_after"][:10]} ({-days} day{"s" if days != -1 else ""} ago)'
        elif days is not None:
            ends = f'{c["not_after"][:10]} (in {days} day{"s" if days != 1 else ""})'
        else:
            ends = c.get("not_after")
        out += [("note", "Read from the certificate the server sent; it was not trusted.")]
        out += _kv(("Issued to", c.get("subject_cn")), ("Issued by", c.get("issuer_cn")),
                   ("Valid from", (c.get("not_before") or "")[:10]), ("Valid until", ends),
                   ("Key", f'{c["cert_key_type"]} {c["cert_key_bits"]}-bit' if c.get("cert_key_bits")
                    else c.get("cert_key_type")))
    return out


def _ev_cert(G):
    t = G("tls")
    left = None
    if t.get("cert_remaining_seconds") is not None:
        left = _t._humanize_seconds(t["cert_remaining_seconds"])
        if t.get("cert_remaining_pct") is not None:
            left += f' ({t["cert_remaining_pct"]:g}% of its lifetime)'
    return _kv(("Issuer", _t._expand_cert_issuer(t.get("cert_issuer"))),
               ("Issued", t.get("cert_issued")), ("Expires", t.get("cert_expires")),
               ("Lifetime", None if t.get("cert_lifetime_days") is None
                else f'{t["cert_lifetime_days"]} days'),
               ("Time left", left))


def _why_browser_fine(G, t, landing):
    from .audit_checks import cert_covers_other_form, _tls_host
    if t.get("cert_names_match") is False and cert_covers_other_form(
            _tls_host({"_audit_domain": G("_audit_domain") or None, "redirect": G("redirect")}),
            t.get("cert_san_names")):
        # 3.5.22: Chrome's and Firefox's www workaround.
        return ("Chrome and Firefox switch to the name the certificate covers without a warning; "
                "curl and other non-browser clients refuse the connection")
    if not landing or G("http_redirect").get("status") != "https_only":
        return None
    return ("typing the bare name usually starts on http://, which redirects to the site; "
            "links and bookmarks to the https:// bare name get the warning")


def _ev_cert_names(G):
    t, v = G("tls"), G("cert_variant")
    # 3.4.6: a wrong certificate on the bare name of a site that lives on www.
    wau, landing = G("www_apex_unified"), None
    if t.get("cert_names_match") is False:
        for final in (wau.get("www_final"), wau.get("apex_final")):
            if final and wau.get("apex_host") and final.lower() != wau["apex_host"].lower():
                landing = final
                break
    return (_kv(("Name matches", None if t.get("cert_names_match") is None
                 else _yn(t.get("cert_names_match"))),
                ("Site lands on", landing),
                ("Why a browser may look fine", _why_browser_fine(G, t, landing)),
                ("www / apex coverage", {"covers": "both names are on the certificate",
                                         "missing_variant": "one of the two names is missing",
                                         "no_redirect": None}.get(v.get("outcome"), v.get("outcome"))),
                ("Missing name", v.get("missing")))
            + _list("Names on the certificate", t.get("cert_san_names")))


def _ev_chain(G):
    t = G("tls")
    status = {"unsupported": "not checked (needs Python 3.13 or later on the audit host)"}.get(
        t.get("chain_status"), t.get("chain_status"))
    return _kv(("Chain status", status), ("Certificates sent", t.get("chain_sent_count")),
               ("Certificates in the verified chain", t.get("chain_verified_count")))


def _ev_hsts(G):
    h = G("hsts")
    if not h.get("present"):
        a11y = G("page_signals").get("a11y") or {}
        return _kv(("Strict-Transport-Security header", "not sent"),
                   ("Password fields on the page", a11y.get("password_fields") or None),   # 3.5.90
                   ("Preload list", _preload_status(h) if h.get("preloaded") else None),
                   ("Covered by the list entry for", _preload_entry(h)))
    age = h.get("max_age")
    age_txt = None if age is None else f"{age} seconds ({age // 86400} days)"
    return _kv(("max-age", age_txt), ("includeSubDomains", _yn(h.get("includes_subdomains"))),
               ("preload directive", _yn(h.get("preload_directive"))),
               ("Browser preload list", _preload_status(h)),
               ("Covered by the list entry for", _preload_entry(h)))


def _preload_status(h):
    """3.5.80: the preload status, and when hstspreload.org gave it if cached."""
    status = h.get("preload_status")
    if status and h.get("preload_cached_at"):
        from .audit_checks import cached_text
        return f"{status} (hstspreload.org, {cached_text(h['preload_cached_at'], 'checked')})"
    return status


def _preload_entry(h):
    """3.5.68: the preload-list entry that covers the domain: itself, a
    parent with includeSubDomains, or a whole TLD (".dev")."""
    via = h.get("preloaded_via") if h.get("preloaded") else None
    if not via:
        return None
    return f"the .{via} top-level domain" if "." not in via else via


def _ev_ssl_labs(G):
    s = G("ssl_labs")
    return _kv(("Grades by endpoint", ", ".join(str(g) for g in (s.get("grades") or []))),
               ("Error", s.get("error")))


def _ev_http_version(G):
    v, sh, t = G("http_version"), G("server_header"), G("tls")
    return _kv(("Negotiated", v.get("version")), ("ALPN protocol", t.get("alpn_protocol")),
               ("HTTP/3 advertised", _yn(sh.get("http3_advertised")) if sh else None),
               ("Alt-Svc header", sh.get("alt_svc")), ("Error", v.get("error")))


def _ev_http_redirect(G):
    r = G("http_redirect")
    # 3.5.32: for a redirect to HTTPS, the first https:// address (the check
    # stops there); otherwise where http:// ends up.
    where = "Redirects to" if r.get("status") == "https_only" else "Final address"
    codes = r.get("redirect_codes") or []
    preloaded = r.get("status") == "http_available" and G("hsts").get("preload_status") == "preloaded"
    return _kv(("Result", r.get("detail")), (where, r.get("final_url")),
               ("First redirect status", codes[0] if codes else None),     # 3.5.68
               ("Final status", r.get("status_code")),
               ("Bot check", r.get("challenge")), ("Page title", r.get("page_title")),         # 3.5.94
               ("HSTS preload list", "yes — browsers that ship the list never ask for http://" if preloaded else None))


def _ev_http_redirect_other(G):
    """3.5.87: the other form of the name's plain-HTTP answer."""
    r = G("http_redirect_other")
    where = "Redirects to" if r.get("status") == "https_only" else "Final address"
    return _kv(("Asked for", f'http://{r.get("host")}' if r.get("host") else None), ("Result", r.get("detail")),
               (where, r.get("final_url")), ("Final status", r.get("status_code")),
               ("Bot check", r.get("challenge")), ("Page title", r.get("page_title")))          # 3.5.94


def _ev_roa(G):
    """3.5.87: the ROAs behind the website's routes, and their maxLength."""
    from .audit_checks import roa_loose
    ipr, rows = G("ip_routing"), []
    for fam, name in (("v4", "IPv4"), ("v6", "IPv6")):
        a = ipr.get(fam) or {}
        if a.get("roas") is None:
            continue
        rows.append((f"{name} route announced", f'{a.get("prefix")} by AS{a.get("asn")}'))
        loose = roa_loose(a) or []
        for r in a["roas"]:
            rows.append((f"{name} ROA", f'{r.get("prefix")}, prefixes down to /{r.get("max_length")} '
                         f'(maxLength), AS{r.get("origin")}'
                         + (" — longer than the prefix announced" if r in loose else "")))
    return [("kv", rows)] if rows else []


def _ev_first_hop(G):
    # 3.5.36: the first redirect from http://.
    r = G("http_redirect")
    if not r.get("first_hop_url"):
        return [("note", "http:// answered without redirecting.")]
    from urllib.parse import urlparse
    first = urlparse(r["first_hop_url"])
    return _kv(("Asked for", f'http://{r.get("start_host")}' if r.get("start_host") else None),
               ("First redirect goes to", r.get("first_hop_url")),
               ("First hop uses HTTPS", _yn(first.scheme == "https")),
               ("First hop stays on the same host", _yn((first.hostname or "") == r.get("start_host")))
               if r.get("start_host") else (None, None))


def _ev_www_apex(G):
    w = G("www_apex_unified")
    def side(resolves, final, err):
        if not resolves:
            return f'does not resolve ({err})' if err else "does not resolve"
        return f"ends at {final}" if final else "resolves"
    return _kv((w.get("apex_host") or "apex", side(w.get("apex_resolves"), w.get("apex_final"), w.get("apex_error"))),
               (w.get("www_host") or "www", side(w.get("www_resolves"), w.get("www_final"), w.get("www_error"))),
               # 3.5.8: read only when both forms serve the site.
               ("Canonical on " + (w.get("apex_host") or "apex"), w.get("apex_canonical")),
               ("Canonical on " + (w.get("www_host") or "www"), w.get("www_canonical")),
               ("Source", "https://developer.mozilla.org/en-US/docs/Web/URI/Guides/Choosing_between_www_and_non-www_URLs"
                if w.get("outcome") in ("split", "canonical", "half_missing") else None))


def _header(name, key, absent="not sent"):
    def build(G):
        return _kv((f"{name} header", G("server_header").get(key) or absent))
    return build


def _ev_server(G):
    """3.5.66: the Server header, and the CDN other headers identify."""
    s = G("server_header")
    return _kv(("Server header", s.get("server") or "not sent"), ("CDN (from other headers)", s.get("cdn")))


def _ev_powered_by(G):
    s = G("server_header")
    return _kv(("X-Powered-By header", s.get("x_powered_by") or "not sent"),
               ("X-AspNet-Version header", s.get("x_aspnet_version")),
               ("X-AspNetMvc-Version header", s.get("x_aspnetmvc_version")),
               ("SharePoint version header", s.get("sharepoint_version")),
               ("Exchange build", s.get("exchange_version")),
               ("X-Jenkins", s.get("jenkins_version")),
               ("Atlassian version", " ".join(filter(None, (s.get("atlassian_product"), s.get("atlassian_version"))))
                or None))


def _ev_clickjacking(G):
    s = G("server_header")
    return _kv(("X-Frame-Options header", s.get("x_frame_options") or "not sent"),
               ("CSP frame-ancestors", "set" if s.get("csp_frame_ancestors") else "not set"))


def _ev_cross_origin(G):
    s = G("server_header")
    return _kv(("Cross-Origin-Opener-Policy", s.get("coop") or "not sent"),
               ("Cross-Origin-Resource-Policy", s.get("corp") or "not sent"),
               ("Cross-Origin-Embedder-Policy", s.get("coep")))


def _ev_csp(G):
    s, a = G("server_header"), G("csp_analysis")
    if not s.get("csp") and not s.get("csp_report_only"):
        return _kv(("Content-Security-Policy header", "not sent"))
    out = _kv(("Policies", f'{a["policies"]}, each enforced (judged one by one)' if a.get("policies") else None),
              ("script-src", (a.get("script_src_outcome") or "").replace("_", " ")),
              ("object-src", (a.get("object_src_outcome") or "").replace("_", " ")),
              ("base-uri", (a.get("base_uri_outcome") or "").replace("_", " ")),
              ("form-action", (a.get("form_action_outcome") or "").replace("_", " ")),     # 3.5.90
              ("Trusted Types", {"set": "required", "missing": "not required"}.get(a.get("trusted_types_outcome"))),
              ("Mode", "report-only" if not s.get("csp") else "enforced"))
    out += _list("Policy notes", [f[1] if isinstance(f, (list, tuple)) and len(f) > 1 else f
                                  for f in (a.get("findings") or [])])
    out += _code("Content-Security-Policy", s.get("csp"))
    out += _code("Content-Security-Policy-Report-Only", s.get("csp_report_only"))
    return out


def _cookie_attr(which):
    """3.5.68: each cookie's value for one attribute, so each cookie check
    shows its own attribute first."""
    def word(c):
        if which == "secure":
            return "Secure" if c.get("secure") else "no Secure"
        if which == "httponly":
            return "HttpOnly" if c.get("httponly") else "no HttpOnly"
        if which == "samesite":
            return f'SameSite={c["samesite"]}' if c.get("samesite") else "no SameSite"
        name = c.get("name") or ""
        return ("__Host- prefix" if name.startswith("__Host-")
                else "__Secure- prefix" if name.startswith("__Secure-") else "no prefix")

    def build(G):
        cookies = G("server_header").get("cookies") or []
        if not cookies:
            return _ev_cookies(G)
        return [("kv", [(c.get("name") or "(unnamed)",
                         word(c) + (" · set by the CDN or firewall" if c.get("infra") else "")) for c in cookies])]
    return build


def _ev_cookies(G):
    cookies = G("server_header").get("cookies") or []
    if not cookies:
        return [("note", "No cookies were set on the home page response. Cookies set after "
                         "sign-in or by scripts are not visible to this check.")]
    rows = []
    for c in cookies:
        flags = [("Secure" if c.get("secure") else "no Secure"),
                 ("HttpOnly" if c.get("httponly") else "no HttpOnly"),
                 (f'SameSite={c["samesite"]}' if c.get("samesite") else "no SameSite")]
        if c.get("infra"):
            flags.append("set by the CDN or firewall")
        rows.append((c.get("name") or "(unnamed)", ", ".join(flags)))
    return [("kv", rows)]


def _ev_security_txt(G):
    s = G("security_txt")
    if not s.get("present"):
        return _kv(("/.well-known/security.txt", "not found"), ("Error", s.get("error")))
    return (_kv(("Found at", s.get("found_at")), ("Contact", ", ".join(s.get("contact") or [])),
                ("Expires", s.get("expires")), ("Policy", s.get("policy")))
            + _list("Canonical", s.get("canonical")))


def _ev_error_page(G):
    e = G("error_page")
    return _kv(("Address probed", e.get("probe_url")),        # 3.5.74
               ("Probe status", e.get("status")), ("Server software recognized", e.get("detected")),
               ("Version shown", e.get("version")), ("Banner", e.get("banner")),
               ("Error", e.get("error")))


def _ev_cors(G):
    c = G("cors")
    d = c.get("details") or {}
    return _kv(("Access-Control-Allow-Origin (same-origin request)", d.get("acao_same_origin_probe") or "not sent"),
               # 3.5.74: "not sent" too, when that request was made.
               ("Access-Control-Allow-Origin (foreign-origin request)",
                d.get("acao_attacker_probe") or ("not sent" if "acao_attacker_probe" in d else None)),
               ("Access-Control-Allow-Credentials", d.get("acac_attacker_probe") or d.get("acac_same_origin_probe")),
               ("Error", c.get("error")))


def _ev_clock(G):
    c = G("clock")
    skew = c.get("skew_seconds")
    return _kv(("Server time", c.get("server_time")),
               ("Difference from UTC", None if skew is None else f"{skew:+.0f} seconds"))


def _ev_sri(G):
    p = G("page_signals")
    if not p.get("parsed"):
        return [("note", "The page body is read only with the Deep option.")]
    return (_kv(("External scripts", p.get("external_scripts")),
                ("External stylesheets", p.get("external_styles")),
                ("With an integrity attribute", f'{p.get("sri_protected", 0)} of {p.get("sri_external_total", 0)}'))
            + _list("Without an integrity attribute", p.get("sri_missing"))          # 3.5.68
            + _list("Third-party origins", p.get("third_party_origins")))


def _ev_kev(G):
    """3.5.70: each version that matched, with the CISA details, and what was checked."""
    from .audit_checks import kev_matches, KEV
    m = kev_matches(G("__all__")) or {}
    rows = [f'{h["product"]}: {h["cve"]}' + (f' — {h["name"]}' if h.get("name") else "")
            + f' (added {h["added"]}' + (", used in ransomware" if h.get("ransomware") else "") + ")"
            for h in m.get("hits") or []]
    return (_list("On CISA's Known Exploited Vulnerabilities list", rows)
            + _list("Versions checked", m.get("checked"))
            + _kv(("KEV catalog version", KEV.get("catalog_version"))))


def _ev_vulnerable_libs(G):
    v = G("versioned_libs").get("vulnerable") or {}
    out = []
    for lib in v.get("libraries") or []:
        rows = []
        for x in lib.get("vulnerabilities") or []:
            ids = ", ".join(x.get("cve") or []) or x.get("id") or "no identifier"
            rows.append(f'{x["severity"].capitalize()}: {ids}' + (f' — {x["summary"]}' if x.get("summary") else ""))
        out += _list(f'{lib["library"]} {lib["version"]}', rows)
    if not out:
        out.append(("note", "Versions are read from script addresses and the page itself. "
                            "A library bundled into the site's own files is not seen."))
    out.append(("note", "Vulnerability data: retire.js (github.com/RetireJS/retire.js)."))
    return out


def _ev_third_party_scripts(G):
    p = G("page_signals")
    if not p.get("parsed"):
        return [("note", "The page body is read only with the Deep option.")]
    return (_kv(("Scripts on the page", p.get("scripts_total")), ("From other sites", p.get("external_scripts")))
            + _list("Sites the page runs scripts from", p.get("third_party_script_origins")))


def _ev_spf_ranges(G):
    from .audit_checks import spf_wide_ranges
    spf = G("spf")
    return (_list("Very wide ranges", spf_wide_ranges(spf.get("record")))
            + _code("SPF record published", spf.get("record")))


def _ev_dkim_flags(G):
    keys = G("dkim").get("keys") or {}
    rows = [(sel, ("testing (t=y)" if k.get("testing") else "not testing") + ", hashes: "
             + (":".join(k["hashes"]) if k.get("hashes") else "any (no h=)"))
            for sel, k in keys.items() if k.get("strength") != "revoked"]
    return _kv(*rows)


def _ev_nsec3(G):
    dom = G("dnssec").get("domain") or {}
    if "nsec3" not in dom:
        return []
    n = dom["nsec3"]
    if n is None:
        return _kv(("Denial of existence", "NSEC"))
    return _kv(("Denial of existence", "NSEC3"), ("Extra iterations", n.get("iterations")),
               ("Salt", n.get("salt") or "none"))


def _ev_forms(G):
    p = G("page_signals")
    return (_kv(("Forms on the page", p.get("forms_total")))
            + _list("Forms sending to http://", p.get("forms_http_action")))


def _ev_script_domains(G):
    sd = G("script_domains")
    return (_list("Script domains checked", sd.get("checked"))
            + _list("Don't exist in DNS", sd.get("missing"))
            + _list("Known-untrusted CDNs", sd.get("untrusted"))
            + _list("Lookup failed", sd.get("unknown")))


def _ev_zoom(G):
    a = G("page_signals").get("a11y") or {}
    return _kv(("Viewport", a.get("viewport") or "not set"))


def _ev_title(G):
    a = G("page_signals").get("a11y") or {}
    return _kv(("Title", a.get("title") or "none"))




def _a11y_count(label, bad_key, total_key, example_key, example_caption):
    """3.5.68: one accessibility check's own count, and up to five of the
    elements it found, so the site owner can find them."""
    def build(G):
        a = G("page_signals").get("a11y") or {}
        bad, total = a.get(bad_key) or 0, a.get(total_key)
        return (_kv((label, f"{bad} of {total}" if total is not None else None))
                + (_list(example_caption, (a.get("examples") or {}).get(example_key)) if bad else []))
    return build


def _ev_cache_cookies(G):
    s = G("server_header")
    names = [c.get("name") for c in (s.get("cookies") or []) if not c.get("infra")]
    return _kv(("Cookies set", ", ".join(n for n in names if n)), ("Cache-Control", s.get("cache_control") or "not sent"),
               ("Expires", s.get("expires")))


def _ev_caa_issuer(G):
    from .audit_checks import ca_caa_names, _caa_issuer_names
    t, c = G("tls"), G("caa")
    names, how = ca_caa_names(t)
    sans = t.get("cert_sans") or t.get("cert_san_names") or []
    wild = any(str(n).startswith("*.") for n in sans) and c.get("issue_wild")
    allowed = _caa_issuer_names(c.get("issue_wild") if wild else c.get("issue") or [])
    return _kv(("Certificate issued by", _t._expand_cert_issuer(t.get("cert_issuer"))),
               ("Matched by", {"key": "the certificate's Authority Key Identifier",
                               "name": "the issuer's name"}.get(how)),
               ("CAA names that CA uses", ", ".join(names or []) or "not in CCADB's list"),
               ("CAA records allow" + (" (issuewild, for a wildcard certificate)" if wild else ""),
                ", ".join(sorted(allowed)) or "no CA"),
               ("Records found at", c.get("inherited_from")))


def _ev_wildcard(G):
    w = G("wildcard_dns")
    return _kv(("Name looked up", w.get("name")),
               ("Answer", ", ".join(w.get("addresses") or []) or ("no such name" if w.get("wildcard") is False else None)))


def _ev_dmarc_alignment(G):
    d = G("dmarc")
    word = {"s": "strict", "r": "relaxed"}
    return _kv(("DKIM alignment (adkim)", word.get(d.get("adkim"))), ("SPF alignment (aspf)", word.get(d.get("aspf"))),
               ("Record", d.get("record")))


def _ev_mail_certs(G):
    s = G("starttls_mx")
    dane = set(G("dane").get("with_tlsa") or [])
    reason = {"expired": "expired", "not_yet_valid": "not valid yet", "self_signed": "self-signed",
              "untrusted": "issuer not trusted", "other": "did not validate"}
    rows = []
    for host, r in (s.get("results") or {}).items():
        r = r or {}
        if not r.get("tls_version"):
            continue
        state = ("valid" if r.get("cert_verified")
                 else reason.get(r.get("cert_verify_reason"), "did not validate")
                 + (" (DANE TLSA record published)" if host in dane else ""))
        from .audit_checks import cached_text
        bits = [state, _t._expand_cert_issuer(r.get("cert_issuer")),
                f'expires {r["cert_expires"]}' if r.get("cert_expires") else None,
                cached_text(r["cached_at"], "probed") if r.get("cached_at") else None]   # 3.5.80
        rows.append((host, " · ".join(b for b in bits if b)))
    return [("kv", rows)] if rows else [("note", "Mail servers are probed on port 25 only with the Deep option.")]


def _ev_mixed(G):
    p = G("page_signals")
    if not p.get("parsed"):
        return [("note", "The page body is read only with the Deep option.")]
    return (_kv(("HTTP resources on the HTTPS page", p.get("mixed_active_count", 0)))
            + _list("Loaded over plain HTTP", p.get("mixed_active")))


# ── Evidence for the checks added in 3.4 ─────────────────────────────────────

def _ev_spf_mechanisms(G):
    spf = G("spf")
    return (_kv(("SPF records published", spf.get("record_count")),
                ("Lookups that return nothing", None if "void_lookups" not in spf
                 else f'{spf["void_lookups"]} (2 allowed)'),
                ("Uses ptr", "yes" if spf.get("uses_ptr") else None))
            + _list("Included domains with no SPF record", spf.get("missing_includes"))
            + _code("SPF record published", spf.get("record")))


def _ev_dmarc_extra(G):
    d = G("dmarc")
    rows = [f'{e["domain"]}: ' + {True: "authorized", False: "not authorized", None: "lookup failed"}[e.get("authorized")]
            for e in d.get("rua_external") or []]
    return (_kv(("DMARC records published", d.get("record_count")))
            + _list("Report destinations at other domains", rows)
            + (sum((_code(f"DMARC record {i} published", rec) for i, rec in enumerate(d["records"], 1)), [])
               if d.get("records") else _code("DMARC record published", d.get("record"))))


def _ev_mx_hosts(G):
    mx = G("mx")
    rows, ptrs = [], []
    for host, info in (mx.get("mx_hosts") or {}).items():
        addrs = ", ".join((info.get("v4") or []) + (info.get("v6") or [])) or "no A or AAAA record"
        rows.append(f"{host}: {addrs}")
        for p in info.get("ptr") or []:
            state = {True: "maps back", False: "does not map back" if p.get("name") else "no PTR record",
                     None: "lookup failed"}[p.get("confirmed")]
            ptrs.append(f'{p["address"]} → {p.get("name") or "—"} ({state})')
    # 3.5.90: MX hosts under a domain that doesn't exist.
    missing = (G("unregistered_domains").get("missing") or {}).get("mx") or []
    return (_list("MX hosts and their addresses", rows) + _list("Under a domain that doesn't exist", missing)
            + _list("Reverse DNS", ptrs))


def _ev_null_mx(G):
    mx = G("mx")
    return _kv(("MX records", "null MX (0 .)" if mx.get("null_mx") else
                ("none" if not mx.get("entries") else f'{len(mx["entries"])} published')))


def _ev_mta_sts_mx(G):
    pol, mx = G("mta_sts_policy"), G("mx")
    return (_list("MX hosts", [e.get("host") for e in mx.get("entries") or []])
            + _list("mx lines in the policy", pol.get("mx"))
            + _kv(("Policy mode", pol.get("mode")), ("max_age",
                   None if pol.get("max_age") is None else f'{pol["max_age"]} s ({pol["max_age"] / 86400:.1f} days)')))


def _ev_dangling(G):
    d = G("dangling_cname")
    rows = []
    for name, info in (d.get("names") or {}).items():
        chain = " → ".join([name] + (info.get("chain") or []))
        rows.append(f'{chain}  ({ {"nxdomain": "target does not exist", "ok": "target exists", "none": "no CNAME", "absent": "name does not exist", "error": "lookup failed"}.get(info.get("end"), info.get("end")) })')
    return _list("CNAME chains checked", rows)


def _ev_dnssec_alg(G):
    algs = (G("dnssec").get("domain") or {}).get("algorithms") or []
    from .audit_txt_report import _DNSSEC_ALG_NAMES
    return _list("DNSKEY algorithms", [f"{a} ({_DNSSEC_ALG_NAMES.get(a, 'unknown')})" for a in algs])


def _ev_soa(G):
    soa = G("ns_soa").get("soa") or {}
    from .audit_checks import _soa_issues
    return (_kv(("Refresh", soa.get("refresh")), ("Retry", soa.get("retry")), ("Expire", soa.get("expire")),
                ("Minimum (negative TTL)", soa.get("minimum")))
            + _list("Outside guidance", _soa_issues(soa) if soa else []))


def _ev_infra(kind):
    def build(G):
        block = (G("infra_routing").get(kind) or {})
        hosts = [f'{h}: ' + (", ".join((i.get("v4") or []) + (i.get("v6") or [])) or "no address")
                 for h, i in (block.get("hosts") or {}).items()]
        looks = [f'{l["host"]} {l["address"]}: ' + (f'AS{l["asn"]} {l["prefix"]}, RPKI {l.get("rpki_status") or "unknown"}'
                                                     + (f' ({l["rpki_detail"]})' if l.get("rpki_detail") else "")
                                                     if l.get("prefix") else (l.get("error") or "no data"))
                 for l in block.get("lookups") or []]
        # 3.4.5: say when the sample or the lookup cap left hosts out.
        n_hosts = len(block.get("hosts") or {})
        total = block.get("total") or 0
        sampled = (f"first {n_hosts} of {total}, by priority" if kind == "mx" else f"first {n_hosts} of {total}"
                   ) if total > n_hosts else None
        from .audit_checks import _INFRA_MAX_LOOKUPS
        cap = G("infra_routing").get("max_lookups") or _INFRA_MAX_LOOKUPS
        skipped = (f"{block['unchecked']} more not looked up (at most {cap} routing lookups per scan)"
                   if block.get("unchecked") else None)
        from .audit_checks import infra_cached_at, ripe_source_text
        source = ripe_source_text(infra_cached_at(G("infra_routing"))) if block.get("lookups") else None
        return (_kv(("Hosts checked", sampled), ("Addresses", skipped), ("Routing data", source))  # 3.5.78
                + _list("Hosts and addresses", hosts) + _list("Routing (RIPEstat)", looks))
    return build


def _ev_https_rr(G):
    h = G("https_rr")
    return (_kv(("HTTPS record", "published" if h.get("present") else "none"),
                ("Protocols (alpn)", ", ".join(h.get("alpn") or [])),
                ("Encrypted ClientHello key", "yes" if h.get("ech") else None))
            + _list("Records", h.get("records")))


def _ev_tls_legacy(G):
    l = G("tls_legacy")
    word = {"accepted": "accepted", "refused": "refused", "unreachable": "no answer",
            "unprobed": "not tested (this OpenSSL cannot offer it)"}
    pq = {"offered": "offered", "not_offered": "not offered", "unreachable": "no answer"}
    def chose(key):
        w = word.get(l.get(key))
        return f'{w} ({l[key + "_suite"]})' if w and l.get(key + "_suite") else w
    return _kv(("TLS 1.0", word.get(l.get("tls1_0"))), ("TLS 1.1", word.get(l.get("tls1_1"))),
               ("Static RSA key exchange", word.get(l.get("static_rsa"))),
               ("NULL ciphers", word.get(l.get("null_cipher"))),
               ("RC4 ciphers", chose("rc4")), ("3DES ciphers", chose("des3")),
               ("CBC ciphers in TLS 1.2", chose("cbc")),
               ("Post-quantum key exchange", (f'{pq.get(l.get("pq"))} ({l["pq_group"]})' if l.get("pq_group")
                                              else pq.get(l.get("pq")))),
               ("Classic group picked (P-384, X25519, P-256 offered)",
                l.get("classic_group") or {"refused": "none", "unreachable": "no answer"}.get(l.get("classic"))),
               ("DHE key exchange", (f'{chose("dhe")}, {l["dhe_bits"]}-bit group' if l.get("dhe_bits")
                                     else chose("dhe"))))                                       # 3.5.90


_LEGACY_ROWS = {          # 3.5.68: the rows each TLS probe check leads with
    "Legacy TLS disabled": ("TLS 1.0", "TLS 1.1"),
    "Forward secrecy": ("Static RSA key exchange", "NULL ciphers"),
    "Obsolete ciphers": ("RC4 ciphers", "3DES ciphers"),
    "TLS 1.2 CBC ciphers": ("CBC ciphers in TLS 1.2",),
    "Post-quantum key exchange": ("Post-quantum key exchange", "Classic group picked (P-384, X25519, P-256 offered)"),
    "DHE key exchange": ("DHE key exchange",),                                                 # 3.5.90
}


def _legacy_rows(label):
    def build(G):
        rows = dict(_ev_tls_legacy(G)[0][1]) if _ev_tls_legacy(G) else {}
        return _kv(*[(k, rows.get(k)) for k in _LEGACY_ROWS[label]])
    return build


def _ev_cert_key(G):
    t = G("tls")
    key = (f'{t.get("cert_key_type")} {t.get("cert_key_bits")}-bit' if t.get("cert_key_bits")
           else t.get("cert_key_type"))
    if t.get("cert_key_curve"):
        key = f'{key} ({t["cert_key_curve"]})'
    return _kv(("Key", key), ("Signature", t.get("cert_sig_alg")))


def _ev_ca_keys(G):
    """3.5.65: each CA certificate in the chain and its key."""
    return _list("CA certificates in the chain", [f'{k.get("name")}: {k.get("key")}'
                                                  for k in G("tls").get("ca_keys") or []])


# ── 3.5.90 ───────────────────────────────────────────────────────────────────

def _ev_unregistered(G):
    u = G("unregistered_domains")
    m = u.get("missing") or {}
    return (_list("SPF names that don't exist", m.get("spf"))
            + _list("Report addresses at domains that don't exist", m.get("reports"))
            + _list("Domains checked", u.get("checked"))
            + _list("Lookup failed", u.get("unknown")))


def _ev_chrome_trust(G):
    from .audit_checks import chrome_trust
    t = G("tls")
    outcome, root, cutoff = chrome_trust(t)
    return _kv(("Chain ends at", t.get("chain_root_name")),
               ("Chrome root used", root if outcome == "trusted" else None),
               ("Chrome trusts that root for certificates issued up to", cutoff),
               ("Certificate's earliest SCT", t.get("cert_earliest_sct")),
               ("In the Chrome Root Store", "no" if outcome == "not_in_chrome" else None))


def _ev_wildcard_cert(G):
    names = G("tls").get("cert_san_names") or []
    return _list("Names on the certificate", names[:20] + (["…"] if len(names) > 20 else []))


def _ev_mx_weak(G):
    word = {"accepted": "accepted", "refused": "refused", "unreachable": "no answer",
            "unprobed": "not tested (this OpenSSL cannot offer it)"}
    rows = []
    for host, r in (G("mx_weak_tls").get("results") or {}).items():
        legacy = word.get(r.get("legacy"), r.get("legacy"))
        if r.get("legacy_version"):
            legacy = f'{legacy} ({r["legacy_version"]})'
        old = word.get(r.get("obsolete"), r.get("obsolete"))
        if r.get("obsolete_suite"):
            old = f'{old} ({r["obsolete_suite"]})'
        rows += [(f"{host}, TLS 1.0 or 1.1", legacy), (f"{host}, RC4 or 3DES", old)]
    return [("kv", rows)] if rows else []


def _ev_mail_cert_key(G):
    rows = []
    for host, r in (G("starttls_mx").get("results") or {}).items():
        if not (r or {}).get("cert_key_type"):
            continue
        key = f'{r["cert_key_type"]} {r["cert_key_bits"]}-bit' if r.get("cert_key_bits") else r["cert_key_type"]
        if r.get("cert_key_curve"):
            key = f'{key} ({r["cert_key_curve"]})'
        rows.append((host, f'{key}, signed {r.get("cert_sig_alg") or "?"}'))
    return [("kv", rows)] if rows else []


def _ev_mail_greeting(G):
    from .audit_checks import mail_greeting_info
    st = G("starttls_mx")
    info = mail_greeting_info(st)
    rows = [(h, (r or {}).get("banner")) for h, r in (st.get("results") or {}).items() if (r or {}).get("banner")]
    return ([("kv", [(f"{h} greeting", b) for h, b in rows])] if rows else []) + _list(
        "Exchange Server on your own servers", info["exchange"]) + _list(
        "Versions named", [f"{h}: {p} {v}" for h, p, v in info["versions"]])


def _ev_csp_meta(G):
    s, page = G("server_header"), G("page_signals")
    return _kv(("Content-Security-Policy header", s.get("csp") or "not sent"),
               ("<meta> CSP", page.get("meta_csp")))


def _ev_paste(G):
    a = G("page_signals").get("a11y") or {}
    return _kv(("Password fields", a.get("password_fields"))) + _list("Fields that block pasting",
                                                                      a.get("paste_blocked"))


def _ev_source_maps(G):
    sm = G("source_maps")
    return (_list("Scripts that point to a source map", [f'{m["script"]} → {m["map"]}' for m in sm.get("maps") or []])
            + _list("Scripts read", sm.get("checked")) + _list("Scripts not read", sm.get("errors")))


def _ev_nsec(G):
    dom = G("dnssec").get("domain") or {}
    n = dom.get("nsec3")
    if "nsec3" not in dom:
        return []
    return _kv(("Denial of existence", "NSEC" if n is None else
                f'NSEC3, {n.get("iterations", 0)} iterations' + (", salted" if n.get("salt") else ", no salt")))


def _ev_caa_wild(G):
    c = G("caa")
    return _kv(("issue", ", ".join(c.get("issue") or []) or None),
               ("issuewild", ", ".join(c.get("issuewild") or []) or "none"))


def _ev_deprecated_headers(G):
    s = G("server_header")
    return _kv(("Public-Key-Pins", s.get("public_key_pins") or "not sent"),
               ("Expect-CT", s.get("expect_ct") or "not sent"))


def _ev_ds(G):
    types = G("dnssec").get("domain", {}).get("ds_digest_types") or []
    return _kv(("DS digest types", ", ".join(f"{t} ({_t._DS_DIGEST_NAMES.get(t, 'unknown')})" for t in types)))


def _ev_delegation(G):
    from .audit_checks import delegation_diff
    h = G("ns_health")
    p = h.get("parent") or {}
    out = _kv(("Parent zone", p.get("zone")), ("Asked", p.get("server")),
              ("Delegated at the parent", ", ".join(p.get("ns") or [])))
    diff = delegation_diff(h)
    if diff:
        parent, zone, odd = diff
        out += _kv(("NS records in the zone", ", ".join(sorted(zone))),
                   ("Only at the parent", ", ".join(sorted(parent - zone)) or None),
                   ("Only in the zone", ", ".join(sorted(zone - parent)) or None))
        out += _list("Servers that list a different set", [f"{s}: {', '.join(sorted(v))}" for s, v in odd.items()])
    return out


def _ev_spf_syntax(G):
    # 3.5.68: a pass shows the record that was checked.
    s = G("spf")
    return _list("Invalid terms", s.get("syntax_errors")) + _code("SPF record checked", s.get("record"))


def _ev_dmarc_tags(G):
    d = G("dmarc")
    return _list("Ignored tags", d.get("bad_tags")) + _code("DMARC record checked", d.get("record"))


def _ev_ns_cname(G):
    h = G("ns_health")
    c = h.get("ns_cname") or {}
    return (_list("Nameserver names that are CNAMEs", [f"{n} → {t}" for n, t in c.items()])
            or _list("Nameserver names checked (none is a CNAME)", h.get("ns_list")))


def _ev_private(G):
    p = G("private_addrs")
    return (_list("Private or internal addresses", [f"{n}: {a}" for n, a in p.get("private") or []])
            + _list("Addresses", [f"{n}: {', '.join(v)}" for n, v in (p.get("names") or {}).items()]))


def _ev_redirect_codes(G):
    r = G("http_redirect")
    codes = r.get("redirect_codes") or []
    # 3.5.68: each hop, so it's clear which address answered with which code.
    return (_list("Redirects (status: from → to)", r.get("redirect_hops"))
            or _kv(("Redirect status codes", ", ".join(str(c) for c in codes))))


def _ev_debug(G):
    from .audit_checks import _DEBUG_HEADERS
    h = G("server_header").get("debug_headers") or {}
    return (_list("Debugging headers", [f"{k}: {v}" for k, v in h.items()])
            or _kv(("Debugging headers sent", "none"), ("Looked for", ", ".join(_DEBUG_HEADERS))))


def _ev_charset(G):
    s = G("server_header")
    return _kv(("Encoding", s.get("charset") or "not declared"), ("Declared in", s.get("charset_source")),
               ("Content-Type", s.get("content_type")))


def _ev_cookie_domain(G):
    own = [c for c in G("server_header").get("cookies") or [] if not c.get("infra")]
    ck = [c for c in own if c.get("domain")]
    return (_list("Cookies with a Domain attribute", [f'{c["name"]}: Domain={c["domain"]}' for c in ck])
            or _kv(("Cookies with a Domain attribute", f"none of {len(own)}" if own else None)))


def _ev_spf_size(G):
    s = G("spf")
    return _kv(("TXT answer size", f'{s["txt_size"]} octets (fits in one packet up to 512)' if s.get("txt_size") else None))


def _ev_ruf(G):
    d = G("dmarc")
    return _list("ruf= addresses", d.get("ruf")) + _list("Outside your organization", d.get("ruf_outside"))


def _ev_compression(G):
    s = G("server_header")
    return _kv(("Content-Encoding", s.get("content_encoding") or "none"),
               ("Content-Type", s.get("content_type")),
               ("Page size (uncompressed)", f'{s["body_bytes"]:,} bytes' if s.get("body_bytes") else None))


def _ev_reliability(G):
    """3.5.73: how many requests were answered, and each one dropped."""
    c = G("connection_reliability")
    if not c.get("requests"):
        return []
    rows = [("Answered", f'{c["requests"] - c["dropped"]} of {c["requests"]}')]
    rows += [(f["label"], f["text"]) for f in c.get("failed_by_label") or []]
    return _kv(*rows)


def _ev_privacy(G):
    a = G("page_signals").get("a11y") or {}
    return _kv(("Privacy policy link", a.get("privacy_link") or "none found on the home page"))


def _ev_reneg(G):
    """3.5.67"""
    words = {"secure": "confirmed (renegotiation_info in the ServerHello)", "insecure": "not confirmed",
             "refused": "TLS 1.2 refused", "unreachable": "no answer"}
    return _kv(("Secure renegotiation in TLS 1.2", words.get(G("tls_legacy").get("reneg"))))


def _ev_password_forms(G):
    """3.5.67"""
    forms = (G("page_signals").get("a11y") or {}).get("password_forms") or []
    return _list("Forms with a password field", [
        f'method={f.get("method") or "(none: GET)"}, action={f.get("action") or "(this page)"}'
        + (", a submit button posts it" if f.get("post_button") else "") for f in forms])


def _ev_gpc(G):
    """3.5.67"""
    g = G("gpc")
    return _kv(("/.well-known/gpc.json", g.get("status")), ("gpc", g.get("gpc")), ("Error", g.get("error")))




def _ev_change_password(G):
    c = G("change_password")
    return _kv(("/.well-known/change-password", c.get("status")), ("Redirects to", c.get("location")),
               ("A made-up /.well-known/ address answered", c.get("control_status")))


def _cached_suffix(h, host):
    """3.5.80: ' (from cache (checked ...))' when this nameserver's
    behaviour came from the shared cache."""
    at = (h.get("behaviour_cached") or {}).get(host)
    if not at:
        return ""
    from .audit_checks import cached_text
    return f" ({cached_text(at, 'checked')})"


def _ev_ns_tcp(G):
    h = G("ns_health")
    tcp = h.get("tcp") or {}
    return _list("Answers over TCP, by nameserver",
                 [f"{ns}: {'yes' if ok else 'no'}{_cached_suffix(h, ns)}" for ns, ok in tcp.items()])


_EDNS_WORDS = {"ok": "correct", "no_answer": "no answer to an EDNS query", "no_edns": "answers without EDNS",
               "error": "error answer to an EDNS query", "version_ignored": "no BADVERS for an unknown EDNS version",
               "version_no_answer": "no answer to an unknown EDNS version"}


def _ev_ns_edns(G):
    h = G("ns_health")
    edns = h.get("edns") or {}
    return _list("EDNS, by nameserver", [f"{ns}: {_EDNS_WORDS.get(o, o)}{_cached_suffix(h, ns)}"
                                         for ns, o in edns.items()])


def _ev_dnssec_sigs(G):
    import datetime as _dt
    sigs = G("ns_health").get("soa_sigs") or {}
    fmt = lambda t: _dt.datetime.fromtimestamp(t, _dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return _list("SOA signature valid, by nameserver", [f"{h}: {fmt(i)} to {fmt(e)}" for h, (i, e) in sigs.items()])


def _ev_dnssec_rsa(G):
    bits = (G("dnssec").get("domain") or {}).get("rsa_bits") or []
    return _kv(("RSA key lengths", ", ".join(f"{b} bits" for b in bits)))


def _ev_cds(G):
    c = (G("dnssec").get("domain") or {}).get("cds")
    return _kv(("CDS/CDNSKEY", {"published": "published", "delete": "published, asking to remove DNSSEC",
                                "missing": "not published"}.get(c, c)))


def _ev_serials(G):
    serials = G("ns_health").get("serials") or {}
    return _list("SOA serial by nameserver", [f"{h}: {s}" for h, s in serials.items()])


def _ev_lang(G):
    a = G("page_signals").get("a11y") or {}
    return _kv(("<html lang>", a.get("html_lang") or "not set"))


_EVIDENCE = {
    "SPF policy": _ev_spf, "SPF lookup count": _ev_spf,
    "DMARC policy": _ev_dmarc, "DMARC sp": _ev_dmarc, "DMARC np": _ev_dmarc, "DMARC pct": _ev_dmarc,
    "DMARC testing mode": _ev_dmarc,                       # 3.5.87
    "DMARC rua reporting": _ev_dmarc,
    "MX targets not CNAMEs": _ev_mx, "MX targets are hostnames": _ev_mx,
    "MTA-STS": _ev_mta_sts, "TLS-RPT": _ev_tls_rpt,
    "DANE TLSA on MX": _ev_dane, "STARTTLS-MX": _ev_starttls,
    "DKIM (common selectors)": _ev_dkim, "DKIM key strength": _ev_dkim,
    "BIMI": _ev_bimi,
    "DNSSEC": _ev_dnssec, "DNSSEC TLD signed": _ev_dnssec,
    "CAA records": _ev_caa,
    "Nameserver count": _ev_nameservers,
    "Authoritative delegation": _ns_by_host("auth"), "NS not open resolver": _ns_by_host("open"),
    "IPv6": _ev_family("v6"),
    "IPv4 RPKI": _ev_family("v4"), "IPv4 IRR/RIS": _ev_family("v4"),
    "IPv6 RPKI": _ev_family("v6"), "IPv6 IRR/RIS": _ev_family("v6"),
    "TLS connection": _ev_tls, "TLS 1.3": _ev_tls,
    "Certificate lifetime": _ev_cert, "Certificate renewal": _ev_cert,
    "Certificate name match": _ev_cert_names, "Cert covers www variant": _ev_cert_names,
    "Cert chain completeness": _ev_chain,
    "HSTS": _ev_hsts, "HSTS max-age": _ev_hsts, "HSTS includeSubDomains": _ev_hsts,
    "HSTS preload": _ev_hsts,
    "HSTS on www and apex": _ev_hsts_other_form,           # 3.5.86
    "SSL Labs grade": _ev_ssl_labs,
    "HTTP version": _ev_http_version, "HTTP→HTTPS redirect": _ev_http_redirect,
    "HTTP→HTTPS on www and apex": _ev_http_redirect_other,  # 3.5.87
    "ROA maxLength": _ev_roa,                               # 3.5.87
    # 3.5.90
    "Unregistered domains in records": _ev_unregistered, "Certificate trusted by Chrome": _ev_chrome_trust,
    "Wildcard certificate": _ev_wildcard_cert, "DHE key exchange": _legacy_rows("DHE key exchange"),
    "Mail server legacy TLS": _ev_mx_weak, "Mail server certificate key": _ev_mail_cert_key,
    "Mail server software": _ev_mail_greeting, "Mail server version shown": _ev_mail_greeting,
    "CSP form-action": _ev_csp, "CSP Trusted Types": _ev_csp, "CSP delivery": _ev_csp_meta, "Password paste allowed": _ev_paste,
    "Source maps": _ev_source_maps, "DNSSEC zone listing": _ev_nsec, "CAA wildcard rule": _ev_caa_wild,
    "Redirect first-hop hygiene": _ev_first_hop,
    "www and apex resolve": _ev_www_apex, "www and apex unified": _ev_www_apex,
    "Server header": _ev_server,
    "X-Powered-By absent": _ev_powered_by,
    "Clickjacking protection": _ev_clickjacking,
    "X-Content-Type-Options": _header("X-Content-Type-Options", "x_content_type"),
    "Referrer-Policy": _header("Referrer-Policy", "referrer_policy"),
    "Permissions-Policy": _header("Permissions-Policy", "permissions_policy"),
    "Cross-Origin-Opener-Policy": _ev_cross_origin,
    "Cross-Origin-Resource-Policy": _ev_cross_origin,
    "X-XSS-Protection deprecated": _header("X-XSS-Protection", "x_xss_protection"),
    "CSP script-src safety": _ev_csp,
    "Cookie Secure": _cookie_attr("secure"), "Cookie HttpOnly": _cookie_attr("httponly"),
    "Cookie SameSite": _cookie_attr("samesite"), "Cookie name prefixes": _cookie_attr("prefix"),
    "security.txt": _ev_security_txt,
    "Default error page": _ev_error_page,
    "CORS configuration": _ev_cors,
    "Server clock accuracy": _ev_clock,
    "Subresource Integrity": _ev_sri, "Mixed content (in-page)": _ev_mixed,
    # 3.4
    "SPF single record": _ev_spf_mechanisms, "SPF mechanisms": _ev_spf_mechanisms,
    "DMARC single record": _ev_dmarc_extra, "DMARC external reports": _ev_dmarc_extra,
    "MX hosts resolve": _ev_mx_hosts, "MX reverse DNS": _ev_mx_hosts,
    "MX reverse DNS matches": _ev_mx_hosts,
    "Null MX on no-mail domain": _ev_null_mx,
    "MTA-STS policy MX match": _ev_mta_sts_mx, "MTA-STS max_age": _ev_mta_sts_mx,
    "Dangling CNAME": _ev_dangling, "DNSSEC algorithm": _ev_dnssec_alg, "SOA timers": _ev_soa,
    "DNSSEC DS digest": _ev_ds, "Nameserver delegation match": _ev_delegation,
    "Nameserver SOA serials": _ev_serials,
    "Nameservers over TCP": _ev_ns_tcp, "Nameserver EDNS": _ev_ns_edns,
    "SPF record size": _ev_spf_size, "DMARC failure reports": _ev_ruf, "Compression": _ev_compression,
    "SPF syntax": _ev_spf_syntax, "DMARC tags": _ev_dmarc_tags, "NS targets not CNAMEs": _ev_ns_cname,
    "Private addresses in DNS": _ev_private, "HTTPS redirect permanent": _ev_redirect_codes,
    "Debug headers": _ev_debug, "Character encoding": _ev_charset, "Cookie Domain scope": _ev_cookie_domain,
    "Privacy policy link": _ev_privacy, "Change-password URL": _ev_change_password,
    "DNSSEC signature expiry": _ev_dnssec_sigs, "DNSSEC RSA key size": _ev_dnssec_rsa,
    "DNSSEC CDS/CDNSKEY": _ev_cds,
    "Nameservers on IPv6": _ev_infra("ns"), "Nameserver networks": _ev_infra("ns"),
    "Nameserver RPKI": _ev_infra("ns"),
    "Mail servers on IPv6": _ev_infra("mx"), "Mail server RPKI": _ev_infra("mx"),
    "HTTPS DNS record": _ev_https_rr,
    "Legacy TLS disabled": _legacy_rows("Legacy TLS disabled"), "Forward secrecy": _legacy_rows("Forward secrecy"),
    "Obsolete ciphers": _legacy_rows("Obsolete ciphers"), "TLS 1.2 CBC ciphers": _legacy_rows("TLS 1.2 CBC ciphers"),
    "Post-quantum key exchange": _legacy_rows("Post-quantum key exchange"),
    "Known-vulnerable libraries": _ev_vulnerable_libs, "Third-party scripts": _ev_third_party_scripts,
    "Known exploited vulnerabilities": _ev_kev,
    "Image alt text": _a11y_count("Images without alt text", "images_missing_alt", "images_total",
                                  "images_no_alt", "Images without alt text (up to 5)"),
    "Form labels": _a11y_count("Form fields without a label", "inputs_unlabeled", "inputs_total",
                               "inputs_unlabeled", "Fields without a label (up to 5)"),
    # 3.5.35
    "SPF address ranges": _ev_spf_ranges, "DKIM testing mode": _ev_dkim_flags,
    "DKIM hash algorithm": _ev_dkim_flags, "NSEC3 parameters": _ev_nsec3,
    "Forms submit over HTTPS": _ev_forms, "Script source domains": _ev_script_domains,
    "Page zoom allowed": _ev_zoom, "Page title": _ev_title,
    "Cache-Control on cookie responses": _ev_cache_cookies, "Wildcard DNS": _ev_wildcard,
    "CAA allows current CA": _ev_caa_issuer,
    "DMARC alignment": _ev_dmarc_alignment, "Mail server certificates": _ev_mail_certs,
    "Mail server password login": _ev_mail_login,            # 3.5.86
    "Mail client settings": _ev_mail_srv,                      # 3.5.86
    "Certificate key size": _ev_cert_key, "Certificate signature": _ev_cert_key,
    "Certificate CA key": _ev_ca_keys,
    # 3.5.67
    "CAA account binding": _ev_caa, "Encrypted Client Hello": _ev_https_rr, "Secure renegotiation": _ev_reneg,
    "Password form method": _ev_password_forms, "Global Privacy Control": _ev_gpc,
    "Connection reliability": _ev_reliability,     # 3.5.73
    "Link names": _a11y_count("Links without a name", "empty_links", "links_total",
                              "links_unnamed", "Links without a name (up to 5)"),
    "Button names": _a11y_count("Buttons without a name", "empty_buttons", "buttons_total",
                                "buttons_unnamed", "Buttons without a name (up to 5)"),
    "Frame titles": _a11y_count("Frames without a title", "iframes_untitled", "iframes_shown",
                                "iframes_untitled", "Frames without a title (up to 5)"),
    "Page heading": lambda G: _kv(("<h1> headings", (G("page_signals").get("a11y") or {}).get("h1_count"))),
    "CSP object-src": _ev_csp, "CSP base-uri": _ev_csp,
    "security.txt location": _ev_security_txt, "security.txt Canonical": _ev_security_txt,
    "HPKP absent": _ev_deprecated_headers, "Expect-CT absent": _ev_deprecated_headers,
    "Page language declared": _ev_lang,
}


def _kev_eol_note(tech):
    """3.5.70: vendors don't assess versions past end of life, so a
    known-exploited flaw listed for newer versions may apply too."""
    from .audit_checks import KEV
    n = (KEV.get("counts") or {}).get(tech.get("tech")) or 0
    if not n or tech.get("eol_status") != "eol":
        return []
    name = tech.get("name") or tech.get("tech")
    return [("note", f"CISA lists {n} actively exploited vulnerabilit{'y' if n == 1 else 'ies'} in {name}. Versions "
                     "past end of life aren't assessed for them, so this one may be open to any of them.")]


def _ev_eol(label, results):
    """Evidence for a dynamic end-of-life label ('EOL OS: iis 8.0')."""
    def rows(entry, name, extra=()):
        return _kv(("Detected", name), *extra,
                   ("Status", entry.get("eol_message")),
                   ("End of life since", entry.get("eol_last_release")),
                   ("Source", entry.get("eol_source")))
    for f in ((results.get("os_eol") or {}).get("os_findings") or []):
        ver = f.get("version") or ""
        key = f'EOL OS: {f.get("os", "?")}' + (f" {ver}" if ver and ver != "?" else "")
        if key == label:
            return rows(f, f'{f.get("name") or f.get("os")} {ver}'.strip(),
                        (("Implies", f.get("underlying_os")),
                         ("Seen in", (f.get("source") or "").replace("_", " ")),
                         ("Note", " ".join(f.get("notes") or []) or None)))    # 3.5.87
    for lib in ((results.get("versioned_libs") or {}).get("libraries") or []):
        if label == f'EOL library: {lib.get("library")} {lib.get("version")}':
            return rows(lib, f'{lib.get("name") or lib.get("library")} {lib.get("version")}',
                        (("Last release in this line", lib.get("eol_last_version")),))
    seen_in = {"owa_page": "the Outlook Web App sign-in page",
               "owa_header": "X-OWA-Version header",
               "jenkins_header": "X-Jenkins header",
               "atlassian_page": "the page's ajs-version-number tag",
               "smtp_banner": "the mail server greeting",
               "version_bind": "the nameserver's version.bind answer",
               "via_header": "the Via header",
               "kibana_header": "the kbn-version header",
               "grafana_page": "the Grafana sign-in page",
               "roundcube_page": "the Roundcube sign-in page"}
    for tech in ((results.get("tech_eol") or {}).get("techs") or []):
        if label.endswith(f'{tech.get("tech")} {tech.get("version")}'):
            src = tech.get("source") or ""
            return _kev_eol_note(tech) + rows(tech, f'{tech.get("name") or tech.get("tech")} {tech.get("version")}',
                        (("Build", tech.get("detail") if tech.get("tech") == "exchange" else None),
                         ("Mail servers", tech.get("detail") if src == "smtp_banner" else None),
                         ("Nameservers", tech.get("detail") if src == "version_bind" else None),
                         ("Seen in", seen_in.get(src, src.replace("_", " ")))))
    return []


def evidence_for(label, results):
    """Evidence items for one check. Never raises."""
    redirect_target = label.startswith(_REDIRECT_PREFIX)
    base = _base_label(label)

    def G(key):
        if key == "__all__":                  # 3.5.70: builders that need several results
            return results
        if redirect_target:
            return results.get(f"redirect_target_{key}") or {}
        return results.get(key) or {}

    try:
        if base.startswith("EOL "):
            return _ev_eol(base, results)
        builder = _EVIDENCE.get(base)
        items = builder(G) if builder else []
        # 3.5.74: never an empty "What Vendor Audit found": when the
        # builder has nothing for this state, show the check's raw result.
        return items or _raw_evidence(builder, G)
    except Exception:                                   # noqa: BLE001
        return []


_G_KEYS = re.compile(r'\bG\("([a-z0-9_]+)"\)')


def _raw_evidence(builder, G):
    """3.5.74: the plain fields of the results a builder reads, as a last
    resort when it found nothing to show for this state."""
    import inspect
    try:
        keys = list(dict.fromkeys(_G_KEYS.findall(inspect.getsource(builder)))) if builder else []
    except (OSError, TypeError):
        keys = []
    rows = []
    for key in keys:
        data = G(key)
        if not isinstance(data, dict):
            continue
        for field, value in data.items():
            if field.startswith("_") or value in (None, "", [], {}):
                continue
            if isinstance(value, bool):
                value = "yes" if value else "no"
            elif isinstance(value, (list, tuple)) and all(isinstance(v, (str, int, float)) for v in value):
                value = ", ".join(str(v) for v in value[:10]) + (" …" if len(value) > 10 else "")
            elif not isinstance(value, (str, int, float)):
                continue
            rows.append((field.replace("_", " ").capitalize(), value))
    if not rows:
        return []
    return [("note", "The check's raw result:")] + _kv(*rows[:20])


# ── Records ──────────────────────────────────────────────────────────────────

def build_records(data):
    """One record per finding row of a _ReportData, in report order: issues
    from critical to low (each ranked by how much the practice matters),
    then informational, then passing."""
    sev_index = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    rows = sorted(
        data.finding_rows,
        key=lambda r: (sev_index.get(r["severity"], 99),
                       _t._criticality_rank(_base_label(r["label"])), r["label"]))
    records, seen = [], set()
    for r in rows:
        label = r["label"]
        rid = slug(label)
        while rid in seen:                              # two labels, one slug
            rid += "-2"
        seen.add(rid)
        topic = topic_for(label)
        what, why, fix = explanation_for(label, r.get("outcome"))
        records.append({
            "id":       rid,
            "label":    label,
            "title":    r["display"],
            "severity": r["severity"],
            "category": r["category"],
            "outcome":  r["outcome"],
            "standard": standard_for(label),
            "topic":    topic,
            "what":     what,
            "why":      why,
            "fix":      fix,
            "evidence": evidence_for(label, data.results),
        })
    return records
