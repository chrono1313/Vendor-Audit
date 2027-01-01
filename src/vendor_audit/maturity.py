"""vendor_audit.maturity — how well a vendor's IT looks after itself, as seen
from outside (4.1.37). Shown on the results page's overview, under the findings.

It isn't the grade and never changes it: the grade rates how serious the
problems are, and this rates upkeep. No standard defines it, so the rule is
short, fixed and shown on the page:

    signs      each is one check's result. A finding rated Medium or higher
               is a bad one, and so is a Low one that shows something left
               undone; High or Critical is serious. A pass that takes doing
               is a good one. Something in place with a Low finding is shown
               and counts neither way; an informational result never counts
               (4.1.43)
    an area    Weak with a serious bad sign, or more bad than good ones;
               Strong with no bad sign; Mixed otherwise. Any end-of-life or
               flawed software makes software upkeep Weak
    the whole  Strong areas score 2, Mixed 1 and Weak 0. The share of the
               possible points sets the result: LEVELS below (4.1.39; before,
               only Strong, Mixed and Weak, and a serious sign counted like
               any other). When bad signs outnumber good ones in all the
               areas together, it's Weak at best (4.1.49): a Weak area scores
               0 with one bad sign or fifteen, so two Strong areas could
               outweigh a site where most signs are bad

An area needs two signs, unless one alone makes it Weak, and the whole needs
three areas, or there is not enough evidence. Everything counts, whoever runs
it: choosing and setting up a provider is the vendor's work too (4.1.41;
before, what a provider ran was left out, good and bad).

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
UPDATES = "Software updates"                        # a check

RULE = ("Every finding rated Medium or higher counts as a bad sign, and so does a Low one that shows something left undone. A dash "
        "marks something in place that still has a Low finding: it isn't counted, and neither is a check that couldn't be rated. An area is weak when a bad sign is rated High or Critical or bad signs outnumber good ones, strong when it shows no bad "
        "sign, and mixed otherwise. Any end-of-life or flawed software makes software upkeep weak. An area with one sign isn't "
        "rated unless that sign makes it weak. A strong area scores 2, a mixed one 1 and a weak one 0. The result is strong from "
        "85% of the possible points, good from 65%, mixed from 45%, weak from 26% and poor below that. When bad signs "
        "outnumber good ones across all the areas, the result can't be better than weak. Patching inside the network, access control and staff training can't be seen from outside.")
NOT_THE_GRADE = ("It isn't the grade: the grade rates how serious the problems are, and this rates how well things are looked "
                 "after.")


@dataclass(frozen=True)
class Sign:
    """One fact, short ("TLS 1.3: yes"), whether it speaks for the vendor,
    and the check behind it. good: None for something in place that still has
    a Low finding: shown, counted neither way (4.1.43). serious: a bad one the
    report rates High or Critical."""
    text: str
    good: bool | None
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
    capped: bool = False                            # the points alone say better (4.1.49)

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
    def how(self):
        """The score and the rule, for under the table."""
        return " ".join(x for x in (f"This one has {self.score}." if self.score else "", self.cap, RULE) if x)

    @property
    def cap(self):
        """Why the result is lower than its points, or "" when it isn't."""
        good, bad = tally(self.areas)
        return f"Bad signs outnumber good ones, {bad} to {good}, so it can't be better than weak." if self.capped else ""

    @property
    def signs(self):
        return sum(tally(self.areas))

    @property
    def checks(self):
        """Every check behind a sign, counted or not."""
        return {s.check for a in self.areas for s in a.signs}


MIN_SIGNS = 2
# (name, how it reads in the middle of a sentence)
AREAS = (("Software upkeep", "software upkeep"), ("Automation", "automation"), ("Key care", "key care"),
         ("Email control", "email control"), ("Current standards", "current standards"), ("Follow-through", "follow-through"))
_IN_TEXT = dict(AREAS)

# Signs that are one check's result: (area, check, {outcome: fact} for good,
# {outcome: fact} for bad). An outcome in neither isn't a sign: it says
# nothing about upkeep, or the check couldn't tell. {braces} are filled in by
# _values().
SIGNS = (
    ("Automation", "Certificate lifetime", {"short_lived": "Certificate lifetime: {lifetime}"},
     {"long_lived": "Certificate lifetime: {lifetime}, often renewed by hand"}),
    ("Automation", "Certificate renewal", {"on_schedule": "Certificate renewal: on time{left}"},
     {"overdue": "Certificate renewal: overdue{left}"}),
    ("Automation", "TLS connection", {}, {"cert_expired": "Certificate: expired"}),
    ("Automation", "Server clock accuracy", {"in_sync": "Server clock: accurate"}, {"bad_skew": "Server clock: wrong"}),
    ("Automation", "Nameserver SOA serials", {"same": "Nameservers: in step with each other"},
     {"differ": "Nameservers: out of step with each other"}),
    ("Automation", "DNSSEC signature expiry", {"valid": "DNSSEC signatures: renewed on time"},
     {"overdue": "DNSSEC signatures: about to expire", "expired": "DNSSEC signatures: expired"}),

    ("Key care", "Certificate key size", {"strong": "Certificate key: {cert_key}", "p256": "Certificate key: {cert_key}"},
     {"weak_key": "Certificate key: {cert_key}, too weak"}),
    ("Key care", "TLS connection", {}, {"cert_self_signed": "Certificate: self-signed", "cert_untrusted": "Certificate: not trusted",
                                        "cert_not_yet_valid": "Certificate: not valid yet", "cert_error": "Certificate: not accepted"}),
    ("Key care", "Certificate signature", {}, {"weak_signature": "Certificate signature: out of date"}),
    ("Key care", "CAA records", {"with_iodef": "CAA records: published", "present": "CAA records: published"},
     {"no_issue": "CAA records: incomplete", "missing": "CAA records: none"}),

    ("Email control", "DMARC policy", {"reject": "DMARC policy: reject", "quarantine": "DMARC policy: quarantine"},
     {"none": "DMARC policy: none", "missing": "DMARC: none", "invalid": "DMARC: broken", "invalid_ignored": "DMARC: broken",
      "not_first": "DMARC: broken", "no_semicolon": "DMARC: broken", "wrong_version": "DMARC: broken"}),
    ("Email control", "DMARC sp", {}, {"none": "DMARC on subdomains: not enforced"}),
    ("Email control", "DMARC rua reporting", {"present": "DMARC reports: requested"},
     {"missing": "DMARC reports: none", "unusable": "DMARC reports: sent to an address that doesn't work"}),
    ("Email control", "SPF policy",
     {"null_sender": "SPF: ends in -all, sends no mail", "hardfail": "SPF: ends in -all", "hardfail_with_dmarc": "SPF: ends in -all",
      **{o: "SPF: ends in ~all" for o in ("softfail", "softfail_no_dmarc", "softfail_no_mail")}},
     {"missing": "SPF: none", "missing_dkim_dmarc": "SPF: none", "pass_all_DANGEROUS": "SPF: lets anyone send",
      "include_pass_all": "SPF: lets anyone send",
      **{o: "SPF: doesn't say what to do with unlisted senders" for o in ("neutral", "no_all_mechanism", "redirect_no_all")},
      "redirect_target_no_spf": "SPF: broken"}),
    ("Email control", "SPF syntax", {}, {"invalid": "SPF: broken"}),
    ("Email control", "SPF lookup count", {}, {"exceeds_limit": "SPF: needs too many lookups"}),
    ("Email control", "SPF single record", {}, {"multiple": "SPF: broken, more than one record"}),
    ("Email control", "SPF mechanisms", {}, {"missing_include": "SPF: broken, includes a domain with no SPF",
                                             "too_many_void": "SPF: too many entries lead nowhere"}),
    ("Email control", "DMARC single record", {}, {"multiple": "DMARC: broken, more than one record"}),
    ("Email control", "DKIM key strength", {"good": "DKIM keys: strong"},
     {"weak": "DKIM keys: too short", "weak_rotation": "DKIM keys: an old, short one still published",
      "broken": "DKIM keys: easily broken"}),
    ("Email control", "MTA-STS", {"enforce": "MTA-STS: enforced"}, {"missing": "MTA-STS: none", "none": "MTA-STS: turned off"}),
    ("Email control", "TLS-RPT", {"present": "TLS reports: requested"}, {}),

    ("Current standards", "TLS 1.3", {"negotiated": "TLS 1.3: yes"}, {"tls_1_2": "TLS 1.3: no", "older": "TLS 1.3: no"}),
    ("Current standards", "Legacy TLS disabled", {"disabled": "TLS 1.0 and 1.1: off"},
     {"tls1_1_accepted": "TLS 1.1: still on", "tls1_0_accepted": "TLS 1.0: still on"}),
    ("Current standards", "HTTP version", {"http3": "HTTP/3: yes", "http2": "HTTP/2: yes, HTTP/3: no"}, {"http1": "HTTP/2: no"}),
    ("Current standards", "HSTS", {"ok_preloaded": "HSTS: yes", "ok": "HSTS: yes"},
     {o: "HSTS: no" for o in ("missing_login", "missing", "missing_preloaded", "no_max_age_login", "no_max_age")}),
    ("Current standards", "IPv6", {"routed": "IPv6: yes"}, {"missing": "IPv6: no", "unrouted": "IPv6: broken"}),
    ("Current standards", "DNSSEC", {"ok": "DNSSEC: yes"}, {"not_enabled": "DNSSEC: no", "chain_incomplete": "DNSSEC: broken"}),
    ("Current standards", "Post-quantum key exchange", {"offered": "Post-quantum key exchange: yes"},
     {o: "Post-quantum key exchange: no" for o in ("not_offered", "not_offered_p256", "not_offered_x25519")}),
    ("Current standards", "Mail server post-quantum key exchange", {"offered": "Post-quantum mail encryption: yes"},
     {"not_offered": "Post-quantum mail encryption: no"}),

    ("Current standards", "Obsolete ciphers", {}, {"3des": "3DES encryption: still on", "rc4": "RC4 encryption: still on"}),
    ("Current standards", "Forward secrecy", {}, {o: "Forward secrecy: not for every connection" for o in
                                                  ("static_rsa", "static_ecdh", "null_cipher")}),
    ("Current standards", "TLS 1.2 SHA-1 signatures", {}, {"accepted": "SHA-1 signatures: still used"}),

    ("Follow-through", "security.txt", {"present_with_expiry": "security.txt: up to date"},
     {"expired": "security.txt: expired{expired}", **{o: "security.txt: incomplete" for o in
                                                       ("present_no_expiry", "not_rfc9116", "no_contact")}}),
    ("Follow-through", "Default error page", {"custom_404": "Error page: the site's own"},
     {"default_with_version": "Error page: the server's default"}),
    ("Follow-through", "X-Powered-By absent", {"absent": "X-Powered-By header: removed"},
     {"present": "X-Powered-By header: still sent"}),
    ("Follow-through", "Server header", {}, {"origin_with_version": "Server version: shown to visitors"}),
    ("Follow-through", "Debug headers", {}, {"exposed": "Debug headers: left on"}),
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
    ("Follow-through", "Nameserver delegation match", {"match": "Nameserver list: the same as the parent zone's"}, {"mismatch": "Nameserver list: differs from the parent zone's"}),

    # 4.1.43: every other check with an outcome rated Medium or higher, so no
    # such finding is left out (tests/test_4_1_43.py). The ones a vendor passes
    # only by doing something count both ways.
    ("Email control", "STARTTLS-MX", {"tls_1_3": "Mail server encryption: TLS 1.3"},
     {"tls_1_2": "Mail server encryption: no TLS 1.3", "tls_legacy": "Mail server encryption: TLS 1.0 or 1.1",
      "no_starttls": "Mail server encryption: none"}),
    ("Email control", "Mail server certificates", {}, {"invalid_unenforced": "Mail server certificate: not valid",
                                                        "invalid": "Mail server certificate: not valid"}),
    ("Email control", "Mail server certificate key", {}, {"weak_key": "Mail server certificate key: too weak",
                                                           "weak_signature": "Mail server certificate signature: out of date"}),
    ("Email control", "Mail server password login", {}, {"before_tls": "Mail server login: offered before encryption"}),
    ("Email control", "MTA-STS policy MX match", {}, {o: "MTA-STS: leaves out a mail server" for o in
                                                      ("uncovered_testing", "uncovered_enforce")}),
    ("Email control", "MTA-STS certificate names", {}, {o: "MTA-STS: a certificate has the wrong name" for o in
                                                        ("mismatch_testing", "mismatch_enforce")}),
    ("Email control", "DANE record match", {}, {"mismatch": "DANE: doesn't match the certificate"}),
    ("Email control", "SPF address ranges", {}, {"wide": "SPF: allows millions of addresses"}),
    ("Email control", "DMARC np", {}, {"weaker": "DMARC on made-up names: weaker"}),
    ("Email control", "DMARC tags", {}, {"ignored": "DMARC: has settings that are ignored"}),
    ("Email control", "DKIM (common selectors)", {}, {"provider_missing": "DKIM: the email provider's keys are missing"}),
    ("Email control", "DKIM hash algorithm", {}, {"sha1_only": "DKIM: a key allows only SHA-1"}),
    ("Email control", "MX targets not CNAMEs", {}, {"cname_target": "MX record: points to a CNAME"}),
    ("Email control", "MX targets are hostnames", {}, {o: "MX record: holds an IP address" for o in ("ip_literal", "ip_literal_only")}),
    ("Email control", "MX hosts resolve", {}, {"unregistered": "MX record: at a domain nobody owns",
                                               "some_missing": "MX record: a server has no address",
                                               "all_missing": "MX records: no server has an address"}),
    ("Email control", "Null MX on no-mail domain", {}, {"missing": "Null MX: none, though it receives no email",
                                                        "sends_mail": "Null MX: published, though it sends email"}),

    ("Key care", "Certificate CA key", {"ok": "Certificate authority keys: no P-256",
                                        "p256": "Certificate authority key: P-256, certificate expires first"},
     {"p256_outlives": "Certificate authority key: P-256, trusted only until March 15, 2027",
      "p256_blocked": "Certificate authority key: P-256, no longer trusted"}),
    ("Key care", "Certificate name match", {}, {"other_form_only": "Certificate: leaves out the bare or www name",
                                                "no_match": "Certificate: doesn't cover the domain"}),
    ("Key care", "Cert covers www variant", {}, {"missing_variant": "Other name's certificate: doesn't cover it",
                                                 "expired": "Other name's certificate: expired",
                                                 "untrusted": "Other name's certificate: not trusted"}),
    ("Key care", "Redirecting domain certificate", {}, {"expired": "Redirecting domain's certificate: expired",
                                                        "untrusted": "Redirecting domain's certificate: not trusted",
                                                        "no_match": "Redirecting domain's certificate: doesn't cover it",
                                                        "no_https": "Redirecting domain: no HTTPS"}),
    ("Key care", "Cert chain completeness", {}, {"incomplete": "Certificate chain: incomplete"}),
    ("Key care", "Certificate in browser root store", {}, {o: "Certificate: not trusted by browsers" for o in
                                                           ("distrusted", "not_in_chrome")}),
    ("Key care", "CAA allows current CA", {}, {"not_allowed": "CAA records: leave out the current issuer"}),
    ("Key care", "DNSSEC algorithm", {}, {"deprecated": "DNSSEC keys: use SHA-1"}),
    ("Key care", "DNSSEC DS digest", {}, {"sha1_only": "DNSSEC DS record: only SHA-1"}),
    ("Key care", "DNSSEC RSA key size", {}, {"small": "DNSSEC keys: too short"}),
    ("Key care", "Known-broken keys", {}, {"dkim": "DKIM key: anyone can work it out", "web": "Website key: anyone can work it out",
                                           "mail": "Mail server key: anyone can work it out", "roca": "A key: has the ROCA flaw",
                                           "dnssec": "DNSSEC key: anyone can work it out"}),

    ("Current standards", "TLS connection", {}, {"old_tls_only": "HTTPS: only TLS 1.0 or 1.1", "no_tls": "HTTPS: none", "no_tls_no_http": "HTTPS: none",
                                                 "handshake_refused": "HTTPS: refused", "intermittent": "HTTPS: fails at times",
                                                 "other_form_works": "HTTPS: fails on this name"}),
    ("Current standards", "HTTP→HTTPS redirect", {}, {"http_available": "Plain HTTP: serves the site without encryption",
                                                      "redirecting_available": "Plain HTTP on the redirecting domain: not encrypted",
                                                      "https_downgrade": "HTTPS: sends visitors back to plain HTTP"}),
    ("Current standards", "HTTP→HTTPS on www and apex", {}, {"http_available": "Plain HTTP on the other name: not encrypted"}),
    ("Current standards", "HSTS max-age", {}, {"short": "HSTS: lasts under six months"}),
    ("Current standards", "HSTS on www and apex", {}, {"missing": "HSTS on the other name: no"}),
    ("Current standards", "DHE key exchange", {}, {o: "DHE key exchange: too weak" for o in ("weak", "very_weak")}),
    ("Current standards", "Secure renegotiation", {}, {"insecure": "Secure renegotiation: no"}),
    ("Current standards", "Extended master secret", {}, {"missing": "Extended master secret: no"}),
    ("Current standards", "SSL Labs grade", {}, {o: f"SSL Labs grade: {o}" for o in ("C", "D", "E", "F", "M", "T")}),
    ("Current standards", "IPv4 RPKI", {"valid": "Signed IPv4 route: yes"},
     {"not-found": "Signed IPv4 route: no", "invalid": "Signed IPv4 route: conflicts with its record"}),
    ("Current standards", "IPv6 RPKI", {"valid": "Signed IPv6 route: yes"},
     {"not-found": "Signed IPv6 route: no", "invalid": "Signed IPv6 route: conflicts with its record"}),
    ("Current standards", "Nameserver RPKI", {o: "Signed routes to nameservers: yes" for o in ("valid", "valid_so_far")},
     {"not-found": "Signed routes to nameservers: no", "invalid": "Signed route to a nameserver: conflicts with its record"}),
    ("Current standards", "Mail server RPKI", {o: "Signed routes to mail servers: yes" for o in ("valid", "valid_so_far")},
     {"not-found": "Signed routes to mail servers: no", "invalid": "Signed route to a mail server: conflicts with its record"}),
    ("Current standards", "CSP script-src safety", {o: "Script rules (CSP): strict" for o in ("strict", "none", "nonce_or_hash")},
     {"missing": "Script rules (CSP): none", "report_only": "Script rules (CSP): report only",
      **{o: "Script rules (CSP): too loose" for o in ("unsafe_inline", "wildcard_or_scheme", "short_nonce")}}),
    ("Current standards", "CSP nonce reuse", {}, {"reused": "Script rules (CSP): the same nonce twice"}),
    ("Current standards", "CSP object-src", {}, {"unrestricted": "Plugin rules (CSP): too loose"}),
    ("Current standards", "Subresource Integrity", {"all_external_have_sri": "Outside scripts: checked for changes"},
     {"external_without_sri": "Outside scripts: not checked for changes"}),
    ("Current standards", "Clickjacking protection", {"set": "Clickjacking protection: yes"}, {"missing": "Clickjacking protection: no"}),
    ("Current standards", "X-Content-Type-Options", {"nosniff": "File-type guessing: turned off"},
     {"missing": "File-type guessing: allowed"}),
    ("Current standards", "Cookie Secure", {"all_secure": "Cookies: sent only over HTTPS"}, {"some_insecure": "Cookies: some sent without encryption"}),
    ("Current standards", "Cookie HttpOnly", {o: "Cookies: hidden from scripts" for o in ("all_httponly", "all_but_csrf")},
     {"some_not": "Cookies: some open to scripts"}),
    ("Current standards", "CORS configuration", {}, {o: "CORS: trusts any website" for o in ("weak_null_origin", "weak_reflective")}),
    ("Current standards", "Proxy in front of IIS", {}, {"not_seen": "IIS on the internet: no proxy seen"}),
    ("Current standards", "NSEC3 parameters", {}, {o: "DNSSEC NSEC3: too many iterations" for o in
                                                   ("iterations_insecure", "iterations_servfail")}),
    ("Current standards", "Nameservers over TCP", {}, {"some_fail": "Nameservers over TCP: some don't answer",
                                                       "none": "Nameservers over TCP: none answer"}),
    ("Current standards", "Nameserver EDNS", {}, {"broken": "Nameserver EDNS: broken"}),

    ("Follow-through", "Nameserver count", {}, {"single": "Nameservers: only one"}),
    ("Follow-through", "Authoritative delegation", {}, {"unregistered": "Nameserver: at a domain nobody owns",
                                                        "claimable": "Nameserver: doesn't answer, and anyone could claim it",
                                                        "some_lame": "Nameserver: one doesn't answer for the domain"}),
    ("Follow-through", "NS targets not CNAMEs", {}, {"cname_target": "Nameserver: its name is a CNAME"}),
    ("Follow-through", "NS not open resolver", {}, {"some_open": "Nameserver: open to anyone's lookups"}),
    ("Follow-through", "US .gov or locality domain", {}, {"in_use": "Domain: a US locality name"}),
    ("Follow-through", "www and apex resolve", {}, {"half_missing": "www or the bare name: no address",
                                                    "half_missing_apex": "The bare name: no address",
                                                    "half_missing_www": "The www name: no address"}),
    ("Follow-through", "Connection reliability", {}, {"some_dropped": "HTTPS requests: some dropped",
                                                      "most_dropped": "HTTPS requests: most dropped"}),
    ("Follow-through", "Forms submit over HTTPS", {}, {"http": "A form: sends what's typed without encryption"}),
    ("Follow-through", "Password form method", {}, {"get": "A password form: puts passwords in the address"}),
    ("Follow-through", "Domains the page uses", {}, {"missing": "Outside script: from a domain nobody owns",
                                                     "missing_form": "A form: sends to a domain nobody owns",
                                                     "missing_frame": "Outside frame or style sheet: from a domain nobody owns",
                                                     "missing_csp": "Security policy: trusts a domain nobody owns",
                                                     "missing_image": "Outside image: from a domain nobody owns",
                                                     "untrusted_cdn": "Outside script: from an untrusted CDN"}),

    # 4.1.79
    ("Current standards", "Retired browser plugins", {}, {o: "Browser plugin: retired" for o in ("flash", "silverlight", "java", "several")}),
    ("Follow-through", "Nameserver addresses at the registry", {}, {"out_of_date": "Nameserver address: out of date at the registry"}),
    ("Follow-through", "Home page file listing", {}, {"listing": "Home page: a list of files"}),
    ("Follow-through", "Internal addresses in the page", {}, {"found": "Page: points to internal addresses"}),
    # 4.1.68: results that show upkeep or neglect and weren't counted. The two
    # about mail server names, and the nameserver list above, need no web page,
    # so follow-through can be rated when a site turns the audit away.
    ("Automation", "Mail server certificates", {}, {"renewal_overdue": "Mail server certificate: renewal overdue"}),
    ("Automation", "DNSSEC CDS/CDNSKEY", {"published": "DNSSEC key changes: automated"}, {}),
    ("Key care", "CAA account binding", {"bound": "CAA records: only its own account"}, {}),
    ("Key care", "DNSSEC algorithm", {"modern": "DNSSEC keys: current type"}, {}),
    ("Email control", "Mail server legacy TLS", {}, {"accepted": "Mail server encryption: old kinds still on"}),
    ("Email control", "DANE TLSA on MX", {"all_mx": "DANE: on every mail server"}, {}),
    ("Current standards", "Password paste allowed", {}, {"blocked": "Password pasting: blocked"}),
    ("Current standards", "Nameserver networks", {"diverse": "Nameservers: on more than one network"}, {}),
    ("Follow-through", "MX reverse DNS", {}, {"missing": "Mail server: its address has no name"}),
    ("Follow-through", "MX reverse DNS matches", {"all_confirmed": "Mail server names: match their addresses",
                                                  "mismatch": "Mail server names: don't all match their addresses"}, {}),
    ("Follow-through", "DMARC external reports", {}, {"unauthorized": "DMARC reports: sent where they aren't accepted",
                                                      "unauthorized_all": "DMARC reports: sent where they aren't accepted"}),
    ("Follow-through", "TLS-RPT", {}, {"bad_address": "TLS reports: no working address", "multiple": "TLS reports: broken, more than one record"}),
    ("Follow-through", "security.txt location", {}, {"legacy_path": "security.txt: only at the old address"}),
    ("Follow-through", "security.txt Canonical", {}, {"mismatch": "security.txt: names a different address"}),
    ("Follow-through", "security.txt Policy", {"present": "security.txt: links to a disclosure policy"}, {}),
    ("Follow-through", "Change-password URL", {"present": "Change-password address: set up"}, {}),
)

# A record that email systems ignore does nothing, whatever it says: with one
# of these bad signs, what the record says isn't a good one (4.1.42).
BREAKS = {"SPF single record": "SPF", "SPF mechanisms": "SPF", "SPF lookup count": "SPF", "SPF syntax": "SPF",
          "DMARC single record": "DMARC"}
_TARGET = "redirect target: "


def _values(f):
    """What fills the {braces}."""
    from .audit_txt_report import _humanize_seconds
    from .profile import _date
    t, s = f.get("tls"), f.get("security_txt")
    left = t.get("cert_remaining_seconds")
    life = t.get("cert_lifetime_days")
    key = " ".join(str(x) for x in (t.get("cert_key_type"), f'{t["cert_key_bits"]}-bit' if t.get("cert_key_bits") else None) if x)
    day = _date(s.get("expires")) if re.match(r"\d{4}-\d\d-\d\d", str(s.get("expires") or "")) else None
    return {"lifetime": f"{life} days" if life else "not known", "cert_key": key or "not known",
            "left": f", {_humanize_seconds(left)} left" if left and left > 0 else "", "expired": f" {day}" if day else ""}


def _software(f):
    """End-of-life and supported software with a version, and known flaws."""
    from .audit_checks import _retire_name
    from .profile import _date
    out = []

    def add(kind, key, x):
        label = f'{kind}: {key} {x.get("version") or ""}'.rstrip()
        name = " ".join(str(v) for v in (x.get("name") or key, x.get("version")) if v)
        if x.get("eol_status") == "eol" and f.severities.get(label if label in f.outcomes else f"{kind}: {key}") == "info":
            return                                              # 4.1.50: not rated
        if x.get("eol_status") == "eol":
            day = str(x.get("eol_last_release") or "")
            when = f" since {_date(day)}" if re.match(r"\d{4}-\d\d-\d\d$", day) else ""
            out.append(Sign(f"{name}: end of life{when}", False, label if label in f.outcomes else f"{kind}: {key}"))
        elif x.get("eol_status") == "ok" and x.get("version"):
            out.append(Sign(f"{name}: still supported", True, label))
    for t in f.get("tech_eol").get("techs") or []:
        add("EOL tech", str(t.get("tech") or "?"), t)
    for o in f.get("os_eol").get("os_findings") or []:
        key = str(o.get("os") or "?")
        where = {"mail": "Mail server on ", "dns-": "Nameserver on "}.get(key[:4], "")                 # 4.1.69
        add("EOL OS", key, {**o, "name": where + str(o.get("name") or key)} if where else o)
    for x in f.get("versioned_libs").get("libraries") or []:
        add("EOL library", str(x.get("library") or "?"), x)
    # 4.1.69: a library with no end-of-life dates, whose version has no known flaw. Those with dates are above.
    libs = f.get("versioned_libs")
    dated = {str(x.get("library")) for x in libs.get("libraries") or [] if x.get("eol_status") in ("eol", "ok")}
    clean = [f'{x["library"]} {x["version"]}' for x in (libs.get("vulnerable") or {}).get("clean") or []
             if x["library"] not in dated | {_retire_name(d, x["version"]) for d in dated}]
    if clean and f.outcomes.get("Known-vulnerable libraries") == "none" and f.severities.get("Known-vulnerable libraries") == "pass":
        more = f" and {len(clean) - 2} more" if len(clean) > 2 else ""
        out.append(Sign(f"No known flaws: {', '.join(clean[:2])}{more}", True, "Known-vulnerable libraries"))
    said = f.outcomes.get("Software updates")                                                          # 4.1.62
    if said:
        out.append(Sign("Updates: installed" if said == "current" else "Updates: one missing for over 30 days", said == "current", UPDATES))
    # Serious or not makes no difference here: any bad sign but a missed update makes this area weak.
    if f.outcomes.get("Known-vulnerable libraries") in ("low", "medium", "high") \
            and f.severities.get("Known-vulnerable libraries") != "info":
        out.append(Sign("Page libraries: known flaws", False, "Known-vulnerable libraries"))
    if f.outcomes.get("Known exploited vulnerabilities") in ("library", "server") \
            and f.severities.get("Known exploited vulnerabilities") != "info":
        out.append(Sign("Software: has flaws attackers already use", False, "Known exploited vulnerabilities"))
    return out


def _hides_versions(f):
    """Whether the home page came, from the site itself, and no software in it
    or its headers shows a version, one Vendor Audit has no dates for included."""
    from .audit_checks import home_page_refused
    head = f.get("server_header")
    if head.get("status_code") != 200 or head.get("bot_challenge") or home_page_refused({"server_header": head}):
        return False
    found = [*(f.get("tech_eol").get("techs") or []), *(f.get("os_eol").get("os_findings") or []),
             *(f.get("versioned_libs").get("libraries") or [])]
    # 4.1.69: nor in the headers, a generator tag or a comment.
    told = " ".join(str(x) for x in (head.get("server"), head.get("x_powered_by"), *(head.get("stack") or [])) if x)
    return not any(x.get("version") for x in found) and not (f.get("versioned_libs").get("vulnerable") or {}).get("clean") \
        and not re.search(r"\d\.\d", told) and f.outcomes.get("Server header") != "origin_with_version"


def _spf_leftovers(f):
    """An SPF entry that finds nothing: a server or service that's gone."""
    if f.outcomes.get("SPF mechanisms") not in (None, "too_many_void") and f.get("spf").get("void_lookups"):
        return [Sign("SPF: an entry leads nowhere", False, "SPF mechanisms")]
    return []


def area_result(name, signs):
    signs = [s for s in signs if s.good is not None]
    good = sum(1 for s in signs if s.good)
    bad = len(signs) - good
    if name == "Software upkeep" and any(not s.good and s.check != UPDATES for s in signs) or any(s.serious for s in signs):
        return WEAK
    if len(signs) < MIN_SIGNS:
        return NOT_RATED
    return STRONG if not bad else WEAK if bad > good else MIXED


def why_not_rated(name, signs, hides_versions=False, iis_10=False):
    """Why an area isn't rated, for its place on the page (4.1.40).
    hides_versions: the site's own home page was read and showed none (4.1.68).
    iis_10: it shows IIS 10.0, which doesn't say whether it's supported (4.1.70)."""
    if name == "Software upkeep" and not signs and iis_10:
        return "Can't tell if IIS 10.0 is supported"
    if name == "Software upkeep" and not signs:
        return "The site shows no software version, which is good practice" if hides_versions else "No software version to check"
    return "One sign isn't enough to rate it" if [s for s in signs if s.good is not None] else "Nothing that shows it"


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


def tally(areas):
    """(good signs, bad signs) in all the areas."""
    counted = [s.good for a in areas for s in a.signs if s.good is not None]
    return counted.count(True), counted.count(False)


def capped(result, areas):
    """Whether more bad signs than good ones hold a better result at Weak (4.1.49)."""
    good, bad = tally(areas)
    return result in (STRONG, GOOD, MIXED) and bad > good


def others(m, records):
    """"8 other Low findings aren't counted here.", or "" (4.1.43): the ones with no line among the areas."""
    n = sum(rec["severity"] in ("critical", "high", "medium", "low") and rec["label"] not in m.checks for rec in records)
    return f"{n} other Low {'finding isn' if n == 1 else 'findings aren'}'t counted here." if n else ""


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
    values = _values(f)
    signs = {name: [] for name, _words in AREAS}
    signs["Software upkeep"] = _software(f)

    def said(label):
        """A check's outcome, or None when it wasn't rated (4.1.50): the site
        refused the audit or a bot check answered, so it shows nothing."""
        return None if f.severities.get(label) == "info" else f.outcomes.get(label)
    # The domain it redirects to has results of its own. 4.1.54: its good
    # signs count as well as its bad ones.
    for area, base, good, bad in SIGNS:
        for label, where in ((base, ""), (_TARGET + base, ", on the redirect target")):
            outcome = said(label)
            if outcome in good:
                # What the report lists as a finding is never a good sign.
                signs[area].append(Sign(good[outcome].format(**values) + where, True if f.severities[label] == "pass" else None, label))
            elif outcome in bad:
                signs[area].append(Sign(bad[outcome].format(**values) + where, False, label, f.severities[label] in ("high", "critical")))

    def record(check):
        """The record a check reads: ("", "SPF"), or (_TARGET, "SPF") for the redirect target's."""
        base = check.removeprefix(_TARGET)
        return check[:len(check) - len(base)], BREAKS.get(base) or base.split()[0]
    void = {record(s.check) for s in signs["Email control"] if s.good is False and s.serious and s.check.removeprefix(_TARGET) in BREAKS}
    signs["Email control"] = [s for s in signs["Email control"] if s.good is False or record(s.check) not in void]
    signs["Follow-through"] += _spf_leftovers(f)
    hides = _hides_versions(f)
    iis_10 = any(o.get("eol_status") == "varies" for o in f.get("os_eol").get("os_findings") or [])
    areas = []
    for name, _words in AREAS:
        result = area_result(name, signs[name])
        areas.append(Area(name, result, tuple(sorted(signs[name], key=lambda s: ({False: 0, None: 1, True: 2}[s.good], not s.serious))),
                          why_not_rated(name, signs[name], hides, iis_10) if result == NOT_RATED else ""))
    result = overall([a.result for a in areas])
    cap = capped(result, areas)
    return Maturity(WEAK if cap else result, tuple(areas), cap)
