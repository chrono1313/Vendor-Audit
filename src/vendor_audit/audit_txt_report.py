# Vendor Audit — lightweight third-party domain security health check.
# Copyright (C) 2026  <your name or organization>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""
audit_txt_report.py — the text report, written in Markdown.

Produces a self-contained .md file from a Report (report.py), the same
one every other output reads. Designed for the technical owner of a
system: contains the evidence and raw values the terminal report shows,
organized by category, severity-prioritized at the top.

The file reads as plain text in any editor and renders as a formatted
page wherever Markdown is shown. It stays simple and greppable: one
finding per line, no hard wrapping, every status line starting with its
severity word (- **HIGH** …).

Public entry points (3.7.0: both take a Report):

    markdown_report(report)            -> the report as a string
    write_md_report(report, out_path)  -> writes it; raises OSError on
                                          filesystem errors

The detail sections are written once and printed two ways: as Markdown
for this file, and as plain tagged text for the terminal report
(audit_render). See "Output modes" below.

The four .py files (vendor_audit, audit_checks, audit_render, audit_txt_report)
and rubric.json share a single version number that is enforced
at startup. See vendor_audit.py for the full versioning policy.

Layout
======
1.  Header — domain, timestamp, version, links.
2.  Findings — severity counts, verdict, per-category table.
3.  Executive summary — the findings grouped by severity, then the
    informational rows. Passing checks are not repeated here; each one
    is in its section below.
4.  Detailed sections — Email, DNS, Routing, TLS, HTTP, HSTS, Server &
    Technology, Versioned Libraries, Browser Security Headers,
    security.txt, SSL Labs, Page Analysis, STARTTLS-MX. Each section
    suppressed when its source data isn't present.
5.  Scan footer — version and options.
"""

from __future__ import annotations

import contextvars
import re
from datetime import datetime, timezone
from urllib.parse import urlparse

from . import checks as _checks


from . import __version__  # noqa: E402,F401


# ── Layout constants ─────────────────────────────────────────────────────────

WIDTH = 100
RULE_LIGHT = "─" * WIDTH


# ── Line kinds ───────────────────────────────────────────────────────────────
# The detail sections are written once and printed two ways: as the
# Markdown text report, and by the terminal report (audit_render), which
# colours them and leaves out the explanation paragraphs. So the terminal
# can tell the lines apart, the plain form of the line builders below
# starts each line they make with a short tag naming its kind:
#
#   R          rule line above / below a section heading
#   H          section heading title
#   h          subsection heading
#   E          explanation paragraph (What / Why / Fix)
#   S:<sev>    first line of a status line; <sev> is a _STATUS_WORDS key, or none
#
# A tag is \x1e + kind + \x1f, added after word-wrapping so it never counts
# toward a line's width. Lines without a tag (tables, notes, records) are
# printed as they are. The Markdown form makes no tags, and _md_tidy
# removes any that remain; tests/test_reports.py checks that none survive.

_TAG_OPEN, _TAG_CLOSE = "\x1e", "\x1f"
_TAG_RE = re.compile("\x1e[^\x1f]*\x1f")


def _tag(kind):
    return f"{_TAG_OPEN}{kind}{_TAG_CLOSE}"


def strip_tags(text):
    """The text with every line-kind tag removed."""
    return _TAG_RE.sub("", text)


def split_tag(line):
    """(kind, text) for one line; kind is "" for an untagged line."""
    if line.startswith(_TAG_OPEN):
        end = line.find(_TAG_CLOSE)
        if end != -1:
            return line[1:end], line[end + 1:]
    return "", line


# ── Output modes ─────────────────────────────────────────────────────────────
# The line builders below (_heading, _status, _kv, _para, …) write one of
# two forms:
#
#   plain     tagged, word-wrapped text for the terminal report. This is
#             the default, and its output is unchanged since 3.0.
#   Markdown  for the .md text report: set by render_markdown. Headings
#             are ## / ###, a status line is "- **HIGH** body" with its
#             notes as nested "    - " items, key/value pairs are
#             "- Key: value", records are fenced code blocks, and nothing
#             is wrapped, so each finding stays on one greppable line.
#
# _md_tidy then evens out the blank lines between blocks, so a section
# renderer can keep the spacing it uses for the plain form.

_MARKDOWN = contextvars.ContextVar("vendor_audit_markdown", default=False)


def _md():
    """True while the Markdown text report is being rendered."""
    return _MARKDOWN.get()


_MD_HTML_RE = re.compile(r"<[A-Za-z/!][^<>]*>")


def _md_inline(text):
    """Text made safe to show as Markdown, changing as little as possible.

    HTML tag names (<img>, <html lang="en">) go in code spans, so they
    show instead of being read as markup; a * that could start emphasis
    (a wildcard like *.example.com) is escaped. Text that already has a
    code span is left as it is."""
    s = re.sub(r"(?<=\S) {2,}", " ", str(text))   # alignment padding
    if "`" in s:
        return s
    s = _MD_HTML_RE.sub(lambda m: f"`{m.group(0)}`", s)
    pieces = s.split("`")
    for i in range(0, len(pieces), 2):          # outside code spans only
        pieces[i] = re.sub(r"\*(?=\S)", r"\\*", pieces[i])
    return "`".join(pieces)


def _md_cell(text):
    """One Markdown table cell."""
    return _md_inline(text).replace("|", "\\|")


def _md_table(headers, rows):
    """A Markdown table, as a list of lines."""
    out = ["| " + " | ".join(_md_cell(h) for h in headers) + " |",
           "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        out.append("| " + " | ".join(_md_cell(c) for c in row) + " |")
    return out


class _OneNote(tuple):
    """Note fragments that make one note.

    A few notes are written as several short lines, which the plain form
    prints one per line. Markdown keeps each note on one line, so these
    become a single list item."""


def _md_kind(line):
    if line.startswith("    - "):
        return "nested"
    if line.startswith("- "):
        return "list"
    if line.startswith("|"):
        return "table"
    if line.startswith("```"):
        return "fence"
    return "text"


def _md_tidy(text):
    """The Markdown document with its spacing evened out.

    Exactly one blank line between blocks; none between the items of a
    list or the rows of a table, or before a nested item. A nested item
    with no list item above it moves out to the top level. Lines outside
    lists and code blocks lose their leading spaces (four would make a
    code block)."""
    out = []
    prev = None
    in_fence = False
    for raw in strip_tags(text).split("\n"):
        if in_fence:
            out.append(raw.rstrip())
            if raw.strip() == "```":
                in_fence = False
            continue
        line = raw.rstrip()
        if not line.strip():
            continue
        if not line.startswith("    - "):
            line = line.lstrip()
        kind = _md_kind(line)
        if kind == "nested" and prev not in ("list", "nested"):
            line, kind = line[4:], "list"
        together = ((prev in ("list", "nested") and kind in ("list", "nested"))
                    or (prev == "table" and kind == "table"))
        if prev is not None and not together:
            out.append("")
        out.append(line)
        if kind == "fence":
            in_fence = True
        prev = kind
    return "\n".join(out).rstrip() + "\n"


# ── Severity classification ──────────────────────────────────────────────────


# Severity order and display labels for findings.
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "pass")
ISSUE_SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_TITLES = {
    "critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW",
    "info": "INFORMATIONAL", "pass": "PASSING",
}


# DNSKEY algorithm numbers (IANA registry), for the DNSSEC detail line.
# DS digest types (IANA "Digest Algorithms" registry), 3.5.12.
_DS_DIGEST_NAMES = {1: "SHA-1", 2: "SHA-256", 3: "GOST R 34.11-94", 4: "SHA-384"}

_DNSSEC_ALG_NAMES = {
    1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1",
    8: "RSASHA256", 10: "RSASHA512", 12: "ECC-GOST", 13: "ECDSAP256SHA256",
    14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448",
}


def severity_summary(counts, sep=" · "):
    """'2 critical · 4 high · 11 medium · 10 low' — zero counts left out."""
    bits = [f"{counts.get(s, 0)} {s}" for s in ISSUE_SEVERITIES if counts.get(s, 0)]
    return sep.join(bits) if bits else "no issues"


def passed_pct(counts):
    """Share of assessed checks that passed, as a whole percent, or None
    when nothing was assessed. Informational rows are not assessed, so they
    are in neither the numerator nor the denominator."""
    assessed = counts.get("pass", 0) + sum(counts.get(s, 0) for s in ISSUE_SEVERITIES)
    return round(100 * counts.get("pass", 0) / assessed) if assessed else None


def verdict_for(counts):
    """One-line verdict. A rule on the counts, not arithmetic."""
    if counts.get("critical"):
        return "Critical issues found"
    if counts.get("high"):
        return "High-severity issues found"
    if counts.get("medium"):
        return "Medium-severity issues found"
    if counts.get("low"):
        return "Minor issues only"
    return "No issues found"


# Address-family subheading labels with RFC citations. Used in the
# IP / ASN / RPKI section. The base RFC 6480 (RPKI) is on the parent
# section heading; these add the per-protocol IP standards.
_AF_LABEL_WITH_RFC = {
    "IPv4": "IPv4 (legacy IP, RFC 791)",
    "IPv6": "IPv6 (RFC 8200)",
}


# ── OS pretty names — mirror the terminal/HTML renderer ──────────────────────

_OS_DISPLAY_NAMES = {
    "centos":         "CentOS Linux",
    "rhel":           "Red Hat Enterprise Linux",
    "ubuntu":         "Ubuntu",
    "debian":         "Debian",
    "windows-server": "Windows Server",
    "iis":            "Microsoft IIS",
    "freebsd":        "FreeBSD",
}


# ── Library pretty names — abridged from audit_render._LIB_DISPLAY_NAMES ─────

_LIB_DISPLAY_NAMES = {
    "jquery":          "jQuery",
    "jquery-ui":       "jQuery UI",
    "jquery-mobile":   "jQuery Mobile",
    "jquery-migrate":  "jQuery Migrate",
    "bootstrap":       "Bootstrap",
    "font-awesome":    "Font Awesome",
    "modernizr":       "Modernizr",
    "moment":          "Moment.js",
    "moment-timezone": "moment-timezone",
    "angular":         "Angular",
    "angularjs":       "AngularJS",
    "wordpress":       "WordPress",
    "drupal":          "Drupal",
    "joomla":          "Joomla",
    "vue":             "Vue.js",
    "vuetify":         "Vuetify",
    "react":           "React",
    "preact":          "Preact",
    "ember":           "Ember.js",
    "backbone":        "Backbone.js",
    "underscore":      "Underscore.js",
    "knockout":        "Knockout.js",
    "polymer":         "Polymer",
    "lit":             "Lit",
    "alpinejs":        "Alpine.js",
    "htmx":            "htmx",
    "mithril":         "Mithril",
    "mootools":        "MooTools",
    "prototype":       "Prototype.js",
    "scriptaculous":   "script.aculo.us",
    "yui":             "YUI",
    "zepto":           "Zepto.js",
    "dojo":            "Dojo Toolkit",
    "ext":             "Sencha Ext JS",
    "swfobject":       "SWFObject",
    "tailwindcss":     "Tailwind CSS",
    "ant-design":      "Ant Design",
    "element-ui":      "Element UI",
    "element-plus":    "Element Plus",
    "material-ui":     "Material UI (legacy)",
    "mui":             "MUI",
    "ionic":           "Ionic",
    "ckeditor":        "CKEditor",
    "tinymce":         "TinyMCE",
    "lodash":          "Lodash",
    "axios":           "Axios",
    "three.js":        "Three.js",
    "d3":              "D3.js",
    "chart.js":        "Chart.js",
    "leaflet":         "Leaflet",
    "stripe":          "Stripe.js",
    "gsap":            "GSAP",
    "firebase":        "Firebase JS SDK",
    "core-js":         "core-js",
    "swiper":          "Swiper",
    "select2":         "Select2",
    "fancybox":        "Fancybox",
    "highcharts":      "Highcharts",
    "monaco-editor":   "Monaco Editor",
    "ace":             "Ace Editor",
    "codemirror":      "CodeMirror",
}


# Server-side tech display names — mirror of the keys in tech_eol.json.
_TECH_DISPLAY_NAMES = {
    "php":      "PHP",
    "asp.net":  "ASP.NET",
}


# Strong Referrer-Policy values — mirror of audit_checks.STRONG_REFERRER_POLICIES


# Cert issuer expansions — short cryptic CNs that benefit from naming
# the issuing organisation alongside.
_CERT_ISSUER_EXPANSIONS = {
    "WE1": "WE1 (Google Trust Services)",
    "WE2": "WE2 (Google Trust Services)",
    "WR1": "WR1 (Google Trust Services)",
    "WR2": "WR2 (Google Trust Services)",
    "WR3": "WR3 (Google Trust Services)",
    "WR4": "WR4 (Google Trust Services)",
    "WR5": "WR5 (Google Trust Services)",
    "E1":  "E1 (Let's Encrypt)",
    "E2":  "E2 (Let's Encrypt)",
    "E5":  "E5 (Let's Encrypt)",
    "E6":  "E6 (Let's Encrypt)",
    "R3":  "R3 (Let's Encrypt)",
    "R10": "R10 (Let's Encrypt)",
    "R11": "R11 (Let's Encrypt)",
    # 3.5.25: Let's Encrypt's newer intermediates, as CCADB lists them.
    "R12": "R12 (Let's Encrypt)",
    "R13": "R13 (Let's Encrypt)",
    "R14": "R14 (Let's Encrypt)",
    "E7":  "E7 (Let's Encrypt)",
    "E8":  "E8 (Let's Encrypt)",
    "E9":  "E9 (Let's Encrypt)",
    "YE1": "YE1 (Let's Encrypt)",
    "YE2": "YE2 (Let's Encrypt)",
    "YE3": "YE3 (Let's Encrypt)",
    "YR1": "YR1 (Let's Encrypt)",
    "YR2": "YR2 (Let's Encrypt)",                # 3.5.25
    "YR3": "YR3 (Let's Encrypt)",
}


# ── Criticality ranking for the executive summary ─────────────────────────────
#
# The Possible Issues block in the executive summary is a flat priority list:
# the most consequential findings first, regardless of category. Items not in
# this map fall back to a default rank (placed after all named items, in their
# original rubric order). EOL OS and EOL libraries don't appear here as fixed
# labels because their actual labels include the OS/library name (e.g.
# "EOL OS: centos 7"); they're handled by a label-prefix check in the sort
# key — see _criticality_rank() below.
#
# Lower number = higher priority. Spread out so future inserts have room.
# Every finding label in rubric.json has a rank, its declaration's (3.6.5,
# checks/), and nothing else (tests/test_reports.py checks both). Raw checks
# that are merged into one finding (HSTS present → HSTS) are ranked under the
# finding's label. Ranks need not be unique: equal ranks keep the order the
# checks run in.
_CRITICALITY_RANK_TABLE = _checks.ranks()

# Default rank for a label not in the table — sorts after everything named.
# Every rubric label has a rank (tests/test_reports.py), so this only
# applies to a label added without one.
_CRITICALITY_DEFAULT_RANK = 500


def _criticality_rank(label):
    """Return the criticality rank for a finding label.

    EOL OS and EOL libraries both sort to the very top — both signal
    "running unpatched software" and are usually the most consequential
    issues a vendor has, ahead of email or TLS configuration. EOL OS
    edges ahead (rank 5) because a kernel-level CVE on an EOL OS is
    typically more urgent than a client-side library bug; EOL server-side
    tech (PHP / ASP.NET) sits at rank 6 — a whole unpatched runtime, more
    serious than a front-end library but narrower than the OS; EOL
    libraries sit at rank 8. All three rank above the most-critical Tier 1
    entries (SPF policy, DMARC, TLS connection) so EOL findings always
    lead the Possible Issues list when present.
    """
    if not label:
        return _CRITICALITY_DEFAULT_RANK
    # 3.5.5: a redirect target's email checks rank like the domain's own.
    if label.startswith("redirect target: "):
        label = label[len("redirect target: "):]
    if label.startswith("EOL OS:"):
        return 5
    if label.startswith("EOL tech:"):
        return 6
    if label.startswith("EOL library:"):
        return 8
    return _CRITICALITY_RANK_TABLE.get(label, _CRITICALITY_DEFAULT_RANK)


# ── Subsection explanations (shown in detail sections) ────────────────────────
#
# Internet.nl-style "what / why / fix" copy attached to each subsection. Read
# by the txt renderer (injected after the _subheading line) and by the HTML
# renderer (rendered as a small explanation panel under the section summary).
#
# Keys are stable identifiers used by the renderers. Each entry has:
#   what  — one sentence: what this control is.
#   why   — one sentence: why a vendor should care.
#   fix   — one sentence: what to do if it's missing or weak.
# Keep each line under ~140 characters so they wrap cleanly in the
# terminal and don't require a second wrap on a typical browser width.
EXPLANATIONS = {
    "spf": {
        "what": "SPF is a DNS record that lists which mail servers are allowed to send email using your domain.",
        "why":  "SPF tells email systems which servers may send email for your domain. Without a working SPF record, email you send is more likely to land in spam or be rejected, and others can more easily send email that looks like it came from you, to your customers, partners and staff. SPF (RFC 7208) checks the sending server against the domain in the envelope sender (Return-Path); DMARC (RFC 9989) then requires SPF or DKIM to pass for the domain in the visible From address.",
        # 3.5.1: the no-mail case on a line of its own (the page shows the
        # line break; the text report gives it its own line).
        "fix":  "Publish a v=spf1 record that lists your senders. End it with -all until you sign your email with DKIM and DMARC is at quarantine or reject, then switch to ~all.\nA domain that sends no mail needs \"v=spf1 -all\".",
        "details": [
            "Sender Policy Framework (SPF, RFC 7208) is published as a DNS TXT record on your domain. When a mail server receives a message claiming to be from your domain, it reads your SPF record and checks whether the sending server's IP address is on your list. If it isn't, the server handles the message according to the ending of your record.",
            "The end of your SPF record says what to do with email from servers you didn't list. The ending -all says reject it (RFC 7208 §8.4), ~all says treat it as suspicious but don't reject it on that alone (§8.5), ?all says nothing, and +all lets any server send as you. Email from servers you did list passes SPF whichever ending you use.",
            "Use -all until you sign your email with DKIM and DMARC is at quarantine or reject. With ~all, email sent in your name from servers you haven't authorized is usually still delivered, often only marked as suspicious, and until DMARC enforces, your SPF ending is the only instruction email systems get. After that, switch to ~all. With DMARC at quarantine or reject, ~all is just as strong as -all: email systems that check DMARC don't treat a failed SPF check as a soft fail; the email fails DMARC, and your DMARC policy decides what happens to it. The difference is forwarded email. It comes from the forwarder's server, not yours, so it fails SPF, and some email systems that check SPF before DMARC reject it on -all without checking your DKIM signature, which would have passed (RFC 9989 §7.1). M3AAWG recommends ~all alongside DKIM on all email and DMARC at reject; Microsoft recommends -all.",
            # 3.4.6: a (heading, text) pair renders as a short titled paragraph.
            ("Domains that don't send email.",
             "A domain that never sends email still needs SPF. Parked, redirect-only and brand-protection domains look legitimate to recipients, and attackers pick them because nobody watches them. Publish three records: v=spf1 -all as SPF (no server may send for the domain), a null MX of 0 . (RFC 7505: the domain accepts no mail), and a DMARC record of v=DMARC1; p=reject (reject anything claiming to come from it). Together they tell every mail server that email claiming to come from this domain is always fake."),
            # 3.5.14: corrected (include: is a mechanism, redirect= a modifier;
            # a, mx, ptr and exists count too; PermError is a failure, not a
            # silent one). These paragraphs are also the /learn/spf page.
            "SPF has a well-known limit: evaluating a record may trigger at most 10 DNS lookups (RFC 7208 §4.6.4). The include:, a, mx, ptr and exists mechanisms and the redirect= modifier each count, and so do the lookups inside every record an include: pulls in. Past the limit the check ends in a permanent error (PermError), which mail servers and DMARC (RFC 9989) treat as a failure, so the record no longer protects your domain and email you send has to pass on DKIM alone. If you use several SaaS providers (marketing, transactional, helpdesk) you can hit the limit quickly: remove senders you no longer use, or replace includes with the providers' IP ranges, which you then have to keep up to date.",
            "SPF breaks when mail is forwarded. A mailing list or an auto-forward passes the message on from its own server, which isn't on your list, so SPF fails at the next mail server unless the forwarder rewrites the envelope sender. DKIM covers that case: it signs the message itself, so the signature survives forwarding. DMARC then asks mail servers to require that SPF or DKIM passes for the domain in the From address. A complete setup uses all three.",
        ],
    },
    "dmarc": {
        "what": "DMARC tells email systems what to do with email that claims to be from your domain but fails SPF and DKIM: deliver it, send it to spam, or reject it.",
        "why":  "Without DMARC at p=reject, email that pretends to be from you (spoofing), such as fake invoices, password-reset links or messages from your CEO, can reach your customers, partners and staff. DMARC (RFC 9989) checks that SPF or DKIM passes for the domain in the visible From address; p= says what to do with email where neither does: none (deliver it), quarantine (send it to spam), reject (refuse it).",
        "fix":  "Publish a DMARC record with p=reject and a rua= reporting address, so you also see who sends email in your name. Most domains start at p=none, read the reports for a few weeks, then move to quarantine and reject.\nA domain that sends no mail needs \"v=DMARC1; p=reject\".",
        "details": [
            "Domain-based Message Authentication, Reporting, and Conformance (DMARC, RFC 9989, which replaced RFC 7489 in May 2026) is published as a DNS TXT record at _dmarc.<domain>. It binds together SPF and DKIM and tells mail servers what to do when a message fails both — reject it, quarantine it, or just observe (none).",
            "Large mailbox providers require DMARC from senders in bulk. Since 2024, Gmail and Yahoo require a DMARC record (at least p=none, and the DMARC check must pass) from anyone sending them 5,000 or more messages a day; email from a domain without one may be rejected or sent to spam. p=none meets the requirement, but only p=quarantine or p=reject protects the domain from being spoofed.",
            "Deployment is typically a progression. Domain owners start at p=none with rua= reporting enabled to gather data on what's sending mail under their domain (legitimate or otherwise). After a few weeks of reports, they identify and authorize legitimate senders, then move to p=quarantine (spam-folder) and finally p=reject (drop). Jumping straight to p=reject without observation usually breaks something legitimate — newsletters, ticketing systems, payroll mail.",
            "A few directives matter beyond the policy itself. sp= sets the policy for subdomains; without it they inherit p=, and sp=none leaves them unprotected even under p=reject. rua= names the address(es) to receive aggregate XML reports (RFC 9990) — without it you have no visibility into what's hitting your domain. pct=, which applied the policy to only a percentage of failing mail, was removed in RFC 9989 because email systems applied it unpredictably; t=y (testing mode) replaces it.",
            "DMARC enforces alignment, not just authentication. SPF must pass for the envelope-from domain that aligns with the From: header domain (relaxed alignment is the common default). DKIM must pass on a signature whose d= domain aligns with the From: header. A message can pass SPF for some other domain and still fail DMARC because the domains don't align — this is the property that actually stops spoofing.",
            "adkim= and aspf= choose relaxed alignment (r, the default: any subdomain of the From domain counts) or strict (s: the exact domain). RFC 9989 §11.8 describes the trade-off: with relaxed alignment, anyone who controls DNS for one of your subdomains can send email that passes DMARC for your main domain; strict closes that, but fails email from services that use a subdomain for bounces or signing. The RFC leaves the choice to the domain owner (§4.4), so Vendor Audit shows relaxed alignment as Info rather than rating it.",
        ],
    },
    "dkim": {
        "what": "DKIM (RFC 6376) adds a cryptographic signature to email you send, so the receiving mail server can confirm it came from your domain and wasn't changed on the way.",
        "why":  "DMARC needs SPF or DKIM to pass for your domain. SPF fails when email is forwarded, so without DKIM, forwarded email you send fails DMARC and can be sent to spam or rejected. With a weak or misconfigured key, the signature doesn't count, or someone else can sign email as you.",
        "fix":  "Turn on DKIM signing with each service that sends your email; it gives you a public key to publish as a TXT record at <selector>._domainkey.yourdomain.com. Use RSA 2048-bit or Ed25519 keys.",
        "details": [
            "DomainKeys Identified Mail (DKIM, RFC 6376) signs outgoing mail with a private key held by your mail-sending infrastructure. The public key is published in DNS, so any receiving server can verify the signature without contacting you. The signature covers the message body and selected headers — if either is altered in transit, verification fails.",
            "Each signing key is identified by a selector, a short label your mail provider chooses. The DNS record lives at <selector>._domainkey.<domain>. Most providers choose semi-arbitrary selector names (google, default, mail, k1, selector1, etc.), so detection by external tools is heuristic — Vendor Audit probes the most common selectors and reports what it finds.",
            "Key strength matters. RFC 8301 (2018) says signers \"MUST use RSA keys of at least 1024 bits\" and \"SHOULD use RSA keys of at least 2048 bits\", and that mail servers \"MUST NOT consider signatures using RSA keys of less than 1024 bits as valid\". NIST SP 800-131A has disallowed RSA keys under 2048 bits for new signatures since 2014. Modern best practice is RSA-2048 or higher, or the more efficient Ed25519. M3AAWG's DKIM Key Rotation Best Common Practices recommends rotating keys roughly every six months, which the selector mechanism makes easy: publish a new key under a new selector, switch your signer to it, retire the old selector after a propagation window.",
            "DKIM survives plain forwarding because the signature travels with the message. SPF doesn't, because the forwarded message arrives from the forwarder's server. This is why DMARC requires either SPF or DKIM to pass with alignment — DKIM is usually the one that holds up. (A forwarder that changes the message, such as a mailing list adding a footer or a subject tag, breaks the signature too; ARC, RFC 8617, exists for that case.)",
        ],
    },
    "mta_sts": {
        "what": "MTA-STS (RFC 8461) publishes a policy telling servers that send email to your domain that they must use an encrypted (TLS) connection to one of your named mail servers, with a valid certificate.",
        "why":  "Encryption between mail servers is optional by default, so an attacker on the network path can strip it (STARTTLS stripping) and read or change email sent to you, including password resets and invoices. With MTA-STS in enforce mode, sending servers refuse to deliver over a connection that isn't encrypted to your real mail server.",
        "fix":  "Publish a TXT record at _mta-sts.yourdomain.com (v=STSv1; id=<a value you change with each policy update>) and a policy file at https://mta-sts.yourdomain.com/.well-known/mta-sts.txt that lists your MX hosts. Start with mode: testing, and switch to mode: enforce once your TLS-RPT reports show no failures.",
        "details": [
            "Mail Transfer Agent Strict Transport Security (MTA-STS, RFC 8461) is the SMTP equivalent of HSTS for the web. It tells sending mail servers that mail to your domain must be delivered over a TLS-encrypted connection to a host whose certificate matches one of your declared MX hostnames.",
            "Deployment has two parts. First, a DNS TXT record at _mta-sts.<domain> with v=STSv1; id=<unique-id> tells senders a policy exists and gives an identifier they can cache against. Second, an HTTPS-served policy file at https://mta-sts.<domain>/.well-known/mta-sts.txt declares the actual MX hostnames and the mode (none / testing / enforce). The HTTPS host itself must be reachable and present a valid publicly-trusted certificate — that's how senders verify the policy is authentic.",
            "The mode: line controls behavior (RFC 8461 §5). In enforce mode, sending servers \"MUST NOT deliver the message to hosts that fail MX matching or certificate validation\". In testing mode they report failures through TLS-RPT, but \"messages may be delivered as though there were no MTA-STS validation failure\". With none, they \"treat the Policy Domain as though it does not have any active policy\", which is how a policy is withdrawn. Most domain owners run testing for a few weeks while reading the reports, then switch to enforce.",
            "MTA-STS is best paired with TLS-RPT (RFC 8460). MTA-STS without reporting means downgrade attacks happen silently — the policy fires, mail is rejected, and you learn about it from a customer ticket two days later. With TLS-RPT you get aggregate reports of every TLS failure, including which sender saw it and what error code came back.",
        ],
    },
    "tls_rpt": {
        "what": "TLS-RPT (SMTP TLS Reporting, RFC 8460) asks servers that send email to you to report when they couldn't set up an encrypted connection to your mail servers, or when your MTA-STS or DANE policy failed.",
        "why":  "Without it you don't find out when email sent to you isn't encrypted, or isn't delivered because of your policy. A certificate that has expired, or an MTA-STS policy missing an MX host, shows up only as email that never arrives, and someone downgrading your connections goes unseen.",
        "fix":  "Publish a TXT record at _smtp._tls.yourdomain.com: v=TLSRPTv1; rua=mailto:tlsrpt@yourdomain.com, or the address a reporting service gives you.",
        "details": [
            "SMTP TLS Reporting (TLS-RPT, RFC 8460) is the feedback channel for mail-transport security. It lets sending mail servers tell you, after the fact, when TLS or MTA-STS failed for messages bound for your domain. Reports are sent as JSON, typically once a day per sender, and are aggregated rather than per-message.",
            "The DNS record is small: a TXT record at _smtp._tls.<domain> with v=TLSRPTv1; rua=mailto:<address> (or rua=https://<endpoint> if you have a webhook receiver). Most operators point rua at an inbox they monitor or at a TLS-RPT processing service that aggregates and surfaces patterns.",
            "TLS-RPT is most valuable when paired with MTA-STS. The combination gives you both a policy senders should follow and a feedback loop telling you when they don't. Running MTA-STS without TLS-RPT means you've published a policy whose violations are invisible to you — exactly the state of operating blind that the policy was meant to fix.",
        ],
    },
    "bimi": {
        "what": "BIMI (Brand Indicators for Message Identification) lets mailbox providers display your brand's logo beside your authenticated messages in the inbox.",
        "why":  "BIMI shows your logo beside email you send, which helps recipients recognize real email from you. It only works with DMARC at enforcement: p=quarantine or p=reject, no sp=none, and with quarantine, no pct below 100 (BIMI draft §7.1). Publishing BIMI without that does nothing.",
        "fix":  "Publish a TXT record at default._bimi.<domain> with v=BIMI1; l=<https logo URL>; a=<https VMC URL>, and ensure your DMARC policy is at quarantine or reject.",
        "details": [
            "BIMI is a standard for showing a verified brand logo next to messages that pass authentication. It's published as a TXT record at default._bimi.<domain> in the form v=BIMI1; l=https://example.com/logo.svg; a=https://example.com/vmc.pem. The l= tag points at the logo — an SVG in the restrictive 'Tiny PS' profile (no scripts, no external references, square aspect). The a= tag points at a Verified Mark Certificate (VMC) or Common Mark Certificate (CMC), a cryptographic proof that the brand owns the trademark on the logo.",
            "BIMI's single hard prerequisite is DMARC at enforcement. Mailbox providers will not display a BIMI logo for a domain whose DMARC policy is p=none — the whole point is that the logo only appears on mail that's provably authentic, and p=none means the domain isn't yet asking mail servers to act on authentication failures. The same goes for sp=none, and for p=quarantine with a pct below 100. A BIMI record on a p=none domain is published but inert: it will never render. This is the most common BIMI misconfiguration, and Vendor Audit flags it specifically by cross-referencing your DMARC policy.",
            "The VMC is where BIMI gets expensive and slow. Gmail and Apple Mail both require a mark certificate (a VMC, or for Gmail the newer CMC), issued by a handful of CAs after a verification process that can take weeks and costs on the order of a thousand dollars a year, before they'll show the logo. Some other providers display the logo from the l= SVG alone. So there are three tiers: no BIMI, BIMI with logo only (renders in some clients), and BIMI with logo + mark certificate (renders in Gmail and Apple Mail). The audit reports which tier you're in.",
            "BIMI is optional, so a domain with no BIMI record gets an informational note, never a finding. A domain that has published a logo but has not reached DMARC enforcement gets a Low finding: the BIMI work is done, the logo will not display, and the remaining fix is on the DMARC side.",
        ],
    },
    "mx": {
        "what": "MX (Mail Exchanger) records in DNS list the servers that receive email for your domain (RFC 5321 §5.1).",
        "why":  "If your MX records are wrong, email sent to you is delayed, bounced back to the sender, or lost, and you usually don't find out, because the bounce goes to the sender, not to you. A domain that receives no email should say so with a Null MX (RFC 7505): email sent to it then bounces at once, instead of senders trying your web server and retrying for days.",
        "fix":  "Point your MX records at the host names your email provider gives you. If the domain receives no email, publish a Null MX: a single MX record with priority 0 and the target \".\" (RFC 7505).",
        "details": [
            "MX records are the directory entry that tells the world which servers receive mail for your domain. They're consulted before any SMTP delivery: a sender looks up MX <your-domain>, picks the record with the lowest preference number, and connects to that host. Each MX entry is a (preference, hostname) pair; the lowest number is tried first, and the others are fallbacks.",
            "A domain that sends or receives mail must publish MX records. A domain that does neither — many marketing domains, redirect-only domains, brand-protection registrations — should publish a Null MX (RFC 7505): a single MX record with priority 0 and the target \".\" (a literal period). This tells senders the domain accepts no mail, so they bounce a message immediately instead of retrying for days, and lets mail servers reject email that claims to come from the domain.",
            "Without an MX record, sending servers fall back to the A or AAAA record of the apex domain (RFC 5321 §5.1) — meaning your web server suddenly fields SMTP traffic. That's never desirable: at best it's wasted load, at worst it accepts mail you can't see. A Null MX prevents that fallback path entirely.",
            "Multiple MX records with different priorities give you geographic and provider redundancy. Two records with preference 10 and 20 mean senders try the preference-10 host first and fall back to the preference-20 host if it's unreachable — useful for splitting between primary and secondary mail providers, or between regions of the same provider.",
            ("Reverse DNS.", "Reverse DNS maps a server's IP address back to a host name with a PTR record, and the name should lead back to the same address (forward-confirmed reverse DNS, RFC 1912 §2.1). Large email providers check it on every server that sends to them. Google's sender guidelines, for all senders and not only bulk ones, say to \"ensure that sending domains or IPs have valid forward and reverse DNS records, also referred to as PTR records\", and that email that doesn't meet them \"might not be delivered as expected, or might be marked as spam.\" Vendor Audit checks the servers your MX records name; if they also send your email, this applies to them. The PTR record is set by whoever controls the IP address, usually your hosting or internet provider, not in your own DNS."),
        ],
    },
    "mail_transport": {
        "what": "STARTTLS, DANE and MTA-STS protect email in transit between mail servers, and TLS-RPT reports when that protection fails.",
        "why":  "Without them, email sent to you can be read or changed in transit, and an attacker can force a connection back to unencrypted without anyone noticing.",
        "fix":  "Offer STARTTLS with a valid certificate on every MX, publish MTA-STS in enforce mode and a TLS-RPT reporting address, and use DANE if your DNS is signed with DNSSEC.",
        "details": [
            "Email's transport story has improved a lot in the past decade, but the underlying SMTP protocol is still optimistic about encryption: STARTTLS upgrades a plaintext connection only if both ends opt in, and a network attacker can strip the STARTTLS advertisement from the server response and force fallback to plaintext. Mail-transport hardening is the layered set of standards that closes that gap.",
            "MTA-STS (RFC 8461) and DANE (RFC 7672) both make the TLS expectation explicit. MTA-STS publishes a policy via HTTPS that senders fetch and cache; DANE publishes TLSA records in DNSSEC-signed DNS that senders verify directly against the certificate. DANE is stronger (no caching window, cryptographic provenance) but requires DNSSEC. Most operators start with MTA-STS because it's deployable without DNSSEC.",
            "With a deep scan, Vendor Audit also checks the certificate each mail server presents. Most senders accept any certificate, but under MTA-STS a sender must refuse a server whose certificate does not validate, so an expired or self-signed certificate there means mail is not delivered. Under DANE the TLSA record is what the certificate is checked against, so a self-signed one is fine.",
            "TLS-RPT (RFC 8460) sits alongside both as the feedback channel. DKIM (RFC 6376) is the message-signing layer that survives forwarding. Together: STARTTLS + MTA-STS or DANE + TLS-RPT + DKIM gives you an in-transit story where downgrades are detectable, message tampering is detectable, and impersonation requires breaking cryptography rather than just spoofing an IP.",
        ],
    },
    "dnssec": {
        "what": "DNSSEC (RFC 4033) signs your DNS records, so resolvers can check that the answers they get for your domain really came from you.",
        "why":  "Without it, an attacker who can tamper with DNS answers (on public Wi-Fi, at a compromised internet provider, or by poisoning a resolver's cache) can send people looking up your domain to their own server. HTTPS catches this for your website, but email delivery and many other services have no second check. A broken DNSSEC setup can be worse: resolvers that check it may stop answering for your domain.",
        "fix":  "Turn on DNSSEC with your DNS provider, then publish the DS record it gives you at your registrar (many do both for you when they're the same company). Keep the DS record in step when keys change.",
        "details": [
            "DNS Security Extensions (DNSSEC, RFC 4033 and successors) add cryptographic signatures to DNS records. A resolver that supports DNSSEC validation can verify that the answer it received came from the authoritative nameserver and wasn't modified along the way. Without DNSSEC, any on-path attacker — a hostile WiFi gateway, a compromised ISP router, or a state actor — can substitute their own address for yours. HTTPS catches this for websites with valid certificates, but mail delivery and many other services have no such second check.",
            "The validation chain has three pieces. The TLD must be signed (most are now, including .com, .org, .net, .gov, .uk and .de). Your domain must publish a DNSKEY record. And a Delegation Signer (DS) record must be published in the parent zone, linking the parent's signing chain to your DNSKEY. If the DS record is missing, validating resolvers treat the domain as unsigned, so the protection is lost. If the DS record doesn't match the domain's keys, they treat its answers as forged and return an error, so the domain stops resolving for their users.",
            "Vendor Audit checks the chain by querying for the AD (Authenticated Data) flag on the response. The AD flag is set by a validating resolver when every signature in the chain checks out. A missing AD flag with a present DNSKEY usually means no DS record was published at the parent — common after a move to a DNS provider that signs the zone, when nobody adds the new DS record at the registrar.",
            "Enabling DNSSEC is usually a one-click operation at modern registrars and DNS hosts; the registrar publishes the DS at the TLD when you turn it on. The harder part is keeping it healthy: key rollovers must be coordinated between DNS provider and registrar, and an expired or mismatched DS record makes the domain unresolvable for validating users.",
        ],
    },
    "caa": {
        "what": "CAA records (RFC 8659) tell certificate authorities (CAs) which of them may issue certificates for your domain.",
        "why":  "Without CAA, any of the hundreds of publicly trusted CAs can issue a certificate for your domain, so one CA that is fooled or compromised is enough for an attacker to impersonate your website with a valid certificate. CAs must check CAA before every issuance (CA/Browser Forum Baseline Requirements).",
        "fix":  "Publish CAA records listing the CAs you use, for example 0 issue \"letsencrypt.org\" and 0 issuewild \"letsencrypt.org\". On a domain that needs no certificates, publish 0 issue \";\".",
        "details": [
            "Certification Authority Authorization (CAA, RFC 8659) is a DNS record that constrains which CAs are allowed to issue TLS certificates for your domain. Public CAs are required by the CA/Browser Forum Baseline Requirements to check CAA before issuing — if a CA that isn't authorized tries, the issuance must be refused.",
            "A typical record set has issue tags listing CAs that may issue any certificate, and issuewild tags listing CAs that may issue wildcards. For example: 0 issue \"letsencrypt.org\" and 0 issuewild \"letsencrypt.org\". An issue \";\" record (with a single semicolon target) explicitly forbids issuance entirely — useful for parked domains.",
            "When using ACME, you can tighten further with the validationmethods and accounturi parameters. validationmethods=http-01 restricts the CA to a specific challenge type; accounturi=<url> binds issuance to a specific ACME account. This prevents an attacker who briefly controls DNS or a webroot from issuing under your domain via a different account.",
            "A few extra tags are worth including. issuemail \";\" forbids S/MIME certificate issuance if you don't use it — the issue tag doesn't cover S/MIME certificates (RFC 9495) — and BIMI's issuevmc tag does the same for mark certificates. iodef can name a contact (mailto: or https://) where CAs send notifications about policy violations they observed.",
        ],
    },
    "nameservers": {
        "what": "Authoritative nameservers hold your domain's DNS records and answer every lookup for it. There should be at least two, each should answer for your domain, and none should look up other domains for anyone who asks (open recursion).",
        "why":  "If your nameservers fail, everything on your domain stops working: your website, your email, your logins. A single nameserver is a single point of failure, one that doesn't answer for your domain (lame delegation) sends errors to some visitors, and one that answers for anyone can be used to flood others with traffic (DNS amplification).",
        "fix":  "Use a managed DNS provider, or run authoritative-only nameserver software that refuses recursion from outside your network. List at least two nameservers at your registrar, and keep that list in step with your zone's NS records.",
        "details": [
            "RFC 1034 (1987) requires every domain to have more than one authoritative nameserver. The reason hasn't changed: a single point of failure for DNS is a single point of failure for the whole domain — mail, web, APIs all stop working if name resolution fails.",
            "Each nameserver listed at the parent registry must actually answer authoritatively for the zone (RFC 1034 §4.2). A nameserver that's listed in delegation but doesn't serve the zone is \"lame\" — a common artifact of moving DNS providers and forgetting to update the registrar's NS records. Users routed to a lame nameserver (which one depends on their resolver) get SERVFAIL or NODATA instead of the real answer.",
            "Authoritative nameservers should not also serve recursion to arbitrary clients (RFC 5358 / BCP 140). An authoritative-recursive nameserver is usable as a reflector in DNS amplification DDoS attacks — the attacker spoofs the victim's source IP, sends a small query, and the nameserver sends a much larger response to the victim. Authoritative-only software (or recursion restricted to internal clients) closes the reflector.",
            "The list of nameservers appears twice: at the parent zone (the registry, for most domains) and in the zone's own NS records. RFC 1034 §4.2.2 asks that both sides of this zone cut stay consistent, and every nameserver should serve the same SOA serial, the zone's version number. A server with a different serial is serving a different copy of the zone, so some users get out-of-date records.",
            "Nameserver diversity matters for the redundancy requirement to actually deliver redundancy, and the audit reports which networks the nameservers sit in. Two nameservers in the same datacenter or same AS give resilience against process crashes but not against network outages at that provider; RFC 2182 has specific guidance on geographic, network, and ISP diversity for self-hosted secondaries. Modern managed DNS services (Cloudflare, Route 53, Google Cloud DNS, NS1) handle this automatically with anycast across global infrastructure.",
        ],
    },
    "tls": {
        "what": "TLS (RFC 8446) is the encryption under HTTPS. It protects everything between your visitors and your website, and its certificate proves to them that they've reached your real site.",
        "why":  "Old TLS versions and weak ciphers let someone on the network path (public Wi-Fi, a compromised router or internet provider) read or change what your visitors send and receive: passwords, session cookies, payment details. A certificate problem makes browsers block your site, or lets an impostor pass as you.",
        "fix":  "Use TLS 1.3 and 1.2 only, with the cipher suites in Mozilla's intermediate configuration, and a certificate from a public CA that renews automatically.",
        "details": [
            "Transport Layer Security (TLS) is the encryption layer underneath HTTPS. TLS 1.3 (RFC 8446, 2018) is the current standard — it removed every cipher suite the older versions had cryptographic weaknesses in, simplified the handshake to a single round-trip, and made forward secrecy mandatory. TLS 1.2 (RFC 5246) is still widely deployed and acceptable; TLS 1.0 and 1.1 are formally deprecated by RFC 8996 and should be disabled.",
            "Vendor Audit checks the TLS version negotiated, whether TLS 1.0 and 1.1 are still accepted, forward secrecy, whether RC4, 3DES or CBC cipher suites are accepted, whether post-quantum key exchange is offered, and the certificate: name match, key size, signature, lifetime, renewal headroom and chain. Each cipher question is one connection that offers only the suites being asked about. A full inventory of cipher suites and named vulnerabilities (POODLE, ROBOT and the like) is left to the Qualys SSL Labs assessment, which a deep scan can include.",
            "If you want a comprehensive TLS configuration review, run the SSL Labs assessment at https://ssllabs.com/ssltest/. It probes every cipher suite the server accepts, reports forward-secrecy support, flags named vulnerabilities, and gives a letter grade. Modern stacks (recent nginx, Apache, Cloudflare, Caddy, AWS ALB) configured with the Mozilla Intermediate or Modern profile typically score A or A+ without further tuning.",
            "Certificate lifetime is now an enforcement point in its own right. Under the CA/Browser Forum's Ballot SC081v3, the maximum lifetime stepped down from 398 days to 200 days on March 15, 2026; it drops to 100 days on March 15, 2027 and to 47 days on March 15, 2029. Short-lived certificates with automated renewal (ACME / Let's Encrypt) are the only path that scales at the 47-day endpoint; manually-renewed certificates are already strained at 200 days and won't be viable at 100.",
            "Vendor Audit reads a lifetime of 91 days or less as automated issuance — ACME certificates run 90 days or shorter, down to about six days — and anything longer as a sign of manual renewal. It also checks renewal headroom: a certificate with under 10% of its lifetime left should already have been replaced, whatever its length, because automated clients renew with a third to a half of the lifetime remaining.",
        ],
    },
    "hsts": {
        "what": "HTTP Strict Transport Security (RFC 6797) tells browsers to connect to your site only over HTTPS, even when someone types http:// or follows an old link.",
        "why":  "Without it, a visitor's first plain-HTTP request can be intercepted on the network (public Wi-Fi, for example), and the attacker can keep them on an unencrypted copy of your site and read what they type, logins included (SSL stripping).",
        "fix":  "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on your HTTPS responses (one year; OWASP suggests 63072000, two years, where your provider allows it). Once every subdomain works over HTTPS, add preload and submit your domain at hstspreload.org.",
        "details": [
            "HTTP Strict Transport Security (HSTS, RFC 6797) closes a small but important gap: the first plain-HTTP request from a user who types example.com instead of https://example.com. Without HSTS, that request goes out unencrypted; an attacker on the network path can intercept the redirect to HTTPS, strip it, and serve the site over HTTP indefinitely. HSTS tells the browser to remember a domain as HTTPS-only for a configurable period, so subsequent visits skip the plaintext step entirely.",
            "Deployment has three components. max-age sets how long the browser remembers (in seconds; 31536000 is one year, the minimum the preload list accepts). includeSubDomains extends the policy to every subdomain — important, but only safe to enable if every subdomain genuinely supports HTTPS. preload requests inclusion in the HSTS Preload List, which ships with modern browsers — meaning even the very first visit to your domain gets HSTS protection without ever having visited.",
            "Preload is one-way: once your domain is on the list, removing it is slow (months) and reaching every browser version is impossible. Before submitting to hstspreload.org, make absolutely sure every subdomain works over HTTPS, your renewal process is solid, and you don't plan to ever revert. For most production domains this is fine; for development or experimental subdomains it can be a trap.",
            "A common HSTS configuration error is sending the header only after a redirect from http://. Browsers respect HSTS only when received over HTTPS — so the header on the post-redirect HTTPS response works, but if the user's plain-HTTP request hits a server that doesn't redirect (or that serves the header on the HTTP response and not the HTTPS response), the policy never lands. Verify with curl -I https://<domain> that the header appears on the HTTPS response itself.",
        ],
    },
    "http_redirect": {
        "what": "Plain-HTTP requests to your site should redirect to HTTPS, so visitors are never served a page over an unencrypted connection.",
        "why":  "Without the redirect, a visitor who types your name or follows an old http:// link gets an unencrypted page, which anyone on the network can read or change, for example by injecting a script that steals what they type.",
        "fix":  "Configure your web server to 301-redirect every http:// URL to the same https:// URL (RFC 6797 §7.2).",
        "details": [
            "Every modern HTTPS deployment should redirect plain-HTTP requests to HTTPS. Without the redirect, anyone on the network path between the user and your server can read or alter the response — and in practice this means injecting tracking, ads, or hostile JavaScript into pages that should have been encrypted. Public Wi-Fi, hotel networks, and (historically) some ISPs have all done this at scale.",
            "The redirect should happen on the same hostname before any cross-host redirect. http://example.com should go to https://example.com, not directly to https://www.example.com. Why? Because HSTS is set on the host the browser landed on first — if you skip the same-host hop, the browser never sees an HSTS header for the apex domain and the next plain-HTTP request to example.com is again unprotected.",
            "Use 301 (Moved Permanently) rather than 302 — browsers cache 301s aggressively, which means subsequent visits skip the plaintext request entirely even before HSTS kicks in. A server that doesn't listen on port 80 at all also serves nothing over plain HTTP, and this audit counts that as a pass. Visitors who type the bare name then get an error instead of the site, though, so a 301 redirect is the better choice.",
            "Why a browser can behave differently from this audit: a browser that has your domain on its HSTS preload list, or has already seen your HSTS header, switches http:// to https:// before sending anything, so it never asks port 80. This audit asks as a first-time visitor without that list, as apps, scripts, link previews and older clients do. The risk remains for those visitors, and for anyone whose browser hasn't seen your HSTS header yet.",
            "Some sites answer port 80 with a bot check (Cloudflare's, or Google's reCAPTCHA) instead of the site. What a visitor gets after passing it can't be seen without passing it, so this audit doesn't rate the redirect then. The check page itself still travels unencrypted.",
        ],
    },
    "http": {
        # 3.5.14: about this topic's own checks (first-hop redirect, www and
        # apex); HTTP/2 and HTTP/3 are under "http_version".
        "what": "How your site's addresses lead visitors to it: the first redirect from http://, and whether the bare domain and its www form both work and lead to one site.",
        "why":  "A first redirect to a different host leaves the name the visitor typed without HSTS; a form with no DNS records gives visitors who type it an error; two separate copies of your site split visitors, logins and search results.",
        "fix":  "Redirect http://<domain> to https://<domain> on the same host first; publish DNS records for both the apex and www, and 301-redirect one form to the other.",
        "details": [
            "First-hop redirect hygiene is the small but important detail of redirecting users to HTTPS on the same host before redirecting anywhere else. http://example.com should land on https://example.com, which can then redirect to https://www.example.com. Skipping that step (going straight to the www variant) means the apex domain never gets an HSTS header for the user's browser, leaving the next plain-HTTP visit to example.com unprotected.",
            "The apex (example.com) and www (www.example.com) forms of your domain should resolve to one canonical site. MDN's guidance is that a domain picks one canonical hostname (either form is fine) and the other variant redirects to it, or both serve the site and name the same one as canonical with <link rel=\"canonical\">. When the two forms aren't unified, users who type the variant you didn't plan for get either a DNS error (if one form has no A/AAAA records) or a separate split-brain site (if both serve content but neither redirects). If your DNS provider doesn't support apex-level aliasing (ALIAS / ANAME / CNAME-flattening), a free static redirector pointing the apex at the www site is the usual fix.",
        ],
    },
    "http_version": {
        "what": "The HTTP versions the site offers: HTTP/1.1, HTTP/2 or HTTP/3.",
        "why":  "A site that offers only HTTP/1.1 is slower for visitors, and usually means older software or HTTP/2 never turned on. It can also point to a security risk this audit can't see directly: HTTP/1.1 marks where a request ends in two ambiguous ways, so where a proxy or CDN passes requests to the server behind it over HTTP/1.1 and the two disagree, an attacker can smuggle a hidden request through (request smuggling, or desync) to hijack other visitors' responses, poison caches or slip past security controls. HTTP/2 and HTTP/3 frame every request exactly; HTTP/3 is also faster on mobile and high-latency links.",
        "fix":  "Enable HTTP/2 and HTTP/3 at the web server or CDN, and use HTTP/2 between any proxy or CDN and the origin server as well.",
        "details": [
            "HTTP/2 (originally RFC 7540 in 2015, current revision RFC 9113 in 2022) and HTTP/3 (RFC 9114, 2022) are the modern HTTP transports. HTTP/2 multiplexes many requests over a single TCP connection, eliminating the connection-pool overhead of HTTP/1.1 and the artificial sharding workarounds (multiple subdomains, sprite sheets) sites used to need. HTTP/3 takes the same idea to UDP via QUIC, improving handshake latency and resilience to packet loss.",
            "PortSwigger's 2025 research \"HTTP/1.1 must die: the desync endgame\" (http1mustdie.com) showed request-smuggling attacks still working against major CDNs and sites, and concluded that the only reliable fix is to stop using HTTP/1.1 between proxies and the servers behind them. That hop is where the risk is: HTTP/1.1 between visitors and the site is not the problem in itself, and a site with no proxy in front of it is much less exposed.",
            "This audit sees only the connection visitors make, so it can't tell whether a site is open to request smuggling. What it can see is that a site offers only HTTP/1.1, which means older software or HTTP/2 never turned on (Apache, for one, needs it switched on), and a proxy in front of such a site is likely to use HTTP/1.1 behind it too. A site offering HTTP/2 here may still use HTTP/1.1 behind its CDN.",
            "Vendor Audit detects HTTP/2 by the negotiated ALPN protocol on the TLS handshake, and HTTP/3 by the presence of an Alt-Svc header on the response advertising h3. Some servers support HTTP/3 but don't advertise it via Alt-Svc — in those cases the audit will report HTTP/3 as not advertised even though it works. An HTTPS DNS record (RFC 9460) can also tell browsers before they connect that the site offers HTTP/2 and HTTP/3, so even the first visit can use them; it's optional, so its absence is only noted.",
            "Enabling them in your server stack is usually trivial: nginx 1.25+ ships HTTP/3 behind a flag; Apache supports HTTP/2 through mod_http2 but has no HTTP/3, so Apache sites usually get HTTP/3 from a CDN or a proxy in front; Caddy enables both by default; and every major CDN (Cloudflare, Fastly, Akamai, AWS CloudFront) supports both transparently. There's no compatibility risk: clients negotiate down to HTTP/1.1 if needed.",
        ],
    },
    "server_disclosure": {
        "what": "The Server and X-Powered-By headers can reveal the exact software and version running on your server.",
        "why":  "Disclosure helps attackers match your server to known vulnerabilities and saves them time when targeting your stack specifically.",
        "fix":  "Configure your web server to remove these headers or make them generic (ServerTokens Prod in Apache, server_tokens off in nginx).",
        "details": [
            "The Server response header was originally meant to identify the web server software for diagnostic purposes. In practice it's now a fingerprint that helps attackers narrow their tooling — a Server: Apache/2.4.41 (Ubuntu) header tells anyone scanning the internet exactly which CVE list applies and what default paths to probe. The OWASP information leakage guidance recommends removing it or making it generic.",
            "X-Powered-By is the same problem one layer up: a header advertising PHP/7.4.3 or ASP.NET/4.8 invites application-level attacks. Most application frameworks emit it by default and most operators forget to disable it. Removing it costs nothing, and you lose nothing your own logs don't already tell you.",
            "A reasonable middle ground is to keep a generic Server: nginx without the version, or to suppress entirely. Some load balancers and CDNs override the header to identify themselves (Server: cloudflare); that's defensible because the CDN is the attack surface anyway and has its own hardening, but the origin should still suppress its own identification.",
            "Vendor Audit also reports detected technology stacks (Drupal, WordPress, etc.) inferred from response headers and HTML markers. These detections aren't scored — they're informational, useful when correlating with known vulnerabilities or with the EOL library check.",
            "The audit also compares the server's Date header with the real time. A clock that is more than a few minutes off breaks certificate checks, signed tokens (OAuth, SAML) and log correlation; it usually means the server isn't synchronized with NTP.",
        ],
    },
    "csp": {
        "what": "Content Security Policy is a header telling the browser which sources of scripts, styles, and other resources are allowed to load.",
        "why":  "If an attacker finds a way to inject a script into your site (cross-site scripting), a strong CSP stops the browser running it. Without one, the script can steal your visitors' sessions, read what they type and act as them.",
        "fix":  "Start with Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none' and tighten further; avoid 'unsafe-inline'.",
        "details": [
            "Content Security Policy (CSP, W3C standard) is a defense-in-depth layer for cross-site scripting (XSS). It doesn't prevent XSS bugs from existing in your code — that's input validation's job — but it constrains what an injected script can actually do. A well-configured CSP can turn an exploitable XSS bug into one that does nothing, because the browser refuses to run the attacker's script.",
            "The most important directives are script-src, object-src, base-uri, frame-ancestors, and form-action. script-src controls where JavaScript can come from — the strongest configurations use a per-request nonce or content hash with 'strict-dynamic'. object-src 'none' blocks legacy plugin content (Flash, Java applets) which has been a perennial source of CSP bypasses. base-uri restricts the <base> tag, which can otherwise rewrite all relative URLs in a page. frame-ancestors is the modern replacement for X-Frame-Options.",
            "Common pitfalls: 'unsafe-inline' in script-src defeats most of CSP's value (it permits inline <script> blocks, which is exactly what most XSS injects). data: URLs in script-src or object-src likewise allow attacker-controlled inline payloads. Wildcard sources (*) or scheme-only sources (https:) are too permissive for production. The Google CSP Evaluator at https://csp-evaluator.withgoogle.com/ is excellent for catching these.",
            "A site can send Content-Security-Policy more than once, or one header with several policies separated by commas. Browsers enforce every policy, so what any one of them restricts stays restricted; Vendor Audit judges each policy on its own the same way.",
            "require-trusted-types-for 'script' turns on Trusted Types, which stops a page's own scripts from writing plain text into the page as HTML or script (innerHTML, eval and the like). It covers the injection bugs a script-src policy can't, where an allowed script does the injecting.",
            "Roll out incrementally with Content-Security-Policy-Report-Only, which logs violations to a reporting endpoint without blocking. Watch the reports for a few weeks, identify legitimate sources you missed, refine the policy, then switch to enforcing Content-Security-Policy. Don't try to write a perfect policy on the first attempt — incremental is the only way that doesn't break the site.",
        ],
    },
    "security_headers": {
        "what": "X-Frame-Options, X-Content-Type-Options, Referrer-Policy and Permissions-Policy tell browsers to block common attacks on your visitors.",
        "why":  "Each closes a specific attack: clickjacking (another site framing yours to trick clicks), file-type guessing (MIME sniffing), your page addresses leaking to other sites, and scripts asking for camera or location access you don't use.",
        "fix":  "Add all four headers in your web server config; sensible defaults are DENY, nosniff, strict-origin-when-cross-origin, and a Permissions-Policy that turns off features you don't use (camera=(), microphone=(), geolocation=()).",
        "details": [
            "X-Frame-Options: DENY (or SAMEORIGIN) prevents your pages from being embedded in <frame>, <iframe>, <object>, or <embed> on other sites. This blocks clickjacking, where an attacker frames your login page transparently over their own UI and tricks the user into clicking on your form. CSP's frame-ancestors directive supersedes X-Frame-Options for modern browsers, but X-Frame-Options is still a defense for users on older browsers.",
            "X-Content-Type-Options: nosniff disables MIME-type sniffing. Browsers historically tried to guess the content type of a response when the Content-Type header was missing or generic — useful for legacy sites, but exploitable when an attacker can upload a file that gets served with a permissive content type. nosniff turns the guessing off; the browser uses the declared Content-Type or refuses to interpret the file.",
            "Referrer-Policy controls what's sent in the Referer header when a user clicks a link from your site. The default browser behavior (strict-origin-when-cross-origin) sends only the origin to cross-origin destinations and the full URL to same-origin destinations. Stricter values like no-referrer or same-origin reduce information leakage further; weaker values like unsafe-url leak full URLs over HTTP and should never be used.",
            "Permissions-Policy (formerly Feature-Policy) controls which browser APIs your site can use — camera, microphone, geolocation, payment, USB, etc. An empty allowlist for sensitive features (geolocation=(), camera=()) means even an XSS injection can't trigger a permission prompt. This is mostly useful as a defense in depth: most sites don't need most APIs, and turning them off costs nothing.",
            "Two more headers worth setting: Cross-Origin-Opener-Policy: same-origin isolates your tab's browsing context from cross-origin pages, defending against tab-nabbing and Spectre-class attacks. Cross-Origin-Resource-Policy: same-origin (or same-site) prevents your resources from being loaded by cross-origin pages, blocking some categories of resource-timing side channels.",
            "Three headers are obsolete and should be removed. X-XSS-Protection switched on a filter that browsers have since removed, and its filtering mode could itself introduce flaws, so send none (or 0). Public-Key-Pins (HPKP) pinned certificate keys and could lock visitors out when keys changed; browsers dropped it. Expect-CT asked for Certificate Transparency, which browsers now require anyway.",
        ],
    },
    "cookies": {
        "what": "Cookies hold your visitors' logins and settings. They should be marked Secure, HttpOnly and SameSite, and session cookies should use the __Host- prefix.",
        "why":  "Missing attributes let a session cookie leak over plain HTTP, be read by an injected script, or be sent along with forged requests from other sites (CSRF); any of these can let someone use a visitor's account.",
        "fix":  "When setting cookies, always include Secure; HttpOnly; SameSite=Lax (or Strict) and use the __Host- prefix for session cookies.",
        "details": [
            "The cookie attribute set has expanded significantly over the past decade. Secure prevents the cookie from ever being sent over a plain-HTTP connection, closing the leakage path even if HSTS hasn't yet been seen by the browser. HttpOnly prevents JavaScript from reading the cookie via document.cookie, blocking the most common XSS-to-session-theft chain. SameSite controls cross-site request inclusion, mitigating CSRF.",
            "SameSite has three values. Strict means the cookie is sent only on requests originating from the same site; this is the safest but breaks some cross-site flows like an OAuth callback. Lax sends the cookie on top-level cross-site GET navigations but not on POST or sub-resource requests; this is the modern default and balances security with usability. None requires the cookie to opt explicitly into cross-site contexts and forces Secure to be set.",
            "The __Host- and __Secure- name prefixes are commitments enforced by the browser. A cookie named __Host-session must have Secure, no Domain attribute, and Path=/ — the browser refuses to set the cookie if any of those are violated. This protects against subtle attacks where an attacker sets a same-named cookie from a sibling subdomain and the browser sends both to your application. For session cookies specifically, __Host- is the modern best practice.",
            "A Set-Cookie header does not stop a response being cached (RFC 9111). If the response that sets a session cookie is marked cacheable by shared caches (public, s-maxage, a max-age above zero, or a future Expires) and has no private or no-store, a CDN or corporate proxy can store it and hand the same cookie to the next visitor.",
            "Vendor Audit observes only the cookies set on the homepage response. Cookies set after authentication or by JavaScript don't appear in this view. A clean homepage cookie audit doesn't guarantee all of your cookies are well-configured — but a flagged homepage cookie is a clear sign the application has at least one misconfigured cookie path.",
        ],
    },
    "well_known": {
        "what": "Sites publish small files at standard addresses under /.well-known/ (RFC 8615), so tools find them without searching: security.txt for reporting vulnerabilities, change-password for password managers, and gpc.json for privacy signals.",
        "why":  "A file that isn't at its address is never found: vulnerability reports don't reach you, and your users can't get to your change-password page. Researchers, password managers and browsers look for these files only at these addresses.",
        "fix":  "Publish /.well-known/security.txt with Contact: and Expires: fields. If your site has accounts, redirect /.well-known/change-password to your change-password page. If your site honors Global Privacy Control, publish /.well-known/gpc.json.",
        "details": [
            "RFC 8615 reserves the /.well-known/ path on every website for files that tools need to find by a fixed address. Vendor Audit asks for three of them: security.txt, change-password and gpc.json.",
            "security.txt (RFC 9116) is a small text file at /.well-known/security.txt that tells security researchers who to contact and how. It's the equivalent of robots.txt for vulnerability reporting — machine- and human-readable, with a small set of standardized fields. Researchers who find a bug in your site or systems can find a contact in seconds rather than rummaging through your website hoping to spot a security@ link.",
            "Required fields are Contact: (an email address, phone number, or URL — multiple are allowed) and Expires: (an ISO 8601 timestamp after which the file should not be trusted). Optional fields include Encryption: (a PGP key URL for encrypted reports), Policy: (a URL to your coordinated-disclosure policy), Acknowledgments: (a hall-of-fame URL), and Canonical: (the URL of the file itself, useful when redirected).",
            "Best practice: keep Expires: less than a year out and rotate it on a recurring basis (so a stale file doesn't go unnoticed indefinitely). Sign the file with PGP (the signature is inline, just the file contents wrapped in a PGP signature block). Place it at /.well-known/security.txt — the legacy /security.txt path still works but is deprecated.",
            "Generator at https://securitytxt.org/ produces a syntactically valid file with sensible defaults. The whole effort is typically 10 minutes of work, including PGP signing, and meaningfully shortens the time-to-fix for issues researchers report.",
            "The change-password address is for password managers. When a saved password is weak, reused or found in a breach, modern browsers ask your site for /.well-known/change-password and follow its redirect, so the user lands on the page for changing it. Vendor Audit asks for the same address, and for a made-up /.well-known/ address to compare. Some sites answer every address the same way, redirecting everything to the home page or showing a \"not found\" page with a 200 status. When the made-up address gets the same answer as the change-password address, Vendor Audit can't tell whether the change-password address works, and that check isn't rated.",
            "A site can also publish /.well-known/gpc.json with {\"gpc\": true} to state that it honors Global Privacy Control, a browser signal asking sites not to sell or share a visitor's personal information. The file is optional; it states a policy and doesn't change how the site behaves.",
        ],
    },
    "eol_os": {
        "what": "An end-of-life operating system no longer receives security patches from its vendor.",
        "why":  "Newly-discovered vulnerabilities — including remote code execution and privilege escalation — will never be fixed on this system. Vulnerabilities found in newer versions often work against this one too, but vendors don't test end-of-life versions for them, so it usually isn't even listed as affected.",
        "fix":  "Upgrade to a supported OS version. If business constraints require staying on this version, isolate it heavily and document the risk.",
        "details": [
            "Operating systems have defined support lifecycles after which their vendors stop releasing security updates. Once an OS is end-of-life, every newly-discovered kernel, library, or service vulnerability is permanent — no patch will ever be issued, and any exploit becomes a zero-day for the lifetime of the deployment.",
            "Vendor Audit infers the OS from what the web server volunteers. An IIS version maps to one Windows Server release. A distro named in the Server header (\"Apache/2.4.29 (Ubuntu)\") is resolved to a release from the package version, because distributions freeze the upstream version for the life of a release: Apache 2.4.29 shipped in Ubuntu 18.04 and nowhere else. A distro-packaged PHP version (\"PHP/7.3.31-1~deb10u5\") names the release outright. The release is then compared with its end-of-support date; those dates come from endoflife.date and are checked against today's date on every audit, so a release is flagged from the day its support ends.",
            "Detection is best-effort. Sites behind Cloudflare, Akamai, or AWS CloudFront usually return the CDN's Server header, masking the origin entirely — the audit can't see what's running underneath. Some operators set the Server header to a custom string for the same reason. A clean EOL OS check on a CDN-fronted site means the audit couldn't determine the origin OS, not that the origin is supported.",
            "The date used is the end of free security support: Ubuntu standard support, Debian LTS, RHEL maintenance support, Windows extended support. Paid extensions (Ubuntu Pro / ESM, RHEL ELS, Debian ELTS, Windows ESU) keep patches flowing for a few more years, and the audit cannot see from outside whether a server has one. Where one is still on sale the finding says so. If this server is covered, the finding does not apply; a paid extension is a bridge while migrating, not a permanent position.",
        ],
    },
    "eol_libraries": {
        "what": "An end-of-life client-side library (jQuery, Bootstrap, Angular, etc.) no longer receives security or compatibility updates.",
        "why":  "Browser environments evolve constantly; an unmaintained library is increasingly likely to break or harbour known XSS vulnerabilities. Vulnerabilities found in newer versions often work against this one too, but vendors don't test end-of-life versions for them, so it usually isn't even listed as affected.",
        "fix":  "Upgrade to the current major version of the library, or migrate to a supported alternative.",
        "details": [
            "Client-side JavaScript libraries have their own support lifecycles — usually shorter than operating systems, often 18-36 months from a major release. jQuery, Bootstrap, Angular, Vue, Ember, the WordPress / Drupal / Joomla CMSes, and many smaller libraries publish a support policy that names which majors still receive security fixes.",
            "Vendor Audit recognizes about 185 client-side libraries and CMSes via static HTML inspection — script src attributes, inline version markers, generator tags. About 50 of them have end-of-life data: release dates from endoflife.date where the project publishes a support policy (jQuery UI, Bootstrap, Angular, Vue, Ember, Drupal, Joomla, TYPO3, MediaWiki and others), and projects whose own maintainers have declared them discontinued (Moment.js, AngularJS, CryptoJS, oidc-client-js and others). Dates are checked against today's date on every audit. The remaining libraries are reported with their version but not judged — an end-of-life claim needs a source to cite.",
            "Upgrading client-side libraries is sometimes a small change (a single CDN URL update) and sometimes a months-long migration. AngularJS to Angular is the canonical hard case: different framework, complete rewrite. jQuery 1.x to 3.x is mostly mechanical but breaks in subtle ways with custom plugins. Regardless, an EOL library is a known-fragile dependency and the cost of replacement only goes up over time.",
            "If immediate upgrade is impossible, the next-best step is to add Subresource Integrity (SRI) attributes to the library's <script> tag and pin the version — at least preventing a CDN compromise from substituting a malicious version. But SRI doesn't fix vulnerabilities in the library itself; it just keeps the library you have from being silently swapped out.",
        ],
    },
    "eol_tech": {
        "what": "End-of-life server software (web server, runtime, TLS library, application platform) disclosed in your HTTP headers no longer receives security patches.",
        "why":  "Fixes for newly found flaws are no longer released for this version, and the headers state exactly which version is running. Vulnerabilities found in newer versions often work against this one too, but vendors don't test end-of-life versions for them, so it usually isn't even listed as affected.",
        "fix":  "Upgrade to a release that is still supported, then stop advertising versions (ServerTokens Prod, server_tokens off, expose_php = Off).",
        "details": [
            "Server software has a fixed support lifecycle just like an operating system. PHP releases get two years of active support and two of security fixes. Apache httpd maintains only the 2.4 branch. OpenSSL, Tomcat, Python, Ruby and Perl each publish end-of-life dates per release. Past that date no fixes are issued.",
            "This finding is distinct from plain version disclosure. Revealing \"PHP\" is a minor leak; revealing \"PHP/8.1.34\" after 8.1 has reached end of life tells a reader both what is running and that it is no longer maintained.",
            # 3.5.69: a list, where it was one long paragraph.
            {"lead": "Vendor Audit reads versions the server already volunteers:",
             "items": ["the Server and X-Powered-By headers (Apache, nginx, OpenSSL, PHP, Python, Ruby, Perl, Jetty)",
                       "the X-AspNet-Version, X-AspNetMvc-Version, MicrosoftSharePointTeamServices, X-OWA-Version, "
                       "X-Jenkins and kbn-version (Kibana) headers",
                       "Via headers from Varnish and Squid",
                       "the build in an Outlook Web App sign-in page",
                       "the version on Confluence, Jira, Grafana and Roundcube pages",
                       "the footer of a default error page (Apache, nginx, Tomcat)"]},
            "Each is compared with its end-of-life date from endoflife.date, checked against today's date. If a CDN or reverse proxy strips these headers the check sees nothing and flags nothing.",
            "Linux distributions keep patching the versions they ship long after upstream stops. So for software distributions backport (nginx, OpenSSL, Tomcat, Jetty, Python, Ruby, Perl), only versions old enough that every distribution that shipped them is itself unsupported are flagged, and a PHP version carrying an Ubuntu or Debian package suffix is judged by that distro release instead of by php.net.",
            "The fix has two halves. First, upgrade to a supported release. Second, stop advertising versions: ServerTokens Prod and ServerSignature Off for Apache, server_tokens off for nginx, expose_php = Off for PHP, and remove X-AspNet-Version / X-AspNetMvc-Version in web.config. Hiding the version patches nothing, so do it after the upgrade, not instead of it.",
        ],
    },
    # 3.5.9: DNS server software named in a version.bind answer.
    "eol_dns": {
        "what": "End-of-life DNS server software, named by the domain's own nameservers when asked for version.bind, no longer receives security patches.",
        "why":  "A nameserver answers anyone on the internet, and an unpatched one can be crashed (taking the domain offline) or, with some flaws, made to serve forged answers. Vulnerabilities found in newer versions often work against this one too, but vendors don't test end-of-life versions for them, so it usually isn't even listed as affected.",
        "fix":  "Upgrade BIND to a supported release, or to the version your distribution still patches, then set version \"none\"; (or any text) in named.conf options so it stops giving its version.",
        "details": [
            "BIND answers a query for version.bind in the CHAOS class with its version unless told otherwise. Vendor Audit sends that one query to each nameserver, alongside the lame-delegation and open-resolver checks; most DNS providers refuse it or answer with a placeholder, and only a real BIND version string is judged.",
            "Linux distributions keep patching the BIND they ship (9.11 on RHEL 8, 9.16 on RHEL 9, 9.18 on Debian 12 and Ubuntu 22.04 and 24.04), so only versions older than any of those (below 9.11) are flagged.",
        ],
    },
    # 3.5.4: mail server software named in the SMTP greeting (deep scans).
    "eol_mail": {
        "what": "End-of-life mail server software, named in the greeting the domain's mail servers send to every connecting server, no longer receives security patches.",
        "why":  "Mail servers face the whole internet, and the greeting states exactly which version is running. Exim has had remotely exploitable flaws, such as CVE-2019-10149, that were attacked at scale soon after they were published. Vulnerabilities found in newer versions often work against this one too, but vendors don't test end-of-life versions for them, so it usually isn't even listed as affected.",
        "fix":  "Upgrade to a supported release, or to the version your distribution still patches, then set smtp_banner so the greeting no longer names the version.",
        "details": [
            "Every mail server greets a connecting server with a line starting 220. Exim's default names its version (\"ESMTP Exim 4.94.2\"). The deep scan already connects to each mail server to test STARTTLS, so it reads that line at no extra cost.",
            "Exim's developers support only the newest release, but Debian and Ubuntu patch the version they ship for the life of the distribution. So only versions older than any supported distribution ships (below 4.95) are flagged: those are unpatched everywhere.",
            "The fix has two halves. First, upgrade. Second, set smtp_banner in the Exim configuration to leave out $version_number. Hiding the version patches nothing, so do it after the upgrade, not instead of it.",
        ],
    },
    "error_page": {
        "what": "Default error pages (the built-in 404 / 500 pages from Apache, Nginx, IIS, Tomcat, etc.) reveal the server software and often its exact version.",
        "why":  "An attacker probing your domain learns which CVE list applies and which exploits to try — for free, without ever having to send a real attack.",
        "fix":  "Configure a custom error page in your web server. nginx: error_page 404 /custom_404.html; Apache: ErrorDocument 404 /custom_404.html; IIS: httpErrors in web.config.",
        "details": [
            "Web servers ship with built-in error pages so that a fresh install responds to a 404 or 500 with something rather than a blank screen. Those defaults are the immediate giveaway — Apache's footer reads 'Apache/2.4.41 (Ubuntu) Server at example.com Port 443', nginx's reads 'nginx/1.18.0 (Ubuntu)', IIS names itself and its version, and Tomcat shows its version (and, on a server error, a stack trace). Vendor Audit probes a randomized non-existent URL to trigger the 404 and looks for these fingerprints in the response body.",
            "The risk isn't theoretical. Once an attacker knows you're running Apache 2.4.41 on Ubuntu, the fingerprint matches a specific package version with a public CVE list. CVE-2021-44790 (mod_lua buffer overflow), CVE-2021-44224 (forward-proxy SSRF), and dozens of others are tied to specific minor versions — a default error page reveals exactly which ones apply. The same goes for nginx version-tied CVEs, IIS-specific bugs, and version-tagged Tomcat advisories.",
            "The fix is to override the default. Every major server has a custom-error-page configuration (nginx error_page directive, Apache ErrorDocument, IIS httpErrors, Tomcat <error-page>). Pair it with suppression of the Server header (server_tokens off in nginx, ServerTokens Prod in Apache) so your custom 404 doesn't reintroduce the disclosure via headers. CDNs (Cloudflare, Fastly, Akamai) override error pages automatically when their proxies handle the response — but the origin should still be hardened in case requests bypass the CDN.",
            "Vendor Audit distinguishes between 'default page, no version' (the operator hid the version but left the default template) and 'default page with version' (full disclosure). The former is much better than the latter, but neither is as good as a custom page. A clean check means the audit's probe got either a fully customized response or a generic 404 with no recognizable fingerprint.",
        ],
    },
    "cors": {
        "what": "Cross-Origin Resource Sharing (CORS) headers tell the browser which other origins are allowed to read responses from your site.",
        "why":  "A misconfigured CORS policy can let a malicious site read your authenticated API responses — turning a same-origin protection into a cross-origin information leak.",
        "fix":  "Use Access-Control-Allow-Origin: <specific origin>, never *, especially when Allow-Credentials: true is set. Avoid reflective ACAO that echoes the request's Origin header.",
        "details": [
            "The Same-Origin Policy (SOP) is one of the foundational web security boundaries: a script on attacker.example can't read responses from victim.example, even if the user is logged in. CORS is the explicit relaxation of that boundary — your server can send Access-Control-Allow-Origin (ACAO) headers to authorize specific other origins to read its responses. Misconfigurations turn a protection into a leak.",
            "The dangerous patterns are well-known. ACAO: * allows any origin to read responses, which is fine for genuinely public APIs but disastrous for anything authenticated. ACAO: * combined with Access-Control-Allow-Credentials: true is so dangerous that browsers reject it at runtime — but a server that emits the combination indicates the operator believes credentialed cross-origin reads are acceptable, which they almost never are. ACAO: null trusts sandboxed iframes and other null-origin contexts, which an attacker can trigger from a page they control. Reflective ACAO (echoing whatever Origin: the client sends) is effectively the same as allowing all origins, just slower.",
            "The right configuration is to allowlist specific origins. ACAO: https://app.example.com (one origin per response, varied per request based on a server-side allowlist). If you support multiple origins, the server inspects the request's Origin: header, checks it against an explicit allowlist, and echoes it back only on match. Add Vary: Origin so caches don't serve one origin's response to another. For credentialed cross-origin reads, also set Allow-Credentials: true — but only on responses to specific allowlisted origins, never with ACAO: *.",
            "Vendor Audit makes a single GET against the homepage with an Origin: header and inspects the response. Findings cover the four high-risk patterns (wildcard with credentials, null, reflective, broad wildcard) and the safe baseline (no CORS headers — meaning the browser refuses cross-origin reads, which is the secure default). Sites that legitimately need CORS for their own subdomains or partners will still pass this check as long as they enumerate allowed origins rather than wildcard them.",
        ],
    },
    "rpki": {
        "what": "RPKI (Resource Public Key Infrastructure, RFC 6480) lets the holder of an IP address range publish Route Origin Authorizations (ROAs): signed statements saying which network may announce it on the internet.",
        "why":  "Without ROAs, any network can announce your addresses, by mistake or on purpose, and draw your traffic (your website, email or DNS) to itself, and other networks have no way to reject the false route. With ROAs, networks that check RPKI drop announcements from any other network.",
        "fix":  "Ask whoever holds your IP addresses (your hosting or internet provider) to publish ROAs for them through its regional internet registry (ARIN, RIPE NCC, APNIC, LACNIC or AFRINIC).",
        "details": [
            "Resource Public Key Infrastructure (RPKI, RFC 6480 and follow-ons) is the routing-layer counterpart to DNSSEC. The Border Gateway Protocol (BGP) that connects the world's networks has historically been an honor system: any ISP can announce any prefix, and other ISPs simply trust the announcement. Misconfigurations and deliberate hijacks have repeatedly redirected major services to the wrong networks — sometimes for hours.",
            "A Route Origin Authorization (ROA) is a cryptographically signed statement, published by the legitimate holder of a prefix, declaring which Autonomous System (AS) numbers are authorized to originate that prefix. Networks that do RPKI validation reject announcements that don't match a published ROA — closing off the hijack path for any prefix with a ROA in place.",
            "Adoption has accelerated significantly. Most large networks (Cloudflare, Telia, NTT, Cogent, AT&T among them) drop RPKI-invalid routes today, so a hijack that announces a ROA-covered prefix from the wrong network is filtered out by much of the internet. RPKI checks only the origin network; it doesn't stop every kind of route manipulation. Publishing ROAs is a quick conversation with whoever holds your IP allocation: AWS, GCP, and Azure publish ROAs for their own address space; smaller hosters often need an explicit request to the RIR (ARIN, RIPE, APNIC, AFRINIC, LACNIC).",
            "Vendor Audit checks the validation state via RIPEstat for each prefix the audit's IPs fall into. Valid means a ROA exists and matches the announcement. NotFound means no ROA covers the prefix — the announcement is technically still routed, but the prefix is unprotected against hijacks. Invalid means a ROA exists and doesn't match — usually a misconfiguration that should be fixed urgently.",
        ],
    },
    "routing": {
        # 3.5.14: describes what the IRR/RIS check does (RIPE RIS origin
        # visibility); RPKI and IPv6 have their own topics.
        "what": "Whether the internet's routing tables show your website's IPv4 and IPv6 addresses announced by the network that holds them, as seen by RIPE's route collectors (RIS).",
        "why":  "A prefix that the global routing table doesn't show as announced by its own network is either badly announced, so parts of the internet can't reach your site, or announced by someone else, so traffic for your site can go astray.",
        "fix":  "Ask the hosting provider to check the announcement of the prefix; if it is yours, check your BGP configuration and route objects.",
        "details": [
            "Routing-layer reachability is usually invisible — until it isn't. Every address on the internet sits in a prefix that some network (an Autonomous System, AS) announces in BGP. RIPE's Routing Information Service (RIS) collects those announcements from hundreds of networks worldwide, and RIPEstat publishes them.",
            "This check takes the prefix and the announcing network for the site's address from RIPEstat, then asks whether RIS sees that network originating that exact prefix. When it does, the route is visible in global routing as expected. When it doesn't, the announcement is inconsistent, which is worth a look with the hosting provider. The Internet Routing Registry (IRR) is not consulted; route origin protection is covered by the RPKI checks.",
        ],
    },
    "ipv6": {
        "what": "IPv6 makes your website, nameservers and mail servers directly reachable for the growing share of people on IPv6-first networks (mobile, enterprise and many internet providers).",
        "why":  "IPv4 (legacy IP) addresses have run out, so more networks give users IPv6 first and reach IPv4-only sites only through translation (NAT64), which is slower and less reliable.",
        "fix":  "Add AAAA records pointing to IPv6 addresses on your hosting; most CDNs and cloud providers offer this with a single config flag.",
        "details": [
            "In the United States IPv6 is now the majority: Cisco's 6lab measurements (November 2026) put it at 55% of users, 68% of popular content and 81% of transit networks, and many mobile networks are IPv6-only behind NAT64. IPv4 is the legacy protocol on the way out — addresses cost real money (AWS bills per public IPv4 per hour) and a growing fraction of users sit behind carrier-grade NAT or NAT64, where an IPv4-only domain looks slow at best and unreachable at worst. If you haven't enabled IPv6 yet, now is the time.",
            "Enabling IPv6 is usually trivial. Every major cloud provider (AWS, GCP, Azure, Cloudflare, Fastly, Akamai) offers IPv6 with a config-flag toggle. The DNS record is an AAAA pointing to the IPv6 address; that's the entire DNS-side change. Server-side, every modern web server (nginx, Apache, IIS) listens on IPv6 by default; if you're running them on a VPS, the provider has likely already assigned you a /64.",
            "The check looks for an AAAA record on the apex domain. A common deployment mistake is to enable IPv6 on www but not on the apex (or vice versa) — both should resolve to IPv6 addresses. If the audit reports IPv6 not configured on a site you know has IPv6, double-check that AAAA exists for the exact hostname in the report (apex vs. www). The audit also checks that the domain's nameservers and mail servers have IPv6 addresses, since DNS and mail have to work for IPv6-only clients and servers too.",
        ],
    },
    # 3.5.70: CISA's Known Exploited Vulnerabilities catalog.
    "kev": {
        "what": "CISA's Known Exploited Vulnerabilities (KEV) catalog lists the vulnerabilities attackers are known to be exploiting.",
        "why":  "A vulnerability on it isn't a risk in theory: it is being used to break into real systems now.",
        "fix":  "Update to the fixed version the vendor names for each listed vulnerability. Until you can, take the service off the internet or put it behind a VPN.",
        "details": [
            "The U.S. Cybersecurity and Infrastructure Security Agency (CISA) adds a vulnerability to the catalog when it has reliable evidence of exploitation in the wild. U.S. federal agencies must patch each one by a set date; for everyone else it's the most useful list of what to patch first. Many entries are marked as used in ransomware campaigns.",
            {"lead": "Vendor Audit compares the versions a site already shows with the catalog:",
             "items": ["Microsoft Exchange (the Outlook Web App build) and SharePoint (the MicrosoftSharePointTeamServices header)",
                       "Atlassian Confluence and Jira, Jenkins, Grafana, Kibana and Roundcube (from their pages and headers)",
                       "WordPress, Drupal, Joomla and TYPO3 (from the page)",
                       "JavaScript libraries, through the CVE numbers in their vulnerability data"]},
            "The affected versions come from each vulnerability's official CVE record, as the vendor publishes them. A vulnerability whose record doesn't give versions in a form that can be compared isn't checked, so a clean result means none of the vulnerabilities that could be checked matched, not that the site has none.",
            "Software that Linux distributions patch without changing its version number (Apache httpd, Tomcat, OpenSSL, Exim, BIND) isn't compared: the version shown can't tell a patched distribution build from an unpatched one. Their end-of-life check still applies.",
            "Vendors list only the versions they still support. A version past end of life usually isn't assessed for a new vulnerability at all, so it isn't matched here; its end-of-life finding says how many known-exploited vulnerabilities the product has.",
        ],
    },
    "page_analysis": {
        "what": "A passive read of the homepage HTML for known-vulnerable library versions, Subresource Integrity, mixed content, the other sites it runs scripts from, and basic accessibility signals.",
        "why":  "Without SRI on third-party scripts, a compromise at the other site runs code on yours; mixed content lets anyone on the network tamper with your HTTPS pages; a vulnerable library gives attackers a known way to run code in your visitors' browsers.",
        "fix":  "Add integrity= attributes to all <script> and <link> tags loading from third-party origins; never include http:// resources in HTTPS pages.",
        "details": [
            "Page analysis is a single GET of the homepage with the response body parsed for a small set of signals. It runs only in a deep scan because it's slower (the body has to be fetched and parsed) and noisier (sites behind bot-mitigation challenges produce unreliable findings). The output is a parser inventory and a handful of derived findings. The one exception is the known-vulnerable library check, which runs on every scan: it needs only the script addresses in the first part of the page.",
            "Library versions are read from the script addresses (jquery-3.4.1.min.js, /ajax/libs/lodash.js/4.17.15/) and the page itself, and checked against the vulnerability list maintained by the retire.js project, with each vulnerability's affected versions and CVE numbers. No script is downloaded, so a library bundled into the site's own files is not seen; a clean result means nothing visible, not nothing at all.",
            "Subresource Integrity (SRI, W3C standard) is a hash attribute on <script> and <link> tags that lets the browser verify the resource's bytes match an expected hash before executing it. Without SRI, a third-party CDN compromise injects code into every page that loads from it. The 2018 Ticketmaster breach came through a third-party chat script that attackers modified; Magecart attacks like it are the reason SRI exists. With SRI on every external resource, the same compromise causes scripts to fail to load instead of executing attacker code.",
            "Mixed content is HTTP resources loaded by an HTTPS page. Browsers block it by default for scripts and stylesheets (active mixed content) but allow it for images and audio with a console warning (passive mixed content). Either way, a network attacker can substitute the unencrypted resource — for a script, that's full control of the page; for an image it's smaller but still a tracking and tampering vector.",
            "The accessibility signals are not a substitute for a proper a11y audit: empty buttons, missing alt= attributes, missing form labels, missing <html lang=>. They're the kind of thing a quick visual scan catches that automated WAVE/Axe/pa11y tooling would catch in much more depth. A clean signal here means nothing structural is obviously broken; it doesn't mean the site is fully accessible.",
        ],
    },
    "dangling_dns": {
        "what": "A CNAME record points one name at another. A dangling CNAME points at a name that no longer exists, usually a cloud bucket, app or CDN endpoint that was deleted.",
        "why":  "At many providers anyone can create a resource with the freed name. Whoever does then serves their own content on this domain, with a valid certificate (subdomain takeover).",
        "fix":  "Delete CNAME records for services that are no longer used, or re-create the resource at the provider before the name is claimed.",
        "details": [
            "This audit follows the CNAME chain of the domain as entered and of its www form, and reports a chain whose last name returns NXDOMAIN (does not exist). A timeout or server error is not counted, since it does not show that the name is free.",
            "Only these two names are checked. A takeover can happen on any subdomain, so an inventory of the zone's CNAME records, checked when a cloud resource is removed, is the lasting fix.",
            "The audit also looks up one random name under the domain. If it resolves, the zone has a wildcard record (RFC 4592): every name, mistyped or unused, reaches a server. That is often deliberate on hosting platforms, so it is listed rather than counted, but a wildcard pointing at a service the domain no longer controls hands every name to whoever claims it.",
        ],
    },
    "infra_routing": {
        "what": "The addresses of the domain's nameservers and mail servers: whether they are on IPv6, which networks they sit in, and whether their routes are protected by RPKI.",
        "why":  "A route hijack of the nameservers or mail servers redirects the whole domain's DNS or mail, not just its website. Nameservers on one network share every outage of that network, and servers without IPv6 cannot be reached by IPv6-only clients.",
        "fix":  "Ask the DNS and mail providers to publish ROAs for their prefixes and to offer IPv6, or move to providers that do. Spread nameservers over more than one network.",
        "details": [
            "For up to four nameservers and three mail servers, one IPv4 and one IPv6 address each are looked up in RIPEstat (at most eight lookups per audit): the announcing network (ASN) and the RPKI origin validation of the route.",
            "RPKI \"not-found\" means no Route Origin Authorization covers the prefix, so nothing stops another network announcing it. \"invalid\" means the route contradicts the published ROA, which is either a misconfiguration or a hijack in progress.",
            "Large anycast DNS providers often run all of a domain's nameservers from one network. That is reported as Informational: RFC 2182 asks for network diversity, but a well-run anycast network is resilient in practice.",
        ],
    },
}


def _explanation_lines_txt(key, indent="  "):
    """Render an explanation block as a list of indented txt lines.

    Returns [] if `key` isn't in EXPLANATIONS so callers can append
    unconditionally without an existence check on every site.
    """
    entry = EXPLANATIONS.get(key)
    if not entry:
        return []
    if _md():
        # One paragraph each, so What / Why / Fix stay apart when rendered.
        out = []
        for label in ("What", "Why", "Fix"):
            if entry[label.lower()]:
                out += [f"**{label}:** {_md_inline(entry[label.lower()])}", ""]
        return out[:-1]
    out = []
    body_w = WIDTH - len(indent) - 6  # leave room for the "What:" label
    for label, text in (("What", entry["what"]),
                        ("Why",  entry["why"]),
                        ("Fix",  entry["fix"])):
        wrapped = _wrap_at_words(text, body_w)
        # First line gets the label; continuations align under the body text.
        if not wrapped:
            continue
        out.append(f"{_tag('E')}{indent}{label}: {wrapped[0]}")
        cont_indent = indent + " " * (len(label) + 2)
        for cont in wrapped[1:]:
            out.append(f"{_tag('E')}{cont_indent}{cont}")
    return out


def _subheading_with_explanation(title, explanation_key):
    """Shorthand: subheading line, blank, explanation block, blank.

    Used by the section renderers to produce a subsection heading
    followed immediately by the Internet.nl-style "What / Why / Fix"
    explanation paragraph. Returns a list of strings ready to be
    appended to the section's `parts` or `out` list.

    If `explanation_key` is unknown, falls back to a bare subheading
    + blank line so existing behaviour is preserved for sections we
    haven't yet authored explanations for.
    """
    lines = [_subheading(title), ""]
    expl = _explanation_lines_txt(explanation_key)
    if expl:
        lines.extend(expl)
        lines.append("")
    return lines


def _section_explanation_lines(explanation_key):
    """Render an explanation block for use right after a top-level
    `_heading(...)` line. Returns a list of strings (the explanation
    body and a trailing blank), or [] if the key isn't known.

    Used by sections whose first subsection's explanation also serves
    as the natural top-of-section context (e.g. Routing, where we
    explain RPKI/IPv6 once at the top rather than twice — once per
    address family).
    """
    expl = _explanation_lines_txt(explanation_key)
    if not expl:
        return []
    return expl + [""]


# ── Generic helpers ──────────────────────────────────────────────────────────

def _fmt_kb_or_mb(n):
    if n is None:
        return ""
    if n < 1024 * 1024:
        return f"{n / 1024:.0f} KB"
    return f"{n / (1024 * 1024):.1f} MB"


def _expand_cert_issuer(issuer):
    """Expand short cryptic issuer CNs (like 'WE1') with the issuing
    organisation in parens. Returns the issuer unchanged if not in the
    expansion table."""
    if not issuer:
        return issuer
    issuer_str = str(issuer).strip()
    return _CERT_ISSUER_EXPANSIONS.get(issuer_str, issuer_str)


# Builders for the line shapes used throughout the report. Each returns a
# string (no trailing newline) so the caller can join with "\n" and decide
# its own paragraph spacing.

def _heading(title):
    """Section heading — light rule above and below the title line."""
    if _md():
        return f"## {_md_title(title)}"
    return f"{_tag('R')}{RULE_LIGHT}\n{_tag('H')}  {title}\n{_tag('R')}{RULE_LIGHT}"


def _subheading(title):
    """Subsection heading — just the title, indented two spaces.
    Surrounding paragraphs are responsible for blank lines."""
    if _md():
        return f"### {_md_inline(title.replace('(--deep)', '(deep scan)'))}"
    return f"{_tag('h')}  {title}"


# Words kept in capitals when a section title is put in sentence case.
_MD_TITLE_KEEP = {"DNS", "IP", "ASN", "RPKI", "TLS", "HTTP", "HSTS", "CORS",
                  "SSL", "MX", "STARTTLS", "OWASP", "W3C", "RFC"}


def _md_title(title):
    """A section title in sentence case: "BROWSER SECURITY HEADERS (W3C /
    OWASP secure-headers)" → "Browser security headers (W3C / OWASP
    secure-headers)". The part in brackets is already in normal case."""
    title = title.replace("(--deep)", "(deep scan)")
    head, sep, rest = title.partition(" (")
    words = []
    for i, w in enumerate(head.split(" ")):
        if w in _MD_TITLE_KEEP or not w.isupper():
            words.append(w)
        elif w == "LABS":
            words.append("Labs")
        else:
            words.append(w.capitalize() if i == 0 else w.lower())
    return _md_inline(" ".join(words) + sep + rest)


def _para(text, indent=2):
    """A paragraph of prose: word-wrapped and indented in the plain form,
    one line in Markdown."""
    if _md():
        return _md_inline(text)
    return "\n".join(f"{' ' * indent}{ln}" for ln in _wrap_at_words(text, WIDTH - indent))


def _items(values, indent=7, nested=True):
    """A bare list of values (nameservers, technologies): one per line
    in the plain form; Markdown list items, nested under the status line
    above them unless `nested` is False."""
    if _md():
        lead = "    - " if nested else "- "
        return "\n".join(f"{lead}{_md_inline(v)}" for v in values)
    return "\n".join(f"{' ' * indent}{v}" for v in values)


def _code_list(label, values, indent=7):
    """A labelled list of raw values (certificate names): the plain form
    indents them under the label; Markdown puts them in a code block."""
    if _md():
        return "\n".join([_md_inline(label), "", "```", *map(str, values), "```"])
    return "\n".join([f"{' ' * indent}{label}",
                      *(f"{' ' * (indent + 2)}{v}" for v in values)])


def _wrap_at_words(text, width):
    """Soft-wrap `text` to a list of lines no wider than `width`, breaking
    only at whitespace. Single tokens longer than `width` (e.g. a URL) are
    left intact on their own line — they'll exceed the budget but stay
    readable, and Notepad's word-wrap handles them on screen."""
    words = str(text).split()
    if not words:
        return [""]
    out = []
    buf = ""
    for w in words:
        if buf and len(buf) + 1 + len(w) > width:
            out.append(buf)
            buf = w
        elif not buf:
            buf = w
        else:
            buf = buf + " " + w
    if buf:
        out.append(buf)
    return out


# Certificate lifetime at or under this many days reads as automated issuance.
# Mirrors thresholds.cert_lifetime_max_days in rubric.json.
_CERT_LIFETIME_MAX_DAYS = 91
# Under this share of its lifetime left, a certificate's renewal is overdue.
# Mirrors thresholds.cert_renewal_min_remaining_pct.
_CERT_RENEWAL_MIN_PCT = 10


def _hsts_thresholds():
    """4.1.4: (Low below, Medium below) HSTS max-age in seconds, from rubric.json."""
    from .audit_checks import _THRESH
    return _THRESH["hsts_max_age_min_seconds"], _THRESH["hsts_max_age_low_seconds"]


def _humanize_seconds(seconds):
    """'16 hours', '9 days' — hours under three days, so short-lived
    certificates read sensibly."""
    try:
        seconds = int(seconds)
    except (TypeError, ValueError):
        return ""
    if seconds < 0:
        return "already expired"
    if seconds < 3 * 86400:
        hours = max(1, round(seconds / 3600))
        return f"{hours} hour{'s' if hours != 1 else ''}"
    days = round(seconds / 86400)
    return f"{days} days"


def _cert_renewal_text(tls):
    """(severity, text) for the certificate-renewal line, or None when the
    audit has no remaining-lifetime figure."""
    pct = (tls or {}).get("cert_remaining_pct")
    if pct is None:
        return None
    left = _humanize_seconds((tls or {}).get("cert_remaining_seconds"))
    pct_txt = f"{max(pct, 0):.0f}%"
    if pct >= _CERT_RENEWAL_MIN_PCT:
        return ("pass", f"Certificate renewal on schedule — {pct_txt} of its lifetime left"
                        + (f" (expires in {left})" if left else ""))
    return ("fail", f"Certificate renewal overdue — {pct_txt} of its lifetime left"
                    + (f" (expires in {left})" if left else "")
                    + "; automated renewal replaces a certificate well before this point")


# ── Status-line words ────────────────────────────────────────────────────────
# A detail line starts with a word saying how the audit rates what it
# describes. The word comes from the check the line reports on (the
# `check=` argument, a label in rubric.json), so the detail sections, the
# summary, the web page and the CSV can never disagree:
#
#   the line says                tied to a check           not tied to one
#   ───────────────────────────  ────────────────────────  ───────────────
#   this part is fine            PASS                      (no word)
#   something is missing/wrong   the check's severity      NOTE
#   information                  INFO if the check could   (no word)
#                                not run or is optional
#
# A check can span several lines (HSTS: max-age, includeSubDomains,
# preload), so a passing detail of a check with a finding still reads PASS.
# NOTE marks something observed that the rubric does not rate, such as the
# accessibility signals. The section's own judgement (`severity`: pass /
# info / warn / fail) only decides which row of the table applies.

_STATUS_WORDS = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
                 "low": "LOW", "info": "INFO", "pass": "PASS", "note": "NOTE"}
_STATUS_WORD_W = 8

# label -> severity for the report being rendered; set by
# render_detail_sections. A context variable, so concurrent renders in
# threads or tasks each see their own report.
_CHECK_SEVERITIES = contextvars.ContextVar("vendor_audit_check_severities", default=None)


# 3.7.1: status lines whose reading disagrees with the rating of the check
# they report on: (check, the line's reading, the rating's severity). Set
# by render_detail_sections when a caller passes a list to collect them.
_DISAGREEMENTS = contextvars.ContextVar("vendor_audit_disagreements", default=None)
# 3.7.1: label -> outcome for the report being rendered, so a section prints
# the line for the outcome the rating reached instead of deciding again.
_CHECK_OUTCOMES = contextvars.ContextVar("vendor_audit_check_outcomes", default=None)
# 3.7.6: the checks the detail sections printed a status line for, and the
# report being rendered (for _default_lines).
_SHOWN = contextvars.ContextVar("vendor_audit_shown", default=None)
_REPORT = contextvars.ContextVar("vendor_audit_report", default=None)
# 4.1.24: the checks whose extra notes (_age_and_deadline) were printed.
_NOTED = contextvars.ContextVar("vendor_audit_noted", default=None)
_READING = {"critical": "fail", "high": "fail", "medium": "warn", "low": "warn", "info": "info"}


def _mentioned(*labels):
    """3.7.6: these checks are shown by a table rather than a status line."""
    shown = _SHOWN.get()
    if shown is not None:
        shown.update(labels)


def _default_lines(*labels, evidence=False):
    """3.7.6: a line for each check in `labels` that the rating lists as an
    issue but no line has mentioned yet: the finding's own text. A section
    calls it where those checks belong, beside the data that explains it, so
    nothing the summary lists is missing from the detail. `evidence` adds
    the finding's evidence rows beneath, for a line with no section around
    it (OTHER FINDINGS)."""
    data, shown = _REPORT.get(), _SHOWN.get()
    if data is None or shown is None:
        return []
    from .audit_records import evidence_for
    rows = {r["label"]: r for r in data.finding_rows}
    out = []
    for label in labels:
        row = rows.get(label)
        if not row or row["severity"] == "pass" or label in shown:
            continue
        sub = [f"{k}: {v}" for kind, *block in evidence_for(label, data.results) if kind == "kv"
               for k, v in block[0]][:8] if evidence else []
        out.append(_status(_READING.get(row["severity"], "info"), row["display"], sub_lines=sub or None, check=label))
    return out


def _outcome(check):
    """The outcome the rating reached for `check`, or None when unrated."""
    return (_CHECK_OUTCOMES.get() or {}).get(check)


def _rated(check):
    """The severity the rating gave `check`, or None when unrated."""
    return (_CHECK_SEVERITIES.get() or {}).get(check)


def _decided(check, fallback=None):
    """3.7.2: the outcome the rating reached for `check`, so the line printed
    is the one for that outcome. When the check wasn't rated (its records
    were discarded, say), what `fallback()` decides from the data, so the
    section can still describe it."""
    o = _outcome(check)
    return o if o is not None or fallback is None else fallback()


def _note_disagreement(severity, check):
    found = (_CHECK_SEVERITIES.get() or {}).get(check) if check else None
    seen = _DISAGREEMENTS.get()
    if seen is None or found is None:
        return
    if (severity == "pass" and found in ISSUE_SEVERITIES) or (severity in ("warn", "fail") and found == "pass"):
        seen.append((check, severity, found))


def _status_word(severity, check):
    """'' or a key of _STATUS_WORDS for one status line."""
    found = (_CHECK_SEVERITIES.get() or {}).get(check) if check else None
    if severity == "pass":
        # 3.5.61: a pass the assessment made Informational (a bot challenge
        # answered) prints as INFO.
        return ("info" if found == "info" else "pass") if check else ""
    if severity == "info":
        return "info" if check and found in (None, "info") else ""
    # warn / fail: the section flags a problem
    if not check:
        return "note"
    return found or "note"


def _preload_notes(results):
    """3.5.94: for a plain-HTTP finding, why browsers may not see it: the
    domain is on the HSTS preload list."""
    if ((results or {}).get("hsts") or {}).get("preload_status") != "preloaded":
        return []
    return ["Your domain is on the HSTS preload list, so modern browsers switch to https:// "
            "before asking — apps, scripts and older clients still get the plain-HTTP page"]


def _page_moves_notes(result):
    """4.1.21: a plain-HTTP page that sends visitors on to https:// itself."""
    moves = (result or {}).get("page_moves")
    if not moves:
        return []
    how = "a <meta> refresh tag" if moves["how"] == "meta" else "a script"
    return [f"The page then sends visitors to https:// with {how}, so a browser ends there — after the first page "
            "crossed the network in the clear, where an attacker can change it"]


def _age_and_deadline(check):
    """4.1.24: the notes under a check's first line: what its finding suggests
    about the software's age, and who had to fix it by when."""
    data, noted = _REPORT.get(), _NOTED.get()
    if data is None or noted is None or not check or check in noted or _rated(check) not in ISSUE_SEVERITIES:
        return []
    noted.add(check)
    from .audit_records import clue_for, _base_label
    from .checks import deadline_for
    outcome = _outcome(check)
    return [n for n in (clue_for(check, outcome, data.results), deadline_for(_base_label(check), outcome)) if n]


def _rubric_status(label, outcome, sub_lines=None, note_lines=None, chk=""):
    """3.5.90: a status line in the rubric's own words for one check's
    outcome, or None when the rubric doesn't rate it."""
    from .audit_checks import _FINDINGS
    entry = (_FINDINGS.get(label) or {}).get(outcome)
    if not entry:
        return None
    reading = {"pass": "pass", "info": "info"}.get(entry[0], "warn")
    return _status(reading, entry[1], sub_lines=sub_lines, note_lines=note_lines, check=chk + label)


def _status(severity, body, sub_lines=None, note_lines=None, check=None, item=False):
    """Status line: '    PASS      Body text', plus optional indented
    sub-lines (typically raw values like a record string) and note lines
    (typically explanation continuations).

    `severity` is the section's own reading (pass / info / warn / fail);
    `check` names the rubric check the line reports on, if any; `item`
    marks a line about one part of it (one address, one field), which can
    pass while the check as a whole doesn't. The word
    printed is worked out from both — see "Status-line words" above.

    The body is word-wrapped, with continuations indented to align under
    the body text (col 14). sub_lines and note_lines are iterables of
    strings; each is indented further under the body."""
    # 4.1.13: a check whose lookup failed says so in the rating's words, not
    # with the line its section would print for a missing record or a pass.
    if check and _outcome(check) == "unchecked" and not item:
        text = next((f["text"] for f in getattr(_REPORT.get(), "findings", None) or [] if f["label"] == check), None)
        if text:
            why = [body] if severity == "info" and re.search(r"failed: |Could not fetch", body) else None
            severity, body, sub_lines, note_lines = "info", text, why, None
    word = _status_word(severity, check)
    extra = [] if item or word not in ISSUE_SEVERITIES else _age_and_deadline(check)
    shown = _SHOWN.get()
    if shown is not None and check:
        shown.add(check)
    if not item:
        _note_disagreement(severity, check)
    if _md():
        label = _STATUS_WORDS.get(word, "")
        body = _md_inline(body)
        first = (f"- **{label}** {body}" if body else f"- **{label}**") if label else f"- {body}"
        out = [first.rstrip()]
        notes = [" ".join(note_lines)] if isinstance(note_lines, _OneNote) else (note_lines or [])
        out += [f"    - {_md_inline(n)}" for n in [*notes, *extra]]
        out += [f"    - {_md_inline(s)}" for s in (sub_lines or [])]
        return "\n".join(out)
    LEAD = "    "                                # 4 spaces before the word
    BODY_INDENT = " " * (len(LEAD) + _STATUS_WORD_W + 2)   # col 14
    BODY_W = WIDTH - len(BODY_INDENT)           # col budget for body text

    body_lines = _wrap_at_words(body, BODY_W)
    label = _STATUS_WORDS.get(word, "")
    out = [f"{_tag('S:' + (word or 'none'))}{LEAD}{label.ljust(_STATUS_WORD_W)}  {body_lines[0]}".rstrip()
           if body_lines[0] else f"{_tag('S:' + (word or 'none'))}{LEAD}{label}".rstrip()]
    for cont in body_lines[1:]:
        out.append(f"{BODY_INDENT}{cont}")

    note_lines = [*(note_lines or []), *extra]
    if note_lines:
        # Note lines get a "· " bullet prefix so they read as distinct
        # remarks, apart from body word-wrap continuations (which share
        # the same indent but continue the sentence).
        for ln in note_lines:
            wrapped_lines = _wrap_at_words(f"· {ln}", BODY_W)
            for wi, wrapped in enumerate(wrapped_lines):
                # Continuation of a long note keeps the bullet column aligned
                # (2-space hanging indent) but only the first line carries "·".
                if wi == 0:
                    out.append(f"{BODY_INDENT}{wrapped}")
                else:
                    out.append(f"{BODY_INDENT}  {wrapped}")
    if sub_lines:
        sub_indent = BODY_INDENT + "  "
        sub_w = WIDTH - len(sub_indent)
        for ln in sub_lines:
            # Sub-lines are typically raw values (URLs, hostnames, records).
            # Don't word-wrap a single token that exceeds the budget — keep
            # it on one line so the user can copy-paste cleanly. Only wrap
            # multi-word sub-lines.
            ln_str = str(ln)
            if " " in ln_str.strip() and len(ln_str) > sub_w:
                for wrapped in _wrap_at_words(ln_str, sub_w):
                    out.append(f"{sub_indent}{wrapped}")
            else:
                out.append(f"{sub_indent}{ln_str}")
    return "\n".join(out)


def _kv(pairs, indent=7, gap=4):
    """Aligned key/value block. `pairs` is a list of (key, value) tuples.
    Keys are left-padded to the longest-key width. `indent` is total left
    margin in spaces (default 7 — aligns under status-line bodies);
    `gap` is the column gap between key and value."""
    if not pairs:
        return ""
    if _md():
        return "\n".join(f"- {_md_inline(k)}: {_md_inline(v)}" for k, v in pairs)
    max_key = max(len(k) for k, _ in pairs)
    out = []
    for k, v in pairs:
        out.append(f"{' ' * indent}{k.ljust(max_key + gap)}{v}")
    return "\n".join(out)


def _raw_value(label, value, indent=4):
    """Long verbatim record (SPF, DMARC, CSP, etc). Emitted as a label
    line followed by the value on its own line, unindented past the
    leading margin so Notepad's word-wrap does the right thing."""
    if _md():
        block = f"```\n{value}\n```"
        return f"{_md_inline(label)}\n\n{block}" if label else block
    pad = " " * indent
    if label:
        return f"{pad}{label}\n{pad}{value}"
    return f"{pad}{value}"




_SITE_LINKS = ("[vendoraudit.org](https://vendoraudit.org) · "
               "[GitHub](https://github.com/chrono1313/Vendor-Audit)")


def _render_header(data):
    """Title, then one line with the time, version and links."""
    try:
        ts_dt = datetime.fromisoformat(data.timestamp.replace("Z", "+00:00"))
        ts_human = ts_dt.strftime("%B %d, %Y at %H:%M:%S %Z").strip()
    except (ValueError, AttributeError):
        ts_human = data.timestamp
    return "\n".join([
        f"# Vendor Audit — {data.original_domain}",
        "",
        f"{ts_human} · v{data.report_version} · {_SITE_LINKS}",
    ])


def _render_score_panel(data):
    """Findings headline + per-category table.

      ## Findings

      **2 critical · 4 high · 11 medium** — Critical issues found

      | Category | Findings | Passed |
      | --- | --- | --- |
      | Email | 1 critical · 1 medium | 8 |
    """
    out = ["## Findings", ""]
    if getattr(data, "grade", None):            # 4.1.0
        out += [f"**Grade: {data.grade}** — {data.grade_reason}", ""]
    out.append(f"**{severity_summary(data.counts)}** — {data.verdict}")
    cat_rows = data.category_rows or []
    if cat_rows:
        rows = []
        for r in cat_rows:
            if r.get("not_checked"):
                why = ("home page couldn't be fetched" if getattr(data, "home_page_missing", False)
                       else "site unreachable from this audit server")
                rows.append((r["category"], f"not checked ({why})", "—"))
            else:
                rows.append((r["category"], severity_summary(r["counts"]), str(r["passed"])))
        out += [""] + _md_table(("Category", "Findings", "Passed"), rows)
    return "\n".join(out)


def _render_findings_group(title, rows):
    """One severity group in the Executive Summary:

      ### High (2)

      - **HIGH** Website — No Content-Security-Policy restricting scripts
    """
    if not rows:
        return ""
    out = [f"### {title.capitalize()} ({len(rows)})", ""]
    for r in rows:
        word = _STATUS_WORDS.get(r["severity"], r["severity"].upper())
        out.append(f"- **{word}** {r['category']} — {_md_inline(r['display'])}")
    return "\n".join(out)


def _render_executive_summary(data):
    """Executive summary: one block per severity, most serious first.

    Within a severity, findings are ordered by how much the practice
    matters (_CRITICALITY_RANK_TABLE), regardless of category.
    Informational rows (optional practices, or checks that could not be
    determined) follow in their own block. Passing checks are not listed
    here: the category table counts them, and each one is in its section.
    """
    infos  = [r for r in data.finding_rows if r["severity"] == "info"]
    ranked = data.issues_ranked()

    blocks = []
    for sev in ISSUE_SEVERITIES:
        rows = [r for r in ranked if r["severity"] == sev]
        if rows:
            blocks.append(_render_findings_group(SEVERITY_TITLES[sev], rows))
    if infos:
        blocks.append(_render_findings_group(SEVERITY_TITLES["info"], infos))
    if not ranked:
        blocks.insert(0, "No issues found.")
    return "\n\n".join(["## Executive summary"] + blocks)


# ── Detailed sections: Email ─────────────────────────────────────────────────

def _render_email_block(domain_label, spf, dmarc, mx, results, prefix=""):
    """SPF + DMARC + MX + mail-transport hardening for one domain.

    `prefix` picks the results keys ("redirect_target_" for the domain a
    site redirects to); `chk` is the matching prefix of the finding labels
    the status lines report on ("redirect target: SPF policy")."""
    from .audit_checks import _mx_pattern_match, _spf_covered_by_dmarc
    chk = "redirect target: " if prefix else ""
    out = []

    # ── SPF ──────────────────────────────────────────────────────────────
    out.extend(_subheading_with_explanation(
        f"SPF — {domain_label} (RFC 7208)", "spf"))
    if spf:
        s = spf.get("status", "missing")
        record = spf.get("record")
        has_mx = bool(mx.get("entries")) and not mx.get("null_mx")

        # 3.7.2: the line for the outcome the rating reached.
        spf_o = _decided(chk + "SPF policy")
        if s == "error":
            out.append(_status("info",
                f"DNS query failed: {spf.get('error')}", check=chk + "SPF policy"))
        elif spf_o == "null_sender":
            out.append(_status("pass",
                "Sends no mail (v=spf1 -all) — the domain says no server may send for it", check=chk + "SPF policy"))
        elif spf_o in ("hardfail", "hardfail_with_dmarc"):
            # 3.5.38/3.5.55/3.5.56: see spf_policy_outcome for the table.
            if spf_o == "hardfail_with_dmarc":
                out.append(_status("warn", "Hard fail (-all) — "
                                   "email systems that check SPF before DMARC can reject your forwarded email before DKIM can "
                                   "pass it; with your DKIM and DMARC at quarantine or reject, ~all still protects you",
                    note_lines=["With DMARC at quarantine or reject, ~all is just as strong as -all. Email systems that "
                                "check DMARC don't treat a failed SPF check as a soft fail: the email fails DMARC, and your "
                                "DMARC policy decides what happens to it. The difference is forwarded email. It comes from "
                                "the forwarder's server, not yours, so it fails SPF. Some email systems check SPF before "
                                "DMARC, and with -all they reject it without checking your DKIM signature, which would have "
                                "passed (RFC 9989 §7.1). You never see these rejections, and they don't appear in your "
                                "DMARC reports. M3AAWG recommends ~all as part of a setup that signs all email with DKIM "
                                "and keeps DMARC at reject."],
                    check=chk + "SPF policy"))
            else:
                out.append(_status("pass", "Hard fail (-all)", check=chk + "SPF policy"))
        elif spf_o in ("softfail", "softfail_no_mail", "softfail_no_dmarc"):
            if spf_o == "softfail_no_mail":
                out.append(_status("warn", "Soft fail (~all) on a domain that sends no email — email pretending to be "
                                   "from it is rejected less reliably; publish v=spf1 -all",
                                   check=chk + "SPF policy"))
            elif spf_o == "softfail_no_dmarc":
                out.append(_status("warn", "Soft fail (~all) — "
                                   "without DMARC at quarantine or reject, email pretending to be from you is only flagged as "
                                   "suspicious, not rejected; use -all until DMARC enforces",
                    note_lines=["With ~all, email sent in your name from servers you haven't authorized is usually still "
                                "delivered, often only marked as suspicious: RFC 7208 §8.5 says email systems shouldn't "
                                "reject on a soft fail alone. Until DMARC is at quarantine or reject, your SPF ending is "
                                "the only instruction email systems get, and -all tells them to reject that email (RFC 7208 "
                                "§8.4). M3AAWG notes that some email systems are more likely to reject unauthenticated "
                                "email with -all."],
                    check=chk + "SPF policy"))
            else:
                out.append(_status("pass", "Soft fail (~all) — DMARC at quarantine or reject blocks email that pretends to be from you",
                                   check=chk + "SPF policy"))
        elif spf_o == "include_pass_all":
            # 4.1.13: RFC 7208 §5.2.
            via = spf.get("include_pass_all") or []
            out.append(_status("fail",
                "Your SPF record includes one that ends in +all — every server on the internet can send email that "
                "passes SPF as you (RFC 7208 §5.2)",
                sub_lines=["Included: " + " → ".join(via)] if via else None, check=chk + "SPF policy"))
        elif spf_o == "pass_all_DANGEROUS":
            out.append(_status("fail",
                "+all — every server on the internet is allowed to send email as you", check=chk + "SPF policy"))
        elif spf_o == "neutral":
            out.append(_status("warn",
                "Neutral (?all) — SPF doesn't flag email that pretends to be from you", check=chk + "SPF policy"))
        elif spf_o == "no_all_mechanism":
            out.append(_status("warn",
                "SPF has no 'all' at the end — it doesn't flag email that pretends to be from you",
                check=chk + "SPF policy"))
        elif spf_o == "redirect_no_all":
            out.append(_status("warn",
                "The record SPF redirects to has no 'all' at the end — it doesn't flag email that pretends to be from you",
                check=chk + "SPF policy"))
        elif spf_o == "redirect_target_no_spf":
            out.append(_status("fail",
                "SPF redirects to a domain with no SPF record, so it doesn't work — email you send may land in spam or be rejected",
                check=chk + "SPF policy"))
        elif spf_o == "missing_dkim_dmarc":
            out.append(_rubric_status("SPF policy", spf_o, chk=chk))             # 4.1.14
        elif spf_o == "missing_covered":
            # 3.4.10: a subdomain that sends no mail, under an enforcing DMARC policy.
            source, tag = _spf_covered_by_dmarc(spf, dmarc, mx)
            whose = "its own" if source == (spf.get("domain") or "").lower() else f"{source}'s"
            out.append(_status("info",
                f"No SPF record on this subdomain — spoofing is covered by {whose} DMARC policy ({tag})",
                note_lines=["SPF is checked only on the exact name, so subdomains that send no mail "
                            "rarely have their own record. DMARC applies to them, and forged mail "
                            "from this name fails it. Publishing \"v=spf1 -all\" here as well would "
                            "make that explicit."], check=chk + "SPF policy"))
        else:
            if has_mx:
                out.append(_status("fail",
                    "No SPF record — email you send may land in spam or be rejected, and others can send email that looks like yours",
                    check=chk + "SPF policy"))
            else:
                out.append(_status("fail",
                    "No SPF record — anyone can send email that looks like it comes from your domain",
                    note_lines=["Your domain has no MX records, so it appears to send no email. "
                                "Publish \"v=spf1 -all\" to say so; mail servers will then "
                                "reject email claiming to come from it (RFC 7208)."], check=chk + "SPF policy"))

        lc = spf.get("lookup_count")
        if lc is not None and s != "null_sender":
            if _decided(chk + "SPF lookup count", lambda: "exceeds_limit" if lc > 10 else "within_limit") \
                    == "exceeds_limit":
                out.append(_status("fail",
                    f"SPF lookup count: {lc} — over the limit of 10, so SPF fails for email you send "
                    f"(permerror, RFC 7208 §4.6.4)",
                    note_lines=["The limit counts the lookups inside included records too: an include: "
                                "whose record includes other domains in turn uses a lookup for each of them."],
                    check=chk + "SPF lookup count"))
            elif lc >= 9:
                out.append(_status("pass",
                    f"SPF lookup count: {lc} of 10 — close to the limit", check=chk + "SPF lookup count"))
            else:
                out.append(_status("pass",
                    f"SPF lookup count: {lc}", check=chk + "SPF lookup count"))
            # 3.5.8: which term costs what, so a record over the limit
            # points at the include: to trim.
            tree_lines = spf_lookup_lines(spf.get("lookup_tree"))
            if tree_lines:
                out.append("")
                out.append(_code_list(f"Lookups by term ({lc} of 10 allowed):", tree_lines))

        # 3.4: one record only, and no lookups that fail or are deprecated.
        n_spf = spf.get("record_count")
        if n_spf and _decided(chk + "SPF single record", lambda: "multiple" if n_spf > 1 else "single") == "multiple":
            out.append(_status("fail",
                f"{n_spf} SPF records published — SPF fails for every email you send (permerror, RFC 7208 §3.2, §4.5)",
                check=chk + "SPF single record"))
        elif n_spf == 1:
            out.append(_status("pass", "One SPF record published", check=chk + "SPF single record"))
        # 3.5.60: the TXT answer's size (RFC 7208 §3.4).
        from .audit_checks import spf_size_outcome
        size_o = _decided(chk + "SPF record size", lambda: spf_size_outcome(spf))
        if size_o == "fits":
            out.append(_status("pass", f"Your SPF answer fits in one DNS packet ({spf['txt_size']} of 512 octets)",
                               check=chk + "SPF record size"))
        # 3.5.62: syntax errors make the whole record a permerror.
        if "syntax_errors" in spf:
            if _decided(chk + "SPF syntax", lambda: "invalid" if spf["syntax_errors"] else "valid") == "invalid":
                out.append(_status("fail", "Your SPF record has a syntax error — email systems stop reading it, and SPF "
                                   "fails for all email you send (permerror, RFC 7208 §4.6.1)",
                                   sub_lines=[f"Invalid: {t}" for t in spf["syntax_errors"]], check=chk + "SPF syntax"))
            else:
                out.append(_status("pass", "Every term in your SPF record is valid", check=chk + "SPF syntax"))
        if size_o == "too_large":
            out.append(_status("warn", f"Your domain's TXT answer is {spf['txt_size']} octets, over the 512 that fit in "
                               "one DNS packet — some email systems skip your SPF record, so email you send can "
                               "fail SPF (RFC 7208 §3.4)", check=chk + "SPF record size"))
        if "void_lookups" in spf:
            missing_inc = spf.get("missing_includes") or []
            voids = spf.get("void_lookups") or 0
            # 3.7.2: an include under a domain that doesn't exist is rated by
            # "Unregistered domains in records", not here as well.
            mech_o = _decided(chk + "SPF mechanisms", lambda: "missing_include" if missing_inc else
                              "too_many_void" if voids > 2 else "uses_ptr" if spf.get("uses_ptr") else "clean")
            if mech_o == "missing_include":
                out.append(_status("fail",
                    "SPF includes a domain with no SPF record — SPF fails for every email you send (permerror, RFC 7208 §5.2)",
                    sub_lines=[f"include:{t}" for t in missing_inc], check=chk + "SPF mechanisms"))
            elif mech_o == "too_many_void":
                out.append(_status("fail",
                    f"{voids} SPF lookups return nothing — more than the 2 allowed, so many email systems fail "
                    f"SPF for email you send (permerror, RFC 7208 §4.6.4)",
                    check=chk + "SPF mechanisms"))
            elif mech_o == "uses_ptr":
                out.append(_status("warn",
                    "SPF uses the ptr mechanism — slow and unreliable, so email you send can fail SPF (RFC 7208 §5.5)",
                    check=chk + "SPF mechanisms"))
            else:
                out.append(_status("pass",
                    "Every SPF lookup returns an answer, and the record doesn't use ptr" if not voids
                    else f"SPF has {voids} lookup(s) that return nothing — within the limit of 2",
                    check=chk + "SPF mechanisms"))

        # 3.5.35: very wide authorizing address ranges.
        if record and s not in ("error", "missing") and not spf.get("include_pass_all"):
            from .audit_checks import SPF_WIDE_V4, SPF_WIDE_V6, spf_wide_ranges
            wide = spf_wide_ranges(record) + (spf.get("include_wide") or [])       # 4.1.13: included records too
            if wide and _decided(chk + "SPF address ranges", lambda: "wide") == "wide":
                out.append(_status("warn",
                    f"SPF authorizes very wide address ranges (/{SPF_WIDE_V4} or wider for IPv4, "
                    f"/{SPF_WIDE_V6} or wider for IPv6) — millions of servers that aren't yours can send email as you",
                    sub_lines=wide, check=chk + "SPF address ranges"))
            else:
                out.append(_status("pass", "SPF authorizes no very wide address ranges", check=chk + "SPF address ranges"))

        if spf.get("redirect_target"):
            rec = spf.get("redirect_record") or ""
            out.append(_status("info",
                f"Redirected to {spf['redirect_target']}"))
            if rec:
                out.append("")
                out.append(_raw_value("SPF redirect target record:", rec))

        if record:
            out.append("")
            out.append(_raw_value("Record published:", record))
    else:
        out.append(_para("No SPF data collected.", 4))

    out.append("")
    out.append("")

    # ── DMARC ────────────────────────────────────────────────────────────
    out.extend(_subheading_with_explanation(
        f"DMARC — {domain_label} (RFC 9989)", "dmarc"))
    if dmarc:
        # 3.5.34: for a domain that plainly sends and receives no mail,
        # say exactly what to publish.
        from .audit_checks import NO_MAIL_DMARC, sends_and_receives_no_mail
        no_mail = sends_and_receives_no_mail(spf, results.get(f"{prefix}dkim"), results.get(f"{prefix}mx"))
        no_mail_note = ([f"This domain sends and receives no mail (SPF is v=spf1 -all, no DKIM key, no mail "
                         f"servers): publish {NO_MAIL_DMARC}"] if no_mail else None)
        if dmarc.get("error"):
            out.append(_status("info",
                f"DNS query failed: {dmarc['error']}", check=chk + "DMARC policy"))
        elif not dmarc.get("present") and dmarc.get("not_first"):
            # 3.5.62
            out.append(_status("fail", "Your DMARC record doesn't start with v=DMARC1 — email systems ignore the whole "
                               "record, so you have no DMARC (RFC 9989 §4.7)",
                               sub_lines=[dmarc["not_first"]], check=chk + "DMARC policy"))
        elif not dmarc.get("present") and dmarc.get("wrong_version"):
            out.append(_rubric_status("DMARC policy", "wrong_version", sub_lines=[dmarc["wrong_version"]], chk=chk))
        elif not dmarc.get("present"):
            out.append(_status("fail", "No DMARC record — email that pretends to be from you is likely to be delivered (RFC 9989)",
                               note_lines=no_mail_note, check=chk + "DMARC policy"))
        else:
            # 3.5.42: with more than one record they are all discarded
            # (RFC 9989 §4.10): the Critical comes first, and each other row
            # says it isn't applied instead of passing or failing.
            from .audit_checks import dmarc_discarded
            discarded = dmarc_discarded(dmarc)

            def _st(sev, body, **kw):
                if discarded:
                    return _status("info", f"{body} — not applied: more than one DMARC record")
                return _status(sev, body, **kw)
            if discarded:
                out.append(_status("fail",
                    f"{dmarc['record_count']} DMARC records published — email systems discard them all, so email that pretends to be from you is likely to be delivered, and you get no DMARC reports (RFC 9989 §4.10)",
                    check=chk + "DMARC single record"))
            inherited = dmarc.get("inherited_from")
            if inherited:
                # 3.5.87: found by RFC 9989 §4.10's DNS Tree Walk.
                out.append(_st("info",
                    f"DMARC inherited from {inherited}, the nearest name above with a record (RFC 9989 §4.10)",
                    sub_lines=["Queried: " + " → ".join(f"_dmarc.{n}" for n in dmarc.get("walked") or [])]
                    if len(dmarc.get("walked") or []) > 2 else None, check=chk + "DMARC policy"))
            pol = dmarc.get("policy")
            # 3.7.2: the line for the outcome the rating reached.
            pol_o = _decided(chk + "DMARC policy", lambda: (
                ("invalid" if dmarc.get("rua_valid") else "invalid_ignored") if dmarc.get("policy_error")
                else pol if pol in ("reject", "quarantine", "none") else None))
            if pol_o in ("invalid", "invalid_ignored"):
                # 3.5.62: RFC 9989 §4.10.1.
                pol = None
                if pol_o == "invalid":
                    out.append(_st("fail", f"{dmarc['policy_error']} isn't a valid policy — email systems treat your "
                                   "record as p=none, so email that pretends to be from you is still delivered "
                                   "(RFC 9989 §4.10.1)", check=chk + "DMARC policy"))
                else:
                    out.append(_st("fail", f"{dmarc['policy_error']} isn't a valid policy, and there's no valid rua= "
                                   "address — email systems apply no DMARC at all (RFC 9989 §4.10.1)",
                                   check=chk + "DMARC policy"))
            elif pol_o == "reject":
                out.append(_st("pass",
                    "Policy: reject — email that pretends to be from you is rejected (RFC 9989 §4.7)", check=chk + "DMARC policy"))
            elif pol_o == "quarantine":
                out.append(_st("warn",
                    "Policy: quarantine — email that pretends to be from you goes to spam, not rejected (RFC 9989 §4.7)",
                    note_lines=no_mail_note, check=chk + "DMARC policy"))
            elif pol_o == "none":
                out.append(_st("fail",
                    "Policy: none — monitoring only, email that pretends to be from you is still delivered (RFC 9989 §4.7)",
                    note_lines=no_mail_note, check=chk + "DMARC policy"))

            if pol in ("reject", "quarantine"):
                # 3.5.41: pct= is removed from DMARC (RFC 9989 Appendix A.6).
                pct = dmarc.get("pct")
                if pct is None:
                    out.append(_st("pass",
                        "No pct= tag — your policy applies to all email that fails DMARC", check=chk + "DMARC pct"))
                elif pct == 100:
                    out.append(_st("warn",
                        "pct=100 — a tag removed from DMARC that does nothing now; remove it (RFC 9989 Appendix A.6)",
                        check=chk + "DMARC pct"))
                else:
                    out.append(_st("fail",
                        f"pct={pct} — a tag removed from DMARC because email systems applied it unpredictably; some "
                        "email pretending to be from you may be "
                        + ("sent to spam instead of rejected" if pol == "reject" else "delivered instead of sent to spam")
                        + " (RFC 9989 Appendix A.6)", check=chk + "DMARC pct"))
                # 3.5.87: t=y, test mode (RFC 9989 §4.7).
                if dmarc.get("testing"):
                    out.append(_st("fail",
                        "Testing mode (t=y) — email systems that follow the current standard apply "
                        + ("quarantine instead of reject" if pol == "reject" else "none instead of quarantine")
                        + ", so email pretending to be from you may be "
                        + ("sent to spam instead of refused" if pol == "reject" else "delivered")
                        + " (RFC 9989 §4.7)", check=chk + "DMARC testing mode"))
                else:
                    out.append(_st("pass", "No testing mode (t=y) — email systems apply your policy as published",
                                   check=chk + "DMARC testing mode"))
                sp = dmarc.get("sp")
                if sp == "none":
                    out.append(_st("fail",
                        "sp=none — email that pretends to come from your subdomains is still delivered, even with "
                        f"p={pol} (RFC 9989 §4.7)", check=chk + "DMARC sp"))
                elif sp in ("reject", "quarantine"):
                    out.append(_st("pass",
                        f"sp={sp} — your subdomains are protected too", check=chk + "DMARC sp"))
            out += _default_lines(chk + "DMARC sp")                                           # 3.7.6

            # 3.5.58: np= for subdomains that don't exist (RFC 9989 §4.7).
            from .audit_checks import dmarc_np_outcome, dmarc_np_base
            np_out = _decided(chk + "DMARC np", lambda: dmarc_np_outcome(dmarc))
            if np_out:
                base_tag, base = dmarc_np_base(dmarc)
                np_val = (dmarc.get("np") or "").lower()
                handled = {"reject": "rejected", "quarantine": "sent to spam", "none": "delivered"}
                if np_out == "weaker":
                    out.append(_st("fail",
                        f"np={np_val} — weaker than your {base_tag}={base}: email from subdomains that don't exist, such "
                        f"as invoices.yourdomain.com, is {handled[np_val]}"
                        + (" instead of rejected" if np_val == "quarantine" else "") + " (RFC 9989 §4.7)",
                        check=chk + "DMARC np"))
                elif np_out == "set":
                    out.append(_st("pass",
                        f"np={np_val} — email from subdomains that don't exist is {handled[np_val]}",
                        check=chk + "DMARC np"))
                else:
                    out.append(_st("pass",
                        f"No np= tag — subdomains that don't exist get your {base_tag}={base} policy",
                        check=chk + "DMARC np"))

            rua = dmarc.get("rua") or []
            if rua and _outcome(chk + "DMARC rua reporting") == "unusable":
                # 3.7.1: an address email systems can't use isn't a pass.
                out.append(_rubric_status("DMARC rua reporting", "unusable", sub_lines=rua, chk=chk))
            elif rua:
                if len(rua) == 1:
                    out.append(_st("pass",
                        f"rua= reports go to {rua[0]}", check=chk + "DMARC rua reporting"))
                else:
                    out.append(_st("pass",
                        f"rua= reports go to {len(rua)} addresses",
                        sub_lines=rua, check=chk + "DMARC rua reporting"))
            elif no_mail:
                # 3.5.34: optional here; noted, not rated.
                out.append(_st("info",
                    "No rua= tag — optional for a domain that sends and receives no mail"))
            else:
                out.append(_st("warn",
                    "No rua= tag — you can't see who sends email in your name, or which of your own email fails (RFC 9989 §4.7)", check=chk + "DMARC rua reporting"))
            # 3.5.60: failure reports (RFC 9991).
            from .audit_checks import dmarc_ruf_outcome
            ruf_o = dmarc_ruf_outcome(dmarc)
            if ruf_o and _decided(chk + "DMARC failure reports", lambda: ruf_o[0]) == "own":
                out.append(_st("pass", "DMARC failure reports (ruf=) go to your own domain",
                               check=chk + "DMARC failure reports"))
            elif ruf_o:
                out.append(_st("info", f"DMARC failure reports (ruf=) go to {', '.join(ruf_o[1])} — they can include "
                               "addresses and content from email that fails DMARC (RFC 9991 §7.1)",
                               check=chk + "DMARC failure reports"))

            # 3.5.25: alignment modes (RFC 9989 §4.4); 3.5.19: not for a
            # domain that sends no mail.
            from .audit_checks import dmarc_alignment_outcome
            if _decided(chk + "DMARC alignment", lambda: dmarc_alignment_outcome(dmarc, spf, results.get(f"{prefix}dkim"))):
                modes = f"adkim={dmarc['adkim']}, aspf={dmarc['aspf']}"
                if dmarc["adkim"] == "s" and dmarc["aspf"] == "s":
                    out.append(_st("pass", f"Strict alignment ({modes}) — only email authenticated for your exact "
                                       "domain passes DMARC (RFC 9989 §4.4)", check=chk + "DMARC alignment"))
                elif dmarc["adkim"] == dmarc["aspf"]:
                    out.append(_st("info", f"Relaxed alignment for DKIM and SPF ({modes}) — the default: email "
                                       "authenticated for any of your subdomains passes DMARC for your domain "
                                       "(RFC 9989 §4.4)", check=chk + "DMARC alignment"))
                else:
                    which = "DKIM" if dmarc["adkim"] == "r" else "SPF"
                    out.append(_st("info", f"Relaxed alignment for {which} ({modes}) — email that passes {which} "
                                       "for any of your subdomains passes DMARC for your domain (RFC 9989 §4.4)",
                                       check=chk + "DMARC alignment"))

            # 3.4: one record only; reports to other organizations authorized.
            n_dmarc = dmarc.get("record_count")
            if n_dmarc == 1:
                out.append(_st("pass", "One DMARC record published", check=chk + "DMARC single record"))
            # 3.5.62: tags email systems ignore (RFC 9989 §4.7, §4.8).
            if "bad_tags" in dmarc:
                if dmarc["bad_tags"]:
                    out.append(_st("warn", "Some DMARC tags are misspelled or have invalid values — email systems "
                                   "ignore them (RFC 9989 §4.7)", sub_lines=dmarc["bad_tags"], check=chk + "DMARC tags"))
                else:
                    out.append(_st("pass", "Every DMARC tag is valid", check=chk + "DMARC tags"))
            policy_domain = dmarc.get("inherited_from") or domain_label
            for ext in dmarc.get("rua_external") or []:
                if ext.get("authorized") is True:
                    out.append(_st("pass",
                        f"Reports to {ext['domain']} are authorized by that domain, so they are sent",
                        check=chk + "DMARC external reports"))
                elif ext.get("authorized") is False:
                    out.append(_st("warn",
                        f"Reports to {ext['domain']} are not authorized — no v=DMARC1 record at "
                        f"{policy_domain}._report._dmarc.{ext['domain']}, so email systems don't send them (RFC 9990 §4)",
                        check=chk + "DMARC external reports"))

        if dmarc.get("records"):
            out.append("")
            for i, rec in enumerate(dmarc["records"], 1):
                out.append(_raw_value(f"Record {i} published:", rec))
        elif dmarc.get("record"):
            out.append("")
            out.append(_raw_value("Record published:", dmarc["record"]))
    else:
        out.append(_para("No DMARC data collected.", 4))

    out.append("")
    out.append("")

    # ── MX ───────────────────────────────────────────────────────────────
    out.extend(_subheading_with_explanation(
        f"MX records — {domain_label} (RFC 5321, 7505)", "mx"))
    if mx:
        if mx.get("error"):
            out.append(_status("info",
                f"DNS query failed: {mx['error']}", check=chk + "MX targets not CNAMEs"))
        elif mx.get("null_mx"):
            from .audit_checks import null_mx_outcome
            if _decided(chk + "Null MX on no-mail domain",
                        lambda: null_mx_outcome(mx, spf, results.get(f"{prefix}dkim"))) == "sends_mail":
                out.append(_status("fail",
                    "Null MX published, but your domain sends email (its SPF record lists senders, or it publishes a "
                    "DKIM key) — mail servers may reject email you send (RFC 7505 §4.2)",
                    check=chk + "Null MX on no-mail domain"))
            else:
                out.append(_status("pass",
                    "Null MX (RFC 7505) — your domain says it receives no email", check=chk + "Null MX on no-mail domain"))
        elif not mx.get("entries"):
            ipr = results.get("ip_routing") or {}
            has_address = bool((ipr.get("v4") or {}).get("address") or (ipr.get("v6") or {}).get("address"))
            if not prefix and has_address:
                # 3.5.8: a subdomain gets the parent-wide option too (M3AAWG).
                from .audit_checks import _org_domain
                org = _org_domain(domain_label)
                fix = ["Publish MX 0 . (RFC 7505) if the domain receives no mail"]
                if org and org != domain_label.lower().rstrip("."):
                    fix = [f"Publish MX 0 . (RFC 7505) on {domain_label} if it receives no mail, or "
                           f"*.{org} MX 0 . to cover every subdomain of {org} without an MX of its own "
                           f"(M3AAWG, Protecting Parked Domains)"]
                out.append(_status("fail",
                    "No MX records and no null MX — senders try to deliver email to your web server, and retry for days "
                    "(RFC 7505)",
                    sub_lines=fix,
                    check=chk + "Null MX on no-mail domain"))
            else:
                out.append(_para("No MX records — domain does not receive email.", 4))
        else:
            # Plain table, two columns: Priority + Host. Lower priority
            # = preferred — note this once for users who don't know.
            if _md():
                out.extend(_md_table(("Priority", "Host"),
                    [(str(e.get("priority", "")), e.get("host", "")) for e in mx.get("entries", [])]))
                out.append("")
                out.append("Lower priority value = preferred.")
            else:
                out.append("    Priority   Host")
                out.append("    ────────   " + "─" * 60)
                for entry in mx.get("entries", []):
                    pri = str(entry.get("priority", ""))
                    host = entry.get("host", "")
                    out.append(f"    {pri:>5}      {host}")
                out.append("")
                out.append("    (lower priority value = preferred)")

            # MX target hygiene findings (RFC 2181 §10.3 / RFC 5321 §5.1)
            mx_targets_ip    = mx.get("mx_targets_ip") or []
            mx_targets_cname = mx.get("mx_targets_cname") or []
            if mx_targets_ip or mx_targets_cname:
                out.append("")
            for tgt in mx_targets_ip:
                out.append(_status("fail",
                    f"MX target is an IP address: {tgt} \u2014 mail servers look it up as a host name and find "
                    f"nothing, so email sent to you can bounce (RFC 5321 \u00a75.1)", check=chk + "MX targets are hostnames"))
            # 3.5.43: when every MX record is an address, none is usable.
            from .audit_checks import mx_ip_outcome
            if _decided(chk + "MX targets are hostnames", lambda: mx_ip_outcome(mx)) == "ip_literal_only":
                out.append(_status("fail",
                    "None of your MX records names a host, so email sent to you from outside bounces",
                    check=chk + "MX targets are hostnames"))
            for tgt in mx_targets_cname:
                out.append(_status("fail",
                    f"MX target is a CNAME: {tgt} \u2014 some email sent to you can be delayed or bounced "
                    f"(RFC 2181 \u00a710.3)", check=chk + "MX targets not CNAMEs"))

            # 3.4: every MX host has an address, with reverse DNS that maps back.
            hosts = mx.get("mx_hosts") or {}
            # 3.5.90: MX hosts under a domain that doesn't exist (typed domain only).
            unreg_mx = ((((results or {}).get("unregistered_domains") or {}).get("missing") or {}).get("mx")
                        if not prefix else None)
            if unreg_mx:
                out.append("")
                out.append(_rubric_status("MX hosts resolve", "unregistered", sub_lines=unreg_mx, chk=chk))
            if hosts:
                out.append("")
                missing = [h for h, i in hosts.items() if i.get("resolves") is False]
                for h in missing:
                    out.append(_status("fail",
                        f"MX host {h} has no address (A or AAAA record) — senders skip it, so email sent to you can "
                        "be delayed (RFC 5321 §5.1)", check=chk + "MX hosts resolve"))
                from .audit_checks import mx_resolve_outcome
                if missing and _decided(chk + "MX hosts resolve", lambda: mx_resolve_outcome(mx)) == "all_missing":
                    out.append(_status("fail", "None of your MX hosts has an address, so email sent to you from "
                                       "outside bounces", check=chk + "MX hosts resolve"))
                if not missing and all(i.get("resolves") for i in hosts.values()) \
                        and _outcome(chk + "MX hosts resolve") != "unregistered":
                    out.append(_status("pass", "Every MX host has an address", check=chk + "MX hosts resolve"))
                # 3.5.10: no PTR and a PTR that doesn't map back are two checks.
                no_ptr, no_match, good = [], [], 0
                for h, i in hosts.items():
                    for p in i.get("ptr") or []:
                        if p.get("confirmed") is True:
                            good += 1
                        elif p.get("confirmed") is False and p.get("name"):
                            no_match.append(f"{p['address']} ({h}): PTR name {p['name']} doesn't lead back to {p['address']}")
                        elif p.get("confirmed") is False:
                            no_ptr.append(f"{p['address']} ({h})")
                if no_ptr:
                    out.append(_status("warn", "Mail server address with no reverse DNS (PTR record) — if that "
                                       "server also sends your email, it can be marked as spam or not delivered "
                                       "(RFC 1912 §2.1)", sub_lines=no_ptr, check=chk + "MX reverse DNS"))
                if no_match:
                    out.append(_status("warn", "Mail server reverse DNS doesn't lead back to the address — if that "
                                       "server also sends your email, it can be marked as spam or not delivered "
                                       "(RFC 1912 §2.1)", sub_lines=no_match, check=chk + "MX reverse DNS matches"))
                if good and not no_ptr and not no_match:
                    out.append(_status("pass",
                        f"Reverse DNS confirmed for {good} mail server address{'es' if good > 1 else ''}",
                        check=chk + "MX reverse DNS matches"))
    else:
        out.append(_para("No MX data collected.", 4))

    # ── Mail transport hardening ─────────────────────────────────────────
    has_mx = bool(mx.get("entries")) and not mx.get("null_mx")
    if has_mx:
        mta_sts        = results.get(f"{prefix}mta_sts", {}) or {}
        mta_sts_policy = results.get(f"{prefix}mta_sts_policy", {}) or {}
        tls_rpt        = results.get(f"{prefix}tls_rpt", {}) or {}
        dane           = results.get(f"{prefix}dane", {}) or {}
        dkim           = results.get(f"{prefix}dkim", {}) or {}

        items = []

        if mta_sts:
            if mta_sts.get("error"):
                items.append(_status("info",
                    f"MTA-STS DNS lookup failed: {mta_sts['error']}", check=chk + "MTA-STS"))
            elif mta_sts.get("invalid"):                         # 4.1.19
                items.append(_rubric_status("MTA-STS", "record_invalid", sub_lines=[f"Found: {mta_sts['invalid']}"],
                                            chk=chk))
            elif mta_sts.get("present"):
                id_str = (f" (id={mta_sts.get('id')})"
                          if mta_sts.get("id") else "")
                mode = (mta_sts_policy.get("mode")
                        if mta_sts_policy.get("fetched") else None)
                failure = mta_sts_policy.get("failure")
                if mta_sts_policy.get("problems"):
                    items.append(_status("fail",
                        f"MTA-STS policy file is not a usable policy{id_str}",
                        sub_lines=["; ".join(mta_sts_policy["problems"])
                                   + " — sending servers ignore it"], check=chk + "MTA-STS"))
                elif failure in ("no_host", "http_error", "bad_cert"):
                    why = {"no_host": "the mta-sts host has no address",
                           "http_error": f"the server answered {mta_sts_policy.get('error')}",
                           "bad_cert": "its certificate does not validate"}[failure]
                    items.append(_status("fail",
                        f"MTA-STS record published but the policy can't be fetched: {why}{id_str}",
                        sub_lines=["Sending servers ignore the record without a policy file (RFC 8461 §3.3)"],
                        check=chk + "MTA-STS"))
                elif failure in ("unreachable", "blocked"):
                    items.append(_status("info",
                        f"MTA-STS record published{id_str}, but its policy file couldn't be read, so its mode isn't known",
                        sub_lines=[f"Policy file not reachable from this audit ({mta_sts_policy.get('error')});",
                                   "taken as published"], check=chk + "MTA-STS"))
                elif mode in ("enforce", "testing"):
                    if mode == "enforce":
                        items.append(_status("pass",
                            f"MTA-STS published — mode: enforce{id_str} — servers sending you email must use an "
                            "encrypted connection (RFC 8461 §5)", check=chk + "MTA-STS"))
                    else:
                        items.append(_status("warn",
                            f"MTA-STS in mode: testing{id_str} — failures are reported, but email is still "
                            "delivered, encrypted or not (RFC 8461 §5)", check=chk + "MTA-STS"))
                    # 3.4: the policy must name every MX host, and be cached for weeks.
                    patterns = mta_sts_policy.get("mx") or []
                    uncovered = [e["host"] for e in mx.get("entries") or []
                                 if not any(_mx_pattern_match(p, e["host"]) for p in patterns)]
                    if uncovered:
                        items.append(_status("fail",
                            "MTA-STS policy doesn't name every MX host"
                            + (" — sending servers refuse to deliver email to them" if mode == "enforce"
                               else " — once you switch to enforce, email routed to them won't be delivered")
                            + " (RFC 8461 §4.1)",
                            sub_lines=[f"Not covered: {', '.join(uncovered)}",
                                       f"Policy mx: {', '.join(patterns) or 'none'}"],
                            check=chk + "MTA-STS policy MX match"))
                    else:
                        items.append(_status("pass", "MTA-STS policy names every MX host",
                                             check=chk + "MTA-STS policy MX match"))
                    max_age = mta_sts_policy.get("max_age")
                    if isinstance(max_age, int):
                        days = max_age / 86400
                        if max_age < 604800:
                            items.append(_status("warn",
                                f"MTA-STS max_age {max_age} ({days:.1f} days) — under a week, so sending servers "
                                "refetch the policy often, giving an attacker more chances to block it (RFC 8461 §3.2)",
                                check=chk + "MTA-STS max_age"))
                        else:
                            items.append(_status("pass", f"MTA-STS max_age {max_age} ({days:.0f} days)",
                                                 check=chk + "MTA-STS max_age"))
                elif mode == "none":
                    items.append(_status("warn",
                        f"MTA-STS mode: none{id_str} — sending servers treat your domain as having no policy "
                        "(RFC 8461 §5)", check=chk + "MTA-STS"))
                elif mta_sts_policy.get("fetched") is False:
                    items.append(_status("warn",
                        f"MTA-STS record published but the policy file is missing or unreachable{id_str} — sending "
                        "servers ignore the record (RFC 8461 §3.3)", check=chk + "MTA-STS"))
                else:
                    items.append(_status("info",
                        f"MTA-STS record published{id_str}, but its policy file wasn't read, so its mode isn't known",
                        check=chk + "MTA-STS"))
            else:
                # Wording fix (3.1.0): senders fall back, not receivers.
                items.append(_status("warn",
                    "No MTA-STS — email sent to you can be forced onto an unencrypted connection and read or changed "
                    "in transit (RFC 8461)", check=chk + "MTA-STS"))

        if tls_rpt:
            from .audit_checks import tls_rpt_addresses, tls_rpt_outcome  # noqa: F401
            if tls_rpt.get("error"):
                items.append(_status("info",
                    f"TLS-RPT DNS lookup failed: {tls_rpt['error']}", check=chk + "TLS-RPT"))
            elif (tls_rpt.get("record_count") or 1) > 1:         # 4.1.19
                items.append(_rubric_status("TLS-RPT", "multiple",
                                            sub_lines=[f"Records found: {tls_rpt['record_count']}"], chk=chk))
            elif tls_rpt.get("present") and _decided(chk + "TLS-RPT", lambda: tls_rpt_outcome(tls_rpt)) == "bad_address":
                rua, bad = tls_rpt_addresses(tls_rpt)
                items.append(_status("warn",
                    "Your TLS-RPT record has no valid reporting address — reports can't be sent, so you won't hear "
                    "when email sent to you can't be encrypted (RFC 8460 §3)",
                    sub_lines=[f"Not a mailto: or https: address: {u}" for u in bad] or ["No rua= address"],
                    check=chk + "TLS-RPT"))
            elif tls_rpt.get("present"):
                rua_v = tls_rpt.get("rua") or ""
                rua_s = f" — {rua_v}" if rua_v else ""
                items.append(_status("pass",
                    f"TLS-RPT reporting enabled{rua_s}", check=chk + "TLS-RPT"))
            else:
                items.append(_status("warn",
                    "No TLS-RPT — you won't hear when email sent to you can't be encrypted, or is refused under your "
                    "MTA-STS policy (RFC 8460)", check=chk + "TLS-RPT"))

        # 3.5.86: mail client settings (RFC 6186, RFC 8314), for the audited name only.
        from .audit_checks import mail_srv_outcome
        srv_o = _decided("Mail client settings", lambda: mail_srv_outcome(results.get("mail_srv"))) if not prefix else None
        if srv_o:
            from .audit_checks import MAIL_SRV_IMPLICIT
            found = [f"{label} → " + ", ".join(f'{x["target"]}:{x["port"]}' for x in recs)
                     + (" (encrypted from the start)" if label in MAIL_SRV_IMPLICIT else " (starts unencrypted)")
                     for label, recs in ((results.get("mail_srv") or {}).get("services") or {}).items()]
            items.append(_status("pass" if srv_o == "implicit_tls" else "warn",
                "Your DNS points email apps at connections encrypted from the start (Implicit TLS)"
                if srv_o == "implicit_tls" else
                "Your DNS points email apps only at connections that start unencrypted — an attacker on the "
                "network can try to stop the switch to encryption (RFC 8314 §4.5.2)",
                sub_lines=found, check="Mail client settings"))

        if dane and dane.get("mx_count", 0) > 0:
            with_t    = dane.get("with_tlsa", []) or []
            without_t = dane.get("without_tlsa", []) or []
            total = dane["mx_count"]
            if len(with_t) == total:
                items.append(_status("pass",
                    f"DANE TLSA published on all {total} MX host{'s' if total != 1 else ''}", check=chk + "DANE TLSA on MX"))
            elif with_t:
                detail = []
                for h in with_t:
                    detail.append(f"✓ {h}")
                for h in without_t:
                    detail.append(f"✗ {h}")
                items.append(_status("warn",
                    f"DANE TLSA on {len(with_t)}/{total} MX hosts — an attacker can push email sent to you to a host "
                    "without one (RFC 7672)",
                    sub_lines=detail, check=chk + "DANE TLSA on MX"))
            else:
                # Wording fix (3.1.0): the old line "STARTTLS downgrade
                # not detected" read like a clean assessment.
                items.append(_status("info",
                    "No DANE TLSA on any MX host — optional, as DANE needs DNSSEC; MTA-STS covers the same risk "
                    "(RFC 7672)", check=chk + "DANE TLSA on MX"))

        if dkim and dkim.get("checked"):
            found   = dkim.get("found", []) or []
            checked = dkim.get("checked", []) or []
            keys    = dkim.get("keys", {}) or {}
            # 3.5.67: a provider with fixed selectors (Microsoft 365, Fastmail,
            # Proton) whose selectors have no key.
            from .audit_checks import dkim_provider, dkim_selector_outcome
            provider, p_sels = dkim_provider(mx)
            if _decided(chk + "DKIM (common selectors)", lambda: dkim_selector_outcome(dkim, mx)) == "provider_missing":
                items.append(_status("warn",
                    f"Your mail is hosted by {provider}, but its DKIM selectors ({', '.join(p_sels)}) have no key — "
                    "the mail it sends isn't signed with your domain", check=chk + "DKIM (common selectors)"))
            if found:
                items.append(_status("pass",
                    f"DKIM key found at selector{'s' if len(found) > 1 else ''}: {', '.join(found)}",
                    note_lines=[f"Checked: {', '.join(checked)}"],
                    check=None if provider and not set(found) & set(p_sels) else chk + "DKIM (common selectors)"))
                # Key strength — independent rubric line
                ws = dkim.get("worst_strength")
                def _keydesc(sel, k):
                    algo = k.get("algorithm", "?")
                    bits = k.get("bits")
                    if algo == "rsa" and bits:
                        return f"{sel}: RSA-{bits}"
                    if algo == "ed25519":
                        return f"{sel}: Ed25519"
                    if k.get("strength") == "revoked":
                        return f"{sel}: revoked (p= empty)"
                    return f"{sel}: {algo}/{k.get('strength','?')}"
                desc = "; ".join(_keydesc(s, keys.get(s, {})) for s in found)
                if ws == "good":
                    items.append(_status("pass",
                        f"DKIM key strength acceptable (RSA 2048-bit or more, or Ed25519): {desc}",
                        check=chk + "DKIM key strength"))
                elif ws == "weak" and any((k or {}).get("strength") == "good" for k in keys.values()):
                    # 3.4.6: rotation leftover — see _collect_outcomes.
                    items.append(_status("warn",
                        f"DKIM key strength: {desc} — an RSA-1024 key is still published beside a stronger one",
                        note_lines=["Usually left over from a key rotation (Microsoft 365, for example, alternates "
                                    "selector1 and selector2). Mail servers still accept signatures made with it, and NIST has "
                                    "disallowed RSA-1024 for new signatures since 2014, so rotate again or remove it "
                                    "until every published key is 2048-bit or Ed25519."],
                        check=chk + "DKIM key strength"))
                elif ws == "weak":
                    items.append(_status("warn",
                        f"DKIM key strength: {desc} — below the 2048 bits RFC 8301 §3.2 recommends; a "
                        "well-funded attacker who factors it can sign email as you",
                        note_lines=["NIST SP 800-131A has disallowed RSA-1024 for new signatures since 2014. "
                                    "Move to RSA 2048-bit or Ed25519."],
                        check=chk + "DKIM key strength"))
                elif ws == "broken":
                    items.append(_status("fail",
                        f"DKIM key strength: {desc} — under 1024 bits, so mail servers must reject its "
                        "signatures (RFC 8301 §3.2), and keys this short have been factored",
                        check=chk + "DKIM key strength"))
                elif ws == "unparseable":
                    items.append(_status("info",
                        f"DKIM key strength: could not parse key ({desc})", check=chk + "DKIM key strength"))
                elif ws == "revoked":
                    items.append(_status("info",
                        f"DKIM key strength: revoked ({desc}) — usually done on purpose when retiring a key",
                        check=chk + "DKIM key strength"))
                # 3.5.35: testing mode (t=y) and hash algorithms (h=).
                kinfo = {sel: (keys.get(sel) or {}) for sel in found}
                live = [sel for sel in found if kinfo[sel] and kinfo[sel].get("strength") != "revoked"]
                testing = [sel for sel in live if kinfo[sel].get("testing")]
                sha1 = [sel for sel in live if kinfo[sel].get("hashes") and "sha256" not in kinfo[sel]["hashes"]]
                if testing:
                    items.append(_status("warn",
                        f"DKIM key in testing mode (t=y): {', '.join(testing)}",
                        note_lines=["RFC 6376 §3.6.1: mail servers must treat email signed with a key in testing "
                                    "mode like unsigned email, so it gets no DKIM protection. Remove t=y once "
                                    "signing works."],
                        check=chk + "DKIM testing mode"))
                elif live:
                    items.append(_status("pass", "No DKIM key in testing mode", check=chk + "DKIM testing mode"))
                if sha1:
                    items.append(_status("warn",
                        "DKIM key allows only SHA-1: " + ", ".join(f"{sel} (h={':'.join(kinfo[sel]['hashes'])})" for sel in sha1),
                        note_lines=["RFC 8301 §3.1: rsa-sha1 must not be used for signing or verifying, so email "
                                    "signed with this key fails DKIM. Remove h= or set h=sha256."],
                        check=chk + "DKIM hash algorithm"))
                elif live:
                    items.append(_status("pass", "DKIM keys allow SHA-256", check=chk + "DKIM hash algorithm"))
            elif not provider:
                items.append(_status("warn",
                    f"No DKIM at common selectors ({', '.join(checked)})",
                    note_lines=_OneNote([
                        "Partial check only — DKIM uses arbitrary selector names; absence at",
                        "common names proves nothing. Use rua= reports from DMARC to discover",
                        "the actual selectors in use.",
                    ]), check=chk + "DKIM (common selectors)"))

        if items:
            out.append("")
            out.append("")
            out.extend(_subheading_with_explanation(
                f"Mail transport hardening — {domain_label} (RFC 8461, 8460, 6376, 7672)",
                "mail_transport"))
            out.extend(items)

        # ── BIMI (brand logo, informational) ─────────────────────────────────
        # Only shown for the source domain (no prefix). BIMI is now a scored
        # email check (0/1..1/1), so we render the subsection whenever the
        # domain has MX — including the missing case (a fail). The DMARC
        # cross-reference calls out the "published but won't render"
        # misconfiguration explicitly.
        bimi = {} if prefix else results.get("bimi") or {}     # 3.9.0: the redirect target has no BIMI result
        if not prefix and not bimi.get("error"):
            from .audit_checks import bimi_dmarc_blocker
            blocker = bimi_dmarc_blocker(dmarc)
            enforcing = blocker is None
            bimi_items = []
            if not bimi.get("present"):
                bimi_items.append(_status("fail",
                    "No BIMI record — no brand logo will display beside email you send",
                    note_lines=["Publish default._bimi.<domain> with v=BIMI1; l=<logo URL>; "
                                "requires DMARC at quarantine or reject to render."], check=chk + "BIMI"))
            elif not bimi.get("has_logo"):
                if bimi.get("selfassert"):
                    bimi_items.append(_status("fail",
                        "BIMI record present but self-asserting (empty l=) — no logo published",
                        note_lines=["A self-asserting record declares participation but "
                                    "publishes no mark, so no logo can display."], check=chk + "BIMI"))
                else:
                    bimi_items.append(_status("fail",
                        "BIMI record present but malformed — no logo (l=) URL", check=chk + "BIMI"))
            else:
                logo = bimi.get("logo_url") or ""
                if dmarc.get("error"):                           # 4.1.19
                    bimi_items.append(_rubric_status("BIMI", "dmarc_unchecked",
                                                     note_lines=[f"Logo: {logo}"] if logo else None, chk=chk))
                elif not enforcing:
                    bimi_items.append(_status("warn",
                        f"BIMI logo published, but {blocker} — the logo won't display until DMARC is at "
                        "p=quarantine or p=reject, with no sp=none (BIMI draft §7.1)",
                        note_lines=[f"Logo: {logo}"] if logo else None, check=chk + "BIMI"))
                elif bimi.get("has_vmc"):
                    bimi_items.append(_status("pass",
                        "BIMI published with logo and VMC — eligible for logo display "
                        "in Gmail, Apple Mail, and other supporting clients",
                        note_lines=[f"Logo: {logo}"] if logo else None, check=chk + "BIMI"))
                else:
                    bimi_items.append(_status("pass",
                        "BIMI published with logo (VMC not present) — renders in clients "
                        "that don't require a Verified Mark Certificate; Gmail and Apple "
                        "Mail additionally require a VMC",
                        note_lines=[f"Logo: {logo}"] if logo else None, check=chk + "BIMI"))
            if bimi_items:
                out.append("")
                out.append("")
                out.extend(_subheading_with_explanation(
                    f"BIMI brand indicator — {domain_label}",
                    "bimi"))
                out.extend(bimi_items)

    return "\n".join(out)


def _render_email_section(data):
    r = data.results
    redirect = r.get("redirect", {}) or {}
    redirected = redirect.get("redirected", False)

    parts = ["", _heading("EMAIL"), ""]
    parts.append(_render_email_block(
        data.original_domain,
        r.get("spf", {}) or {},
        r.get("dmarc", {}) or {},
        r.get("mx", {}) or {},
        r,
    ))

    if redirected and data.audit_domain != data.original_domain:
        parts.append("")
        parts.append("")
        if _md():
            parts.append(f"### Redirect target: {data.audit_domain}")
        else:
            parts.append("  " + "─" * (WIDTH - 2))
            parts.append(f"  Redirect target: {data.audit_domain}")
            parts.append("  " + "─" * (WIDTH - 2))
        parts.append("")
        parts.append(_para("Email is also audited for the redirect target, since "
                           "users may receive mail at either domain."))
        parts.append("")
        parts.append(_render_email_block(
            data.audit_domain,
            r.get("redirect_target_spf", {}) or {},
            r.get("redirect_target_dmarc", {}) or {},
            r.get("redirect_target_mx", {}) or {},
            r,
            prefix="redirect_target_",
        ))

    return "\n".join(parts)


# ── Detailed sections: DNS ───────────────────────────────────────────────────

def _ns_health_lines(ns_health, ns_i, chk="", unreg=None):
    """The nameserver health and address lines for one domain (3.5.86: also
    the redirect target's, with `chk` "redirect target: ")."""
    parts = []
    ns_health = ns_health or {}
    ns_i = ns_i or {}
    # 3.5.90: nameservers anyone can take over.
    from .audit_checks import ns_delegation_outcome, claimable_provider
    if not ns_health.get("error") and ns_health.get("ns_list"):
        nso = _decided(chk + "Authoritative delegation", lambda: ns_delegation_outcome(ns_health, unreg))   # 3.7.3
        if nso == "unregistered":
            parts += ["", _rubric_status("Authoritative delegation", "unregistered",
                                         sub_lines=((unreg or {}).get("missing") or {}).get("ns"), chk=chk)]
        elif nso == "claimable":
            parts += ["", _rubric_status("Authoritative delegation", "claimable",
                                         sub_lines=[f"{h} ({claimable_provider(h)})"
                                                    for h in ns_health.get("lame_ns") or [] if claimable_provider(h)],
                                         chk=chk)]
    # ── NS health: lame delegation + open recursive resolver (1.2) ──
    if ns_health and not ns_health.get("error") and ns_health.get("ns_list"):
        parts.append("")
        if ns_health.get("probed", 0) > 0:
            lame = ns_health.get("lame_ns") or []
            if lame:
                if len(lame) == 1:
                    parts.append(_status("fail",
                        f"Lame nameserver: {lame[0]} \u2014 listed at your registry but doesn't answer for "
                        f"your domain, so visitors whose lookups reach it get errors (RFC 1034 \u00a74.2)",
                        check=chk + "Authoritative delegation"))
                else:
                    parts.append(_status("fail",
                        f"{len(lame)} lame nameservers: {', '.join(lame)} \u2014 "
                        f"listed at your registry but don't answer for your domain, so visitors whose lookups "
                        f"reach them get errors (RFC 1034 \u00a74.2)", check=chk + "Authoritative delegation"))
            elif _decided(chk + "Authoritative delegation", lambda: "all_authoritative") == "all_authoritative":
                parts.append(_status("pass",
                    "Every nameserver answers authoritatively for your domain", check=chk + "Authoritative delegation"))

            opens = ns_health.get("open_resolver_ns") or []
            if _decided(chk + "NS not open resolver", lambda: "some_open" if opens else "all_closed") == "some_open":
                if len(opens) == 1:
                    parts.append(_status("fail",
                        f"Open recursive resolver: {opens[0]} \u2014 looks up any domain for anyone, so "
                        f"attackers can use it to flood others with traffic (RFC 5358, BCP 140)",
                        check=chk + "NS not open resolver"))
                else:
                    parts.append(_status("fail",
                        f"{len(opens)} open recursive resolvers: {', '.join(opens)} \u2014 "
                        f"they look up any domain for anyone, so attackers can use them to flood others with "
                        f"traffic (RFC 5358, BCP 140)", check=chk + "NS not open resolver"))
            else:
                parts.append(_status("pass",
                    "Your nameservers don't look up other domains for anyone who asks (no open recursion)",
                    check=chk + "NS not open resolver"))

            # 3.5.12: the parent's delegation, and each server's copy.
            from .audit_checks import delegation_diff
            diff = delegation_diff(ns_health)
            if diff:
                parent, zone, odd = diff
                pz = (ns_health.get("parent") or {}).get("zone")
                if _decided(chk + "Nameserver delegation match",
                            lambda: "match" if parent == zone and not odd else "mismatch") == "match":
                    parts.append(_status("pass",
                        f"The parent zone ({pz}) delegates to the same nameservers the zone lists",
                        check=chk + "Nameserver delegation match"))
                else:
                    sub = []
                    if parent - zone:
                        sub.append(f"Only at the parent ({pz}): {', '.join(sorted(parent - zone))}")
                    if zone - parent:
                        sub.append(f"Only in the zone's NS records: {', '.join(sorted(zone - parent))}")
                    sub += [f"{h} lists: {', '.join(sorted(v))}" for h, v in odd.items()]
                    parts.append(_status("warn",
                        f"The parent zone ({pz}) and your zone list different nameservers — some visitors may "
                        "get answers from a server you no longer use (RFC 1034 §4.2.2)",
                        sub_lines=sub, check=chk + "Nameserver delegation match"))
            serials = ns_health.get("serials") or {}
            if len(serials) >= 2:
                if _decided(chk + "Nameserver SOA serials",
                            lambda: "same" if len(set(serials.values())) == 1 else "differ") == "same":
                    parts.append(_status("pass",
                        f"Every nameserver serves SOA serial {next(iter(serials.values()))}",
                        check=chk + "Nameserver SOA serials"))
                else:
                    parts.append(_status("warn", "Your nameservers serve different SOA serials — at least one "
                        "may be giving visitors an out-of-date copy of your records (RFC 1996)",
                        sub_lines=[f"{h}: {v}" for h, v in serials.items()],
                        check=chk + "Nameserver SOA serials"))

            # 3.5.80: servers whose TCP, EDNS and recursion results are cached.
            cached_ns = ns_health.get("behaviour_cached") or {}
            if cached_ns:
                from .audit_checks import cached_text
                parts.append(_para(f"TCP, EDNS and recursion results for {', '.join(cached_ns)}: "
                                   f"{cached_text(min(cached_ns.values()), 'checked')}.", 4))
            # 3.5.59: TCP (RFC 7766 §5) and EDNS (RFC 6891).
            from .audit_checks import ns_tcp_outcome, ns_edns_outcome
            got = ns_tcp_outcome(ns_health)
            if got:
                tcp_o, bad = got
                tcp_o = _decided(chk + "Nameservers over TCP", lambda: tcp_o)              # 3.7.3
                if tcp_o == "all":
                    parts.append(_status("pass", "Every nameserver answers over TCP",
                                         check=chk + "Nameservers over TCP"))
                else:
                    parts.append(_status("fail",
                        ("None of your nameservers answer" if tcp_o == "none" else "Some of your nameservers don't answer")
                        + " over TCP — DNS answers too large for one UDP packet, such as DNSSEC-signed ones, "
                        + ("fail" if tcp_o == "none" else "are slow or fail for some visitors") + " (RFC 7766 §5)",
                        sub_lines=[f"No TCP answer: {h}" for h in bad], check=chk + "Nameservers over TCP"))
            # 3.5.62: NS names that are CNAMEs (RFC 2181 §10.3).
            if "ns_cname" in ns_health:
                if _decided(chk + "NS targets not CNAMEs",
                            lambda: "cname_target" if ns_health["ns_cname"] else "clean") == "cname_target":
                    parts.append(_status("fail", "A nameserver name is a CNAME — DNS standards forbid it, and some "
                                         "resolvers can't follow it, so lookups for your domain can fail (RFC 2181 §10.3)",
                                         sub_lines=[f"{h} → {t}" for h, t in ns_health["ns_cname"].items()],
                                         check=chk + "NS targets not CNAMEs"))
                else:
                    parts.append(_status("pass", "No nameserver name is a CNAME", check=chk + "NS targets not CNAMEs"))
            got = ns_edns_outcome(ns_health)
            if got:
                edns_o, bad = got
                edns_o = _decided(chk + "Nameserver EDNS", lambda: edns_o)                 # 3.7.3
                from .audit_records import _EDNS_WORDS
                if edns_o == "compliant":
                    parts.append(_status("pass", "Your nameservers handle EDNS correctly", check=chk + "Nameserver EDNS"))
                elif edns_o == "version_wrong":
                    parts.append(_status("warn", "A nameserver doesn't answer an unknown EDNS version with BADVERS "
                                         "— future DNS software relies on it (RFC 6891 §6.1.3)",
                                         sub_lines=[f"{h}: {_EDNS_WORDS.get(o, o)}" for h, o in bad.items()],
                                         check=chk + "Nameserver EDNS"))
                else:
                    parts.append(_status("fail", "A nameserver doesn't handle EDNS — DNS resolvers may treat it as "
                                         "down, and DNSSEC and larger answers don't work through it (RFC 6891)",
                                         sub_lines=[f"{h}: {_EDNS_WORDS.get(o, o)}" for h, o in bad.items()],
                                         check=chk + "Nameserver EDNS"))

            unprobed = ns_health.get("unprobed") or []
            for ns_host, reason in unprobed:
                parts.append(_status("info",
                    f"Could not probe {ns_host}: {reason}"))

    # 3.4: the nameservers' own addresses — IPv6 and network spread.
    if ns_i.get("hosts") and not ns_i.get("error"):
        parts.append("")
        hosts = ns_i["hosts"]
        with_v6 = [h for h, i in hosts.items() if i.get("v6")]
        if _decided(chk + "Nameservers on IPv6",
                    lambda: "two_or_more" if len(with_v6) >= 2 else "fewer_than_two") == "two_or_more":
            parts.append(_status("pass", f"{len(with_v6)} of {len(hosts)} nameservers have an IPv6 address",
                                 check=chk + "Nameservers on IPv6"))
        else:
            parts.append(_status("warn",
                f"{len(with_v6)} of {len(hosts)} nameservers have an IPv6 address — at least two should, so "
                "resolvers that only have IPv6 aren't left with one or none (RFC 3901)",
                check=chk + "Nameservers on IPv6"))
        by_asn = {}
        for l in ns_i.get("lookups") or []:
            if l.get("asn") is not None:
                by_asn.setdefault(l["asn"], set()).add(l["host"])
        if by_asn and _decided(chk + "Nameserver networks",
                               lambda: "diverse" if len(by_asn) >= 2 else "single_network") == "diverse":
            parts.append(_status("pass", f"Nameservers spread over {len(by_asn)} networks",
                                 sub_lines=[f"AS{a}: {', '.join(sorted(h))}" for a, h in sorted(by_asn.items())],
                                 check=chk + "Nameserver networks"))
        elif by_asn:
            a = next(iter(by_asn))
            parts.append(_status("info", f"All nameservers checked are in one network (AS{a})",
                                 sub_lines=["One network outage or routing problem there can take your domain "
                                            "offline (RFC 2182 §3.1)"],
                                 check=chk + "Nameserver networks"))
    return parts


def _render_dns_section(data):
    r = data.results
    dnssec = r.get("dnssec", {}) or {}
    caa    = r.get("caa", {}) or {}
    ns_soa = r.get("ns_soa", {}) or {}

    if not dnssec and not caa and not ns_soa:
        return ""

    parts = ["", _heading("DNS"), ""]

    # DNSSEC
    if dnssec:
        parts.extend(_subheading_with_explanation("DNSSEC (RFC 4033)", "dnssec"))
        tld_d = dnssec.get("tld", {}) or {}
        dom_d = dnssec.get("domain", {}) or {}
        # 3.5.74: keys live at the top of the zone the name is in.
        if dom_d.get("zone") and dnssec.get("name") and dom_d["zone"] != dnssec["name"]:
            parts.append(_para(f"{dnssec['name']} is a name inside the {dom_d['zone']} zone, so the zone's keys "
                               "were checked.", 4))

        tld_label = (tld_d.get("tld") or "").upper() or "TLD"
        if tld_d.get("error"):
            parts.append(_status("info",
                f".{tld_label} — DNS query failed: {tld_d['error']}"))
        elif tld_d.get("signed"):
            parts.append(_status("pass",
                f".{tld_label} is signed — DNSSEC chain possible"))
        else:
            parts.append(_status("warn",
                f".{tld_label} isn't DNSSEC-signed — DNSSEC can't be turned on for this domain",
                check="DNSSEC TLD signed"))

        if dom_d.get("error"):
            parts.append(_status("info",
                f"Domain — DNS query failed: {dom_d['error']}", check="DNSSEC"))
        elif (dnssec_o := _decided("DNSSEC", lambda: "ok" if dom_d.get("dnskey") and dom_d.get("ad_flag") else
                                   "chain_incomplete" if dom_d.get("dnskey") else "not_enabled")) == "ok":
            parts.append(_status("pass",
                "DNSSEC is on and validates (DNSKEY published, chain of trust confirmed)", check="DNSSEC"))
        elif dnssec_o == "chain_incomplete":
            parts.append(_status("warn",
                "DNSSEC keys published but the chain of trust doesn't validate — usually no DS record at your "
                "registrar, so resolvers treat your domain as unsigned (RFC 4033)", check="DNSSEC"))
        else:
            parts.append(_status("warn", "DNSSEC is off (no DNSKEY) — forged DNS answers for your domain can't be "
                                 "detected (RFC 4033)", check="DNSSEC"))
        algs = dom_d.get("algorithms") or []
        if dom_d.get("dnskey") and algs:
            from .audit_checks import dnssec_alg_outcome
            alg_o = _decided("DNSSEC algorithm", lambda: dnssec_alg_outcome(dom_d))                # 3.7.3
            names = ", ".join(f"{a} ({_DNSSEC_ALG_NAMES.get(a, 'unknown')})" for a in algs)
            if alg_o == "modern":
                parts.append(_status("pass", f"Signing algorithm: {names}", check="DNSSEC algorithm"))
            elif alg_o == "p256":
                parts.append(_status("warn", f"Signing algorithm: {names} — P-256, which has a newly reported "
                                     "weakness; roll to algorithm 14 (P-384) when your DNS provider offers it",
                                     check="DNSSEC algorithm"))
            elif alg_o == "not_recommended":
                parts.append(_status("warn", f"Signing algorithm: {names} — not recommended for signing (RFC 9904)",
                                     check="DNSSEC algorithm"))
            else:
                parts.append(_status("fail",
                    f"Signing algorithm: {names} — must not be used (RFC 9905 §2)",
                    sub_lines=["Validating resolvers treat your domain as unsigned, so forged answers go undetected"],
                    check="DNSSEC algorithm"))
        # 3.5.12: the DS record's digest, in the parent zone.
        from .audit_checks import _ds_digest_outcome
        ds_o = _decided("DNSSEC DS digest", lambda: _ds_digest_outcome(dom_d)) if dom_d.get("dnskey") else None
        if ds_o:
            names = ", ".join(f"{t} ({_DS_DIGEST_NAMES.get(t, 'unknown')})" for t in dom_d.get("ds_digest_types") or [])
            if ds_o == "modern":
                parts.append(_status("pass", f"DS digest: {names}", check="DNSSEC DS digest"))
            elif ds_o == "sha1_extra":
                parts.append(_status("warn", f"DS digest: {names} — remove the SHA-1 DS record (RFC 9905)",
                                     check="DNSSEC DS digest"))
            else:
                parts.append(_status("warn", f"DS digest: {names} — SHA-1 must not be used (RFC 9905)",
                                     sub_lines=["Publish a SHA-256 (type 2) DS record through the registrar"],
                                     check="DNSSEC DS digest"))
        # 3.5.35: NSEC3 settings (RFC 9276).
        from .audit_checks import nsec3_outcome
        n3_o = _decided("NSEC3 parameters", lambda: nsec3_outcome(dnssec))                       # 3.7.3
        if n3_o:
            n3 = dom_d.get("nsec3")
            how = ("NSEC" if n3 is None else
                   f"NSEC3, {n3['iterations']} extra iteration{'s' if n3['iterations'] != 1 else ''}, "
                   + (f"salt {n3['salt']}" if n3.get("salt") else "no salt"))
            from .audit_checks import nsec_outcome           # 3.5.90
            nl = _rubric_status("DNSSEC zone listing", _decided("DNSSEC zone listing", lambda: nsec_outcome(dnssec)))
            if nl:
                parts.append(nl)
            if n3_o == "ok":
                parts.append(_status("pass", f"Denial of existence: {how}", check="NSEC3 parameters"))
            else:
                parts.append(_status("warn", f"Denial of existence: {how}",
                                     sub_lines=["RFC 9276: 0 extra iterations and no salt "
                                                "(NSEC3PARAM 1 0 0 -), or NSEC"],
                                     check="NSEC3 parameters"))
        # 3.5.59: signature expiry (read from each nameserver), RSA key
        # length, CDS/CDNSKEY.
        from .audit_checks import dnssec_sig_outcome, dnssec_rsa_outcome, dnssec_cds_outcome
        sig = dnssec_sig_outcome(r.get("ns_health"), dnssec)
        if sig:
            sig_o, sig_host, left = sig
            sig_o = _decided("DNSSEC signature expiry", lambda: sig_o)                       # 3.7.3
            days = left / 86400
            if sig_o == "valid":
                parts.append(_status("pass", f"DNSSEC signatures are being renewed on time "
                                     f"(soonest expires in {days:.1f} days, on {sig_host})",
                                     check="DNSSEC signature expiry"))
            elif sig_o == "overdue":
                parts.append(_status("fail", f"DNSSEC signatures on {sig_host} expire in {days:.1f} days and haven't "
                                     "been renewed — when they expire, your domain stops resolving for anyone "
                                     "whose DNS checks DNSSEC (RFC 4034 §3.1.5)", check="DNSSEC signature expiry"))
            else:
                parts.append(_status("fail", f"DNSSEC signatures on {sig_host} expired {-days:.1f} days ago — DNS "
                                     "resolvers that check DNSSEC can't look up your domain (RFC 4034 §3.1.5)",
                                     check="DNSSEC signature expiry"))
        rsa_o = _decided("DNSSEC RSA key size", lambda: dnssec_rsa_outcome(dnssec))              # 3.7.3
        if rsa_o:
            bits = ", ".join(str(b) for b in dom_d.get("rsa_bits") or [])
            if rsa_o == "ok":
                parts.append(_status("pass", f"RSA key length: {bits} bits", check="DNSSEC RSA key size"))
            else:
                parts.append(_status("fail", f"RSA key length: {bits} bits — keys under 2048 bits are below current "
                                     "minimums for signing (NIST SP 800-131A Rev. 2)", check="DNSSEC RSA key size"))
        cds_o = _decided("DNSSEC CDS/CDNSKEY", lambda: dnssec_cds_outcome(dnssec))               # 3.7.3
        if cds_o == "published":
            parts.append(_status("pass", "CDS/CDNSKEY published — your registry can update your DS record when your "
                                 "keys change (RFC 8078)", check="DNSSEC CDS/CDNSKEY"))
        elif cds_o == "delete":
            parts.append(_status("info", "CDS/CDNSKEY asks your registry to remove DNSSEC from your domain (RFC 8078 §4)",
                                 check="DNSSEC CDS/CDNSKEY"))
        elif cds_o == "missing":
            parts.append(_status("info", "No CDS/CDNSKEY (optional) — DS record updates at your registrar are by hand",
                                 check="DNSSEC CDS/CDNSKEY"))
        parts.append("")
        parts.append("")

    # Nameservers / SOA
    if ns_soa:
        parts.extend(_subheading_with_explanation(
            "Nameservers (RFC 1034)", "nameservers"))
        # 3.5.74
        if ns_soa.get("zone") and ns_soa.get("name") and ns_soa["zone"] != ns_soa["name"]:
            parts.append(_para(f"{ns_soa['name']} is a name inside the {ns_soa['zone']} zone, so the zone's "
                               "nameservers were checked.", 4))
        if ns_soa.get("ns_error"):
            parts.append(_status("info",
                f"NS lookup failed: {ns_soa['ns_error']}", check="Nameserver count"))
        else:
            ns_count = ns_soa.get("ns_count", 0)
            if ns_count >= 2:
                parts.append(_status("pass",
                    f"{ns_count} authoritative nameservers", check="Nameserver count"))
            elif ns_count == 1:
                parts.append(_status("fail",
                    "Single nameserver — if it fails, your website, email and everything else on your domain stop "
                    "working; RFC 1034 §4.1 requires at least two", check="Nameserver count"))
            else:
                parts.append(_status("info", "No nameservers found", check="Nameserver count"))

        ns_list = ns_soa.get("nameservers", []) or []
        if ns_list:
            parts.append("")
            parts.append(_items(ns_list))

        soa = ns_soa.get("soa")
        if soa:
            parts.append("")
            parts.append(_kv([
                ("SOA primary", soa.get("primary", "")),
                ("SOA serial",  soa.get("serial",  "")),
                ("SOA timers",  f"refresh {soa.get('refresh')} · retry {soa.get('retry')} · "
                                f"expire {soa.get('expire')} · minimum {soa.get('minimum')}"),
            ]))
            from .audit_checks import _soa_issues
            issues = _soa_issues(soa)
            parts.append("")
            if issues:
                parts.append(_status("info", "SOA timers outside RFC 1912 / RFC 2308 guidance",
                                     sub_lines=issues, check="SOA timers"))
            else:
                parts.append(_status("pass", "SOA timers within RFC 1912 / RFC 2308 guidance", check="SOA timers"))

        parts.extend(_ns_health_lines(r.get("ns_health"), (r.get("infra_routing") or {}).get("ns"),
                                      unreg=r.get("unregistered_domains")))
        # 3.5.86: the redirect target's nameservers, when they're its own.
        rt_ns = r.get("redirect_target_ns_health") or {}
        rt_lines = _ns_health_lines(rt_ns, (r.get("redirect_target_infra_routing") or {}).get("ns"),
                                    "redirect target: ")
        if rt_lines:
            parts.extend(["", f"### Redirect target: {data.audit_domain}" if _md()
                          else f"    Redirect target: {data.audit_domain}"])
            if rt_ns.get("ns_list"):
                parts.extend(["", _items(rt_ns["ns_list"])])
            parts.extend(rt_lines)

        parts.append("")
        parts.append("")

    # CAA
    if caa:
        parts.extend(_subheading_with_explanation(
            "Certification Authority Authorization (CAA) (RFC 8659)", "caa"))
        if caa.get("error"):
            parts.append(_status("info",
                f"CAA lookup failed: {caa['error']}", check="CAA records"))
        elif caa.get("present"):
            inh = caa.get("inherited_from")
            inh_str = f" (inherited from {inh})" if inh else ""
            issuers = caa.get("issue", []) or []
            if issuers and all(not i.split(";", 1)[0].strip() for i in issuers):
                parts.append(_status("pass",
                    f"CAA records published — no CA may issue{inh_str}", check="CAA records"))
            elif not issuers:
                parts.append(_status("fail",
                    f"CAA records published{inh_str}, but none limits who can issue ordinary certificates — any public "
                    "CA can still issue them for your domain (RFC 8659 §4.2)",
                    sub_lines=["Add an issue record, for example 0 issue \"letsencrypt.org\"; issuewild covers only "
                               "wildcard certificates"], check="CAA records"))
            else:
                parts.append(_status("pass",
                    f"CAA records published — {len(issuers)} authorized CA{'s' if len(issuers) != 1 else ''}{inh_str}",
                    sub_lines=issuers, check="CAA records"))
            # 3.5.25: the current certificate's CA.
            from .audit_checks import _caa_issuer_outcome, ca_caa_names
            tls_r = r.get("tls") or {}
            co = _decided("CAA allows current CA", lambda: _caa_issuer_outcome(caa, tls_r))         # 3.7.3
            if co:
                names, _how = ca_caa_names(tls_r)
                who = _expand_cert_issuer(tls_r.get("cert_issuer")) or "the current CA"
                if co == "allowed":
                    parts.append(_status("pass", f"The current certificate's CA ({who}) is allowed",
                                         check="CAA allows current CA"))
                else:
                    parts.append(_status("warn", f"The current certificate's CA ({who}) is not allowed — it must refuse "
                                         "to renew, so visitors get certificate errors once it expires (RFC 8659 §4.2)",
                                         sub_lines=[f"That CA's CAA names: {', '.join(names)}"], check="CAA allows current CA"))
            # 3.5.67: accounturi= (RFC 8657).
            from .audit_checks import caa_binding_outcome
            bo = _decided("CAA account binding", lambda: caa_binding_outcome(caa))                  # 3.7.3
            if bo == "bound":
                parts.append(_status("pass", "CAA records name your ACME account (accounturi, RFC 8657)",
                                     check="CAA account binding"))
            elif bo == "not_bound":
                parts.append(_status("info", "CAA records don't name your ACME account (accounturi, RFC 8657) — optional; "
                                     "only for certificates you get yourself through ACME", check="CAA account binding"))
            # 3.5.90: wildcard certificates (issuewild).
            from .audit_checks import caa_issuewild_outcome
            wild_o = _decided("CAA wildcard rule", lambda: caa_issuewild_outcome(caa, r.get("tls") or {}))   # 3.7.3
            wl = _rubric_status("CAA wildcard rule", wild_o,
                                sub_lines=["If you don't use wildcard certificates: 0 issuewild \";\""]
                                if wild_o == "missing" else None)
            if wl:
                parts.append(wl)
            if caa.get("iodef"):
                parts.append(_status("pass",
                    "Security reporting contact (iodef=) set"))
            else:
                parts.append(_status("warn",
                    "No iodef= contact — CAs have no address to report certificate requests that break your CAA policy"))
        else:
            # Wording / consistency fix (3.1.0): old HTML used a warn
            # marker for this 0/2 fail row. The TXT render uses fail.
            parts.append(_status("fail",
                "No CAA records — any public CA can issue certificates for your domain, so one fooled or compromised "
                "CA is enough to impersonate your site (RFC 8659)", check="CAA records"))

    # 3.4: CNAMEs pointing at names that no longer exist.
    dangling = r.get("dangling_cname") or {}
    named = {n: i for n, i in (dangling.get("names") or {}).items() if i.get("end") != "error"}
    if named:
        parts.append("")
        parts.append("")
        parts.extend(_subheading_with_explanation("Dangling CNAMEs", "dangling_dns"))
        for n, i in sorted(named.items()):
            chain = " → ".join([n] + i.get("chain", []))
            if i.get("end") == "nxdomain":
                parts.append(_status("fail", f"{chain} — the target doesn't exist",
                                     sub_lines=["Whoever claims that name at the provider can serve their own content "
                                                "on your domain (subdomain takeover)"],
                                     check="Dangling CNAME"))
            elif i.get("chain"):
                parts.append(_status("pass", f"{chain} — target exists", check="Dangling CNAME"))
        if not any(i.get("chain") for i in named.values()):
            parts.append(_status("pass", "No CNAMEs on the domain or its www form", check="Dangling CNAME"))

    # 3.5.90: domains the SPF record and report addresses name that don't exist.
    from .audit_checks import unregistered_outcome
    unreg = r.get("unregistered_domains") or {}
    uo = _decided("Unregistered domains in records", lambda: unregistered_outcome(unreg))     # 3.7.3
    if uo:
        m = unreg.get("missing") or {}
        parts += ["", "", _subheading("Domains your records name"), "",
                  _rubric_status("Unregistered domains in records", uo,
                                 sub_lines=[f"SPF: {n}" for n in m.get("spf") or []]
                                 + [f"Report address: {n}" for n in m.get("reports") or []]
                                 or [f"{len(unreg.get('checked') or [])} domains checked"])]

    # 3.5.25: wildcard records (RFC 4592).
    wild = r.get("wildcard_dns") or {}
    if wild.get("wildcard") is not None:
        parts.append("")
        parts.append("")
        parts.append(_subheading("Wildcard records (RFC 4592)"))
        parts.append("")
        if wild["wildcard"]:
            parts.append(_status("info", f"A random name ({wild.get('name')}) resolves — the domain has a wildcard record",
                                 sub_lines=wild.get("addresses") or None, check="Wildcard DNS"))
        else:
            parts.append(_status("pass", "A random name under the domain does not resolve — no wildcard record",
                                 check="Wildcard DNS"))

    # 3.5.62: private or internal addresses in public DNS (RFC 6890).
    priv = r.get("private_addrs") or {}
    if priv.get("names"):
        parts.append("")
        parts.append("")
        parts.append(_subheading("Private addresses (RFC 6890)"))
        parts.append("")
        if priv.get("private"):
            parts.append(_status("fail", "Your website's DNS records include a private or internal address — it reveals "
                                 "part of your internal network, and visitors can't reach it",
                                 sub_lines=[f"{n}: {a}" for n, a in priv["private"]], check="Private addresses in DNS"))
        else:
            parts.append(_status("pass", "Your website's DNS records point only to public addresses",
                                 check="Private addresses in DNS"))

    # 3.5.9: end-of-life BIND named in a version.bind answer.
    tech_eol = r.get("tech_eol") or {}
    parts.extend(_eol_tech_block(
        [t for t in (tech_eol.get("techs") or []) if t.get("source") == "version_bind"],
        "End-of-life DNS server software", "DNS server software support", key="eol_dns"))

    return "\n".join(parts)


# ── Detailed sections: Routing (IP / ASN / RPKI) ─────────────────────────────

def _infra_rows(infra, chk=""):
    """The nameserver and mail server address lines for one domain (3.5.86:
    also the redirect target's, with `chk` "redirect target: ")."""
    infra = infra or {}
    rows = []
    for kind, label in (("ns", "Nameserver"), ("mx", "Mail server")):
        block = infra.get(kind) or {}
        lookups = block.get("lookups") or []
        if kind == "mx" and block.get("hosts") and not block.get("error"):
            hosts = block["hosts"]
            n6 = [h for h, i in hosts.items() if i.get("v6")]
            # 3.4.5: say when only the first few mail servers were checked.
            total = max(block.get("total") or 0, len(hosts))
            checked = "" if total == len(hosts) else " checked"
            sampled = ([f"Checked the first {len(hosts)} of {total} mail servers, by MX priority"]
                       if checked else None)
            noun = "mail server" if len(hosts) == 1 else "mail servers"
            if _decided(chk + "Mail servers on IPv6",
                        lambda n6=n6, hosts=hosts: "all" if len(n6) == len(hosts) else "partial" if n6 else "none") == "all":
                head = ("The mail server has an IPv6 address" if len(hosts) == 1
                        else f"All {len(hosts)} mail servers{checked} have an IPv6 address")
                rows.append(_status("pass", head, note_lines=sampled, check=chk + "Mail servers on IPv6"))
            else:
                rows.append(_status("warn", f"{len(n6)} of {len(hosts)} {noun}{checked} have an IPv6 address — "
                                    "senders that only have IPv6 can't use the others",
                                    note_lines=sampled,
                                    sub_lines=[f"No IPv6: {', '.join(sorted(h for h in hosts if h not in n6))}"],
                                    check=chk + "Mail servers on IPv6"))
        for l in lookups:
            st = l.get("rpki_status")
            where = f"{l['host']} {l['address']}" + (f" ({l['prefix']}, AS{l['asn']})" if l.get("prefix") else "")
            if st == "valid":
                rows.append(_status("pass", f"{label} RPKI valid: {where}", check=f"{chk}{label} RPKI", item=True))
            elif st == "invalid":
                rows.append(_status("fail", f"{label} RPKI invalid: {where} — the route contradicts its ROA, so "
                                    "networks that check RPKI drop it (RFC 6811)",
                                    sub_lines=[f"Why: {l['rpki_detail']}"] if l.get("rpki_detail") else None,
                                    check=f"{chk}{label} RPKI"))
            elif st == "not-found":
                rows.append(_status("warn", f"{label} RPKI not-found: {where} — no ROA, so "
                                    + ("someone who hijacks the route can answer DNS for your domain" if kind == "ns"
                                       else "email sent to you could be diverted by a hijacked route"),
                                    check=f"{chk}{label} RPKI"))
            else:
                rows.append(_status("info", f"{label} RPKI check failed: {l['host']} {l['address']}"
                                    + (f" ({l['error']})" if l.get("error") else ""), check=f"{chk}{label} RPKI"))
        # 3.4.5: RIPEstat lookups are capped per scan; say what was left out.
        if block.get("unchecked"):
            n = block["unchecked"]
            rows.append(_status("info", f"{n} more {label.lower()} address{'es' if n != 1 else ''} not looked up"
                                f" (the scan makes at most {infra.get('max_lookups') or _infra_max_lookups()} routing lookups)"))
    return rows


def _render_routing_section(data):
    ipr = data.results.get("ip_routing")
    if not ipr:
        return ""

    parts = ["", _heading("IP / ASN / RPKI (RFC 6480)"), ""]
    parts.extend(_section_explanation_lines("routing"))
    # 3.5.78: whether the routing data was cached, and since when.
    if ipr.get("v4", {}).get("prefix") or ipr.get("v6", {}).get("prefix"):
        from .audit_checks import ripe_source_text
        parts.append(_para("Routing data: " + ripe_source_text(ipr.get("ripe_cached_at"), ipr.get("ripe_fresh")) + ".",
                           4))

    # 3.4.3: the routing check was cut off by the audit deadline. Say so,
    # rather than printing two empty address-family blocks.
    if str(ipr.get("error") or "").startswith("Skipped"):
        parts.append(_status("info",
            "Routing lookup did not finish in time — IPv6 and RPKI for the website are not rated",
            sub_lines=["Usually RIPEstat answering slowly; running the audit again normally succeeds"],
            check="IPv6"))
        ipr = {}

    def _af_block(af_label, af):
        addr   = af.get("address")
        af_err = af.get("error")
        prefix = af.get("prefix")
        asn    = af.get("asn")
        asn_name = af.get("asn_name", "")
        rpki   = af.get("rpki_status")

        # Display label for messages — "IPv4 (legacy IP)" for v4 to
        # reinforce the messaging that IPv4 is the deprecated protocol;
        # plain "IPv6" for v6.
        af_display = "IPv4 (legacy IP)" if af_label == "IPv4" else af_label

        sub = [_subheading(_AF_LABEL_WITH_RFC.get(af_label, af_label)), ""]

        if addr and af_err == "no BGP prefix announced for this IP":
            # 3.4.3: published, but nothing routes to it.
            sub.append(_kv([("Address", addr)]))
            sub.append("")
            sub.append(_status("fail" if af_label == "IPv6" else "info",
                f"{af_display} address isn't announced in BGP — visitors can't reach your site at it",
                sub_lines=["Usually a stale record after a move, or a prefix the provider stopped announcing"],
                check="IPv6" if af_label == "IPv6" else None))
            return sub

        if not addr and af_err:
            sev = "warn" if (af_label == "IPv6" and "no AAAA" in (af_err or "")) else "info"
            sub.append(_status(sev, f"{af_display} — {af_err}", check="IPv6" if af_label == "IPv6" else None))
            return sub

        all_addrs = af.get("all_addresses") or ([addr] if addr else [])

        # Layout: write the address(es) first, then a kv block of ASN+Prefix.
        # If multiple addresses, the first goes on the "Addresses (N)" line
        # and the rest are listed immediately under it.
        if all_addrs:
            if len(all_addrs) == 1:
                addr_pairs = [("Address", all_addrs[0])]
                sub.append(_kv(addr_pairs))
            else:
                addr_pairs = [(f"Addresses ({len(all_addrs)})",
                               ", ".join(all_addrs) if _md() else all_addrs[0])]
                sub.append(_kv(addr_pairs))
                # Continuation indent matches _kv's value column. _kv pads
                # keys to max-key-width + 4 (gap). For just one pair, the
                # value column starts at indent + len(key) + 4.
                key_w = len(addr_pairs[0][0])
                value_col = 7 + key_w + 4
                for extra in ([] if _md() else all_addrs[1:]):
                    sub.append(f"{' ' * value_col}{extra}")

        meta_pairs = []
        if asn is not None:
            asn_disp = f"AS{asn}" + (f" — {asn_name}" if asn_name else "")
            meta_pairs.append(("ASN", asn_disp))
        if prefix:
            meta_pairs.append(("Prefix", prefix))
        if meta_pairs:
            sub.append(_kv(meta_pairs))
        sub.append("")

        # 3.7.3: the line for the outcome the rating reached.
        rpki = _decided(af_label + " RPKI", lambda: rpki)
        if rpki == "valid":
            sub.append(_status("pass",
                "RPKI: valid — the network announcing your route is the one its ROA authorizes", check=af_label + " RPKI"))
        elif rpki == "invalid":
            sub.append(_status("fail",
                "RPKI: invalid — the route is announced by a network its ROA doesn't authorize, so networks that "
                "check RPKI drop it; a misconfiguration or a hijack (RFC 6811)",
                sub_lines=[f"Why: {af['rpki_detail']}"] if af.get("rpki_detail") else None,
                check=af_label + " RPKI"))
        elif rpki == "not-found":
            sub.append(_status("warn",
                "RPKI: not-found — no ROA for this prefix, so networks can't tell a hijacked route from the real "
                "one (RFC 6480)", check=af_label + " RPKI"))
        elif rpki in ("error", "lookup_failed") or (rpki is None and af_err):
            err_str = f": {af_err}" if af_err else ""
            sub.append(_status("info", f"RPKI check failed{err_str}", check=af_label + " RPKI"))

        if af.get("irr_in_ris"):
            sub.append(_status("pass", "RIS: prefix seen announced by its own network", check=af_label + " IRR/RIS"))
        elif prefix and af.get("irr_in_ris") is None:            # 4.1.19
            sub.append(_status("info", "RIS: the lookup failed", check=af_label + " IRR/RIS"))
        elif prefix:
            sub.append(_status("info",
                "RIS: prefix not seen announced by its own network (it may be filtered, or newly announced)",
                check=af_label + " IRR/RIS"))
        sub += _default_lines(af_label, af_label + " RPKI", af_label + " IRR/RIS")              # 3.7.6

        return sub

    parts.extend(_af_block("IPv4", ipr.get("v4", {}) or {}))
    parts.append("")
    parts.append("")
    parts.extend(_af_block("IPv6", ipr.get("v6", {}) or {}))

    # 3.5.87: ROAs that allow longer prefixes than announced (RFC 9319).
    from .audit_checks import roa_loose, roa_outcome
    ro = _decided("ROA maxLength", lambda: roa_outcome(ipr))                                    # 3.7.3
    if ro == "loose":
        loose = [f'ROA for {r["prefix"]} allows prefixes down to /{r["max_length"]}; only '
                 f'{(ipr.get(f) or {}).get("prefix")} is announced'
                 for f in ("v4", "v6") for r in (roa_loose(ipr.get(f)) or [])]
        parts.extend(["", _status("warn", "Your website's route authorization (ROA) allows longer prefixes than "
                                  "the one announced (maxLength) — someone can announce part of your range with "
                                  "your network's number and draw your traffic away (RFC 9319)",
                                  sub_lines=loose, check="ROA maxLength")])
    elif ro == "minimal":
        parts.extend(["", _status("pass", "Your website's route authorization (ROA) covers only the prefix "
                                  "announced", check="ROA maxLength")])

    # 3.4: nameserver and mail server addresses — RPKI, and mail on IPv6.
    infra = data.results.get("infra_routing") or {}
    rows = _infra_rows(infra)
    # 3.5.86: the redirect target's nameservers and mail servers.
    rt_infra = data.results.get("redirect_target_infra_routing") or {}
    rt_rows = _infra_rows(rt_infra, "redirect target: ")
    if rt_rows:
        rows += ["", f"### Redirect target: {data.audit_domain}" if _md()
                 else f"    Redirect target: {data.audit_domain}", *rt_rows]
    if rows:
        parts.append("")
        parts.append("")
        parts.extend(_subheading_with_explanation("Nameserver and mail server addresses", "infra_routing"))
        # 3.5.78: the oldest cached answer behind these lines.
        from .audit_checks import infra_cached_at, ripe_source_text
        if any((x.get(k) or {}).get("lookups") for x in (infra, rt_infra) for k in ("ns", "mx")):
            oldest = min((t for t in (infra_cached_at(infra), infra_cached_at(rt_infra)) if t), default=None)
            parts.append(_para("Routing data: " + ripe_source_text(oldest) + ".", 4))
        parts.extend(rows)

    return "\n".join(parts)


def _landing_host(results, domain):
    """The host the site ends up on when it isn't `domain` itself (e.g. the
    bare name redirects to www), else None."""
    wau = results.get("www_apex_unified") or {}
    for final in (wau.get("www_final"), wau.get("apex_final")):
        if final and final.lower().rstrip(".") != (domain or "").lower():
            return final
    return None


def _mismatch_notes(data, san_names):
    """3.4.6: when the bare name's certificate is wrong but the site lives on
    another host, say why a browser may still seem fine."""
    from .audit_checks import cert_covers_other_form
    names = ", ".join(san_names[:3]) if san_names else "other names"
    if cert_covers_other_form(data.audit_domain, san_names):
        # 3.5.25: some browsers' www workaround.
        other = next((n for n in san_names if not n.startswith("*.")), names)
        return [f"https://{data.audit_domain} presents a certificate for {names} only. Some browsers "
                f"switch to {other} without a warning; curl and other non-browser clients refuse the connection."]
    landing = _landing_host(data.results, data.audit_domain)
    if not landing:
        return None
    notes = [f"https://{data.audit_domain} presents a certificate for {names}, so a browser that goes there "
             f"over HTTPS stops at a certificate warning.",
             f"The site itself is at {landing}."]
    # 3.4.7: only explain why a browser looks fine when http:// redirects.
    if (data.results.get("http_redirect") or {}).get("status") == "https_only":
        notes[1] += (" Visitors who type the bare name usually start on http://, follow the redirect and never "
                     f"see the problem; links and bookmarks to https://{data.audit_domain} do.")
    return notes


def _infra_max_lookups():
    from .audit_checks import _INFRA_MAX_LOOKUPS
    return _INFRA_MAX_LOOKUPS


# ── Detailed sections: TLS ───────────────────────────────────────────────────

def _render_tls_section(data):
    r = data.results
    tls = r.get("tls", {}) or {}
    cert_var = r.get("cert_variant", {}) or {}

    if not tls and not cert_var:
        return ""

    parts = ["", _heading("TLS (RFC 8446)"), ""]
    parts.extend(_section_explanation_lines("tls"))

    if tls.get("error") and tls.get("tls_cert_error"):
        # 3.4.2: name the cause, and what the (untrusted) certificate says.
        reason = tls.get("cert_error_reason")
        c = tls.get("cert_failed_details") or {}
        head = {"expired": "Certificate has expired", "not_yet_valid": "Certificate is not valid yet",
                "self_signed": "Certificate is self-signed",
                "untrusted": "Certificate does not chain to a trusted authority"}.get(reason, "Certificate failed verification")
        if reason == "expired" and c.get("not_after"):
            head += f" (on {c['not_after'][:10]})"
        elif reason == "not_yet_valid" and c.get("not_before"):
            head += f" (valid from {c['not_before'][:10]})"
        sub = [s for s in (
            f"Issued to {c['subject_cn']}" if c.get("subject_cn") else None,
            f"Issued by {c['issuer_cn']}" if c.get("issuer_cn") else None,
            f"OpenSSL: {tls['error']}",
        ) if s]
        if reason == "missing_intermediate":                                                  # 4.1.24
            parts.append(_rubric_status("Cert chain completeness", "incomplete", sub_lines=sub))
        else:
            parts.append(_status("fail", head + " — browsers block your site with a full-page warning", sub_lines=sub,
                                 check="TLS connection"))
    elif tls.get("error"):
        from .audit_checks import _transient, tls_failure_outcome, other_form_works, serves_plain_http, \
            https_got_through
        why = _decided("TLS connection", lambda: tls_failure_outcome(r))                     # 3.7.4
        if why == "unchecked":
            parts.append(_rubric_status("TLS connection", why, sub_lines=[f"Error: {tls['error']}"]))   # 4.1.15
        elif why == "intermittent":
            # 3.5.88
            parts.append(_status("warn",
                "HTTPS to your site failed on both tries, but another connection during this audit got through — "
                "some visitors can't reach your site securely",
                sub_lines=[f"Error: {tls['error']}", f"Got through: {https_got_through(r)}"], check="TLS connection"))
        elif why == "other_form_works":
            parts.append(_status("warn",
                f"HTTPS fails on this name, but {other_form_works(r)} works — visitors who type this one get an error "
                "instead of your site", sub_lines=[f"Error: {tls['error']}"], check="TLS connection"))
        elif why == "old_tls_only":                                                           # 4.1.24
            parts.append(_rubric_status("TLS connection", why, sub_lines=[f"Error: {tls['error']}"]))
        elif why == "handshake_refused":
            parts.append(_status("fail",
                "Your server refuses HTTPS connections — it answers on port 443 but has no certificate or site set up "
                "for this name", sub_lines=[f"Error: {tls['error']}"], check="TLS connection"))
        elif _transient(tls["error"]):
            plain = ("without HTTPS, pages, passwords and cookies travel unprotected" if serves_plain_http(r)
                     else "visitors can't reach your site securely, or at all")
            # 3.5.63: say what was seen. A reset or timeout can come from the
            # site or from a network between it and the audit.
            how = "was reset" if "reset" in str(tls["error"]).lower() else "timed out"
            tries = ", on both tries" if tls.get("retried") else ""
            parts.append(_status("fail",
                f"The HTTPS connection to your site {how}{tries} (by the site, or a network between it and Vendor "
                f"Audit) — {plain}", sub_lines=[f"Error: {tls['error']}"], check="TLS connection"))
        else:
            plain = ("without HTTPS, pages, passwords and cookies travel unprotected" if serves_plain_http(r)
                     else "visitors can't reach your site securely, or at all")
            parts.append(_status("fail", f"Couldn't connect on port 443: {tls['error']} — {plain}",
                                 check="TLS connection"))
    else:
        ver = tls.get("version", "unknown")
        tls13_o = _decided("TLS 1.3", lambda: "negotiated" if ver == "TLSv1.3" else
                           "tls_1_2" if ver == "TLSv1.2" else "older")                         # 3.7.4
        if tls13_o == "negotiated":
            parts.append(_status("pass", f"Negotiated {ver}", check="TLS 1.3"))
        elif tls13_o == "tls_1_2":
            parts.append(_status("warn",
                f"Negotiated {ver} — still secure with good ciphers, but TLS 1.3 isn't supported (RFC 8446)",
                check="TLS 1.3"))
        else:
            parts.append(_status("fail",
                f"Negotiated {ver} — a retired version (RFC 8996), so visitors' traffic is poorly protected",
                check="TLS 1.3"))

        # 3.4: what else the server accepts when asked for it.
        from .audit_checks import (_legacy_tls_outcome, _forward_secrecy_outcome, _cert_key_outcome,
                                   _cert_sig_outcome)
        legacy = r.get("tls_legacy") or {}
        lo = _decided("Legacy TLS disabled", lambda: _legacy_tls_outcome(legacy)) if legacy else None
        if lo in ("tls1_0_accepted", "tls1_1_accepted"):
            accepted = [v for k, v in (("tls1_0", "TLS 1.0"), ("tls1_1", "TLS 1.1")) if legacy.get(k) == "accepted"]
            parts.append(_status("fail", f"{' and '.join(accepted)} still accepted — retired by RFC 8996, so old "
                                 "clients connect with weak protection, and it fails PCI DSS",
                                 check="Legacy TLS disabled"))
        elif lo == "disabled":
            parts.append(_status("pass", "TLS 1.0 and 1.1 refused", check="Legacy TLS disabled"))
        elif lo == "unprobed":
            parts.append(_status("info", "TLS 1.0 and 1.1 not tested — this system's OpenSSL can't offer them",
                                 check="Legacy TLS disabled"))
        elif legacy:
            parts.append(_status("info", "TLS 1.0 and 1.1 not determined — the probe got no answer",
                                 check="Legacy TLS disabled"))
        fo = _decided("Forward secrecy", lambda: _forward_secrecy_outcome(legacy)) if legacy else None
        if fo == "null_cipher":
            parts.append(_status("fail", "NULL cipher accepted — traffic can be sent unencrypted",
                                 check="Forward secrecy"))
        elif fo == "static_rsa":
            parts.append(_status("fail", "Static RSA key exchange accepted — no forward secrecy for those connections "
                                 "(RFC 9325 §4.1)",
                                 sub_lines=["Anyone who later gets your server's private key can decrypt recorded "
                                            "traffic, passwords and cookies included"], check="Forward secrecy"))
        elif fo == "required":
            parts.append(_status("pass", "Forward secrecy required (static RSA and NULL ciphers refused)",
                                 check="Forward secrecy"))
        elif fo == "unprobed":
            parts.append(_status("info", "Key exchange not tested — this system's OpenSSL can't offer it",
                                 check="Forward secrecy"))
        # 3.5.25: hand-built ClientHello probes (tls_hello.py).
        from .audit_checks import _obsolete_cipher_outcome, _cbc_outcome, _pq_outcome
        oc = _decided("Obsolete ciphers", lambda: _obsolete_cipher_outcome(legacy)) if legacy else None
        if oc == "rc4":
            parts.append(_status("fail", f"RC4 cipher suites accepted ({legacy.get('rc4_suite')}) — forbidden by "
                                 "RFC 7465; attacks can recover data from connections that use it",
                                 check="Obsolete ciphers"))
        elif oc == "3des":
            parts.append(_status("warn", f"3DES cipher suites accepted ({legacy.get('des3_suite')}) — "
                                 "112-bit security, open to the Sweet32 attack on long connections (RFC 9325 §4.1)",
                                 check="Obsolete ciphers"))
        elif oc == "refused":
            parts.append(_status("pass", "RC4 and 3DES cipher suites refused", check="Obsolete ciphers"))
        co = _decided("TLS 1.2 CBC ciphers", lambda: _cbc_outcome(legacy)) if legacy else None
        if co == "cbc":
            parts.append(_status("warn", f"CBC cipher suites accepted in TLS 1.2 ({legacy.get('cbc_suite')}) — open "
                                 "to padding-oracle attacks",
                                 sub_lines=["RFC 9325 §4.2: not without encrypt-then-MAC; offer AES-GCM / ChaCha20-Poly1305 only"],
                                 check="TLS 1.2 CBC ciphers"))
        elif co == "aead_only":
            parts.append(_status("pass", "CBC cipher suites refused — AEAD suites only", check="TLS 1.2 CBC ciphers"))
        po = _decided("Post-quantum key exchange", lambda: _pq_outcome(legacy)) if legacy else None
        if po == "offered":
            parts.append(_status("pass", f"Post-quantum key exchange offered ({legacy.get('pq_group')}, RFC 10024)",
                                 check="Post-quantum key exchange"))
        elif po == "not_offered":
            parts.append(_status("warn", "No post-quantum key exchange (X25519MLKEM768, RFC 10024) — traffic recorded "
                                 "today can be decrypted once its key exchange is broken",
                                 check="Post-quantum key exchange"))
        elif po == "not_offered_p256":
            parts.append(_status("warn", "No post-quantum key exchange (X25519MLKEM768, RFC 10024), and your server "
                                 "picks P-256, which has a newly reported weakness — traffic recorded today can be "
                                 "decrypted once its key exchange is broken",
                                 sub_lines=["Offered P-384, X25519 and P-256, in the order Firefox now uses"],
                                 check="Post-quantum key exchange"))
        elif po == "not_offered_x25519":
            parts.append(_status("warn", "No post-quantum key exchange (X25519MLKEM768, RFC 10024), and your server "
                                 "picks X25519 over P-384, which the NSA's December 2026 advisory leaves out",
                                 sub_lines=["Offered P-384, X25519 and P-256, in the order Firefox now uses"],
                                 check="Post-quantum key exchange"))
        # 3.5.67: secure renegotiation (RFC 5746).
        from .audit_checks import reneg_outcome
        ro = _decided("Secure renegotiation", lambda: reneg_outcome(legacy)) if legacy else None
        if ro == "secure":
            parts.append(_status("pass", "Secure renegotiation confirmed in TLS 1.2 (RFC 5746)",
                                 check="Secure renegotiation"))
        elif ro == "insecure":
            parts.append(_status("warn", "Secure renegotiation not confirmed in TLS 1.2 (RFC 5746) — someone in the "
                                 "network path may be able to inject data into visitors' connections (CVE-2009-3555)",
                                 check="Secure renegotiation"))
        # 4.1.13: the extended master secret, and SHA-1 or MD5 handshake signatures.
        from .audit_checks import ems_outcome, sha1_sig_outcome, ct_outcome
        for label, fn, sub in (
                ("Extended master secret", ems_outcome, None),
                ("TLS 1.2 SHA-1 signatures", sha1_sig_outcome,
                 [f"Signed with {legacy['sha1_sig_alg']}"] if legacy.get("sha1_sig_alg") else None)):
            line = _rubric_status(label, _decided(label, lambda fn=fn: fn(legacy)), sub_lines=sub)
            if line:
                parts.append(line)

        ko = _decided("Certificate key size", lambda: _cert_key_outcome(tls))               # 3.7.4
        so = _decided("Certificate signature", lambda: _cert_sig_outcome(tls))
        kind, bits, sig = tls.get("cert_key_type"), tls.get("cert_key_bits"), tls.get("cert_sig_alg") or "?"
        key = f"{kind} {bits}-bit" if bits else str(kind)
        if tls.get("cert_key_curve"):
            key = f"{key} ({tls['cert_key_curve']})"
        if ko == "weak_key":
            parts.append(_status("fail", f"Certificate key {key} — below 2048-bit RSA or 256-bit EC; an attacker who "
                                 "factors it can impersonate your site",
                                 check="Certificate key size"))
        elif ko == "p256":
            parts.append(_status("warn", f"Certificate key {key} — P-256 has a newly reported weakness; request a "
                                 "P-384 or RSA 3072-bit key at your next renewal",
                                 check="Certificate key size"))
        elif ko:
            parts.append(_status("pass", f"Certificate key {key}", check="Certificate key size"))
        if so == "weak_signature":
            parts.append(_status("fail", f"Certificate signed with {sig} — SHA-1 and MD5 signatures can be forged, and "
                                 "browsers reject them",
                                 check="Certificate signature"))
        elif so:
            parts.append(_status("pass", f"Certificate signed with {sig}", check="Certificate signature"))
        # 3.5.65: P-256 CA keys, which browsers distrust from March 15, 2027.
        from .audit_checks import ca_key_outcome
        cao = _decided("Certificate CA key", lambda: ca_key_outcome(tls))                     # 3.7.4
        ca_p256 = [k["name"] for k in tls.get("ca_keys") or [] if k.get("curve") == "P-256"]
        if cao == "p256":
            parts.append(_status("warn", f"P-256 key in your certificate's chain ({', '.join(ca_p256)}) — browsers "
                                 "stop trusting these chains on March 15, 2027, and visitors will see a "
                                 "full-page warning instead of your site",
                                 sub_lines=["Get a replacement certificate from a CA that uses P-384 or RSA"],
                                 check="Certificate CA key"))
        elif cao == "ok":
            parts.append(_status("pass", "No P-256 key among the certificate authorities in your chain",
                                 check="Certificate CA key"))
        # 3.5.90: the browser root store, a wildcard name, DHE groups.
        from .audit_checks import chrome_trust, wildcard_cert_outcome, dhe_outcome
        cto, croot, ccut = chrome_trust(tls)
        line = _rubric_status("Certificate in browser root store", cto, sub_lines=[s for s in (
            f"Chain ends at {tls.get('chain_root_name')}" if tls.get("chain_root_name") else None,
            f"Browsers trust {croot} for certificates issued up to {ccut}; this one's earliest SCT is "
            f"{tls.get('cert_earliest_sct')}" if cto == "distrusted" else None) if s])
        if line:
            parts.append(line)
        n = tls.get("cert_sct_logs")                                                              # 4.1.13
        line = _rubric_status("Certificate Transparency",
                              _decided("Certificate Transparency", lambda: ct_outcome(tls)),
                              sub_lines=None if n is None else
                              [f"Embedded timestamps from {n} log{'' if n == 1 else 's'}"])
        if line:
            parts.append(line)
        line = _rubric_status("Wildcard certificate", _decided("Wildcard certificate", lambda: wildcard_cert_outcome(tls)),
                              sub_lines=[n for n in tls.get("cert_san_names") or [] if str(n).startswith("*.")][:5]
                              or None)
        if line:
            parts.append(line)
        do = _decided("DHE key exchange", lambda: dhe_outcome(legacy)) if legacy else None
        line = _rubric_status("DHE key exchange", do, sub_lines=[
            f'{legacy.get("dhe_suite") or "DHE"}, {legacy["dhe_bits"]}-bit group'] if legacy and legacy.get("dhe_bits")
            else None)
        if line:
            parts.append(line)

        names_match = tls.get("cert_names_match")
        san_names   = tls.get("cert_san_names", []) or []
        audit_domain_lc = (data.audit_domain or "").lower()

        if names_match is True:
            covering = [n for n in san_names
                        if n == audit_domain_lc
                        or (n.startswith("*.") and audit_domain_lc.endswith("." + n[2:]))]
            note = ([f"Matched by: {', '.join(covering)}"]
                    if covering else None)
            parts.append(_status("pass", "Certificate name matches your domain",
                                 note_lines=note, check="Certificate name match"))
        elif names_match is False:
            from .audit_checks import cert_covers_other_form
            other_form = _decided("Certificate name match", lambda: "other_form_only" if cert_covers_other_form(
                data.audit_domain, san_names) else "no_match") == "other_form_only"            # 3.7.4
            parts.append(_status("fail",
                f"Certificate name mismatch — it doesn't cover {data.audit_domain}"
                + (" (browsers hide this, but apps, scripts and email scanners fail)" if other_form
                   else ", so browsers block your site with a full-page warning"),
                note_lines=_mismatch_notes(data, san_names), check="Certificate name match"))

        lifetime = tls.get("cert_lifetime_days")
        issued   = tls.get("cert_issued",  "")
        expires  = tls.get("cert_expires", "")
        if lifetime is not None:
            date_note = [f"Issued:  {issued}", f"Expires: {expires}"]
            if _decided("Certificate lifetime", lambda: "short_lived" if lifetime <= _CERT_LIFETIME_MAX_DAYS
                        else "long_lived") == "short_lived":                                    # 3.7.4
                parts.append(_status("pass",
                    f"Certificate lifetime: {lifetime} days — automated issuance likely",
                    note_lines=date_note, check="Certificate lifetime"))
            else:
                parts.append(_status("warn",
                    f"Certificate lifetime: {lifetime} days — usually a sign of manual renewal; the maximum drops to "
                    "100 days in March 2027 and 47 days in March 2029 (CA/B Forum SC081v3)",
                    note_lines=date_note, check="Certificate lifetime"))

        renewal = _cert_renewal_text(tls)
        if renewal:
            parts.append(_status(renewal[0], renewal[1], check="Certificate renewal"))

        cv_outcome = _outcome("Cert covers www variant")
        if cv_outcome == "covers":
            parts.append(_status("pass",
                f"{cert_var.get('host') or 'The other form of your name'} has a certificate that covers it",
                check="Cert covers www variant"))
        elif cv_outcome == "missing_variant":
            missing = cert_var.get("missing", []) or []
            parts.append(_status("warn",
                f"{', '.join(missing)} has a certificate that doesn't cover it — visitors who type that name can get a "
                "certificate warning, and apps and scripts fail", check="Cert covers www variant"))

        elif cv_outcome in ("expired", "untrusted"):                                          # 4.1.24
            parts.append(_rubric_status("Cert covers www variant", cv_outcome,
                                        sub_lines=[f"{cert_var.get('host')}: {cert_var.get('error')}"]))

        rc = r.get("redirecting_cert") or {}
        if _outcome("Redirecting domain certificate"):
            parts.append(_rubric_status("Redirecting domain certificate", _outcome("Redirecting domain certificate"),
                                        sub_lines=[f"{rc.get('host')}: {rc['error']}"] if rc.get("error") else None))

        # Chain completeness — only emit a row when both chains were read.
        # When either couldn't be (chain_status='unsupported') stay silent
        # rather than adding a confusing "we couldn't check" line.
        cs = tls.get("chain_status")
        sent = tls.get("chain_sent_count")
        ver_n = tls.get("chain_verified_count")
        if cs == "complete":
            parts.append(_status("pass",
                f"Server sends complete certificate chain (sent {sent}, verified {ver_n})", check="Cert chain completeness"))
        elif cs == "incomplete":
            parts.append(_status("warn",
                (f"Incomplete chain: your server didn't send {tls['chain_missing']}, which issued its certificate — "
                 "browsers usually " if tls.get("chain_missing") else
                 f"Incomplete chain: your server sent {sent} certificate(s) but {ver_n} were needed — browsers usually ") +
                "recover, but apps, scripts and some devices fail to connect (RFC 8446 §4.4.2)",
                note_lines=_OneNote([
                    "Install the CA's full chain file: your certificate plus every intermediate.",
                ]), check="Cert chain completeness"))

    if not tls.get("error"):
        kv_pairs = []
        if tls.get("cert_issuer"):
            kv_pairs.append(("Issuer", _expand_cert_issuer(tls["cert_issuer"])))
        if tls.get("cert_issued"):
            kv_pairs.append(("Issued", tls["cert_issued"]))
        if tls.get("cert_expires"):
            kv_pairs.append(("Expires", tls["cert_expires"]))
        if tls.get("cert_lifetime_days") is not None:
            kv_pairs.append(("Lifetime", f"{tls['cert_lifetime_days']} days"))
        if kv_pairs:
            parts.append("")
            parts.append("")
            parts.append(_subheading("Certificate (CA/Browser Forum Baseline Requirements)"))
            parts.append("")
            parts.append(_kv(kv_pairs))

        san = tls.get("cert_san_names") or []
        if san:
            parts.append("")
            parts.append(_code_list(f"SAN names ({len(san)}):", san))

    return "\n".join(parts)


# ── Detailed sections: HTTP ──────────────────────────────────────────────────

def _render_http_section(data):
    r = data.results
    redirect    = r.get("redirect", {}) or {}
    http_redir  = r.get("http_redirect", {}) or {}
    hv          = r.get("http_version", {}) or {}
    server      = r.get("server_header", {}) or {}

    if not redirect and not http_redir and not hv:
        return ""

    parts = ["", _heading("HTTP (RFC 9113, 9114)"), ""]
    parts.extend(_section_explanation_lines("http"))

    elapsed = redirect.get("elapsed_ms")
    if elapsed is not None:
        if elapsed <= 200:
            sev = "pass"
        elif elapsed <= 1000:
            sev = "warn"
        else:
            sev = "fail"
        parts.append(_status(sev,
            f"Response time: {round(elapsed):,} ms",
            note_lines=["Includes DNS + TCP + TLS handshake — not a pure HTTP RTT"]))

    # 3.5.36: the first redirect from http://, where the rule applies.
    hr_fh = r.get("http_redirect", {}) or {}
    first_hop = hr_fh.get("first_hop_url")
    # 3.5.73: "http:// redirects to HTTPS" once, first; the first-hop and
    # permanence lines below then say only what they add.
    redirects_ok = hr_fh.get("status") == "https_only"
    if redirects_ok:
        final = hr_fh.get("final_url") or ""
        parts.append(_status("pass", "http:// redirects to HTTPS" + (f" (ends at {final})" if final else ""),
                             check="HTTP→HTTPS redirect"))
    if first_hop and hr_fh.get("status") == "https_only":
        from .audit_checks import first_hop_ok
        asked = hr_fh.get("start_host") or data.audit_domain
        if first_hop_ok(hr_fh, data.audit_domain):
            parts.append(_status("pass", f"The first redirect goes to HTTPS on the same host ({first_hop})",
                                 check="Redirect first-hop hygiene"))
        else:
            same_host = urlparse(first_hop).hostname == asked
            over_https = first_hop.startswith("https://")
            how = ("plain HTTP" if same_host else "another host" if over_https
                   else "another host, over plain HTTP")
            parts.append(_status("warn", f"First redirect from http://{asked} goes to {first_hop} ({how})",
                                 note_lines=[f"So {asked} never sends its HSTS header, and every visit that starts "
                                             f"by typing it begins over plain HTTP (RFC 6797 §7.2: redirect "
                                             f"http://{asked} to https://{asked} first)."],
                                 check="Redirect first-hop hygiene"))
    # 3.5.62: permanent or temporary (RFC 9110 §15.4).
    from .audit_checks import redirect_permanence_outcome
    perm = _decided("HTTPS redirect permanent", lambda: redirect_permanence_outcome(hr_fh))     # 3.7.4
    codes = ", ".join(str(c) for c in hr_fh.get("redirect_codes") or [])
    if perm == "permanent":
        parts.append(_status("pass", f"The redirect is permanent ({codes})" if redirects_ok
                             else f"http:// redirects to HTTPS permanently ({codes})", check="HTTPS redirect permanent"))
    elif perm == "temporary":
        parts.append(_status("warn", f"http:// redirects to HTTPS with a temporary redirect ({codes}) — browsers and "
                             "search engines keep going to http:// first instead of remembering HTTPS (RFC 9110 §15.4)",
                             check="HTTPS redirect permanent"))

    # ── www and apex unified (1.1) ───────────────────────────────────────────
    wau = r.get("www_apex_unified", {}) or {}
    wau_outcome = wau.get("outcome")
    if wau_outcome in ("unified", "canonical", "split") or (
            wau_outcome != "half_missing" and wau.get("apex_resolves") is True and wau.get("www_resolves") is True):
        # 3.5.10: its own check; "unified" below is only rated when this passes.
        parts.append(_status("pass",
            f"{wau.get('apex_host') or 'Apex'} and {wau.get('www_host') or 'www'} both have DNS records",
            check="www and apex resolve"))
    if wau_outcome == "unified":
        apex_h = wau.get("apex_host", "")
        www_h  = wau.get("www_host", "")
        final = wau.get("apex_final") or wau.get("www_final")
        where = f"both land on {final}" if final else f"{apex_h} \u2194 {www_h}"
        parts.append(_status("pass",
            f"Your bare and www names lead to the same site ({where})", check="www and apex unified"))
    elif wau_outcome == "canonical":
        apex_h = wau.get("apex_host", "")
        www_h  = wau.get("www_host", "")
        parts.append(_status("pass",
            f"Apex and www both serve the site; both pages name {wau.get('canonical_host')} as canonical",
            note_lines=["MDN accepts this as well as a redirect: <link rel=\"canonical\"> on "
                        f"{apex_h} and {www_h} points at the same address"],
            check="www and apex unified"))
    elif wau_outcome == "split":
        apex_h = wau.get("apex_host", "")
        www_h  = wau.get("www_host", "")
        canon = [f"{h} names {c}" for h, c in ((apex_h, wau.get("apex_canonical")),
                                                (www_h, wau.get("www_canonical"))) if c]
        parts.append(_status("fail",
            f"{apex_h} and {www_h} serve separate pages and neither redirects to the other \u2014 search engines "
            f"see two copies, and visitors can land on different versions", check="www and apex unified",
            note_lines=[("rel=canonical: " + "; ".join(canon) + " (both pages must name the same one)")
                        if canon else "Neither page names a canonical address (rel=canonical)"]))
    elif wau_outcome == "half_missing":
        missing = wau.get("missing_side")
        if missing == "apex":
            apex_h = wau.get("apex_host", "")
            www_h  = wau.get("www_host", "")
            parts.append(_status("fail",
                f"{apex_h} has no address records (A or AAAA) \u2014 visitors who type it without www get a DNS "
                f"error (the website and TLS were audited at {www_h} instead)", check="www and apex resolve"))
        else:  # "www"
            apex_h = wau.get("apex_host", "")
            www_h  = wau.get("www_host", "")
            parts.append(_status("fail",
                f"{www_h} has no address records (A or AAAA) \u2014 visitors who type www get a DNS error",
                check="www and apex resolve"))
    # wau_outcome == "not_scored" or missing: no row emitted

    http3       = server.get("http3_advertised")
    alt_svc_val = server.get("alt_svc")
    hv_ver      = hv.get("version")
    # 3.7.4: the rating's outcome; it rates any version but HTTP/2 and /3
    # as http1, where this section used to say nothing for HTTP/1.0.
    hv_o = _decided("HTTP version", lambda: "http3" if http3 else "http2" if hv_ver == "HTTP/2" else
                    "http1" if hv_ver == "HTTP/1.1" else None)
    if hv_o == "http3":
        alt_note = [f"Alt-Svc: {alt_svc_val}"] if alt_svc_val else None
        parts.append(_status("pass", "HTTP/3 advertised", note_lines=alt_note, check="HTTP version"))
    elif hv_o == "http2":
        parts.append(_status("warn", "HTTP/2 supported, HTTP/3 not advertised — visitors on mobile and high-latency "
                             "connections miss the faster version (RFC 9114)", check="HTTP version"))
    elif hv_o == "http1":
        parts.append(_status("fail",
            f"{hv_ver or 'HTTP/1.1'} only — slower for visitors, and where a proxy or CDN uses HTTP/1.1 behind it too, open to "
            "request smuggling (desync)", check="HTTP version"))
    elif hv.get("error"):
        parts.append(_status("info",
            f"HTTP version check failed: {hv['error']}", check="HTTP version"))
    # 3.5.60: compression (RFC 9110 §8.4).
    from .audit_checks import compression_outcome
    comp = _decided("Compression", lambda: compression_outcome(server))                         # 3.7.4
    if comp == "compressed":
        parts.append(_status("pass", f"Your home page is sent compressed ({server.get('content_encoding')})",
                             check="Compression"))
    elif comp == "uncompressed":
        parts.append(_status("warn", f"Your home page ({server.get('body_bytes') // 1024} KB) is sent without "
                             "compression — it downloads more slowly, especially on mobile connections",
                             check="Compression"))
    # 3.5.73: requests the site dropped during the audit.
    from .audit_checks import reliability_text
    rel = r.get("connection_reliability") or {}
    if rel.get("status") in ("ok", "some_dropped", "most_dropped") and (r.get("tls") or {}).get("version"):
        sev = {"ok": "pass", "some_dropped": "warn", "most_dropped": "fail"}[rel["status"]]
        failed = [f"{f['label']}: {f['text']}" for f in rel.get("failed_by_label") or []]
        parts.append(_status(sev, reliability_text(r, rel["status"]), sub_lines=failed or None,
                             check="Connection reliability"))
    parts += _default_lines("Connection reliability")                                          # 3.7.6

    # 3.4: HTTPS (SVCB) DNS record, RFC 9460.
    https_rr = r.get("https_rr") or {}
    if https_rr.get("present"):
        extra = []
        if https_rr.get("alpn"):
            extra.append("alpn " + ",".join(https_rr["alpn"]))
        if https_rr.get("ech"):
            extra.append("Encrypted ClientHello key")
        parts.append(_status("pass", "HTTPS DNS record published" + (f" ({'; '.join(extra)})" if extra else ""),
                             check="HTTPS DNS record"))
        # 3.5.67: Encrypted Client Hello (RFC 9849, RFC 9848).
        if https_rr.get("ech"):
            parts.append(_status("pass", "Encrypted Client Hello key published (RFC 9849)", check="Encrypted Client Hello"))
        else:
            parts.append(_status("info", "No Encrypted Client Hello key (RFC 9849) — optional; networks in between can "
                                 "see which site your visitors open", check="Encrypted Client Hello"))
    elif https_rr.get("present") is False:
        parts.append(_status("info", "No HTTPS DNS record (RFC 9460) — optional; browsers learn your site's HTTPS and "
                             "HTTP/3 support only after connecting", check="HTTPS DNS record"))

    hr_status = http_redir.get("status")
    hr_detail = http_redir.get("detail", "")
    # http_redir.detail starts with the same phrase as the body (e.g.
    # "http:// redirects to HTTPS (final: ...)") because it's also
    # consumed by the terminal renderer where the duplication isn't
    # visible. For the report, slice off any leading prefix that
    # duplicates the body so the note shows only its supplemental info.
    def _trim_redundant_prefix(detail, *prefixes):
        for p in prefixes:
            if detail.startswith(p):
                rest = detail[len(p):].lstrip(" -—:(")
                rest = rest.rstrip(")")
                return rest if rest else None
        return detail or None

    if hr_status == "https_only":
        pass                                    # 3.5.73: shown first, above
    elif hr_status == "https_downgrade":
        # 3.5.36
        parts.append(_status("fail", "HTTPS redirects back to plain HTTP — visitors end up on an unencrypted page "
                             "anyone on the network can read or change",
                             note_lines=[hr_detail, f"Verify with: curl -sIL https://{data.audit_domain}"],
                             check="HTTP→HTTPS redirect"))
    elif hr_status == "http_available":
        verify = f"Verify with: curl -v http://{data.audit_domain}"
        trimmed = _trim_redundant_prefix(hr_detail, "Page is accessible over plain HTTP")
        notes = []
        if trimmed:
            notes.append(trimmed)
        notes += _preload_notes(data.results)
        notes += _page_moves_notes(http_redir)
        notes.append(verify)
        parts.append(_status("fail",
            "Your site is served over plain HTTP without a redirect to HTTPS — anyone on the network can read or change "
            "those pages (RFC 6797 §7.2)",
            note_lines=notes, check="HTTP→HTTPS redirect"))
    elif hr_status == "challenge":
        # 3.5.94: a bot check, not the site.
        notes = [f"Page title: {http_redir['page_title']}"] if http_redir.get("page_title") else []
        notes.append(f"Verify with: curl -v http://{data.audit_domain}")
        parts.append(_status("info",
            f"Not checked — port 80 answered with a bot check ({http_redir.get('challenge')}), not your site. "
            "The check page itself is sent unencrypted",
            note_lines=notes, check="HTTP→HTTPS redirect"))
    elif hr_status == "http_error":
        sc = http_redir.get("status_code", "")
        verify = f"Verify with: curl -v http://{data.audit_domain}"
        # Port 80 returned 4xx/5xx without redirecting. Treated as a pass
        # because the security outcome (no plaintext content) is achieved.
        parts.append(_status("pass",
            f"Plain HTTP doesn't serve your site (status {sc} from http://{data.audit_domain})",
            note_lines=[verify], check="HTTP→HTTPS redirect"))
    elif hr_status == "no_answer":
        # 3.5.32: connected, but no answer in time: not "not reachable".
        parts.append(_status("info",
            "HTTP port 80 accepted the connection but did not answer in time",
            note_lines=[f"Verify with: curl -v http://{data.audit_domain}"], check="HTTP→HTTPS redirect"))
    elif hr_status == "unreachable":
        # 3.4.5: the detail often repeats the headline word for word.
        same = (hr_detail or "").strip().rstrip(".").lower() == "http port 80 not reachable"
        notes = [hr_detail] if hr_detail and not same else None
        parts.append(_status("info",
            "HTTP port 80 not reachable",
            note_lines=notes, check="HTTP→HTTPS redirect"))

    # 3.5.87: the other form of the name (with or without www).
    hro = data.results.get("http_redirect_other") or {}
    if hro.get("status") in ("https_only", "http_error", "http_available", "challenge") \
            and hr_status not in ("http_available", "https_downgrade"):
        other = hro.get("host")
        if hro["status"] == "https_only":
            line = _status("pass", f"http://{other} redirects to HTTPS too ({hro.get('final_url')})",
                           check="HTTP→HTTPS on www and apex")
        elif hro["status"] == "http_error":
            line = _status("pass", f"Plain HTTP doesn't serve your site on {other} either "
                           f"(status {hro.get('status_code')})", check="HTTP→HTTPS on www and apex")
        elif hro["status"] == "challenge":
            line = _status("info", f"Not checked — port 80 on {other} answered with a bot check "
                           f"({hro.get('challenge')}), not your site", note_lines=[f"Verify with: curl -v http://{other}"],
                           check="HTTP→HTTPS on www and apex")
        else:
            line = _status("fail", f"{other} serves your site over plain HTTP without a redirect to HTTPS — "
                           "visitors who type it get a page anyone on the network can read or change "
                           "(RFC 6797 §7.2)",
                           note_lines=_preload_notes(data.results) + _page_moves_notes(hro)
                           + [f"Verify with: curl -v http://{other}"],
                           check="HTTP→HTTPS on www and apex")
        parts.append(line)

    return "\n".join(parts)


# ── Detailed sections: HSTS ──────────────────────────────────────────────────

def _render_hsts_section(data):
    hsts = data.results.get("hsts", {}) or {}
    if not hsts:
        return ""
    from .audit_checks import hsts_ignored

    parts = ["", _heading("HSTS (RFC 6797)"), ""]
    parts.extend(_section_explanation_lines("hsts"))

    if hsts.get("error"):
        parts.append(_status("info",
            f"Could not fetch HTTPS response: {hsts['error']}", check="HSTS"))
    elif _decided("HSTS", lambda: "no_max_age" if hsts_ignored(hsts) else
                  "ok" if hsts.get("present") else "missing").removesuffix("_login") in ("missing", "no_max_age"):
        # 3.5.90: worse on a page that asks for a password.
        from .audit_checks import page_has_password
        login = ["Your page has a password field — this is what an attacker on the network is after"] \
            if page_has_password(data.results) else None
        # 4.1.22: a header that's there but protects no one is named as such.
        what = ("Strict-Transport-Security has no valid max-age, so browsers ignore it" if hsts_ignored(hsts)
                else "Strict-Transport-Security has max-age=0, which turns HSTS off" if hsts.get("present")
                else "Strict-Transport-Security header not set")
        parts.append(_status("fail", f"{what} — a visitor's first plain-HTTP request "
                             "can be intercepted, and they can be kept on an unencrypted copy of your site (RFC 6797)",
                             sub_lines=login, check="HSTS"))
    else:
        parts.append(_status("pass", "Strict-Transport-Security header present", check="HSTS"))

        ma = hsts.get("max_age")
        # 4.1.4: one year passes, six months to a year is Low, less is Medium.
        year, half = _hsts_thresholds()
        if ma >= year:
            days = ma // 86400
            parts.append(_status("pass",
                f"max-age={int(ma):,} ({days} days)", check="HSTS max-age"))
        elif ma >= half:
            days = ma // 86400
            parts.append(_status("warn",
                f"max-age={int(ma):,} ({days} days) — under one year, the preload list's minimum",
                check="HSTS max-age"))
        else:
            days = ma // 86400
            parts.append(_status("warn",
                f"max-age={int(ma):,} ({days} days) — under six months, so browsers "
                "forget it between visits", check="HSTS max-age"))

        if hsts.get("includes_subdomains"):
            parts.append(_status("pass", "includeSubDomains set", check="HSTS includeSubDomains"))
        else:
            parts.append(_status("warn", "includeSubDomains not set — a plain-HTTP subdomain can be used to plant "
                                 "cookies for your site (RFC 6797 §6.1.2)", check="HSTS includeSubDomains"))

    if hsts.get("preload_error") and hsts.get("preloaded") is None:
        parts.append(_status("info",
            f"Preload list check failed: {hsts['preload_error']}", check="HSTS preload"))
    elif hsts.get("preloaded"):
        parts.append(_status("pass", "Domain is on the HSTS preload list", check="HSTS preload"))
    elif hsts.get("preload_status") == "pending":
        # Submitted to hstspreload.org AND accepted, waiting for browsers'
        # next releases. Distinct from the bare preload-directive case below.
        parts.append(_status("warn",
            "HSTS preload submission pending \u2014 accepted by hstspreload.org, "
            "waiting for browsers' next releases to include it (typically 2\u20133 months)", check="HSTS preload"))
    elif hsts.get("present") and hsts.get("preload_directive") and not _hsts_preload_ready(hsts):
        parts.append(_status("info",
            "preload directive present, but the header does not qualify for the preload list yet",
            note_lines=["hstspreload.org needs max-age of at least 31536000 (one year) and includeSubDomains"],
            check="HSTS preload"))
    elif hsts.get("present") and hsts.get("preloaded") is False and not _hsts_preload_ready(hsts):
        parts.append(_status("info", "Not on the HSTS preload list (fix your HSTS header first)",
                             check="HSTS preload"))
    elif hsts.get("present") and hsts.get("preload_directive"):
        parts.append(_status("warn",
            "preload directive present in header but domain not submitted to "
            "hstspreload.org", check="HSTS preload", note_lines=_HSTS_PRELOAD_STEPS))
    elif hsts.get("present") and hsts.get("preloaded") is False:
        parts.append(_status("warn", "Not on the HSTS preload list — a browser's first visit to your site isn't "
                             "protected", check="HSTS preload",
                             note_lines=_HSTS_PRELOAD_STEPS))

    # 3.5.86: the other form of the name (www, or the bare domain).
    from .audit_checks import hsts_other_form, hsts_other_form_outcome
    other_o = _decided("HSTS on www and apex", lambda: hsts_other_form_outcome(data.results))    # 3.7.4
    if other_o:
        other, header = hsts_other_form(data.results)
        if other_o == "sent":
            parts.append(_status("pass", f"{other} sends HSTS too", sub_lines=[header], check="HSTS on www and apex"))
        elif other_o == "covered":
            parts.append(_status("pass", f"Your includeSubDomains covers {other}", check="HSTS on www and apex"))
        else:
            parts.append(_status("warn", f"{other} doesn't send HSTS — visitors who type it can be kept on an "
                                 "unencrypted copy of your site (RFC 6797 §8.1)", check="HSTS on www and apex"))

    # 3.5.80: the preload status kept from an earlier audit.
    if hsts.get("preload_cached_at"):
        from .audit_checks import cached_text
        parts.append(_para(f"Preload status: hstspreload.org, {cached_text(hsts['preload_cached_at'], 'checked')}.",
                           4))

    if hsts.get("present") and hsts.get("header"):     # 3.9.0: was "raw", which no HSTS result had
        parts.append("")
        parts.append(_raw_value("Raw header:", hsts["header"]))

    return "\n".join(parts)


# ── Detailed sections: Server / Technology Disclosure ───────────────────────

def _render_server_disclosure_section(data):
    r = data.results
    srv = r.get("server_header", {}) or {}
    os_eol = r.get("os_eol") or {}

    if not srv and not os_eol:
        return ""

    parts = ["", _heading("SERVER & TECHNOLOGY DISCLOSURE (OWASP information leakage)"), ""]
    parts.extend(_section_explanation_lines("server_disclosure"))

    if srv.get("error"):
        # 3.5.73: the TLS connection may well have worked; the page didn't come back.
        from .audit_checks import _plain_error
        parts.append(_para(f"Couldn't fetch your home page ({_plain_error(srv['error'])}), so the server and security "
                           "headers couldn't be checked.", 4))
        return "\n".join(parts)

    val = srv.get("server")
    try:
        from .audit_checks import classify_server
        kind = classify_server(val, srv.get("cdn"))
    except Exception:
        kind = "unknown"
    cdn = srv.get("cdn")

    if kind == "absent":
        parts.append(_status("pass", "Server header not present" + (f" (behind {cdn})" if cdn else ""),
                             check="Server header"))
    elif kind == "good_proxy":
        parts.append(_status("pass",
            f"Server: {val} — reverse proxy / CDN" + (f" ({cdn})" if cdn else ""), check="Server header"))
    elif kind == "origin_with_version":
        parts.append(_status("fail",
            f"Server: {val} — reveals your software and version, so attackers can match it to known "
            "vulnerabilities (RFC 9110 §10.2.4)", check="Server header"))
    elif kind == "origin_no_version":
        parts.append(_status("warn",
            f"Server: {val} — names your web server software (no version)", check="Server header"))
    else:
        if val:
            parts.append(_status("warn",
                f"Server: {val} — server technology disclosed", check="Server header"))

    if srv.get("x_powered_by"):
        parts.append(_status("fail",
            f"X-Powered-By: {srv['x_powered_by']} — reveals the technology behind your site, so attackers can match "
            "it to known vulnerabilities", check="X-Powered-By absent"))
    else:
        parts.append(_status("pass", "X-Powered-By header not present", check="X-Powered-By absent"))
    # 3.5.62: debugging headers.
    if "debug_headers" in srv:
        dbg = srv.get("debug_headers") or {}
        if dbg:
            parts.append(_status("fail", "Your home page sends debugging headers — a debugging tool appears to be on in "
                                 "production, which can expose requests, configuration and secrets",
                                 sub_lines=[f"{k}: {v}" for k, v in dbg.items()], check="Debug headers"))
        else:
            parts.append(_status("pass", "No debugging headers", check="Debug headers"))

    # Server clock
    clock = r.get("clock", {}) or {}
    skew = clock.get("skew_seconds")
    clock_o = _decided("Server clock accuracy", lambda: clock.get("outcome"))                 # 3.7.5
    if clock_o == "in_sync":
        parts.append(_status("pass",
            f"Server clock in sync with UTC (skew: {skew:+.0f}s)", check="Server clock accuracy"))
    elif clock_o == "minor_skew":
        parts.append(_status("warn",
            f"Server clock skew: {skew:+.0f}s — small but noticeable", check="Server clock accuracy"))
    elif clock_o == "bad_skew":
        parts.append(_status("fail",
            f"Server clock skew: {skew:+.0f}s — can break sign-ins (OAuth, SAML), certificate checks and log matching",
            check="Server clock accuracy"))

    # OS detection
    os_findings   = (os_eol or {}).get("os_findings") or []
    tls_old_stack = (os_eol or {}).get("tls_old_stack")
    tls_signals   = (os_eol or {}).get("tls_signals") or []
    if os_findings or tls_old_stack or os_eol.get("error"):
        parts.append("")
        parts.append("")
        parts.extend(_subheading_with_explanation(
            "Operating system inference", "eol_os"))
        if os_eol.get("error"):
            parts.append(_status("info",
                f"OS detection error: {os_eol['error']}"))

        for finding in os_findings:
            os_name = finding.get("os", "?")
            ver     = finding.get("version") or ""
            ver_display = "" if ver in ("", "?") else ver
            display     = finding.get("name") or _OS_DISPLAY_NAMES.get(os_name, os_name)
            stack_label = f"{display} {ver_display}".rstrip()
            underlying  = finding.get("underlying_os")
            tls_note    = finding.get("tls_capability_note")
            eol_status  = finding.get("eol_status")

            if finding.get("source") == "server_header_iis":
                head = f"IIS {ver} → {underlying or stack_label}"
            else:
                head = stack_label

            # Notes carried on the finding: how the release was inferred, and
            # whether paid extended support is still on sale.
            extra_notes = list(finding.get("notes") or [])
            if tls_note:
                extra_notes.append(tls_note)
            if eol_status == "eol":
                date     = finding.get("eol_last_release", "")
                date_str = f" — EOL {date}" if date else " — end of life"
                via_str  = ""
                if underlying and stack_label != underlying:
                    via_str = f" (detected via {stack_label})"
                parts.append(_status("fail", f"{head}{date_str}{via_str}",
                                     note_lines=extra_notes or None, check=("EOL OS: " + os_name + ("" if ver in ("", "?") else " " + ver))))
            elif eol_status == "unknown":
                cands = finding.get("candidates") or []
                if cands:
                    hint = f" — release not determined (could be {' or '.join(cands)})"
                else:
                    hint = " — version not exposed in Server header" if not ver else ""
                parts.append(_status("info", f"{head}{hint}",
                                     note_lines=extra_notes or None, check=("EOL OS: " + os_name + ("" if ver in ("", "?") else " " + ver))))
            else:
                parts.append(_status("info", head,
                                     note_lines=extra_notes or None))

        if tls_old_stack and tls_signals:
            parts.append(_status("warn",
                f"Legacy TLS still negotiated: {', '.join(tls_signals)}",
                note_lines=["Corroborates old-stack hypothesis"]))

    # ── EOL server-side runtime (PHP / ASP.NET) ──────────────────────────────
    # Cross-references the disclosed X-Powered-By / Server / X-AspNet-Version
    # version against tech_eol.json. Only rendered when there's something to
    # say (an EOL runtime detected). The plain disclosure lines above already
    # cover the "version is revealed" finding; this subsection adds the
    # "and that version is end-of-life" dimension.
    tech_eol = r.get("tech_eol") or {}
    parts.extend(_eol_tech_block(
        [t for t in (tech_eol.get("techs") or []) if t.get("source") not in ("smtp_banner", "version_bind")],
        "End-of-life server software", "Server software support"))

    # Technology stack
    stack = srv.get("stack", []) or []
    if stack:
        seen = set()
        unique = []
        for item in stack:
            key = item.split(" ")[0].lower()
            if key not in seen:
                seen.add(key)
                unique.append(item)
        if unique:
            parts.append("")
            parts.append("")
            parts.append(_subheading("Technology stack"))
            parts.append("")
            parts.append(_items(unique, nested=False))

    return "\n".join(parts)


# ── Detailed sections: Versioned libraries ──────────────────────────────────

def _render_vulnerable_libraries_lines(data):
    """3.5.25: library versions with known vulnerabilities (retire.js data)."""
    vuln = (data.results.get("versioned_libs") or {}).get("vulnerable")
    if vuln is None:
        return []
    libs = vuln.get("libraries") or []
    if not libs:
        return [_status("pass", "No library version with a known vulnerability in the page's scripts",
                        check="Known-vulnerable libraries")]
    out = []
    for lib in libs:
        kind = "fail" if lib["worst"] == "high" else "warn"
        sub = [f'{x["severity"]}: {", ".join(x.get("cve") or []) or x.get("id") or "no identifier"}'
               + (f' — {x["summary"]}' if x.get("summary") else "") for x in lib["vulnerabilities"]]
        n = len(lib["vulnerabilities"])
        out.append(_status(kind, f'{lib["library"]} {lib["version"]}: {n} known vulnerabilit{"y" if n == 1 else "ies"}',
                           sub_lines=sub, check="Known-vulnerable libraries"))
    return out


def _render_kev_lines(data):
    """3.5.70: versions on CISA's Known Exploited Vulnerabilities list."""
    from .audit_checks import kev_matches
    m = kev_matches(data.results)
    if m is None:
        return []
    if not m["hits"]:
        return [_status("pass", f"No version on CISA's Known Exploited Vulnerabilities list ({len(m['checked'])} checked)",
                        sub_lines=m["checked"], check="Known exploited vulnerabilities")]
    out = []
    by_product = {}
    for h in m["hits"]:
        by_product.setdefault((h["product"], h["kind"]), []).append(h)
    for (product, _kind), hs in by_product.items():
        sub = [f'{h["cve"]}' + (f' — {h["name"]}' if h.get("name") else "") + f' (added {h["added"]}'
               + (", used in ransomware" if h.get("ransomware") else "") + ")" for h in hs]
        out.append(_status("fail", f"{product}: {len(hs)} vulnerabilit{'y' if len(hs) == 1 else 'ies'} attackers are "
                           "known to exploit (CISA KEV)", sub_lines=sub, check="Known exploited vulnerabilities"))
    return out


def _render_kev_section(data):
    """3.5.70: its own section, since it covers server software too."""
    lines = _render_kev_lines(data)
    if not lines:
        return ""
    return "\n".join(["", _heading("KNOWN EXPLOITED VULNERABILITIES (CISA KEV)"), "",
                      *_section_explanation_lines("kev"), *lines])


def _render_versioned_libraries_section(data):
    vlibs = (data.results.get("versioned_libs") or {}).get("libraries") or []
    # 3.7.6: the table below shows each end-of-life library's finding.
    _mentioned(*(f"EOL library: {l.get('library', '?')} {l.get('version', '?')}" for l in vlibs
                 if l.get("eol_status") == "eol"))
    vuln_lines = _render_vulnerable_libraries_lines(data)
    if not vlibs:
        if not vuln_lines:
            return ""
        return "\n".join(["", _heading("VERSIONED LIBRARIES (OWASP A06:2021 — vulnerable & outdated components)"), "",
                          *vuln_lines])

    parts = ["", _heading("VERSIONED LIBRARIES (OWASP A06:2021 — vulnerable & outdated components)"), ""]
    parts.extend(_section_explanation_lines("eol_libraries"))
    parts.append(_para(
        f"{len(vlibs)} client-side librar"
        f"{'y' if len(vlibs)==1 else 'ies'} detected in static HTML."
    ))
    parts.append("")

    # Compute column widths from the data.
    name_w = max(len(_LIB_DISPLAY_NAMES.get(l.get("library", ""))
                     or l.get("name") or l.get("library", ""))
                 for l in vlibs)
    ver_w = max(len(str(l.get("version", "?"))) for l in vlibs)
    name_w = max(name_w, len("Library"))
    ver_w  = max(ver_w,  len("Version"))

    if _md():
        rows = []
        for lib in vlibs:
            name = (_LIB_DISPLAY_NAMES.get(lib.get("library", ""))
                    or lib.get("name") or lib.get("library", ""))
            ver = str(lib.get("version", "?"))
            if lib.get("eol_status") == "eol":
                rows.append((name, ver, "EOL", lib.get("eol_message") or "version is end-of-life"))
            elif lib.get("eol_status") == "unknown":
                rows.append((name, ver, "no data", "Library not in EOL database"))
            else:
                rows.append((name, ver, "in support", ""))
        parts.extend(_md_table(("Library", "Version", "Status", "Notes"), rows))
        parts += [""] + vuln_lines
        return "\n".join(parts)

    parts.append(f"    {'Library'.ljust(name_w)}   {'Version'.ljust(ver_w)}   Status     Notes")
    parts.append(f"    {'─' * name_w}   {'─' * ver_w}   ──────     ─────")
    for lib in vlibs:
        name = (_LIB_DISPLAY_NAMES.get(lib.get("library", ""))
                or lib.get("name") or lib.get("library", ""))
        ver  = str(lib.get("version", "?"))
        if lib.get("eol_status") == "eol":
            msg = lib.get("eol_message") or "version is end-of-life"
            parts.append(f"    {name.ljust(name_w)}   {ver.ljust(ver_w)}   EOL        {msg}")
        elif lib.get("eol_status") == "unknown":
            parts.append(f"    {name.ljust(name_w)}   {ver.ljust(ver_w)}   no data    Library not in EOL database")
        else:
            parts.append(f"    {name.ljust(name_w)}   {ver.ljust(ver_w)}   in support")

    parts += [""] + vuln_lines
    return "\n".join(parts)


# ── Detailed sections: Browser security headers ──────────────────────────────

def _render_browser_security_headers_section(data):
    r = data.results
    srv = r.get("server_header", {}) or {}

    if srv.get("error") or not srv:
        return ""

    parts = ["", _heading("BROWSER SECURITY HEADERS (W3C / OWASP secure-headers)"), ""]
    parts.extend(_section_explanation_lines("security_headers"))

    csp_q      = srv.get("csp_quality")
    csp_a      = r.get("csp_analysis", {}) or {}
    csp_header = srv.get("csp")

    if csp_q == "present":
        # 3.7.1: PASS only when script-src passes; its own line below says why not.
        parts.append(_status("pass" if _rated("CSP script-src safety") == "pass" else "info",
                             "Content-Security-Policy set", check="CSP script-src safety"))
    elif csp_q == "permissive":
        parts.append(_status("warn",
            "Content-Security-Policy present but appears permissive (wildcard src detected)"))
    elif srv.get("csp_report_only"):
        parts.append(_status("fail",
            "Content-Security-Policy-Report-Only only — browsers report violations but block nothing, so your "
            "visitors aren't protected from injected scripts (CSP Level 3)",
            check="CSP script-src safety"))
    else:
        parts.append(_status("warn", "Content-Security-Policy not set — a script injected into your page runs with "
                             "full access to your visitors' sessions", check="CSP script-src safety"))
    # 3.5.51: each point once — the Report-Only and clickjacking lines below
    # repeated the ones above.
    said_report_only = bool(srv.get("csp_report_only")) and csp_q not in ("present", "permissive")
    said_no_framing = False

    if csp_a.get("present"):
        sso = csp_a.get("script_src_outcome")
        if sso == "strict":
            parts.append(_status("pass",
                "CSP script-src: strict (nonce/hash + 'strict-dynamic')", check="CSP script-src safety"))
        elif sso == "nonce_or_hash":
            parts.append(_status("pass",
                "CSP script-src: nonce/hash present", check="CSP script-src safety"))
        elif sso in ("short_nonce", "unsafe_eval", "nonce_under_128"):
            parts.append(_rubric_status("CSP script-src safety", sso))               # 4.1.13
        elif sso == "host_allowlist":
            parts.append(_status("warn",
                "CSP script-src: host allowlist — weaker than nonces or hashes, since any script on those hosts can run",
                check="CSP script-src safety"))
        elif sso == "unsafe_inline":
            parts.append(_status("fail",
                "CSP script-src: 'unsafe-inline' without a nonce or hash — a script injected into your page can run",
                check="CSP script-src safety"))
        elif sso == "wildcard_or_scheme":
            parts.append(_status("fail",
                "CSP script-src: wildcard or whole scheme — scripts from almost anywhere can run, so it gives little "
                "protection", check="CSP script-src safety"))

        oso = _decided("CSP object-src", lambda: csp_a.get("object_src_outcome"))           # 3.7.5
        if oso == "none_or_self":
            parts.append(_status("pass",
                "CSP object-src restricted ('none' or 'self')", check="CSP object-src"))
        elif oso == "unrestricted":
            parts.append(_status("fail",
                "CSP object-src unrestricted — <object> and <embed> can load scripts from anywhere",
                check="CSP object-src"))
        else:
            parts.append(_status("warn",
                "CSP object-src not restricted — injected <object> and <embed> can get around your script rules (set "
                "object-src 'none')",
                check="CSP object-src"))

        buo = _decided("CSP base-uri", lambda: csp_a.get("base_uri_outcome"))               # 3.7.5
        if buo == "set":
            parts.append(_status("pass",
                "CSP base-uri restricted (prevents <base> hijack)", check="CSP base-uri"))
        else:
            parts.append(_status("warn",
                "CSP base-uri missing — an injected <base> tag can make your page load its scripts from an attacker's "
                "server", check="CSP base-uri"))
        line = _rubric_status("CSP form-action", _decided("CSP form-action",
                                                          lambda: csp_a.get("form_action_outcome")))   # 3.5.90
        if line:
            parts.append(line)
        line = _rubric_status("CSP Trusted Types", csp_a.get("trusted_types_outcome"))  # 3.5.93
        if line:
            parts.append(line)
        cn = data.results.get("csp_nonce") or {}                                       # 4.1.13
        line = _rubric_status("CSP nonce reuse", _decided("CSP nonce reuse", lambda: cn.get("outcome")),
                              sub_lines=[f"Sent twice: {n}" for n in cn.get("repeated") or []] or None)
        if line:
            parts.append(line)
        if csp_a.get("policies"):
            parts.append(_status("info", f"{csp_a['policies']} policies in the Content-Security-Policy header — "
                                 "browsers enforce each, so each is judged on its own"))
        from .audit_checks import csp_delivery_outcome
        if _decided("CSP delivery", lambda: csp_delivery_outcome(data.results)) == "header":   # 3.7.5
            parts.append(_rubric_status("CSP delivery", "header"))

        fao     = csp_a.get("frame_ancestors_outcome")
        xfo_now = srv.get("x_frame_options")
        if fao == "set":
            parts.append(_status("pass", "CSP frame-ancestors restricted", check="Clickjacking protection"))
        elif not xfo_now:
            parts.append(_status("warn",
                "No clickjacking protection (no CSP frame-ancestors, no X-Frame-Options) — another site can show yours "
                "invisibly in a frame and trick visitors into clicking on it", check="Clickjacking protection"))
            said_no_framing = True

        if csp_a.get("enforcement_outcome") == "report_only" and not said_report_only:
            parts.append(_status("warn",
                "CSP is in Report-Only mode — browsers report violations but block nothing", check="CSP script-src safety"))

        for sev_csp, msg in csp_a.get("findings", []) or []:
            low = msg.lower()
            if any(s in low for s in (
                "missing object-src", "missing base-uri",
                "report-only", "wildcard '*'", "dangerous schemes",
                "'unsafe-inline' without",
            )):
                continue
            # 4.1.13: said by the script-src line above.
            if (sso == "short_nonce" and "nonce too short" in low) or (sso == "unsafe_eval" and "'unsafe-eval'" in low):
                continue
            sev_t = "fail" if sev_csp == "high" else "warn"
            parts.append(_status(sev_t, f"CSP: {msg}"))

    # X-Frame-Options
    xfo    = srv.get("x_frame_options")
    csp_fa = srv.get("csp_frame_ancestors", False)
    if csp_fa and xfo:
        xfo_first = xfo.split(",")[0].strip().upper()
        dupe = " — header sent multiple times" if "," in xfo else ""
        parts.append(_status("pass",
            f"X-Frame-Options: {xfo_first}{dupe}",
            note_lines=["frame-ancestors also set in CSP"], check="Clickjacking protection"))
    elif csp_fa:
        parts.append(_status("pass",
            "X-Frame-Options covered by CSP frame-ancestors", check="Clickjacking protection"))
    elif xfo:
        xfo_first = xfo.split(",")[0].strip().upper()
        if xfo_first in ("DENY", "SAMEORIGIN"):
            dupe = " — header sent multiple times" if "," in xfo else ""
            parts.append(_status("pass",
                f"X-Frame-Options: {xfo_first}{dupe}", check="Clickjacking protection"))
        else:
            parts.append(_status("warn",
                f"X-Frame-Options: {xfo} — unrecognized value, so browsers ignore it", check="Clickjacking protection"))
    elif not said_no_framing:
        parts.append(_status("warn", "X-Frame-Options not set — another site can show yours invisibly in a frame and "
                             "trick visitors into clicking on it", check="Clickjacking protection"))

    # X-Content-Type-Options
    xcto = srv.get("x_content_type")
    if _decided("X-Content-Type-Options",
                lambda: "nosniff" if xcto and xcto.lower() == "nosniff" else "missing") == "nosniff":   # 3.7.5
        parts.append(_status("pass", "X-Content-Type-Options: nosniff", check="X-Content-Type-Options"))
    elif xcto:
        parts.append(_status("warn",
            f"X-Content-Type-Options: {xcto} — expected nosniff", check="X-Content-Type-Options"))
    else:
        parts.append(_status("warn", "X-Content-Type-Options not set — browsers may guess file types, and run a file "
                             "uploaded to your site as a script", check="X-Content-Type-Options"))
    # 3.5.62: the page's character encoding (WHATWG HTML §4.2.5.4).
    from .audit_checks import charset_outcome
    cs_o = _decided("Character encoding", lambda: charset_outcome(srv))                       # 3.7.5
    if cs_o == "utf8":
        parts.append(_status("pass", f"Character encoding: UTF-8 (from the {srv.get('charset_source')})",
                             check="Character encoding"))
    elif cs_o == "not_utf8":
        parts.append(_status("warn", f"Character encoding: {srv.get('charset')} (from the {srv.get('charset_source')}) — "
                             "the HTML standard requires UTF-8, and text or form input can come out garbled",
                             check="Character encoding"))
    elif cs_o == "missing":
        parts.append(_status("warn", "Your page doesn't declare its character encoding — browsers have to guess, and "
                             "text or form input can come out garbled (WHATWG HTML §4.2.5.4)",
                             check="Character encoding"))

    # Referrer-Policy
    rp = srv.get("referrer_policy")
    if rp:
        from .audit_checks import referrer_policy_in_use
        rp_first = referrer_policy_in_use(rp)                    # 4.1.19: the one browsers go by
        dupe = " (the last of several values)" if "," in rp else ""
        if _outcome("Referrer-Policy") == "strong":      # 3.7.1: the rating's list, not a second one
            parts.append(_status("pass",
                f"Referrer-Policy: {rp_first}{dupe}", check="Referrer-Policy"))
        else:
            parts.append(_status("warn",
                f"Referrer-Policy: {rp_first}{dupe} — the full addresses of your pages can leak to other sites",
                check="Referrer-Policy"))
    else:
        parts.append(_status("warn", "Referrer-Policy not set — older browsers may send the full addresses of your pages "
                             "to other sites", check="Referrer-Policy"))

    # Permissions-Policy
    pp = srv.get("permissions_policy")
    if _decided("Permissions-Policy", lambda: "set" if pp else "missing") == "set":            # 3.7.5
        parts.append(_status("pass", "Permissions-Policy set", check="Permissions-Policy"))
    else:
        parts.append(_status("warn", "Permissions-Policy not set — any script or embedded frame on your pages can ask "
                             "visitors for camera, microphone or location access", check="Permissions-Policy"))

    # COOP
    coop     = (srv.get("coop") or "").strip()
    coop_low = coop.lower()
    coop_o = _decided("Cross-Origin-Opener-Policy", lambda: {"same-origin": "same_origin",       # 3.7.5
                      "same-origin-allow-popups": "same_origin_allow_popups"}.get(coop_low, "missing"))
    if coop_o == "same_origin":
        parts.append(_status("pass", f"Cross-Origin-Opener-Policy: {coop}", check="Cross-Origin-Opener-Policy"))
    elif coop_o == "same_origin_allow_popups":
        # 3.7.1: rated a pass, so it reads as one (the word was PASS already).
        parts.append(_status("pass",
            f"Cross-Origin-Opener-Policy: {coop} — partial isolation", check="Cross-Origin-Opener-Policy"))
    elif coop:
        parts.append(_status("warn",
            f"Cross-Origin-Opener-Policy: {coop} — weak value", check="Cross-Origin-Opener-Policy"))
    else:
        parts.append(_status("warn", "Cross-Origin-Opener-Policy not set — a site that opens yours keeps a handle to "
                             "its window, which cross-site leak attacks use", check="Cross-Origin-Opener-Policy"))

    # CORP
    corp     = (srv.get("corp") or "").strip()
    corp_low = corp.lower()
    corp_o = _decided("Cross-Origin-Resource-Policy", lambda: "same_origin_or_site"               # 3.7.5
                      if corp_low in ("same-origin", "same-site") else "cross_origin" if corp_low == "cross-origin"
                      else "missing")
    if corp_o == "same_origin_or_site":
        parts.append(_status("pass", f"Cross-Origin-Resource-Policy: {corp}", check="Cross-Origin-Resource-Policy"))
    elif corp_o == "cross_origin":
        parts.append(_status("warn",
            f"Cross-Origin-Resource-Policy: {corp} — any site can load your resources", check="Cross-Origin-Resource-Policy"))
    elif corp:
        parts.append(_status("warn",
            f"Cross-Origin-Resource-Policy: {corp}", check="Cross-Origin-Resource-Policy"))
    else:
        parts.append(_status("warn", "Cross-Origin-Resource-Policy not set — any site can load your resources, which "
                             "side-channel attacks such as Spectre use", check="Cross-Origin-Resource-Policy"))

    # COEP — informational
    coep = (srv.get("coep") or "").strip()
    if coep:
        parts.append(_status("info", f"Cross-Origin-Embedder-Policy: {coep}"))

    # X-XSS-Protection — deprecated. Wording fix (3.1.0): "correctly absent"
    # phrasing instead of "not enabled" which sounded like a problem.
    xxp = (srv.get("x_xss_protection") or "").strip()
    if xxp.startswith("0"):
        parts.append(_status("pass",
            "X-XSS-Protection: 0 — explicitly disabled (correct, header is deprecated)", check="X-XSS-Protection deprecated"))
    elif xxp:
        parts.append(_status("warn",
            f"X-XSS-Protection: {xxp} — obsolete; where browsers still run its filter it has been used to attack "
            "pages. Remove it or set it to 0", check="X-XSS-Protection deprecated"))

    # 3.4: HPKP and Expect-CT — deprecated headers to remove.
    if "public_key_pins" in srv:
        if srv.get("public_key_pins"):
            parts.append(_status("warn",
                "Public-Key-Pins (HPKP) set — obsolete, and where a browser still has a pin cached, a key change can "
                "lock visitors out of your site",
                sub_lines=[f"Public-Key-Pins: {srv['public_key_pins'][:120]}"],
                check="HPKP absent"))
        if srv.get("expect_ct"):
            parts.append(_status("info", f"Expect-CT: {srv['expect_ct'][:80]} — obsolete, browsers ignore it; remove it",
                                 check="Expect-CT absent"))
        if not srv.get("public_key_pins") and not srv.get("expect_ct"):
            parts.append(_status("pass", "No deprecated HPKP or Expect-CT headers",
                                 check="HPKP absent"))
    # 4.1.5: pre-standard CSP header names.
    if "obsolete_csp_headers" in srv:
        old_csp = srv.get("obsolete_csp_headers") or {}
        if old_csp:
            parts.append(_status("info", "Obsolete CSP header sent — current browsers ignore it; remove it",
                                 sub_lines=[f"{n}: {str(v)[:120]}" for n, v in old_csp.items()],
                                 check="Obsolete CSP headers"))
        else:
            parts.append(_status("pass", "No obsolete X-Content-Security-Policy or X-WebKit-CSP headers",
                                 check="Obsolete CSP headers"))
    from .audit_checks import integrity_policy_outcome                                   # 4.1.13
    line = _rubric_status("Integrity-Policy", _decided("Integrity-Policy", lambda: integrity_policy_outcome(srv)))
    if line:
        parts.append(line)
    parts += _default_lines("X-XSS-Protection deprecated", "HPKP absent", "Expect-CT absent",
                            "Obsolete CSP headers")    # 3.7.6

    # Raw CSP value(s)
    if csp_header:
        parts.append("")
        parts.append(_raw_value("Raw Content-Security-Policy:", csp_header))
    csp_ro = srv.get("csp_report_only")
    if csp_ro:
        parts.append("")
        parts.append(_raw_value("Raw Content-Security-Policy-Report-Only:", csp_ro))

    # Cookies
    cookies = srv.get("cookies") or []
    parts.append("")
    parts.append("")
    parts.append(_subheading("Cookies (on homepage response) (RFC 6265)"))
    parts.append("")
    if not cookies:
        parts.append(_para("No Set-Cookie headers on this response (cookies set after "
                           "login or by JavaScript are not visible here).", 4))
    elif any(not ck.get("infra") for ck in cookies):
        # 3.5.25: may shared caches store the response that sets them?
        from .audit_checks import _shared_cacheable
        cc = srv.get("cache_control") or "not sent"
        if _shared_cacheable(srv):
            parts.append(_status("warn", f"Shared caches may store this cookie-setting response (Cache-Control: {cc}) — a "
                                 "CDN or proxy could hand one visitor's cookie to the next",
                                 sub_lines=["Send Cache-Control: private or no-store (RFC 9111)"],
                                 check="Cache-Control on cookie responses"))
        else:
            parts.append(_status("pass", f"Shared caches may not store this cookie-setting response (Cache-Control: {cc})",
                                 check="Cache-Control on cookie responses"))
        # 3.5.62: cookies shared with every subdomain (RFC 6265 §4.1.2.3).
        scoped = [ck for ck in cookies if not ck.get("infra") and ck.get("domain")]
        if scoped:
            parts.append(_status("warn", "A cookie is shared with all your subdomains (Domain= attribute) — any subdomain "
                                 "that's compromised or taken over can read or overwrite it",
                                 sub_lines=[f'{ck["name"]}: Domain={ck["domain"]}' for ck in scoped],
                                 check="Cookie Domain scope"))
        else:
            parts.append(_status("pass", "Your cookies are sent only to the host that set them", check="Cookie Domain scope"))
        # 4.1.5: framework default session cookie names.
        from .audit_checks import session_cookie_software
        defaults = [(ck["name"], session_cookie_software(ck.get("name")))
                    for ck in cookies if not ck.get("infra") and session_cookie_software(ck.get("name"))]
        if defaults:
            parts.append(_status("info", "A cookie uses a framework's default session name, which names the software "
                                 "behind your site",
                                 sub_lines=[f"{n}: {sw}'s default" for n, sw in defaults],
                                 check="Session cookie name"))
        elif any(not ck.get("infra") for ck in cookies):
            parts.append(_status("pass", "Your cookies don't use a framework's default session name",
                                 check="Session cookie name"))
        parts += _default_lines("Cookie Secure", "Cookie HttpOnly", "Cookie SameSite", "Cookie name prefixes")   # 3.7.6
        parts.append("")
    if cookies:
        for ck in cookies:
            name = ck.get("name", "")
            infra = ck.get("infra")
            issues = ck.get("issues", []) or []

            flags = []
            flags.append("✓ Secure"   if ck.get("secure")   else "✗ Secure")
            flags.append("✓ HttpOnly" if ck.get("httponly") else "✗ HttpOnly")
            ss = ck.get("samesite")
            if ss in ("Strict", "Lax"):
                flags.append(f"✓ SameSite={ss}")
            elif ss == "None" and not ck.get("secure"):
                flags.append("✗ SameSite=None (no Secure — browser rejects)")
            elif ss:
                flags.append(f"? SameSite={ss}")
            else:
                flags.append("✗ SameSite missing")

            if _md():
                parts.append(f"- `{name}` — {' · '.join(flags)}")
                if infra:
                    parts.append("    - CDN/WAF cookie")
                if issues:
                    parts.append(f"    - Issues: {_md_inline(', '.join(issues))}")
                continue
            parts.append(f"       {name}")
            parts.append(f"         {' · '.join(flags)}")
            if infra:
                parts.append("         (CDN/WAF cookie)")
            if issues:
                parts.append(f"         Issues: {', '.join(issues)}")
            parts.append("")

    return "\n".join(parts).rstrip()


# ── Detailed sections: well-known addresses (security.txt, change-password, GPC) ──

def _render_security_txt_section(data):
    sectxt = data.results.get("security_txt", {}) or {}
    if not sectxt:
        return ""

    parts = ["", _heading("WELL-KNOWN ADDRESSES (RFC 8615)"), ""]
    parts.extend(_section_explanation_lines("well_known"))

    if sectxt.get("error"):
        parts.append(_status("info",
            f"Could not fetch security.txt: {sectxt['error']}", check="security.txt"))
    elif sectxt.get("present"):
        from .audit_checks import security_txt_contact_ok, security_txt_policy_outcome
        found_at = sectxt.get("found_at", "")
        if found_at and "/security.txt" in found_at and "/.well-known/" not in found_at:
            parts.append(_status("warn",
                f"Found only at the legacy path {found_at} — tools and researchers that look only in /.well-known/ won't "
                "find it (RFC 9116 §3)",
                check="security.txt location"))
        else:
            parts.append(_status("pass", f"Found at {found_at}", check="security.txt location"))
        contacts = sectxt.get("contact") or []
        if any(security_txt_contact_ok(c) for c in contacts):
            for contact in contacts:
                parts.append(_status("pass", f"Contact: {contact}", check="security.txt", item=True))
        else:
            # 4.1.13: RFC 9116 §2.5.3.
            parts.append(_status("warn", "No valid Contact line — required by RFC 9116, so researchers who find a "
                                 "problem on your site can't use the file to reach you",
                                 sub_lines=[f"Not valid: {c}" for c in contacts] or None, check="security.txt"))
        parts.append(_rubric_status(                                                              # 4.1.13
            "security.txt Policy", _decided("security.txt Policy", lambda: security_txt_policy_outcome(sectxt)),
            sub_lines=[f"Policy: {sectxt['policy']}"] if sectxt.get("policy") else None))
        expires = sectxt.get("expires")
        expired = sectxt.get("expired")
        st_o = _decided("security.txt", lambda: (                                                # 3.7.5
            "expires_far" if expires and expired is False and sectxt.get("expires_far") else
            "present_with_expiry" if expires and expired is False else
            "expired" if expires and expired is True else
            "present_no_expiry" if expires is None else None))
        if st_o == "expires_far":
            # 3.5.87: RFC 9116 §2.5.5.
            parts.append(_status("info", f"Expires: {expires} — more than a year from now; RFC 9116 recommends "
                                 "under a year, so the contact details are checked again before they go stale "
                                 "(RFC 9116 §2.5.5)", check="security.txt"))
        elif st_o == "present_with_expiry":
            parts.append(_status("pass", f"Expires: {expires}", check="security.txt"))
        elif st_o == "expired":
            parts.append(_status("fail",
                f"Expires: {expires} — your security.txt has expired, so researchers may treat you as having no "
                "security contact (RFC 9116)", check="security.txt"))
        elif st_o == "present_no_expiry":
            parts.append(_status("warn",
                "Expires field missing — required by RFC 9116; tools report the file as invalid", check="security.txt"))
        canon = sectxt.get("canonical") or []
        if canon:
            here = {found_at, sectxt.get("final_url") or found_at}
            if here & set(canon):
                parts.append(_status("pass", "Canonical: matches where the file was found",
                                     check="security.txt Canonical"))
            else:
                parts.append(_status("warn", "Canonical doesn't list where the file was found — readers can't tell it's "
                                     "yours (RFC 9116 §2.5.2)",
                                     sub_lines=[f"Found at {found_at}"] + [f"Canonical: {c}" for c in canon],
                                     check="security.txt Canonical"))
    else:
        parts.append(_status("warn", "No security.txt — researchers who find a problem on your site have no clear way "
                             "to tell you (RFC 9116)", check="security.txt"))

    # 3.5.60: /.well-known/change-password (W3C).
    cp = data.results.get("change_password") or {}
    if cp.get("outcome") == "present":
        where = f" (redirects to {cp['location']})" if cp.get("location") else ""
        parts.append(_status("pass", f"/.well-known/change-password works{where} — password managers can send your "
                             "users straight to your change-password page", check="Change-password URL"))
    elif cp.get("outcome") == "missing":
        parts.append(_status("info", "No /.well-known/change-password (optional) — password managers can't send your "
                             "users straight to the page for changing their password", check="Change-password URL"))

    # 3.5.67: /.well-known/gpc.json (Global Privacy Control).
    gpc = data.results.get("gpc") or {}
    if gpc.get("outcome") == "present":
        parts.append(_status("pass", "/.well-known/gpc.json says your site honors Global Privacy Control",
                             check="Global Privacy Control"))
    elif gpc.get("outcome") == "missing":
        parts.append(_status("info", "No /.well-known/gpc.json (optional) — your site doesn't state whether it honors "
                             "Global Privacy Control opt-out signals", check="Global Privacy Control"))

    return "\n".join(parts)


# ── Detailed sections: Default error page / CORS ────────────────────────────

def _render_error_page_section(data):
    epr = data.results.get("error_page", {}) or {}
    if not epr.get("outcome"):
        return ""

    parts = ["", _heading("DEFAULT ERROR PAGE"), ""]

    epo      = _decided("Default error page", lambda: epr.get("outcome"))                      # 3.7.5
    detected = epr.get("detected")
    version  = epr.get("version")
    status   = epr.get("status")

    if epo == "custom_404":
        parts.append(_status("pass",
            f"Custom error page (status {status}) — it doesn't reveal your server software", check="Default error page"))
    elif epo == "default_no_version":
        parts.append(_status("warn",
            f"Default {detected} error page (status {status}) — names your server software, no version",
            note_lines=_OneNote([
                "Replace it with a custom error page so it doesn't reveal your server software.",
            ]), check="Default error page"))
    elif epo == "default_with_version":
        parts.append(_status("fail",
            f"Default {detected}/{version} error page (status {status}) — attackers can match the version to known "
            "vulnerabilities",
            note_lines=_OneNote([
                "Replace the default error page with a custom one, and hide the version in the Server header.",
            ]), check="Default error page"))
    elif epo == "spa_or_2xx":
        parts.append(_status("info",
            f"A made-up address returned {status}, not an error (a single-page app or catch-all route), so there was "
            "no error page to check", check="Default error page"))
    elif epo == "blocked":
        parts.append(_status("info",
            f"A made-up address was refused with {status}, not answered \"not found\", so there was no error "
            "page to check", check="Default error page"))
    elif epo == "error":
        parts.append(_status("info",
            f"Couldn't check the error page: {epr.get('error', '?')}", check="Default error page"))

    return "\n".join(parts)


def _render_cors_section(data):
    cors = data.results.get("cors", {}) or {}
    if not cors.get("outcome"):
        return ""

    parts = ["", _heading("CORS CONFIGURATION"), ""]

    from .audit_checks import cors_outcome
    co_outcome = _decided("CORS configuration", lambda: cors_outcome(cors))                    # 3.7.5
    details = cors.get("details") or {}
    if co_outcome == "no_cors":
        parts.append(_status("pass",
            "No CORS headers — secure default (browsers refuse cross-origin reads)", check="CORS configuration"))
    elif co_outcome == "public_wildcard":
        parts.append(_status("pass",
            "ACAO=* without credentials — any site can read these responses, but only",
            sub_lines=["what an anonymous visitor could fetch anyway (no cookies are sent)"],
            check="CORS configuration"))
    elif co_outcome == "allow_listed":
        parts.append(_status("pass",
            f"CORS allows one fixed origin ({details.get('acao_same_origin_probe') or '?'}) and "
            "did not echo a foreign one", check="CORS configuration"))
    elif co_outcome == "weak_wildcard_with_credentials":
        parts.append(_status("warn",
            "ACAO=* combined with Allow-Credentials=true — a pairing the Fetch standard forbids",
            note_lines=_OneNote([
                "Browsers refuse it, but it shows your server is set up to share logged-in responses with other sites.",
            ]), check="CORS configuration"))
    elif co_outcome == "weak_null_origin":
        parts.append(_status("fail",
            "ACAO=null with credentials — trusts the 'null' origin, which any site can produce with a sandboxed frame, "
            "so any site can read what your logged-in visitors see", check="CORS configuration"))
    elif co_outcome == "null_no_credentials":                                                  # 4.1.22
        parts.append(_status("warn",
            "ACAO=null without credentials — trusts the 'null' origin, which any site can produce with a sandboxed "
            "frame. Browsers send no cookies, so other sites can read only your public responses",
            check="CORS configuration"))
    elif co_outcome == "weak_reflective":
        parts.append(_status("fail",
            "Reflective ACAO with credentials — server echoes whatever Origin: the client sends",
            note_lines=_OneNote([
                "Verified by sending Origin: https://vendor-audit-cors-probe.example",
                "and observing the same value returned in Access-Control-Allow-Origin.",
                "Any website can read what your logged-in visitors see.",
            ]), check="CORS configuration"))
    elif co_outcome == "reflective_no_credentials":                                            # 4.1.22
        parts.append(_status("warn",
            "Reflective ACAO without credentials — server echoes whatever Origin: the client sends",
            note_lines=_OneNote([
                "Verified by sending Origin: https://vendor-audit-cors-probe.example",
                "and observing the same value returned in Access-Control-Allow-Origin.",
                "Browsers send no cookies, so other sites can read only your public responses.",
            ]), check="CORS configuration"))
    elif co_outcome == "error":
        parts.append(_status("info",
            f"Couldn't check CORS: {cors.get('error', '?')}", check="CORS configuration"))

    return "\n".join(parts)


# ── Detailed sections: SSL Labs ──────────────────────────────────────────────

def _render_ssl_labs_section(data):
    ssl_result = data.results.get("ssl_labs")
    if ssl_result is None:
        return ""

    parts = ["", _heading("SSL LABS (Qualys SSL Labs API · --ssl) (RFC 8446 + CA/Browser BR)"), ""]

    test_time_ms = ssl_result.get("test_time_ms")
    if test_time_ms:
        try:
            test_dt  = datetime.fromtimestamp(test_time_ms / 1000, tz=timezone.utc)
            age_secs = (datetime.now(timezone.utc) - test_dt).total_seconds()
            if age_secs < 3600:
                age_str = f"{int(age_secs // 60)} minutes ago"
            elif age_secs < 86400:
                age_str = f"{int(age_secs // 3600)} hours ago"
            else:
                age_str = f"{int(age_secs // 86400)} days ago"
            parts.append(_status("info",
                f"Assessed: {test_dt.strftime('%Y-%m-%d %H:%M UTC')} ({age_str})"))
        except Exception:
            pass

    worst = ssl_result.get("worst_grade")
    all_g = ssl_result.get("grades", []) or []
    if worst is None:
        parts.append(_status("info", "No grade returned from SSL Labs", check="SSL Labs grade"))
    else:
        unique_grades = list(dict.fromkeys(all_g))
        ep_str = (f" — endpoints: {', '.join(all_g)}"
                  if len(unique_grades) > 1 else "")
        # 3.7.1: the line reads as the grade was rated (A- is Low).
        sev = {"pass": "pass", "info": "info", "high": "fail", "critical": "fail"}.get(
            _rated("SSL Labs grade"), "warn")

        # Wording fix (3.1.0): include the grade in the label so the
        # reader sees the verdict without scrolling to find a fraction.
        parts.append(_status(sev,
            f"Grade: {worst}{ep_str}",
            note_lines=[
                f"Re-run anytime: https://www.ssllabs.com/ssltest/analyze.html?d={data.audit_domain}",
            ], check="SSL Labs grade"))

        # Conditions reported by SSL Labs. We do not classify which ones
        # affect the grade and which don't — the grade itself is the verdict,
        # this list reports the observations.
        findings = ssl_result.get("findings") or []
        if findings:
            parts.append("")
            parts.append(_status("info",
                f"Conditions reported by SSL Labs ({len(findings)}):"))
            for f in findings:
                parts.append(_status("warn", f))

    return "\n".join(parts)


# ── Detailed sections: Page Analysis (--deep) ────────────────────────────────

def _render_page_analysis_section(data):
    r = data.results
    page = r.get("page_signals")
    if page is None or not page.get("parsed"):
        return ""

    redirect = r.get("redirect", {}) or {}
    parts = ["", _heading("PAGE ANALYSIS (--deep) (W3C SRI, W3C Mixed Content, WCAG 2.1)"), ""]
    parts.extend(_section_explanation_lines("page_analysis"))

    cap_used = redirect.get("body_cap_used") or 262144
    cap_str  = (f"{cap_used // (1024 * 1024)}MB" if cap_used >= 1048576
                else f"{cap_used // 1024}KB")
    looks_html = redirect.get("body_looks_like_html", True)
    if redirect.get("body_truncated"):
        deep_hint = (" Use --deep for a 5MB cap."
                     if cap_used < 5242880 else "")
        para = (f"Body truncated. Page body exceeded {cap_str} capture "
                f"limit — counts below are conservative.{deep_hint}")
        parts.append(_para(para))
        parts.append("")
    if not looks_html and (page.get("body_bytes") or 0) > 0:
        para = ("Response body does not look like HTML. Page-level counts "
                "below are unreliable. Common causes: bot-mitigation "
                "challenge page (Akamai / AWS WAF), non-HTML payload "
                "(JSON API, PDF), or a CDN that ignored Accept-Encoding.")
        parts.append(_para(para))
        parts.append("")

    a = page.get("a11y") or {}
    body_bytes  = page.get("body_bytes", 0)
    scripts     = page.get("scripts_total", 0)
    stylesheets = page.get("stylesheets_total", 0)
    img_total   = a.get("images_total", 0)
    inp_total   = a.get("inputs_total", 0)
    iframe_n    = page.get("iframe_count", 0)

    parts.append(_subheading("Parser inventory"))
    parts.append("")
    inventory = [
        ("HTML inspected",        _fmt_kb_or_mb(body_bytes)),
        ("<script>",              str(scripts)),
        ("<link rel=stylesheet>", str(stylesheets)),
        ("<img>",                 str(img_total)),
        ("<input>",               str(inp_total)),
        ("<iframe>",              str(iframe_n)),
    ]
    if _md():
        parts.extend(_md_table(("Item", "Count"), inventory))
    else:
        parts.append(_kv(inventory))
    parts.append("")

    if (looks_html and scripts > 0 and img_total == 0 and inp_total == 0
            and not redirect.get("body_truncated")):
        para = ("Most likely a bot-protection or captcha challenge page "
                "(Cloudflare / Akamai / AWS WAF) — could also be a real "
                "SPA shell rendered client-side. Either way the static "
                "HTML has no <img>/<input>.")
        parts.append(_para(para))
        parts.append("")

    sri_outcome = _decided("Subresource Integrity", lambda: page.get("sri_outcome"))           # 3.7.5
    protected   = page.get("sri_protected", 0)
    ext_total   = page.get("sri_external_total", 0)
    if sri_outcome == "no_external_scripts":
        parts.append(_status("pass", "No external scripts/stylesheets — SRI not needed", check="Subresource Integrity"))
    elif sri_outcome == "all_external_have_sri":
        parts.append(_status("pass",
            f"Subresource Integrity on all {ext_total} external resources", check="Subresource Integrity"))
    elif sri_outcome == "some_external_have_sri":
        parts.append(_status("warn",
            f"Subresource Integrity on {protected}/{ext_total} external resources — the rest can be changed on the other "
            "site and run on yours", check="Subresource Integrity"))
    elif sri_outcome == "external_without_sri":
        # Wording fix (3.1.0): "any of 1" was awkward.
        if ext_total == 1:
            parts.append(_status("fail",
                "No Subresource Integrity on the only external resource — whoever can change it on the other site can run "
                "code on yours", check="Subresource Integrity"))
        else:
            parts.append(_status("fail",
                f"No Subresource Integrity on any of the {ext_total} external resources — whoever can change them on the "
                "other site can run code on yours", check="Subresource Integrity"))

    mc_outcome = _decided("Mixed content (in-page)", lambda: page.get("mixed_outcome"))     # 3.7.5
    mc_count   = page.get("mixed_active_count", 0)
    mc_list    = page.get("mixed_active", []) or []
    if mc_outcome == "active":
        parts.append(_status("fail",
            f"Mixed content (active): {mc_count} script or style resource(s) over plain HTTP on your HTTPS page — browsers "
            "block them, or anyone on the network can replace them",
            sub_lines=mc_list if mc_list else None, check="Mixed content (in-page)"))
    elif mc_outcome == "passive_only":
        parts.append(_status("warn",
            "Mixed content (passive only) — images or media loaded over plain HTTP can be swapped in transit",
            check="Mixed content (in-page)"))
    elif mc_outcome == "none":
        parts.append(_status("pass", "No mixed content detected", check="Mixed content (in-page)"))

    if "third_party_script_origins" in page:
        tps = page.get("third_party_script_origins") or []
        if tps:
            parts.append(_status("info", f"Scripts from {len(tps)} other site{'s' if len(tps) != 1 else ''} — each can "
                                 "read what visitors type and change what they see",
                                 sub_lines=tps, check="Third-party scripts"))
        else:
            parts.append(_status("pass", "No scripts from other sites", check="Third-party scripts"))
    # 3.5.35: whether those sites still exist, and known-untrusted CDNs.
    from .audit_checks import script_domains_outcome
    sd = r.get("script_domains") or {}
    sd_o = _decided("Script source domains", lambda: script_domains_outcome(sd))             # 3.7.5
    if sd_o == "untrusted_cdn":
        parts.append(_status("fail", "Scripts from a CDN run by the operator behind the 2024 polyfill.io attack — it can "
                             "serve malware to your visitors",
                             sub_lines=sd["untrusted"], check="Script source domains"))
    if sd.get("missing"):
        parts.append(_status("fail", "Scripts from a domain that doesn't exist (unregistered, expired or suspended)",
                             sub_lines=sd["missing"], note_lines=["Whoever registers it can run code on your page."],
                             check="Script source domains"))
    if sd_o == "ok" and sd.get("checked"):
        parts.append(_status("pass", f"Every site your page loads scripts from exists ({len(sd['checked'])} checked)",
                             check="Script source domains"))
    parts += _default_lines("Script source domains")                                          # 3.7.6
    if page.get("forms_total") and page.get("forms_https_page"):
        bad = page.get("forms_http_action") or []
        if bad:
            parts.append(_status("fail", f"{len(bad)} form{'s' if len(bad) != 1 else ''} "
                                 f"send{'s' if len(bad) == 1 else ''} to an http:// address — what's typed travels "
                                 "unencrypted",
                                 sub_lines=bad, check="Forms submit over HTTPS"))
        else:
            n_forms = page["forms_total"]
            parts.append(_status("pass", "The form on the page submits over HTTPS" if n_forms == 1
                                 else f"All {n_forms} forms on the page submit over HTTPS",
                                 check="Forms submit over HTTPS"))
    # 3.5.67: password forms sent with GET (CWE-598).
    from .audit_checks import password_form_outcome
    pfo = _decided("Password form method", lambda: password_form_outcome(page.get("a11y") or {}))   # 3.7.5
    if pfo == "get":
        pw = [f for f in (page.get("a11y") or {}).get("password_forms") or []
              if f.get("method") in (None, "get") and not f.get("post_button")]
        parts.append(_status("fail", "A password form submits with GET — passwords end up in the address, where "
                             "logs, browser history and other sites can see them",
                             sub_lines=[f'<form method="{f["method"]}">' if f.get("method")
                                        else "<form> with no method (HTML uses GET)" for f in pw],
                             check="Password form method"))
    elif pfo == "post":
        parts.append(_status("pass", "Password forms submit with POST", check="Password form method"))
    # 3.5.90: pasting into password fields, source maps, a meta-only CSP.
    from .audit_checks import paste_outcome, source_map_outcome, csp_delivery_outcome
    a11y = page.get("a11y") or {}
    sm = r.get("source_maps") or {}
    for label, outcome, sub in (
            ("Password paste allowed", _decided("Password paste allowed", lambda: paste_outcome(a11y)),
             a11y.get("paste_blocked") or None),
            ("Source maps", _decided("Source maps", lambda: source_map_outcome(sm)),
             [f'{m["script"]} → {m["map"]}' for m in sm.get("maps") or []][:5] or None),
            ("CSP delivery", "meta_only" if _decided("CSP delivery", lambda: csp_delivery_outcome(r)) == "meta_only"
             else None, None)):
        line = _rubric_status(label, outcome, sub_lines=sub)
        if line:
            parts.append(line)
    # 3.5.60: a privacy policy link (CalOPPA).
    a_pp = page.get("a11y") or {}
    if "privacy_link" in a_pp:
        if a_pp["privacy_link"]:
            parts.append(_status("pass", f"Privacy policy link: {a_pp['privacy_link']}", check="Privacy policy link"))
        else:
            parts.append(_status("info", "No privacy policy link found on your home page — California law (CalOPPA) "
                                 "expects sites that collect personal information to link one from the home page",
                                 check="Privacy policy link"))
    third = page.get("third_party_origins", []) or []
    if third:
        parts.append(_status("info",
            f"Third-party origins: {len(third)}",
            sub_lines=third))
    else:
        parts.append(_status("pass", "No third-party origins detected on the homepage"))

    if iframe_n > 0:
        parts.append(_status("info", f"Iframes on page: {iframe_n}"))

    meta_csp = page.get("meta_csp")
    if meta_csp and not (r.get("server_header", {}) or {}).get("csp"):
        parts.append("")
        parts.append(_raw_value(
            "CSP delivered via <meta> tag (HTTP header preferred):",
            meta_csp,
        ))

    # Accessibility signals
    if a:
        parts.append("")
        parts.append("")
        parts.append(_subheading("Accessibility signals (indicative — not a WAVE/Axe substitute)"))
        parts.append("")
        if not a.get("html_lang_set"):
            parts.append(_status("warn",
                "<html> has no lang attribute — screen readers may read your page with the wrong voice and "
                "pronunciation (WCAG 2.1 SC 3.1.1)",
                check="Page language declared"))
        else:
            parts.append(_status("pass",
                f'<html lang="{a.get("html_lang") or "?"}">', check="Page language declared"))

        total  = a.get("images_total", 0)
        no_alt = a.get("images_missing_alt", 0)
        if total == 0:
            parts.append(_status("info",
                "No <img> tags found in static HTML"))
        elif no_alt == 0:
            parts.append(_status("pass",
                f"All {total} <img> tag(s) have an alt attribute", check="Image alt text"))
        else:
            parts.append(_status("warn",
                f"{no_alt}/{total} <img> tag(s) have no alt attribute — screen readers read the file name or nothing "
                "(decorative images take alt=\"\")",
                check="Image alt text"))

        inp_total = a.get("inputs_total", 0)
        unl       = a.get("inputs_unlabeled", 0)
        if inp_total == 0:
            parts.append(_status("info",
                "No labelable form <input> tags found"))
        elif unl == 0:
            parts.append(_status("pass",
                f"All {inp_total} form input(s) have a label", check="Form labels"))
        else:
            parts.append(_status("warn",
                f"{unl}/{inp_total} form input(s) have no label or aria-label — screen readers can't say what to enter",
                check="Form labels"))

        # 3.5.35
        if "viewport_blocks_zoom" in a:
            if a["viewport_blocks_zoom"]:
                parts.append(_status("warn", "Your page stops people zooming — visitors who need larger text can't read "
                                     "it (WCAG 2.2 SC 1.4.4)",
                                     sub_lines=[f'<meta name="viewport" content="{a.get("viewport")}">'],
                                     check="Page zoom allowed"))
            else:
                parts.append(_status("pass", "Your page lets people zoom", check="Page zoom allowed"))
        if "title_set" in a:
            if a["title_set"]:
                parts.append(_status("pass", f"Page title: {a.get('title')}", check="Page title"))
            else:
                parts.append(_status("warn", "No <title> — screen readers and browser tabs have no page name",
                                     check="Page title"))

        # 3.5.67: links, buttons and frames without a name, and the top-level heading.
        for label, bad, total, what in (("Link names", a.get("empty_links", 0), a.get("links_total"), "link"),
                                        ("Button names", a.get("empty_buttons", 0), a.get("buttons_total"), "button"),
                                        ("Frame titles", a.get("iframes_untitled", 0), a.get("iframes_shown"), "frame")):
            if not total:
                continue
            noun = "a title" if what == "frame" else "a name"
            if bad:
                parts.append(_status("warn", f"{bad} of {total} {what}s have no {noun[2:]} — screen readers can't "
                                     f"say what {'it is' if bad == 1 else 'they are'}", check=label))
            else:
                parts.append(_status("pass", f"All {total} {what}s have {noun}" if total > 1
                                     else f"The {what} has {noun}", check=label))
        if "h1_count" in a:
            if a["h1_count"]:
                parts.append(_status("pass", "Top-level heading (<h1>) present", check="Page heading"))
            else:
                parts.append(_status("info", "No top-level heading (<h1>) — screen reader users can't jump to the "
                                     "main content by heading", check="Page heading"))

        parts.append("")
        para = ("This is a quick read of one page, not an accessibility audit: for that use WebAIM WAVE, "
                "Axe DevTools, or pa11y.")
        parts.append(_para(para))

    return "\n".join(parts)


# ── Detailed sections: STARTTLS-MX probe (--deep) ───────────────────────────

# 3.5.8: what hstspreload.org requires, and why to check before submitting.
_HSTS_PRELOAD_STEPS = [
    "Before submitting at hstspreload.org: serve every subdomain over HTTPS, "
    "including internal and legacy names, because preloading applies to all of them",
    "Send max-age of at least 31536000 (one year) with includeSubDomains and preload, "
    "and redirect http:// to https:// on the same host first",
    "Leaving the list takes months to reach every browser, so be sure no subdomain needs plain HTTP",
]


def _hsts_preload_ready(hsts):
    """Whether the HSTS header itself is good enough that not being on the
    preload list is rated (Low): includeSubDomains and a max-age at least
    the scoring minimum. Mirrors audit_checks._merge_outcomes."""
    try:
        ma = int(hsts.get("max_age") or 0)
    except (TypeError, ValueError):
        ma = 0
    return bool(hsts.get("includes_subdomains")) and ma >= _hsts_thresholds()[0]


def spf_lookup_lines(tree):
    """The SPF lookup tree (audit_checks._spf_stats) as aligned lines: each
    term, indented under the include: or redirect= it came from, with the
    lookups it costs (its own and every nested one) and any note.

        include:_spf.google.com              4
          include:_netblocks.google.com      1
          include:_netblocks2.google.com     1
          include:_netblocks3.google.com     1
        include:old.example.com              1  no SPF record at this name
    """
    rows = []

    def walk(nodes, depth):
        for n in nodes:
            rows.append(("  " * depth + str(n.get("term", "")), n.get("lookups", 0), n.get("note")))
            walk(n.get("children") or [], depth + 1)
    walk(tree or [], 0)
    if not rows:
        return []
    width = max(len(t) for t, _, _ in rows)
    return [f"{t.ljust(width)}  {c:>2}" + (f"  {note}" if note else "") for t, c, note in rows]


def _eol_tech_block(techs, eol_title, neutral_title, key="eol_tech"):
    """The end-of-life lines for some of tech_eol's software, under their
    own subheading; [] when none of it is end of life or undetermined.
    "End-of-life" heads it only when something is; an undetermined
    version alone (ASP.NET 2.0.50727) gets the neutral heading."""
    techs = [t for t in techs if t.get("eol_status") in ("eol", "undetermined")]
    if not techs:
        return []
    any_eol = any(t.get("eol_status") == "eol" for t in techs)
    parts = ["", ""]
    parts.extend(_subheading_with_explanation(eol_title if any_eol else neutral_title, key))
    for t in techs:
        disp = t.get("name") or _TECH_DISPLAY_NAMES.get(t.get("tech", ""), (t.get("tech") or "?").upper())
        ver  = t.get("version", "?")
        msg  = t.get("eol_message") or ""
        date = t.get("eol_last_release", "")
        detail = f" — EOL {date}" if date else " — end of life"
        src_label = {"error_page": "seen on the default error page",
                     "server_header": "disclosed in the Server header",
                     "x_powered_by": "disclosed in X-Powered-By",
                     "x_aspnet_version": "disclosed in X-AspNet-Version",
                     "x_aspnetmvc_version": "disclosed in X-AspNetMvc-Version",
                     "sharepoint_header": "from the MicrosoftSharePointTeamServices header",
                     "owa_header": f"build {t.get('detail')}, disclosed in the X-OWA-Version header",
                     "owa_page": f"build {t.get('detail')}, seen in the Outlook Web App sign-in page",
                     "jenkins_header": "disclosed in the X-Jenkins header",
                     "atlassian_page": "named in the page's ajs-version-number tag",
                     "smtp_banner": f"named in the mail server greeting from {t.get('detail')}",
                     "version_bind": f"given for version.bind by {t.get('detail')}",
                     "via_header": "disclosed in the Via header",
                     "kibana_header": "disclosed in the kbn-version header",
                     "grafana_page": "named in the Grafana sign-in page's startup data",
                     "roundcube_page": "named in the Roundcube page's rcversion setting",
                     }.get(t.get("source") or "")
        check = f"EOL tech: {t.get('tech', '?')} {t.get('version') or ''}".rstrip()
        notes = [src_label[0].upper() + src_label[1:]] if src_label else None
        if t.get("eol_status") == "undetermined":
            parts.append(_status("info", f"{disp} {ver} — support undetermined: {msg}",
                                 note_lines=notes, check=check))
            continue
        parts.append(_status("fail", f"{disp} {ver}{detail} — no longer receives security patches",
                             note_lines=notes, check=check))
    return parts


def _render_starttls_section(data):
    """The STARTTLS probe's hosts, then (3.5.4) any end-of-life mail
    server software their greetings named. 3.5.86: then the redirect
    target's mail servers, when it has its own."""
    body = _render_starttls_hosts(data)
    target = _render_starttls_hosts(data, key="redirect_target_starttls_mx",
                                    title=f"Redirect target: {data.audit_domain}") \
        if data.audit_domain != data.original_domain else ""
    if not body and not target:
        return ""
    if body:
        body = "\n".join(x for x in (body, _mail_server_lines(data, "")) if x)
    if target:
        target = "\n".join(x for x in (target, _mail_server_lines(data, "redirect_target_")) if x)
        if not body:
            body = "\n".join(["", _heading("MX STARTTLS PROBE (--deep) (RFC 3207)")])
        body = "\n".join([body, target])
    tech_eol = data.results.get("tech_eol") or {}
    extra = _eol_tech_block(
        [t for t in (tech_eol.get("techs") or []) if t.get("source") == "smtp_banner"],
        "End-of-life mail server software", "Mail server software support", key="eol_mail")
    return "\n".join([body, *extra]) if extra else body


def _mail_server_lines(data, prefix):
    """3.5.25: the certificates the mail servers presented; 3.5.86: and
    whether they offered password login before encryption. `prefix` picks
    the domain ("" or "redirect_target_")."""
    from .audit_checks import _mail_cert_outcome, dane_match_hosts, mail_cert_name_hosts, mta_sts_enforcing
    r = data.results
    chk = "redirect target: " if prefix else ""
    starttls = r.get(f"{prefix}starttls_mx") or {}
    lines = []
    enforcing = mta_sts_enforcing({"mta_sts": r.get(f"{prefix}mta_sts"),
                                   "mta_sts_policy": r.get(f"{prefix}mta_sts_policy")})
    mo = _decided(chk + "Mail server certificates",
                  lambda: _mail_cert_outcome(starttls, r.get(f"{prefix}dane") or {}, enforcing))       # 3.7.5
    if mo:
        bad = [f"{h}: {x.get('cert_verify_reason') or 'did not validate'}"
               for h, x in (starttls.get("results") or {}).items()
               if x.get("tls_version") and x.get("cert_verified") is False]
        line = {"valid": ("pass", "Every mail server presented a valid certificate"),
                "renewal_overdue": ("warn", "A mail server's certificate is in the last 10% of its lifetime — renewal looks overdue, and once it expires, servers following your MTA-STS policy stop delivering to it"),
                "invalid": ("warn", "A mail server's certificate failed validation — servers following your MTA-STS policy won't deliver email to it (RFC 8461 §5)"),
                "invalid_unenforced": ("warn", "A mail server's certificate failed validation — most senders still deliver, but email sent to you would be refused if you enforced MTA-STS (RFC 8461 §5)")}[mo]
        lines += ["", _status(line[0], line[1], sub_lines=bad or None, check=chk + "Mail server certificates")]
    # 4.1.13: the names in those certificates (only MTA-STS makes senders
    # check them), and the certificates against the DANE records.
    unnamed = [h for h, ok in mail_cert_name_hosts(starttls).items() if not ok]
    line = _rubric_status("MTA-STS certificate names", _outcome(chk + "MTA-STS certificate names"),
                          sub_lines=[f"{h}: the certificate names {', '.join(starttls['results'][h]['cert_names'][:5]) or 'no host'}"
                                     for h in unnamed] or None, chk=chk)
    if line:
        lines.append(line)
    word = {"mismatch": "doesn't match", "unsigned": "not validated by DNSSEC", "unusable": "not a kind senders use"}
    line = _rubric_status("DANE record match", _outcome(chk + "DANE record match"),
                          sub_lines=[f"{h}: {word[o]}" for h, o in
                                     dane_match_hosts(r.get(f"{prefix}dane"), starttls).items() if o in word] or None, chk=chk)
    if line:
        lines.append(line)
    login = _mail_login_line(starttls, check=chk + "Mail server password login")
    if login:
        lines.append(login)
    # 3.5.90: certificate keys, the software the greetings name, and (typed
    # domain only) TLS 1.0/1.1, RC4 and 3DES over STARTTLS.
    from .audit_checks import (mail_cert_key_outcome, mail_software_outcome, mail_version_outcome,
                               mail_greeting_info, mail_weak_tls_outcome)
    info = mail_greeting_info(starttls)
    weak_keys = [f"{h}: {x.get('cert_key_type')} {x.get('cert_key_bits')}-bit, {x.get('cert_sig_alg')}"
                 for h, x in (starttls.get("results") or {}).items() if (x or {}).get("cert_key_type")]
    for label, outcome, sub in (
            ("Mail server certificate key", (key_o := _decided(chk + "Mail server certificate key",
                                                               lambda: mail_cert_key_outcome(starttls))),
             weak_keys if key_o not in (None, "strong") else None),
            ("Mail server legacy TLS", None if prefix else _decided("Mail server legacy TLS",
                                                                    lambda: mail_weak_tls_outcome(r.get("mx_weak_tls"))),
             [f"{h}: " + ", ".join(w for w, ok in (
                 (f"TLS 1.0/1.1 ({x.get('legacy_version') or 'accepted'})", x.get("legacy") == "accepted"),
                 (x.get("obsolete_suite") or "RC4 or 3DES", x.get("obsolete") == "accepted")) if ok)
              for h, x in ((r.get("mx_weak_tls") or {}).get("results") or {}).items()
              if x.get("legacy") == "accepted" or x.get("obsolete") == "accepted"] or None),
            ("Mail server software", _decided(chk + "Mail server software", lambda: mail_software_outcome(starttls)),
             info["exchange"] or None),
            ("Mail server version shown", _decided(chk + "Mail server version shown",
                                                   lambda: mail_version_outcome(starttls)),
             [f"{h}: {p} {v}" for h, p, v in info["versions"]] or None)):
        line = _rubric_status(label, outcome, sub_lines=sub, chk=chk)
        if line:
            lines.append(line)
    return "\n".join(lines)


def _mail_login_line(starttls, check="Mail server password login"):
    """3.5.86: whether a mail server offered password login before STARTTLS."""
    from .audit_checks import mail_login_hosts, mail_login_outcome
    outcome = _decided(check, lambda: mail_login_outcome(starttls))                              # 3.7.5
    if outcome == "none":
        return _status("pass", "No mail server offers password login before encryption", check=check)
    if outcome == "before_tls":
        bad, _seen = mail_login_hosts(starttls)
        return _status("warn", "A mail server offers password login before encryption — an email app set up without "
                       "encryption sends its password where anyone on the network can read it (RFC 4954 §4)",
                       sub_lines=[f"{h}: {', '.join(m)} before STARTTLS" for h, m in bad.items()], check=check)
    return None


def _render_starttls_hosts(data, key="starttls_mx", title=None):
    """The probe's hosts; `key` and `title` (3.5.86) for the redirect
    target's mail servers, under a subheading instead of the heading."""
    starttls = data.results.get(key)
    if starttls is None or starttls.get("mx_count", 0) == 0:
        return ""

    if title:
        parts = ["", f"### {title}" if _md() else f"  {title}", ""]
    else:
        parts = ["", _heading("MX STARTTLS PROBE (--deep) (RFC 3207)"), ""]
        para = ("Probing port 25 → EHLO → STARTTLS on each MX host. Many "
                "networks block port 25 egress; partial results are normal.")
        parts.append(_para(para))
        parts.append("")

    rows = starttls.get("results") or {}
    if not rows:
        parts.append(_para("No probe results.", 4))
        return "\n".join(parts)
    # 3.7.6: the finding the hosts below explain.
    verdict = _default_lines(("redirect target: " if title else "") + "STARTTLS-MX")
    if verdict:
        parts += verdict + [""]
    # 3.5.80: results kept from an earlier probe of the same mail server.
    from .audit_checks import cached_text
    for host, info_d in rows.items():
        if info_d.get("cached_at"):
            parts.append(_para(f"{host}: {cached_text(info_d['cached_at'], 'probed')}.", 4))

    # Per-host vertical block — three lines per host (MX Host / TLS /
    # Detail), separated by a blank line. Aligns with the rest of the
    # report's key-value style and avoids the column-rule awkwardness
    # of a horizontal table when the Detail field is long.
    #
    # Annotate the negotiated TLS version with what it implies, so the
    # reader can see how the version corresponds to a finding in the
    # summary. Our context offers TLS 1.3 by default; if the server
    # came back with 1.2 it's because 1.3 wasn't offered server-side.
    def _tls_annotation(ver):
        if not ver:
            return ""
        v = ver.upper()
        if v in ("TLSV1.3",):
            return "  ← strong"
        if v in ("TLSV1.2",):
            return "  ← TLS 1.3 not offered"
        if v in ("TLSV1", "TLSV1.0", "TLSV1.1"):
            return "  ← legacy TLS, vulnerable"
        return ""

    if _md():
        table = []
        for host, info_d in rows.items():
            if info_d.get("error"):
                table.append((host, f"unprobed — {info_d['error']}", "", ""))
                continue
            ver_raw = info_d.get("tls_version") or "?"
            note = _tls_annotation(ver_raw).replace("←", "").strip()
            table.append((host, f"{ver_raw} ({note})" if note else ver_raw,
                          _expand_cert_issuer(info_d.get("cert_issuer")) or "",
                          info_d.get("cert_expires") or ""))
        parts.extend(_md_table(("MX host", "TLS", "Issuer", "Expires"), table))
        return "\n".join(parts)

    host_list = list(rows.items())
    for i, (host, info_d) in enumerate(host_list):
        if info_d.get("error"):
            tls_val    = "unprobed"
            detail_val = info_d["error"]
        else:
            ver_raw  = info_d.get("tls_version") or "?"
            tls_val  = f"{ver_raw}{_tls_annotation(ver_raw)}"
            issuer  = _expand_cert_issuer(info_d.get("cert_issuer")) or ""
            expires = info_d.get("cert_expires") or ""
            bits = []
            if issuer:
                bits.append(f"Issuer: {issuer}")
            if expires:
                bits.append(f"Expires: {expires}")
            detail_val = "  ·  ".join(bits) or "(no certificate detail captured)"

        parts.append(_kv([
            ("MX Host", host),
            ("TLS",     tls_val),
            ("Detail",  detail_val),
        ], indent=4, gap=2))
        if i < len(host_list) - 1:
            parts.append("")

    return "\n".join(parts)


# ── Scan footer ──────────────────────────────────────────────────────────────

def _render_scan_footer(data):
    """Scan version, options, elapsed wall time, slowest individual check
    (when significant). Mirrors the terminal's footer line."""
    scan = data.results.get("_scan") or {}
    if not scan:
        return ""

    opts = []
    if scan.get("deep"):
        opts.append("--deep")
    if data.results.get("ssl_labs"):
        opts.append("--ssl")
    opts_str = ", ".join(opts) if opts else "default"
    scan_ver = scan.get("version", "?")

    # The SCAN section intentionally omits speed/timing entries — the
    # report describes vendor posture, and wall-time metrics depend on the
    # auditor's network rather than anything about the audited domain. The
    # console still shows the elapsed time and an optional slowest-check
    # callout for interactive runs.
    pairs = [
        ("Version",      f"v{scan_ver}"),
        ("Options",      opts_str),
    ]
    # 3.5.80: what came from the shared cache, and how old it is.
    from .audit_checks import cache_summary
    cached = cache_summary(scan.get("cache"))
    if cached:
        pairs.append(("From cache", cached))

    parts = ["", _heading("SCAN"), ""]
    parts.append(_kv(pairs))
    return "\n".join(parts)


# ── Top-level renderer ───────────────────────────────────────────────────────

def ipv6_only_note(results):
    """(heading, lines) when the site is IPv6-only and the audit host has no
    IPv6, so the website checks could not connect; else None."""
    from .audit_checks import auditor_cannot_reach
    if not auditor_cannot_reach(results):
        return None
    return "IPv6-only site", [
        "this site has only IPv6 addresses, and the server running this",
        "audit has no IPv6 connectivity, so the TLS, HTTP and website checks",
        "could not connect. They are not rated. DNS, email and routing",
        "checks are not affected.",
    ]


def home_page_note(results, domain):
    """3.5.73: (heading, lines) when TLS worked but the home page couldn't be
    fetched, so the Website checks didn't run; else None."""
    from .audit_checks import home_page_missing, auditor_cannot_reach
    if not home_page_missing(results) or auditor_cannot_reach(results):
        return None
    return "Home page not fetched", [
        f"{domain} didn't answer several of the audit's requests, so the",
        "Website checks couldn't run. Try the audit again later.",
    ]


def site_down_note(results):
    """3.5.89: (heading, lines) when the site answered nothing at all: HTTPS
    failed without a certificate error, no other request reached it over
    HTTPS, the home page fetch failed, and port 80 didn't answer; else None.
    Said once here, so the sections' "couldn't fetch" lines need no reading
    together."""
    from .audit_checks import auditor_cannot_reach, https_got_through, other_form_works, web_lookup_failed
    tls = results.get("tls") or {}
    if not tls.get("error") or tls.get("tls_cert_error") or auditor_cannot_reach(results):
        return None
    if https_got_through(results) or other_form_works(results):
        return None
    if not (results.get("redirect") or {}).get("error"):
        return None
    if (results.get("http_redirect") or {}).get("status") not in ("unreachable", "no_answer"):
        return None
    if web_lookup_failed(results):
        return "Website not checked", [         # 4.1.15
            "the DNS lookup for your website's address failed or timed out, so the",
            "checks that read your site couldn't run and aren't rated. Run the audit",
            "again.",
        ]
    return "Website not reachable", [
        "your website didn't answer on port 443 (HTTPS) or port 80 (HTTP)",
        "during this audit, so the checks that read your site couldn't run and",
        "aren't rated. Email, DNS and routing checks don't need your site and",
        "still ran.",
    ]


def bot_challenge_note(server_header):
    """(heading, lines) for the notice shown when a bot defence answered the
    audit instead of the site, or None. Shared by the text report and the page."""
    sh = server_header or {}
    if not sh.get("bot_challenge"):
        return None
    status = f" (HTTP {sh['status_code']})" if sh.get("status_code") else ""
    if sh.get("bot_challenge_kind") == "block":
        head, first = "Blocked", f"Cloudflare answered this audit with its block page{status}."
    else:
        head, first = "Bot challenge", f"the site answered this audit with a challenge page{status}."
    return head, [
        first,
        "The Website and HSTS checks read that page, not the site, so they are",
        "shown as Informational and not counted, whether they passed or failed.",
        "security.txt and the change-password URL are still rated. Email, DNS,",
        "routing and certificate checks are not affected.",
    ]


def render_markdown(data):
    """The whole text report, as Markdown, from a Report."""
    token = _MARKDOWN.set(True)
    try:
        return _md_tidy(_render_markdown(data))
    finally:
        _MARKDOWN.reset(token)


def _render_markdown(data):
    redirected = (data.results.get("redirect") or {}).get("redirected")

    out = [_render_header(data), ""]

    # Partial-audit banner. Mirrors the web result page's banner so the
    # downloadable report is also clearly marked as incomplete when the
    # audit hit its wall-clock deadline.
    if data.results.get("_partial"):
        reason = data.results.get("_partial_reason") or \
            "Some checks did not complete."
        out += [f"**⚠ Partial audit:** {_md_inline(reason)}", ""]

    for note in (bot_challenge_note(data.results.get("server_header")),
                 ipv6_only_note(data.results), home_page_note(data.results, data.audit_domain),
                 site_down_note(data.results)):
        if note:
            head, lines = note
            out += [f"**{head}:** {_md_inline(' '.join(lines))}", ""]

    if redirected and data.audit_domain != data.original_domain:
        out += [f"**Redirect:** {data.original_domain} redirects to {data.audit_domain}. "
                "Email is audited for both domains; web / TLS reflects the destination.", ""]

    out += [_render_score_panel(data), "",
            _render_executive_summary(data), "",
            render_detail_sections(data), "",
            _render_transcript(data), "",
            _render_scan_footer(data), "",
            "---", "",
            f"Generated by vendor_audit {data.report_version} · {_SITE_LINKS}"]
    return "\n".join(out)


def _render_transcript(data):
    """4.1.21: what the audit asked and what came back, as proof of each
    result above. A report saved before 4.1.21 has none."""
    from .proof import transcript_rows
    if not data.results.get("transcript"):
        return ""
    parts = ["", _heading("QUESTIONS AND ANSWERS"), "",
             "What this audit asked and what came back, so any result above can be checked. Cookie values, and IP "
             "addresses that web and mail servers repeated back, are left out."]
    for title, rows in transcript_rows(data.results):
        parts += ["", _code_list(title, rows)]
    if data.results["transcript"].get("cut"):
        parts += ["", "The list is cut at its size limit; more was asked than it shows."]
    return "\n".join(parts)


def render_detail_sections(data, disagreements=None):
    """The detail sections, one after another.

    Shared by the terminal report, which reads the line-kind tags of the
    plain form, and the Markdown text report (render_markdown sets the
    mode). Each section returns "" when its source data is absent.

    3.7.1: pass a list as `disagreements` to collect every status line whose
    reading contradicts its check's rating — a passing line for a check
    rated as an issue, or a problem line for a check that passed — as
    (check, line reading, rated severity).
    """
    token = _CHECK_SEVERITIES.set({r["label"]: r["severity"] for r in data.finding_rows})
    otoken = _CHECK_OUTCOMES.set({r["label"]: r["outcome"] for r in data.finding_rows})
    dtoken = _DISAGREEMENTS.set(disagreements)
    stoken = _SHOWN.set(set())
    rtoken = _REPORT.set(data)
    ntoken = _NOTED.set(set())
    try:
        text = _render_detail_sections(data)
        if disagreements is not None:
            # 3.7.6: an issue the summary lists but no detail line mentions.
            shown = _SHOWN.get()
            disagreements.extend((r["label"], "no line", r["severity"]) for r in data.finding_rows
                                 if r["severity"] != "pass" and r["label"] not in shown)
        return text
    finally:
        _REPORT.reset(rtoken)
        _NOTED.reset(ntoken)
        _SHOWN.reset(stoken)
        _DISAGREEMENTS.reset(dtoken)
        _CHECK_OUTCOMES.reset(otoken)
        _CHECK_SEVERITIES.reset(token)


def _render_detail_sections(data):
    out = []
    for renderer in (
        _render_email_section,
        _render_dns_section,
        _render_routing_section,
        _render_tls_section,
        _render_http_section,
        _render_hsts_section,
        _render_server_disclosure_section,
        _render_versioned_libraries_section,
        _render_kev_section,
        _render_browser_security_headers_section,
        _render_security_txt_section,
        _render_error_page_section,
        _render_cors_section,
        _render_ssl_labs_section,
        _render_page_analysis_section,
        _render_starttls_section,
    ):
        block = renderer(data)
        if block:
            out.append(block)
    # 3.7.6: anything the summary lists that no section mentioned.
    rest = _default_lines(*(r["label"] for r in data.finding_rows), evidence=True)
    if rest:
        out.append("\n".join(["", _heading("OTHER FINDINGS"), ""] + rest))
    return "\n".join(out)


# ── Public entry point ───────────────────────────────────────────────────────

def write_md_report(report, out_path):
    """Write the Markdown text report for `report` (a Report) to out_path,
    UTF-8 without a BOM, which Notepad on Windows 11 and every Markdown
    viewer read without being told. Filesystem errors (OSError) bubble up."""
    with open(out_path, "w", encoding="utf-8", newline="") as fh:
        fh.write(markdown_report(report))


def markdown_report(report):
    """The Markdown text report for `report` (a Report), as a string."""
    return render_markdown(report)

