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
    suppressed when its source data isn't present. A check's line is the
    rating's own sentence with the facts behind it (_check_lines, 4.1.27).
5.  Scan footer — version and options.
"""

from __future__ import annotations

import contextvars
import re
from datetime import datetime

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
    (a wildcard like *.example.com), a backtick and a link are escaped. It
    stays on one line. Some of it is what the audited site sent, so it must
    not be able to change the report around it (4.1.27)."""
    parts = re.split(f"({_MD_HTML_RE.pattern})", " ".join(str(text).split()))
    return "".join(f"`{p.replace('`', '')}`" if i % 2 else re.sub(r"\*(?=\S)|`|(?<=\])\(", r"\\\g<0>", p)
                   for i, p in enumerate(parts))


def _md_block(text):
    """A code block, with a fence longer than any run of backticks in it."""
    fence = "`" * max([3, *(len(run) + 1 for run in re.findall("`+", text))])
    return f"{fence}\n{text}\n{fence}"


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


def _md_kind(line):
    if line.startswith(("    - ", "        - ")):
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
    fence = ""
    lines = strip_tags(text).split("\n")
    for at, raw in enumerate(lines):
        if fence:
            out.append(raw.rstrip())
            if raw.strip() == fence:
                fence = ""
            continue
        line = raw.rstrip()
        if not line.strip():
            continue
        if not line.startswith(("    - ", "        - ")):
            line = line.lstrip()
        kind = _md_kind(line)
        if kind == "nested" and prev not in ("list", "nested"):
            line, kind = line[4:], "list"
        together = ((prev in ("list", "nested") and kind in ("list", "nested"))
                    or (prev == "table" and kind == "table"
                        # 4.1.39: a new table's header comes right before its | --- | row.
                        and not (at + 1 < len(lines) and lines[at + 1].startswith("| ---"))))
        if prev is not None and not together:
            out.append("")
        out.append(line)
        if kind == "fence":
            fence = line.strip()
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
    "ckeditor5":       "CKEditor 5",
    "react-dom":       "React DOM",
    "nextjs":          "Next.js",
    "svelte":          "Svelte",
    "jquery.datatables": "DataTables",
    "highlightjs":     "highlight.js",
    "mathjax":         "MathJax",
    "jszip":           "JSZip",
    "video.js":        "Video.js",
    "pdf.js":          "PDF.js",
    "bootstrap-select": "bootstrap-select",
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
    # 4.1.49: since December 2026 (developers.google.com/public-key-infrastructure/faq/ca-hierarchy)
    **{ca: f"{ca} (Google Trust Services)" for ca in ("WE3", "WE4", "WE5", "WE6", "WE7", "WE8", "WE9", "WE10",
                                                      "WR6", "WR7", "WR8", "WR9")},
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
            "An address at another domain gets reports only once that domain publishes a record naming yours (RFC 9990 §4).",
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
        "what": "MTA-STS (RFC 8461) publishes a policy for servers that send email to your domain. It asks them to deliver only over an encrypted (TLS) connection to one of your named mail servers, with a valid certificate.",
        "why":  "Encryption between mail servers is optional by default, so an attacker on the network path can strip it (STARTTLS stripping) and read or change email sent to you, including password resets and invoices. In enforce mode, senders that support MTA-STS, such as Microsoft 365 and Gmail, deliver only over an encrypted connection to your real mail server. Email from other senders still arrives as before.",
        "fix":  "Publish a TXT record at _mta-sts.yourdomain.com (v=STSv1; id=<a value you change with each policy update>) and a policy file at https://mta-sts.yourdomain.com/.well-known/mta-sts.txt that lists your MX hosts. Start with mode: testing, and switch to mode: enforce once your TLS-RPT reports show no failures. Update the policy whenever your MX records change, or those senders stop delivering to you. Your mail server itself needs no change.",
        "details": [
            "Mail Transfer Agent Strict Transport Security (MTA-STS, RFC 8461) is the SMTP equivalent of HSTS for the web. It tells sending mail servers that support it to deliver mail to your domain only over a TLS-encrypted connection to a host whose certificate matches one of your declared MX hostnames.",
            "Deployment has two parts. First, a DNS TXT record at _mta-sts.<domain> with v=STSv1; id=<unique-id> tells senders a policy exists and gives an identifier they can cache against. Second, an HTTPS-served policy file at https://mta-sts.<domain>/.well-known/mta-sts.txt declares the actual MX hostnames and the mode (none / testing / enforce). The HTTPS host itself must be reachable and present a valid publicly-trusted certificate — that's how senders verify the policy is authentic.",
            "The mode: line controls behavior (RFC 8461 §5). In enforce mode, sending servers that support MTA-STS \"MUST NOT deliver the message to hosts that fail MX matching or certificate validation\". In testing mode they report failures through TLS-RPT, but \"messages may be delivered as though there were no MTA-STS validation failure\". With none, they \"treat the Policy Domain as though it does not have any active policy\", which is how a policy is withdrawn. Most domain owners run testing for a few weeks while reading the reports, then switch to enforce.",
            "MTA-STS is best paired with TLS-RPT (RFC 8460). MTA-STS without reporting means downgrade attacks happen silently — the policy fires, senders hold the mail back, and you learn about it from a customer ticket two days later. With TLS-RPT you get aggregate reports of every TLS failure, including which sender saw it and what error code came back.",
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
        "why":  "If your MX records are wrong, email sent to you is delayed, bounced back to the sender, or lost, and you usually don't find out, because the bounce goes to the sender, not to you. A domain that receives no email should say so with a Null MX (RFC 7505): email sent to it then bounces at once, instead of senders trying your server's address and retrying for days.",
        "fix":  "Point your MX records at the host names your email provider gives you. If the domain receives no email, publish a Null MX: a single MX record with priority 0 and the target \".\" (RFC 7505).",
        "details": [
            "MX records are the directory entry that tells the world which servers receive mail for your domain. They're consulted before any SMTP delivery: a sender looks up MX <your-domain>, picks the record with the lowest preference number, and connects to that host. Each MX entry is a (preference, hostname) pair; the lowest number is tried first, and the others are fallbacks.",
            "A domain that sends or receives mail must publish MX records. A domain that does neither — many marketing domains, redirect-only domains, brand-protection registrations — should publish a Null MX (RFC 7505): a single MX record with priority 0 and the target \".\" (a literal period). This tells senders the domain accepts no mail, so they bounce a message immediately instead of retrying for days, and lets mail servers reject email that claims to come from the domain.",
            "Without an MX record, sending servers fall back to the domain's own A or AAAA record (RFC 5321 §5.1), so whatever server is there gets SMTP traffic. That's never desirable: at best it's wasted load, at worst it accepts mail you can't see. A Null MX prevents that fallback path entirely.",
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
            "Nameservers named under the domain itself, such as ns1.yourdomain.com, need their addresses at the registry too, because nobody could look them up otherwise. These are glue records, and RFC 1034 §4.2.2 asks that they match the zone's own. They're easy to forget when a nameserver moves: the zone is updated, and the registrar isn't.",
            "Each record's TTL (time to live) says how many seconds others may save it. NIST SP 800-81r3 §3.7.1 recommends 30 minutes to a day, never 0, and more than 30 seconds in a zone signed with DNSSEC. Vendor Audit doesn't flag the 5 minutes that many content delivery networks use: it's a common setting, and at Cloudflare it can't be changed for sites that go through it.",
            "Nameserver diversity matters for the redundancy requirement to actually deliver redundancy, and the audit reports which networks the nameservers sit in. Two nameservers in the same datacenter or same AS give resilience against process crashes but not against network outages at that provider; RFC 2182 has specific guidance on geographic, network, and ISP diversity for self-hosted secondaries. Modern managed DNS services (Cloudflare, Route 53, Google Cloud DNS, NS1) handle this automatically with anycast across global infrastructure.",
        ],
    },
    "tls": {
        "what": "TLS (RFC 9846) is the encryption under HTTPS. It protects everything between your visitors and your website, and its certificate proves to them that they've reached your real site.",
        "why":  "Old TLS versions and weak ciphers let someone on the network path (public Wi-Fi, a compromised router or internet provider) read or change what your visitors send and receive: passwords, session cookies, payment details. A certificate problem makes browsers block your site, or lets an impostor pass as you.",
        "fix":  "Turn on TLS 1.3. If you keep TLS 1.2 on for older clients, harden it: its defaults allow weak ciphers and key exchange, so use the cipher suites in Mozilla's intermediate configuration. Turn off TLS 1.0 and 1.1, and use a certificate from a public CA that renews automatically.",
        "details": [
            "Transport Layer Security (TLS) is the encryption layer underneath HTTPS. TLS 1.3 (2018, now RFC 9846) is the current standard — it removed every cipher suite the older versions had cryptographic weaknesses in, simplified the handshake to a single round-trip, and made forward secrecy mandatory. TLS 1.2 (2008) is frozen: RFC 9851 (July 2026) allows it only urgent security fixes, and post-quantum key exchange is specified only for TLS 1.3. It can stay on for older clients if it's hardened from its defaults: RFC 10015 (July 2026) forbids static RSA and finite-field Diffie-Hellman key exchange in it, and RFC 9325 §4.2 recommends only ECDHE with AES-GCM. TLS 1.0 and 1.1 are formally deprecated by RFC 8996 and should be disabled.",
            "Vendor Audit checks the TLS version negotiated, whether TLS 1.0 and 1.1 are still accepted, forward secrecy, whether RC4, 3DES or CBC cipher suites are accepted, whether post-quantum key exchange is offered, and the certificate: name match, key size, signature, lifetime, renewal headroom and chain. Each cipher question is one connection that offers only the suites being asked about. A full inventory of cipher suites and named vulnerabilities (POODLE, ROBOT and the like) is left to the Qualys SSL Labs assessment, which the command line version can include with --ssl.",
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
            "When your domain redirects to another one, both are checked. The first address a visitor types is the one an attacker on the network sees first, so a domain that only forwards visitors needs HTTPS as much as the site it leads to.",
            "Some sites answer http:// with a bot check (Cloudflare's, Imperva's, Sucuri's or Google's reCAPTCHA) instead of the site. What a visitor gets after passing it can't be seen without passing it, so this audit doesn't rate the redirect then. The check page itself still travels unencrypted.",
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
            "Vendor Audit detects HTTP/2 by the negotiated ALPN protocol on the TLS handshake, and HTTP/3 by an Alt-Svc header or an HTTPS DNS record (RFC 9460) that lists h3, the two places browsers look. A server that supports HTTP/3 but says so in neither is reported as not offering it, and browsers won't use it either. The DNS record tells browsers before they connect, so even the first visit can use HTTP/3; it's optional, so its absence is only noted.",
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
            "When the Server header names Microsoft IIS, the audit also looks for something in front of it: a CDN's headers, a Via header, or the cookies load balancers and web application firewalls set. Microsoft's guidance is to put a web application firewall in front of every public website and to let the web server accept connections only from it. Some proxies don't show themselves, so the finding says none was seen, not that there isn't one.",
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
            "Browsers don't store a cookie that breaks certain rules in RFC 10025, the cookie standard since December 2026: SameSite=None without Secure, a name and value over 4,096 bytes together, or a Domain that isn't the site's own. Nothing tells the visitor, so a login or a saved choice just doesn't last. The standard also allows each attribute only once per cookie. When one is repeated, browsers use the last.",
            "A Set-Cookie header does not stop a response being cached (RFC 9111). If the response that sets a session cookie is marked cacheable by shared caches (public, s-maxage, a max-age above zero, or a future Expires) and has no private or no-store, a CDN or corporate proxy can store it and hand the same cookie to the next visitor.",
            "Vendor Audit observes only the cookies set by the home page's response. Cookies set after authentication or by JavaScript don't appear in this view. A clean home page doesn't guarantee all of your cookies are well-configured — but a flagged home page cookie is a clear sign the application has at least one misconfigured cookie path.",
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
            "Vendor Audit infers the OS from what the web server volunteers. An IIS version up to 8.5 maps to one Windows Server release. IIS 10.0 comes with 2016, 2019, 2022 and 2025, so its number alone is neither a good sign nor a bad one. A distro named in the Server header (\"Apache/2.4.29 (Ubuntu)\") is resolved to a release from the package version, because distributions freeze the upstream version for the life of a release: Apache 2.4.29 shipped in Ubuntu 18.04 and nowhere else. A distro-packaged PHP version (\"PHP/7.3.31-1~deb10u5\") names the release outright. The release is then compared with its end-of-support date; those dates come from endoflife.date and are checked against today's date on every audit, so a release is flagged from the day its support ends.",
            "Mail servers and nameservers can name their system too. The mail service in IIS gives its Windows build in its greeting, and Windows DNS and most Linux makers' BIND packages give theirs to anyone who asks a nameserver for its version. A build maps to one Windows Server release: 8.5.9600 is Windows Server 2012 R2. These findings say \"on a mail server\" or \"on a nameserver\".",
            "Detection is best-effort. Sites behind Cloudflare, Akamai, or AWS CloudFront usually return the CDN's Server header, masking the origin entirely — the audit can't see what's running underneath. Some operators set the Server header to a custom string for the same reason. A clean EOL OS check on a CDN-fronted site means the audit couldn't determine the origin OS, not that the origin is supported.",
            "The date used is the end of free security support: Ubuntu standard support, Debian LTS, RHEL maintenance support, Windows extended support. Paid extensions (Ubuntu Pro / ESM, RHEL ELS, Debian ELTS, Windows ESU) keep patches flowing for a few more years, and the audit cannot see from outside whether a server has one. Where one is still on sale the finding says so. If this server is covered, the finding does not apply; a paid extension is a bridge while migrating, not a permanent position.",
        ],
    },
    "eol_libraries": {
        "what": "An end-of-life client-side library (jQuery, Bootstrap, Angular, etc.) no longer receives security or compatibility updates.",
        "why":  "Browser environments evolve constantly; an unmaintained library is increasingly likely to break or harbor known XSS vulnerabilities. Vulnerabilities found in newer versions often work against this one too, but vendors don't test end-of-life versions for them, so it usually isn't even listed as affected.",
        "fix":  "Upgrade to the current major version of the library, or migrate to a supported alternative.",
        "details": [
            "Client-side JavaScript libraries have their own support lifecycles — usually shorter than operating systems, often 18-36 months from a major release. jQuery, Bootstrap, Angular, Vue, Ember, the WordPress / Drupal / Joomla CMSes, and many smaller libraries publish a support policy that names which majors still receive security fixes.",
            "Vendor Audit recognizes about 185 client-side libraries and CMSes via static HTML inspection — script src attributes, inline version markers, generator tags. A deep audit also looks inside the site's own scripts and style sheets. About 50 of them have end-of-life data: release dates from endoflife.date where the project publishes a support policy (jQuery UI, Bootstrap, Angular, Vue, Ember, Drupal, Joomla, TYPO3, MediaWiki and others), and projects whose own maintainers have declared them discontinued (Moment.js, AngularJS, CryptoJS, oidc-client-js and others). Dates are checked against today's date on every audit. The remaining libraries are reported with their version but not judged — an end-of-life claim needs a source to cite.",
            "An end-of-life library is rated High, with one exception. Font Awesome is a set of icons, and Vendor Audit knows of no flaw in it that attackers could use, so an ended version is rated Low. It still counts under IT maturity. Its maker ended versions 3 and 4 by February 5, 2018, and version 5 on July 22, 2025.",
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
            "Vendor Audit makes one request for the home page with an Origin: header and inspects the response. Findings cover the four high-risk patterns (wildcard with credentials, null, reflective, broad wildcard) and the safe baseline (no CORS headers — meaning the browser refuses cross-origin reads, which is the secure default). Sites that legitimately need CORS for their own subdomains or partners will still pass this check as long as they enumerate allowed origins rather than wildcard them.",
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
    # 4.1.60
    "broken_keys": {
        "what": "A broken key is a public key whose private half anyone can work out, because of how the key was made. It can be the right size and still be broken.",
        "why":  "The private key is what proves that email, a website or a DNS answer is yours. Someone who has it can sign email as you or pose as your site, and nothing looks wrong to the people they fool.",
        "fix":  "Make a new key with current software, switch to it, then remove or revoke the old one everywhere it was used.",
        "details": [
            {"lead": "Vendor Audit tests every RSA key it already receives, so it makes no extra request:",
             "items": ["the DKIM keys it finds",
                       "the DNSSEC keys of the zone",
                       "the website's certificate, one browsers don't trust included",
                       "the mail servers' certificates, with the Deep option"]},
            {"lead": "It looks for five faults:",
             "items": ["Debian and Ubuntu (CVE-2008-0166): from 2006 to 2008 their OpenSSL chose among only a few hundred thousand keys, and all of them are published. Vendor Audit has the list of the 1024-bit and 2048-bit ones, 589,824 in all.",
                       "Close primes (CVE-2022-26320): an RSA key is the product of two secret primes. When they are almost equal, a method from 1643 finds them in moments. Some printers made such keys.",
                       "Shared primes: some devices started with so little randomness that two of them picked the same prime, and comparing their public keys gives both away.",
                       "Very small prime factors, usually the mark of faulty software.",
                       "ROCA (CVE-2017-15361): a chip library used in smart cards and security modules until 2017 chose its primes in a pattern."]},
            "Certificate authorities must refuse the Debian, close-prime and ROCA keys (CA/Browser Forum Baseline Requirements §6.1.1.3), so they are rare on public websites. DKIM and DNSSEC keys go straight into DNS and nobody checks them. In early 2024 researchers still found the 2008 Debian keys in hundreds of DKIM records, those of well-known companies among them.",
            "A pass means that none of these faults was found in the RSA keys the audit could read. A DKIM key under a selector name the audit doesn't know isn't seen, and a key can leak in ways no public test can show. The tests are those of the badkeys project (badkeys.info).",
        ],
    },
    "page_analysis": {
        "what": "A passive read of the home page's HTML for known-vulnerable library versions, Subresource Integrity, mixed content, the other sites it runs scripts from, and basic accessibility signals.",
        "why":  "Without SRI on third-party scripts, a compromise at the other site runs code on yours; mixed content lets anyone on the network tamper with your HTTPS pages; a vulnerable library gives attackers a known way to run code in your visitors' browsers.",
        "fix":  "Add integrity= attributes to all <script> and <link> tags loading from third-party origins; never include http:// resources in HTTPS pages.",
        "details": [
            "Vendor Audit reads the home page's HTML. Every audit reads the first part of it, which is enough for the checks for known-vulnerable libraries, file listings, retired browser plugins and internal addresses. The other checks on this page need the rest, so they run only in a deep audit, which reads 20 times as much. If a bot check answers instead of the site, they aren't rated.",
            "Library versions are read from the script addresses (jquery-3.4.1.min.js, /ajax/libs/lodash.js/4.17.15/) and the page itself, and checked against the vulnerability list maintained by the retire.js project, with each vulnerability's affected versions and CVE numbers. A normal audit downloads no script.",
            "A deep audit also reads up to 10 of the scripts and style sheets the page loads from the site's own addresses, and looks inside them for library versions. It never does this with another company's files, and it stops after 2 seconds. Many sites serve their own copy of jQuery or Bootstrap under a name with no version, or packed into one large file, and this is the only way to see it. Build tools can remove the version, so a clean result means nothing visible, not nothing at all. A copy that comes with WordPress, Drupal, Joomla or Magento is checked for end of life only, because their makers fix flaws in it without changing its version. So is a style sheet, because the flaws are in the script.",
            "Beside each library vulnerability Vendor Audit shows how likely attackers are to exploit it somewhere in the next 30 days. The number comes from the Exploit Prediction Scoring System (EPSS), which FIRST, the group behind CVSS, updates daily (first.org/epss). It covers every site on the internet, not this one, so it doesn't change the rating.",
            "Browsers no longer run Flash, Silverlight or Java applets, so a page that still uses one has a part nobody sees. OWASP's Application Security Verification Standard (ASVS 5.0, 3.7.1) asks sites to use only technologies that are still supported. Flash inside a <video> player, or with other content to show in its place, isn't counted, because the page works without it.",
            "A web server with no home page to show can list the files in the folder instead. ASVS 5.0 13.4.3 says not to show such lists unless they're intended, as on a download site. Vendor Audit looks only at the home page; it never guesses at other folders.",
            "Links, scripts and images that point to localhost or a private address (RFC 1918) work on the developer's network and nowhere else. They're usually left over from testing.",
            "Vendor Audit also looks up every other domain the page loads scripts, frames, style sheets and images from, sends forms to, or trusts in its Content-Security-Policy. A domain that doesn't exist can be registered by anyone, who then gets that part of the page.",
            "Subresource Integrity (SRI, W3C standard) is a hash attribute on <script> and <link> tags that lets the browser verify the resource's bytes match an expected hash before executing it. Without SRI, a third-party CDN compromise injects code into every page that loads from it. The 2018 Ticketmaster breach came through a third-party chat script that attackers modified; Magecart attacks like it are the reason SRI exists. With SRI on every external resource, the same compromise causes scripts to fail to load instead of executing attacker code.",
            "Mixed content is HTTP resources loaded by an HTTPS page. Browsers block it by default for scripts and stylesheets (active mixed content) but allow it for images and audio with a console warning (passive mixed content). Either way, a network attacker can substitute the unencrypted resource — for a script, that's full control of the page; for an image it's smaller but still a tracking and tampering vector.",
            "The accessibility checks find common barriers that show in the page's HTML, measured against WCAG, the W3C's Web Content Accessibility Guidelines. They aren't a full accessibility audit. Color contrast, for example, needs a real browser to judge, and tools such as WAVE and axe go much further.",
            "In the United States, state and local governments must make their websites and apps meet WCAG 2.1 level AA, including what others provide for them under contract (28 CFR §35.200). The deadline is April 26, 2027 for those with a population of 50,000 or more, and April 26, 2028 for smaller ones and special districts.",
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
    "us_locality": {
        "what": "US governments can use .gov, which CISA runs. Names under a US state's part of .us, such as <locality>.<state>.us, are the older way US cities, counties, schools and businesses got a domain (RFC 1480).",
        "why":  "Each level of a locality name can have its own manager, so the name isn't fully under its owner's control, and anyone in the US can register a similar .us name. Only verified US government organizations can register a .gov name.",
        "fix":  "A US government organization can request a free .gov domain at get.gov, then move its website and email to it. Anyone else can move to a domain they register themselves.",
        "details": [
            "The main domain of a locality name is its owner's part, such as co.<locality>.<state>.us, not the locality above it. DNS records found above that name are shown but not rated, because the owner can't set them.",
            "The audit can't tell who owns a name. A name that only looks like a locality name, such as co.sampleor.us, is rated as a name in sampleor.us.",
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
                text = "\n".join(map(_md_inline, entry[label.lower()].split("\n")))
                out += [f"**{label}:** {text}", ""]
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
        return "\n".join([_md_inline(label), "", _md_block("\n".join(map(str, values)))])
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


# Under this share of its lifetime left, a certificate's renewal is overdue.
# Mirrors thresholds.cert_renewal_min_remaining_pct.
_CERT_RENEWAL_MIN_PCT = 10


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
        hours = max(1, seconds // 3600)
        return f"{hours} hour{'s' if hours != 1 else ''}"
    return f"{seconds // 86400} days"           # 4.1.50: whole days, as on the Full details page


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


# ── Finding lines ────────────────────────────────────────────────────────────
# A check is worded once, in its declaration (checks/). The detail sections
# print that word and sentence, never one of their own (4.1.27), so they, the
# summary, the results page and the CSV can't disagree. A line about something
# no check rates has no word, or NOTE when it's worth a look.

_STATUS_WORDS = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
                 "low": "LOW", "info": "INFO", "pass": "PASS", "note": "NOTE"}
_STATUS_WORD_W = 8

# The report being rendered, and the checks printed so far; set by
# render_detail_sections. Context variables, so concurrent renders in
# threads or tasks each see their own report.
_REPORT = contextvars.ContextVar("vendor_audit_report", default=None)
_SHOWN = contextvars.ContextVar("vendor_audit_shown", default=None)

# Facts go on one line while they fit this many characters.
_FACTS_W = 150


def _rows(*topics, chk="", only=None, but=()):
    """The rated checks of these topics that no section has printed yet, in
    the order checks/ declares them. `chk` is "redirect target: " for the
    domain a site redirects to; `only` / `but` keep or leave out labels."""
    from .audit_records import _REDIRECT_PREFIX, _base_label, topic_for
    rows = []
    for row in _REPORT.get().finding_rows:
        label = row["label"]
        base = _base_label(label)
        if (label in _SHOWN.get() or label.startswith(_REDIRECT_PREFIX) != bool(chk)
                or (topics and topic_for(label) not in topics)
                or (only is not None and base not in only) or base in but):
            continue
        rows.append(row)
    order = _check_order()
    return sorted(rows, key=lambda r: order.get(_base_label(r["label"]), len(order)))


def _check_order():
    return {label: i for i, label in enumerate(_checks.REGISTRY)}


def _check_lines(rows, seen=None):
    """4.1.27: the lines for these checks (_rows). Each is the rating's word
    and sentence, then what Vendor Audit found, the same facts the results
    page shows. An issue whose check has text of its own also gets its Why
    and Fix in Markdown; the topic's are under the section's heading.
    Anything but a pass names its standard.

    A passing check leaves out facts printed above it; anything else shows
    all of its own. `seen` holds what was printed: pass a set naming facts the
    section shows itself, or to learn which records these lines showed.
    Records come last, as blocks."""
    from .audit_records import (_base_label, check_explanation, explanation_for, facts_for, outcome_explanation,
                                standard_for)
    data = _REPORT.get()
    seen = set() if seen is None else seen
    facts = [facts_for(r["label"], data.results, r["outcome"]) for r in rows]
    quoted = {item[2] for items in facts for item in items if item[0] == "code"}
    lines, records = [], []
    for row, items in zip(rows, facts):
        label, outcome = row["label"], row["outcome"]
        _SHOWN.get().add(label)
        issue = row["severity"] in ISSUE_SEVERITIES
        notes = []
        for item in items:
            if item[0] == "code":
                if item[2] not in seen:
                    seen.add(item[2])
                    records += ["", _raw_value(f"{item[1]}:", item[2])]
            else:
                notes += _fact_lines(item, seen, quoted, repeat=row["severity"] != "pass")
        extra = _EXTRA_NOTES.get(_base_label(label))
        notes += extra(data, row) if extra else []
        if issue:
            _what, why, fix = explanation_for(label, outcome)
            deadline = _checks.deadline_for(_base_label(label), outcome)
            if _md() and (outcome_explanation(label, outcome) or check_explanation(label)):
                notes += [n for n in (f"Why: {why}", f"Fix: {fix}") if n not in seen]
                seen.update(notes)
            elif deadline:
                notes.append(deadline)
        if row["severity"] != "pass" and standard_for(label):
            notes.append(f"Standard: {standard_for(label)}")
            notes += [f"Source: {title}, {url}" for title, url in _checks.sources_for(label, outcome)]
        lines.append(_status(row["severity"], row["display"], notes))
    return lines + records


def _fact_lines(item, seen, quoted, repeat):
    """One evidence item (audit_records.facts_for) as note lines, without
    what a block quotes whole, what `seen` names, or, unless `repeat`, what
    it says was printed before."""
    kind = item[0]
    facts = ([("", item[1])] if kind == "note" else [(item[1], str(v)) for v in item[2]] if kind == "list"
             else item[1])
    new = [(k, v) for k, v in facts if k not in seen and v not in quoted and (repeat or (k, v) not in seen)]
    seen.update(new)
    if not new or kind == "note":
        return [v for _k, v in new]
    if kind == "list":
        joined = f"{item[1]}: {'; '.join(v for _k, v in new)}"
        return [joined] if len(joined) <= _FACTS_W else [f"{item[1]}:", *(_Nested(v) for _k, v in new)]
    out, joins = [], False
    for k, v in new:
        text = f"{k}: {v}"
        alone = " · " in text                    # has parts of its own
        if joins and not alone and len(out[-1]) + 3 + len(text) <= _FACTS_W:
            out[-1] += f" · {text}"
        else:
            out.append(text)
        joins = not alone
    return out


class _Nested(str):
    """A note line one level deeper: an item of the list named above it."""


def _plain_http_notes(result, domain):
    """How to see a plain-HTTP answer yourself."""
    status = (result or {}).get("status")
    if status in (None, "https_only", "unreachable"):
        return []
    if status == "https_downgrade":
        return [f"Verify with: curl -sIL https://{domain}"]
    return [f"Verify with: curl -v http://{domain}"]


def _no_mail_dmarc_notes(data, row):
    """3.5.34: for a domain that plainly sends and receives no mail, exactly
    what to publish."""
    from .audit_checks import NO_MAIL_DMARC, sends_and_receives_no_mail
    prefix = "redirect_target_" if row["label"].startswith("redirect target: ") else ""
    r = data.results
    if row["outcome"] == "reject" or not sends_and_receives_no_mail(*(r.get(prefix + k) or {} for k in ("spf", "dkim", "mx"))):
        return []
    return ["This domain sends and receives no mail (SPF is v=spf1 -all, no DKIM key, no mail servers): publish "
            f"{NO_MAIL_DMARC}"]


def _bimi_notes(data, row):
    from .audit_checks import bimi_dmarc_blocker
    why = bimi_dmarc_blocker(data.results.get("dmarc") or {}) if (data.results.get("bimi") or {}).get("present") else None
    return [f"Why it doesn't display: {why}"] if why else []


def _hsts_notes(data, row):
    """3.5.90: worse on a page that asks for a password; 4.1.22: a header
    that's there but turns HSTS off."""
    from .audit_checks import page_has_password
    if row["severity"] not in ISSUE_SEVERITIES:
        return []
    off = ["max-age=0 turns HSTS off"] if (data.results.get("hsts") or {}).get("max_age") == 0 else []
    return off if not page_has_password(data.results) else [*off, "Your page has a password field — this is what an attacker on the network is after"]


# What the text report adds under a check's line that no other output has:
# label -> function(report, finding row) returning note lines.
_EXTRA_NOTES = {
    "DMARC policy": _no_mail_dmarc_notes,
    "BIMI": _bimi_notes,
    "HSTS": _hsts_notes,
    "HTTP→HTTPS redirect": lambda data, row: _plain_http_notes(
        data.results.get("http_redirect"), data.audit_domain) if row["outcome"] != "redirecting_available" else
        _plain_http_notes(data.results.get("http_redirect_typed"), data.original_domain),
    "HTTP→HTTPS on www and apex": lambda data, row: _plain_http_notes(
        data.results.get("http_redirect_other"), (data.results.get("http_redirect_other") or {}).get("host")),
    "Certificate name match": lambda data, row: [] if row["severity"] == "pass" else _mismatch_notes(
        data, (data.results.get("tls") or {}).get("cert_san_names") or []) or [],
}


def _status(word, body, note_lines=()):
    """A finding's line: '    PASS      Body text', then its notes, indented
    under it. `word` is a key of _STATUS_WORDS, or "" for a line that isn't
    about a check and has nothing to flag."""
    label = _STATUS_WORDS.get(word, "")
    if _md():
        body = _md_inline(body)
        out = [f"- **{label}** {body}" if label else f"- {body}"]
        out += [f"{'        ' if isinstance(n, _Nested) else '    '}- {_md_inline(n)}" for n in note_lines]
        return "\n".join(out)
    lead = "    "                                          # 4 spaces before the word
    indent = " " * (len(lead) + _STATUS_WORD_W + 2)        # the body starts at col 14
    first, *rest = _wrap_at_words(body, WIDTH - len(indent))
    out = [f"{_tag('S:' + (word or 'none'))}{lead}{label.ljust(_STATUS_WORD_W)}  {first}".rstrip()]
    out += [indent + line for line in rest]
    for n in note_lines:
        # The bullet sets a note apart from the wrapped lines of the sentence
        # above it; a long note's own wrapped lines line up after the bullet.
        deeper = "  " if isinstance(n, _Nested) else ""
        first, *rest = _wrap_at_words(n, WIDTH - len(indent) - 2 - len(deeper))
        out += [f"{indent}{deeper}· {first}", *(f"{indent}{deeper}  {line}" for line in rest)]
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
        block = _md_block(str(value))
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
    from .audit_checks import main_domain_of
    main = main_domain_of(data.original_domain)
    return "\n".join([
        f"# Vendor Audit — {data.original_domain}",
        "",
        f"{ts_human} · v{data.report_version} · {_SITE_LINKS}",
        *(["", f"Main domain: {main}"] if main else []),                     # 4.1.30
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


# ── Detailed sections ────────────────────────────────────────────────────────
# A section is a heading, its topics' What / Why / Fix, the lines of its
# checks (_rows picks them by topic, so a new check needs nothing here), and
# whatever else is worth showing that no check rates: tables, record trees,
# raw headers. Anything rated that no section claims is printed under OTHER
# FINDINGS, so nothing the summary lists can be missing here.

# Checks with a section of their own, away from the rest of their topic.
_PROBE_CHECKS = ("STARTTLS-MX", "Mail server certificates", "MTA-STS certificate names", "DANE record match",
                 "Mail server certificate key", "Mail server legacy TLS", "Mail server post-quantum key exchange",
                 "Mail server password login",
                 "Mail server software", "Mail server version shown")
_ADDRESS_CHECKS = ("Nameservers on IPv6", "Nameserver networks", "Nameserver RPKI", "Mail servers on IPv6", "Mail server RPKI")
_ACCESSIBILITY_CHECKS = ("Page language declared", "Image alt text", "Form labels", "Link names", "Button names",
                         "Frame titles", "Page zoom allowed", "Page title", "Page heading", "Automatic refresh",
                         "Screen reader labels", "Form autofill")


def _block(title, topic, lines):
    """A subsection: its heading, the topic's What / Why / Fix, and its
    lines. [] without lines."""
    return ["", "", *_subheading_with_explanation(title, topic), *lines] if lines else []


def _redirect_heading(data):
    return ["", f"### Redirect target: {data.audit_domain}" if _md() else f"  Redirect target: {data.audit_domain}", ""]


def _eol_block(topic, eol_title, neutral_title):
    """End-of-life software of one kind. "End-of-life" heads it only when
    something is; an undetermined version alone (ASP.NET 2.0.50727) gets
    the neutral heading."""
    rows = _rows(topic)
    any_eol = any(r["severity"] in ISSUE_SEVERITIES for r in rows)
    return _block(eol_title if any_eol else neutral_title, topic, _check_lines(rows))


# ── Detailed sections: Email ─────────────────────────────────────────────────

def _render_email_block(domain, results, prefix=""):
    """SPF, DMARC, MX and mail transport for one domain. `prefix` picks the
    results keys: "redirect_target_" for the domain a site redirects to."""
    chk = "redirect target: " if prefix else ""
    spf, dmarc, mx = (results.get(prefix + k) or {} for k in ("spf", "dmarc", "mx"))
    out = _subheading_with_explanation(f"SPF — {domain} (RFC 7208)", "spf")
    seen = set()
    out += _check_lines(_rows("spf", chk=chk), seen)
    if not spf:
        out.append(_para("No SPF data collected.", 4))
    # 3.5.8: which term costs what, so a record over the limit points at the
    # include: to trim.
    tree = spf_lookup_lines(spf.get("lookup_tree"))
    if tree:
        out += ["", _code_list(f"Lookups by term, with those inside included records "
                                f"({spf.get('lookup_count')} of 10 allowed):", tree)]
    if spf.get("redirect_record") and spf["redirect_record"] not in seen:
        out += ["", _raw_value(f"SPF record at {spf.get('redirect_target')}, which yours redirects to:",
                               spf["redirect_record"])]
    if spf.get("record") and spf["record"] not in seen:
        out += ["", _raw_value("Record published:", spf["record"])]

    out += ["", "", *_subheading_with_explanation(f"DMARC — {domain} (RFC 9989)", "dmarc")]
    seen = set()
    out += _check_lines(_rows("dmarc", chk=chk), seen)
    if not dmarc:
        out.append(_para("No DMARC data collected.", 4))
    from .audit_checks import dmarc_discarded, sends_and_receives_no_mail
    if dmarc_discarded(dmarc):
        # 3.5.42: RFC 9989 §4.10.
        out.append(_status("", "What each record says isn't rated, because email systems discard them all"))
    elif dmarc.get("present") and not dmarc.get("rua") and sends_and_receives_no_mail(
            spf, results.get(f"{prefix}dkim"), mx):
        out.append(_status("", "No rua= tag — optional for a domain that sends and receives no mail"))   # 3.5.34
    records = dmarc.get("records") or ([dmarc["record"]] if dmarc.get("record") else [])
    for i, rec in enumerate(records, 1):
        if rec not in seen:
            out += ["", _raw_value(f"Record {i} published:" if len(records) > 1 else "Record published:", rec)]

    out += ["", "", *_subheading_with_explanation(f"MX records — {domain} (RFC 5321, 7505)", "mx")]
    entries = [] if mx.get("null_mx") else mx.get("entries") or []
    if entries:
        rows = [(str(e.get("priority", "")), e.get("host", "")) for e in entries]
        if _md():
            out += [*_md_table(("Priority", "Host"), rows), "", "Lower priority value = preferred.", ""]
        else:
            out += ["    Priority   Host", "    ────────   " + "─" * 60,
                    *(f"    {pri:>5}      {host}" for pri, host in rows),
                    "", "    (lower priority value = preferred)", ""]
    lines = _check_lines(_rows("mx", chk=chk), {"MX records (priority, host)"} if entries else set())
    out += lines
    if not mx:
        out.append(_para("No MX data collected.", 4))
    elif not lines and not entries:
        out.append(_para("No MX records — domain does not receive email.", 4))

    # 3.1.0: BIMI on its own, for the typed domain only.
    out += _block(f"Mail transport hardening — {domain} (RFC 8461, 8460, 6376, 7672)", "mail_transport",
                  _check_lines(_rows("mta_sts", "tls_rpt", "mail_transport", "dkim", chk=chk, but=_PROBE_CHECKS)))
    out += _block(f"BIMI brand indicator — {domain}", "bimi", _check_lines(_rows("bimi", chk=chk)))
    return "\n".join(out)


def _render_email_section(data):
    parts = ["", _heading("EMAIL"), "", _render_email_block(data.original_domain, data.results)]
    if (data.results.get("redirect") or {}).get("redirected") and data.audit_domain != data.original_domain:
        parts += ["", *_redirect_heading(data),
                  _para("Email is also audited for the redirect target, since users may receive mail at "
                        "either domain."), "",
                  _render_email_block(data.audit_domain, data.results, prefix="redirect_target_")]
    return "\n".join(parts)


# ── Detailed sections: DNS ───────────────────────────────────────────────────

def _render_dns_section(data):
    r = data.results
    dnssec = r.get("dnssec") or {}
    if not dnssec and not r.get("ns_soa") and not r.get("caa"):
        return ""
    parts = ["", _heading("DNS"), ""]

    if dnssec:
        tld = dnssec.get("tld") or {}
        parts += [*_subheading_with_explanation("DNSSEC (RFC 4033)", "dnssec"), *_check_lines(_rows("dnssec"))]
        if tld.get("error"):
            parts.append(_status("", f"The parent zone couldn't be checked — DNS query failed: {tld['error']}"))

    parts += _block("Nameservers (RFC 1034)", "nameservers", _check_lines(_rows("nameservers", but=_ADDRESS_CHECKS)))
    # 3.5.86: the redirect target's nameservers, when they're its own.
    target = _check_lines(_rows("nameservers", chk="redirect target: ", but=_ADDRESS_CHECKS))
    if target:
        parts += [*_redirect_heading(data), *target]

    parts += _block("Certification Authority Authorization (CAA) (RFC 8659)", "caa", _check_lines(_rows("caa")))
    parts += _block("US .gov and locality domains (RFC 1480)", "us_locality", _check_lines(_rows("us_locality")))    # 4.1.29
    parts += _block("What your DNS records point to", "dangling_dns", _check_lines(_rows("dangling_dns")))
    parts += _eol_block("eol_dns", "End-of-life DNS server software", "DNS server software support")   # 3.5.9
    return "\n".join(parts)


# ── Detailed sections: Routing (IP / ASN / RPKI) ─────────────────────────────

def _render_routing_section(data):
    ipr = data.results.get("ip_routing")
    if not ipr:
        return ""
    from .audit_checks import infra_cached_at, ripe_source_text
    parts = ["", _heading("IP / ASN / RPKI (RFC 6480)"), "", *_section_explanation_lines("routing")]
    if any((ipr.get(af) or {}).get("prefix") for af in ("v4", "v6")):
        # 3.5.78: when the routing data was looked up.
        parts.append(_para("Routing data: " + ripe_source_text(ipr.get("ripe_cached_at"), ipr.get("ripe_fresh")) + ".", 4))
    skipped = str(ipr.get("error") or "").startswith("Skipped")
    if skipped:                                             # 3.4.3: cut off by the audit deadline
        parts.append(_status("", "Routing lookup did not finish in time — IPv6 and RPKI for the website are not rated",
                             ["Usually RIPEstat answering slowly; running the audit again normally succeeds"]))
    for af, key in (("IPv4", "v4"), ("IPv6", "v6")):
        info = {} if skipped else ipr.get(key) or {}
        addresses = info.get("all_addresses") or [a for a in (info.get("address"),) if a]
        asn = f"AS{info['asn']}" + (f" — {info['asn_name']}" if info.get("asn_name") else "") \
            if info.get("asn") is not None else None
        pairs = [(k, v) for k, v in (("Address" if len(addresses) == 1 else f"Addresses ({len(addresses)})",
                                      ", ".join(addresses)), ("ASN", asn), ("Prefix", info.get("prefix"))) if v]
        # The block above the lines has these.
        lines = _check_lines(_rows(only=(af, f"{af} RPKI", f"{af} IRR/RIS")),
                             {"Address", "Announced prefix", "Origin network", "Routing data"} if pairs else set())
        if not lines and info.get("error"):
            lines = [_status("", f"{"IPv4 (legacy IP)" if af == "IPv4" else af} — {info['error']}")]
        if pairs or lines:
            parts += ["", "", _subheading(_AF_LABEL_WITH_RFC.get(af, af)), "", *([_kv(pairs), ""] if pairs else []), *lines]
    # 3.5.87 and anything else about the website's own routes.
    rest = _check_lines(_rows("ipv6", "rpki", "routing", but=_ADDRESS_CHECKS), {"Routing data"})
    parts += ["", *rest] if rest else []

    # 3.4: nameserver and mail server addresses; 3.5.86: the redirect target's.
    lines = _check_lines(_rows(only=_ADDRESS_CHECKS), {"Routing data"})
    target = _check_lines(_rows(only=_ADDRESS_CHECKS, chk="redirect target: "), {"Routing data"})
    if lines or target:
        infra = [data.results.get(k) or {} for k in ("infra_routing", "redirect_target_infra_routing")]
        parts += ["", "", *_subheading_with_explanation("Nameserver and mail server addresses", "infra_routing")]
        if any((x.get(k) or {}).get("lookups") for x in infra for k in ("ns", "mx")):
            oldest = min((t for t in map(infra_cached_at, infra) if t), default=None)   # 3.5.78
            parts.append(_para("Routing data: " + ripe_source_text(oldest) + ".", 4))
        parts += lines
        parts += [*_redirect_heading(data), *target] if target else []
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


# ── Detailed sections: TLS ───────────────────────────────────────────────────

def _render_tls_section(data):
    tls = data.results.get("tls") or {}
    # The names have a list of their own below.
    seen = {"Names on the certificate"} if tls.get("cert_san_names") and not tls.get("error") else set()
    rows = _rows("tls", but=("SSL Labs grade",))
    lines = _check_lines(rows, seen)
    if data.results.get("tls_legacy") and not any(r["label"] == "Legacy TLS disabled" for r in rows):
        lines.append(_status("", "TLS 1.0 and 1.1 not determined — the probe got no answer"))
    if not lines:
        return ""
    parts = ["", _heading("TLS (RFC 9846)"), "", *_section_explanation_lines("tls"), *lines]
    san = tls.get("cert_san_names") or []
    if san and not tls.get("error"):
        parts += ["", _code_list(f"Names on the certificate ({len(san)}):", san)]
    return "\n".join(parts)


# ── Detailed sections: HTTP ──────────────────────────────────────────────────

def _render_http_section(data):
    lines = _check_lines(_rows("http", "http_redirect", "http_version"))
    elapsed = (data.results.get("redirect") or {}).get("elapsed_ms")
    if elapsed is not None:
        lines.insert(0, _status("" if elapsed <= 200 else "note", f"Response time: {round(elapsed):,} ms",
                                ["Includes DNS + TCP + TLS handshake — not a pure HTTP RTT"]))
    port80 = data.results.get("http_redirect") or {}
    if port80.get("status") in ("no_answer", "unreachable"):              # 3.5.32: not rated, and not the same
        from .audit_checks import _PORT80_WORDS
        lines.append(_status("", "http:// (port 80) accepted the connection but did not answer in time"
                             if port80["status"] == "no_answer" else
                             _PORT80_WORDS.get(port80.get("port"), "http:// (port 80) couldn't be reached"),
                             _plain_http_notes(port80, data.audit_domain)))
    version = data.results.get("http_version") or {}
    if version.get("error"):
        lines.append(_status("", f"The HTTP version couldn't be checked: {version['error']}"))
    if not lines:
        return ""
    return "\n".join(["", _heading("HTTP (RFC 9113, 9114)"), "", *_section_explanation_lines("http"), *lines])


# ── Detailed sections: HSTS ──────────────────────────────────────────────────

def _render_hsts_section(data):
    hsts = data.results.get("hsts") or {}
    lines = _check_lines(_rows("hsts"))
    if hsts.get("error"):
        lines.append(_status("", f"The HTTPS response couldn't be fetched: {hsts['error']}"))
    if not lines:
        return ""
    parts = ["", _heading("HSTS (RFC 6797)"), "", *_section_explanation_lines("hsts"), *lines]
    if hsts.get("preload_error") and hsts.get("preloaded") is None:
        parts.append(_status("", f"The preload list couldn't be checked: {hsts['preload_error']}"))
    if hsts.get("preload_cached_at") and not hsts.get("preload_list_date"):                       # 3.5.80
        from .audit_checks import cached_text
        parts.append(_para(f"Preload status: hstspreload.org, {cached_text(hsts['preload_cached_at'], 'checked')}.", 4))
    if hsts.get("present") and hsts.get("header"):
        parts += ["", _raw_value("Raw header:", hsts["header"])]
    return "\n".join(parts)


# ── Detailed sections: Server / Technology Disclosure ───────────────────────

def _os_name(finding):
    name = finding.get("name") or _OS_DISPLAY_NAMES.get(finding.get("os"), finding.get("os") or "?")
    ver = finding.get("version") or ""
    return f"{name} {'' if ver == '?' else ver}".rstrip()


def _render_server_disclosure_section(data):
    r = data.results
    srv, os_eol = r.get("server_header") or {}, r.get("os_eol") or {}
    if not srv and not os_eol:
        return ""
    parts = ["", _heading("SERVER & TECHNOLOGY DISCLOSURE (OWASP information leakage)"), "",
             *_section_explanation_lines("server_disclosure")]
    if srv.get("error"):
        # 3.5.73: the TLS connection may well have worked; the page didn't come back.
        from .audit_checks import _plain_error
        parts.append(_para(f"Couldn't fetch your home page ({_plain_error(srv['error'])}), so the server and security "
                           "headers couldn't be checked.", 4))
    parts += _check_lines(_rows("server_disclosure"))

    lines = _check_lines(_rows("eol_os"))
    if os_eol.get("error"):
        lines.append(_status("", f"OS detection error: {os_eol['error']}"))
    for f in os_eol.get("os_findings") or []:
        if f.get("eol_status") not in ("eol", "unknown"):           # supported: shown, not rated
            under = f.get("underlying_os")
            lines.append(_status("", _os_name(f) + (f" → {under}" if under else ""),
                                 [*(f.get("notes") or []), *([f["tls_capability_note"]] if f.get("tls_capability_note")
                                                             else [])]))
    if os_eol.get("tls_old_stack") and os_eol.get("tls_signals"):
        lines.append(_status("note", f"Legacy TLS still negotiated: {', '.join(os_eol['tls_signals'])}",
                             ["Points to an old operating system or TLS library too"]))
    parts += _block("Operating system inference", "eol_os", lines)
    updates = _check_lines(_rows("eol_tech", only=("Software updates",)))                              # 4.1.62
    parts += _eol_block("eol_tech", "End-of-life server software", "Server software support")
    parts += ["", "", _subheading("Software updates"), "", *updates] if updates else []

    stack = {}
    for item in srv.get("stack") or []:
        stack.setdefault(item.split(" ")[0].lower(), item)
    if stack:
        parts += ["", "", _subheading("Technology stack"), "", _items(stack.values(), nested=False)]
    return "\n".join(parts)


# ── Detailed sections: Versioned libraries, known exploited vulnerabilities ──

def _render_versioned_libraries_section(data):
    libs = (data.results.get("versioned_libs") or {}).get("libraries") or []
    lines = _check_lines(_rows("eol_libraries") + _rows(only=("Known-vulnerable libraries",)))
    if not libs and not lines:
        return ""
    parts = ["", _heading("VERSIONED LIBRARIES (OWASP A03:2025 — software supply chain failures)"), ""]
    if libs:
        rows = []
        for lib in libs:
            name = _LIB_DISPLAY_NAMES.get(lib.get("library", "")) or lib.get("name") or lib.get("library", "")
            status = {"eol": "EOL", "unknown": "no data"}.get(lib.get("eol_status"), "in support")
            note = {"EOL": lib.get("eol_message") or "version is end-of-life",
                    "no data": "Library not in EOL database"}.get(status, "")
            rows.append((name, str(lib.get("version", "?")), status, note))
        parts += [*_section_explanation_lines("eol_libraries"),
                  _para(f"{len(libs)} client-side librar{'y' if len(libs) == 1 else 'ies'} detected."), ""]
        head = ("Library", "Version", "Status", "Notes")
        if _md():
            parts += [*_md_table(head, rows), ""]
        else:
            widths = [max(len(row[i]) for row in [head, *rows]) for i in range(3)]
            for row in (head, tuple("─" * w for w in widths) + ("─────",), *rows):
                parts.append(("    " + "   ".join([*(c.ljust(w) for c, w in zip(row, widths)), row[3]])).rstrip())
            parts.append("")
    return "\n".join(parts + lines)


def _render_broken_keys_section(data):
    lines = _check_lines(_rows("broken_keys"))
    if not lines:
        return ""
    return "\n".join(["", _heading("KNOWN-BROKEN KEYS"), "", *_section_explanation_lines("broken_keys"), *lines])


def _render_kev_section(data):
    lines = _check_lines(_rows("kev"))
    if not lines:
        return ""
    return "\n".join(["", _heading("KNOWN EXPLOITED VULNERABILITIES (CISA KEV)"), "",
                      *_section_explanation_lines("kev"), *lines])


# ── Detailed sections: Browser security headers ──────────────────────────────

def _cookie_lines(ck):
    """A cookie the site's CDN or firewall set: shown, not rated."""
    ss = ck.get("samesite")
    same = (f"✓ SameSite={ss}" if ss in ("Strict", "Lax") else
            "✗ SameSite=None (no Secure — browser rejects)" if ss == "None" and not ck.get("secure") else
            f"? SameSite={ss}" if ss else "✗ SameSite missing")
    flags = [f"{'✓' if ck.get('secure') else '✗'} Secure", f"{'✓' if ck.get('httponly') else '✗'} HttpOnly", same]
    return _status("", f"{ck.get('name', '')}: set by your CDN or firewall, so not rated", [" · ".join(flags)])


def _render_browser_security_headers_section(data):
    srv = data.results.get("server_header") or {}
    if srv.get("error") or not srv:
        return ""
    csp = data.results.get("csp_analysis") or {}
    parts = ["", _heading("BROWSER SECURITY HEADERS (W3C / OWASP secure-headers)"), "",
             *_section_explanation_lines("security_headers")]
    seen = set()
    parts += _check_lines(_rows("csp", "security_headers"), seen)
    if (csp.get("policies") or 0) > 1:
        parts.append(_status("", f"{csp['policies']} policies in the Content-Security-Policy header — browsers enforce "
                             "each, so each is judged on its own"))
    # What else the script-src allows, beside the weakness it's rated on.
    outcome = csp.get("script_src_outcome")
    parts += [_status("note", msg) for _sev, msg in csp.get("findings") or []
              if ("'unsafe-eval'" in msg and outcome != "unsafe_eval") or " IP source " in msg
              or ("nonce too short" in msg and outcome != "short_nonce")]
    coep = (srv.get("coep") or "").strip()
    if coep:
        parts.append(_status("", f"Cross-Origin-Embedder-Policy: {coep}"))
    for title, value in (("Raw Content-Security-Policy:", srv.get("csp")),
                         ("Raw Content-Security-Policy-Report-Only:", srv.get("csp_report_only"))):
        if value and value not in seen:
            parts += ["", _raw_value(title, value)]

    cookies = srv.get("cookies") or []
    parts += _block("Cookies (on the home page's response) (RFC 10025)", "cookies", [
        *_check_lines(_rows("cookies")),
        *(_cookie_lines(ck) for ck in cookies if ck.get("infra")),
        *([] if cookies else
          [_para("No Set-Cookie headers on this response (cookies set after login or by JavaScript are not "
                 "visible here).", 4)])])
    return "\n".join(parts).rstrip()


# ── Detailed sections: one topic each ────────────────────────────────────────

def _render_well_known_section(data):
    lines = _check_lines(_rows("well_known"))
    if not lines:
        return ""
    return "\n".join(["", _heading("WELL-KNOWN ADDRESSES (RFC 8615)"), "", *_section_explanation_lines("well_known"),
                      *lines])


def _render_error_page_section(data):
    lines = _check_lines(_rows("error_page"))
    return "\n".join(["", _heading("DEFAULT ERROR PAGE"), "", *_section_explanation_lines("error_page"),
                      *lines]) if lines else ""


def _render_cors_section(data):
    lines = _check_lines(_rows("cors"))
    return "\n".join(["", _heading("CORS CONFIGURATION"), "", *_section_explanation_lines("cors"),
                      *lines]) if lines else ""


# ── Detailed sections: SSL Labs (--ssl) ──────────────────────────────────────

def _render_ssl_labs_section(data):
    ssl = data.results.get("ssl_labs")
    if ssl is None:
        return ""
    parts = ["", _heading("SSL LABS (Qualys SSL Labs API · --ssl) (RFC 9846 + CA/Browser BR)"), "",
             *_check_lines(_rows(only=("SSL Labs grade",)))]
    if ssl.get("worst_grade") is None:
        parts.append(_status("", "No grade returned from SSL Labs"))
    else:
        parts.append(_status("", "Run it again any time: "
                             f"https://www.ssllabs.com/ssltest/analyze.html?d={data.audit_domain}"))
    # The grade is the verdict; these are what SSL Labs saw, whether or not
    # they moved it.
    found = ssl.get("findings") or []
    if found:
        parts.append(_status("", f"Conditions reported by SSL Labs ({len(found)}):", found))
    return "\n".join(parts)


# ── Detailed sections: Page Analysis (--deep) ────────────────────────────────

def _render_page_analysis_section(data):
    r = data.results
    page = r.get("page_signals")
    if page is None or not page.get("parsed"):
        lines = _check_lines(_rows("page_analysis"))        # 4.1.79: the ones every audit runs
        return "\n".join(["", _heading("PAGE ANALYSIS"), "", *_section_explanation_lines("page_analysis"), *lines]) if lines else ""
    redirect = r.get("redirect") or {}
    parts = ["", _heading("PAGE ANALYSIS (--deep) (W3C SRI, W3C Mixed Content, WCAG 2.1)"), "",
             *_section_explanation_lines("page_analysis")]

    cap = redirect.get("body_cap_used") or 262144
    looks_html = redirect.get("body_looks_like_html", True)
    if redirect.get("body_truncated"):
        cap_str = f"{cap // (1024 * 1024)}MB" if cap >= 1048576 else f"{cap // 1024}KB"
        parts += [_para(f"Body truncated. Page body exceeded {cap_str} capture limit — counts below are conservative."
                        + (" Use --deep for a 5MB cap." if cap < 5242880 else "")), ""]
    if not looks_html and (page.get("body_bytes") or 0) > 0:
        parts += [_para("Response body does not look like HTML. Page-level counts below are unreliable. Common causes: "
                        "bot-mitigation challenge page (Akamai / AWS WAF), non-HTML payload (JSON API, PDF), or a CDN "
                        "that ignored Accept-Encoding."), ""]

    a = page.get("a11y") or {}
    scripts, images, inputs = page.get("scripts_total", 0), a.get("images_total", 0), a.get("inputs_total", 0)
    inventory = [
        ("HTML inspected",        _fmt_kb_or_mb(page.get("body_bytes", 0))),
        ("<script>",              str(scripts)),
        ("<link rel=stylesheet>", str(page.get("stylesheets_total", 0))),
        ("<img>",                 str(images)),
        ("<input>",               str(inputs)),
        ("<iframe>",              str(page.get("iframe_count", 0))),
    ]
    parts += [_subheading("Parser inventory"), "",
              *(_md_table(("Item", "Count"), inventory) if _md() else [_kv(inventory)]), ""]
    if page.get("js_shell"):
        parts += [_para("The site sends an almost empty page that JavaScript fills in. Vendor Audit doesn't run "
                        "JavaScript, so it can't check what ends up on the page."), ""]

    seen = set()
    parts += _check_lines(_rows("page_analysis", but=_ACCESSIBILITY_CHECKS), seen)
    third = page.get("third_party_origins") or []
    parts.append(_status("", f"Sites your page loads anything from: {len(third)}" if third
                         else "Your page loads nothing from other sites", list(map(_Nested, third))))
    meta_csp = page.get("meta_csp")
    if meta_csp and not (r.get("server_header") or {}).get("csp") and meta_csp not in seen:
        parts += ["", _raw_value("CSP delivered via <meta> tag (HTTP header preferred):", meta_csp)]

    lines = _check_lines(_rows("page_analysis"))
    if lines:
        parts += ["", "", _subheading("Accessibility signals (indicative — not a WAVE/Axe substitute)"), "", *lines, "",
                  _para("This is a quick read of one page, not an accessibility audit: for that use WebAIM WAVE, Axe "
                        "DevTools, or pa11y.")]
    return "\n".join(parts)


# ── Detailed sections: STARTTLS-MX probe (--deep) ───────────────────────────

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


def _render_starttls_section(data):
    """The mail servers' probe results; 3.5.86: then the redirect target's,
    when it has its own."""
    lines = _check_lines(_rows(only=_PROBE_CHECKS))
    target = _check_lines(_rows(only=_PROBE_CHECKS, chk="redirect target: "))
    eol = _eol_block("eol_mail", "End-of-life mail server software", "Mail server software support")      # 3.5.4
    if not lines and (data.results.get("starttls_mx") or {}).get("mx_count"):
        lines = [_para("No probe results.", 4)]
    if not (lines or target or eol):
        return ""
    return "\n".join(["", _heading("MX STARTTLS PROBE (--deep) (RFC 3207)"), "",
                      _para("Probing port 25 → EHLO → STARTTLS on each MX host. Many networks block port 25 egress; "
                            "partial results are normal."), "",
                      *lines, *([*_redirect_heading(data), *target] if target else []), *eol])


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
    from .audit_checks import home_page_missing, auditor_cannot_reach, stream_reset
    if not home_page_missing(results) or auditor_cannot_reach(results):
        return None
    rd = results.get("redirect") or {}
    if stream_reset(rd.get("_why")):                                    # 4.1.65
        return "Home page not fetched", [
            f"{rd.get('_why_host') or domain} ended the audit's requests for the home page without",
            "sending it, so the Website checks couldn't run. It may refuse",
            "automated requests, so this says nothing about what visitors get.",
        ]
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
        "your website didn't answer at https:// (port 443) or http:// (port 80)",
        "during this audit, so the checks that read your site couldn't run and",
        "aren't rated. Email, DNS and routing checks don't need your site and",
        "still ran.",
    ]


# 4.1.51: for a site's owner, after either notice below: (text, link words, address).
LET_IN = ("If you run this site, you can ", "let Vendor Audit through",
          "https://github.com/chrono1313/Vendor-Audit#letting-vendor-audit-through")


def bot_challenge_note(server_header):
    """(heading, lines) for the notice shown when a bot defence answered the
    audit instead of the site, or the site refused it (4.1.50), or None.
    Shared by the text report and the page."""
    from .audit_checks import home_page_refused
    sh = server_header or {}
    refused = home_page_refused({"server_header": sh})
    if refused:
        return "Request refused", [
            f"your site refused the audit's request for its home page ({refused}),",
            "so the checks that read that page and its headers, HSTS included, say",
            "\"not checked\" and don't count. The grade and IT maturity cover only what",
            "could be checked.",
        ]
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

    note = bot_challenge_note(data.results.get("server_header"))
    if note:
        text, words, url = LET_IN
        out += [f"**{note[0]}:** {_md_inline(' '.join(note[1]))} {text}[{words}]({url}).", ""]
    for note in (ipv6_only_note(data.results), home_page_note(data.results, data.audit_domain),
                 site_down_note(data.results)):
        if note:
            head, lines = note
            out += [f"**{head}:** {_md_inline(' '.join(lines))}", ""]

    if redirected and data.audit_domain != data.original_domain:
        out += [f"**Redirect:** {data.original_domain} redirects to {data.audit_domain}. "
                "Email is audited for both domains; web / TLS reflects the destination.", ""]

    out += [_render_score_panel(data), "",
            _render_executive_summary(data), "",
            _render_maturity(data), "",
            render_detail_sections(data), "",
            _render_profile(data), "",
            _render_scan_footer(data), "",
            "---", "",
            f"Something here wrong? Tell us on GitHub: {wrong_result_url(data.report_version)}", "",        # 4.1.62
            f"Generated by vendor_audit {data.report_version} · {_SITE_LINKS}"]
    return "\n".join(out)


def wrong_result_url(version, check=None):
    """4.1.62: the GitHub form for a wrong result, with the check and version
    filled in. Not the domain: issues are public."""
    from urllib.parse import quote_plus
    # Short names: there's a link in every check's panel.
    fields = {"template": "wrong.yml", **({"c": f"{check[0]}: {check[1]}"} if check else {}), "v": version}
    return "https://github.com/chrono1313/Vendor-Audit/issues/new?" + "&".join(f"{k}={quote_plus(str(v), safe=':/')}" for k, v in fields.items())


def _render_maturity(data):
    """4.1.37: the IT maturity result, near the top like on the results page."""
    from . import maturity
    m = data.profile.maturity
    return "\n".join([
        "", f"## {_md_inline(m.headline)}", "", _md_inline(m.summary), "",
        f"Inferred from {m.signs} signs that anyone can see from outside. {maturity.NOT_THE_GRADE}", "",
        *_md_table(("Area", "Result", "Good signs", "Bad signs", "Not counted"),
                   [(a.name, a.result, *("; ".join(s.text for s in a.signs if s.good is kind) for kind in (True, False, None)))
                    for a in m.areas]), "",
        *([f"{maturity.others(m, data.records)} See the findings above.", ""] if maturity.others(m, data.records) else []),
        f"**How the result is worked out:** {_md_inline(m.how)}"])


def _render_profile(data):
    """4.1.35: Full details: everything the audit learned, by subject.
    The raw answers it is made from are in the next section."""
    from . import profile

    def plain(cell):
        if isinstance(cell, list):
            return "".join(plain(c) for c in cell if c)
        return cell.text if isinstance(cell, profile.Cell) else str(cell or "")

    def table(t):
        return _md_table(t.heads, [[plain(c) for c in row] for row in t.rows])

    p = data.profile
    parts = ["", _heading("FULL DETAILS"), "",
             f"{p.facts:,} facts about {_md_inline(data.original_domain)}, from what it shows anyone who asks."]
    if p.providers:
        parts += ["", _subheading("Who runs what"), "", *table(p.providers)]
    if p.services:
        parts += ["", _subheading("Services in use, or once in use"), "",
                  profile.SERVICES_NOTE, "", *table(p.services)]
    for s in p.sections:
        shown = [x for x in s.parts if isinstance(x, profile.Table) or x.in_text]
        if not shown:
            continue
        parts += ["", _subheading(s.title)]
        for x in shown:
            if x.caption:
                parts += ["", f"**{_md_inline(x.caption)}**"]
            parts += ["", *(table(x) if isinstance(x, profile.Table) else [_md_block(x.text)])]
    return "\n".join(parts)


def render_detail_sections(data):
    """The detail sections, one after another.

    Shared by the terminal report, which reads the line-kind tags of the
    plain form, and the Markdown text report (render_markdown sets the
    mode). Each section returns "" when it has nothing to show."""
    rtoken, stoken = _REPORT.set(data), _SHOWN.set(set())
    try:
        out = [block for block in (render(data) for render in _SECTIONS) if block]
        # 3.7.6: anything rated that no section claimed.
        rest = _check_lines(_rows())
        rest += _check_lines(_rows(chk="redirect target: "))
        if rest:
            out.append("\n".join(["", _heading("OTHER FINDINGS"), "", *rest]))
        return "\n".join(out)
    finally:
        _SHOWN.reset(stoken)
        _REPORT.reset(rtoken)


_SECTIONS = (
    _render_email_section,
    _render_dns_section,
    _render_routing_section,
    _render_tls_section,
    _render_http_section,
    _render_hsts_section,
    _render_server_disclosure_section,
    _render_versioned_libraries_section,
    _render_kev_section,
    _render_broken_keys_section,
    _render_browser_security_headers_section,
    _render_well_known_section,
    _render_error_page_section,
    _render_cors_section,
    _render_ssl_labs_section,
    _render_page_analysis_section,
    _render_starttls_section,
)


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

