"""vendor_audit.web.render_html — HTML renderer for the result page.

ARCHITECTURE
------------
The audit produces one results dict. Three renderers consume it:
  - audit_render.render            terminal
  - audit_txt_report.render_markdown  text report (.md)
  - this module                    HTML (web result page)

The page is built from two structured sources and nothing else:

  1. report.Report — the findings, the counts by severity, the
     per-category rows and the verdict.
  2. Report.records (audit_records.build_records) — one record per check: severity,
     category, standard, the one-line explanation, and the evidence that
     was observed.

No renderer output is parsed. Adding a check means adding its outcome to
rubric.json and, when it has evidence worth showing, an evidence builder in
audit_records.py.

PAGE
----
One server-rendered response. One first-party script (/static/result.js).
No stylesheet, image or font is fetched; the ring is inline SVG, sized
with numbers computed here.

  top bar      brand, domain, audit-another-domain form, downloads
  side nav     anchor links
  overview     headline, then one card: the grade with a tile per category,
               and the IT maturity result (maturity.py) with a tile per
               area
  all checks   one table row per check: Findings / All / Passed
  profile      Full details (profile.py): everything the audit learned,
               by subject. A page of its own with the script, which shows
               either it or the rest; without the script it follows the checks
  drawers      one detail panel per check, opened from any row or link

The page works without the script: every row is listed, and a check's
detail panel opens through the :target selector. The script adds the
filters, keyboard handling and previous / next.

SAVED COPY
----------
to_standalone() turns a rendered page into the file served by
/audit/<domain>.html: the script is inlined so the copy works from disk,
the parts that only make sense on the site (the audit form, the download
links) are dropped, site links become absolute, and a note says the file
is a snapshot. It is a string transform of the cached page, so a download
costs no audit and no re-render, and always matches the page on screen.
Site-only markup sits between <!--site--> and <!--/site-->.
"""
from __future__ import annotations

import base64
import dataclasses
import html
import re
from urllib.parse import quote
from datetime import datetime

from .. import audit_txt_report
from .. import audit_records
from .. import checks
from .. import maturity
from .. import profile as vendor_profile
from ..audit_checks import main_domain_of
from ..report import Report
from ..audit_txt_report import LET_IN, bot_challenge_note, ipv6_only_note, home_page_note, site_down_note
from . import learn, theme


# ── Brand ────────────────────────────────────────────────────────────────────
# Inline SVG of the Vendor Audit logo. The same SVG is embedded in form.html
# and error.html; change all three together.
_LOGO_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96" '
    'role="img" aria-labelledby="va-title va-desc">'
    '<title id="va-title">Vendor Audit</title>'
    '<desc id="va-desc">Magnifying glass framing a small node graph, '
    'representing domain posture inspection.</desc>'
    '<circle cx="40" cy="40" r="28" fill="none" stroke="currentColor" stroke-width="3"/>'
    '<line x1="60" y1="60" x2="82" y2="82" stroke="currentColor" stroke-width="5" stroke-linecap="round"/>'
    '<line x1="32" y1="38" x2="46" y2="34" stroke="#7eb6ff" stroke-width="1"/>'
    '<line x1="46" y1="34" x2="50" y2="48" stroke="#7eb6ff" stroke-width="1"/>'
    '<line x1="32" y1="38" x2="50" y2="48" stroke="#7eb6ff" stroke-width="1"/>'
    '<circle cx="32" cy="38" r="3" fill="#7eb6ff"/>'
    '<circle cx="46" cy="34" r="3" fill="#7eb6ff"/>'
    '<circle cx="50" cy="48" r="3" fill="#7eb6ff"/>'
    '</svg>'
)

# Drawer icons, defined once and referenced with <use>: 45 panels would
# otherwise each carry three copies of the same paths.
_ICON_DEFS = (
    '<svg class="icon-defs" aria-hidden="true" width="0" height="0"><defs>'
    '<symbol id="i-prev" viewBox="0 0 16 16"><path d="M10 3 5 8l5 5"/></symbol>'
    '<symbol id="i-next" viewBox="0 0 16 16"><path d="m6 3 5 5-5 5"/></symbol>'
    '<symbol id="i-close" viewBox="0 0 16 16"><path d="M3.5 3.5l9 9M12.5 3.5l-9 9"/></symbol>'
    '</defs></svg>'
)
_ICON_PREV  = '<svg class="icon" aria-hidden="true"><use href="#i-prev"/></svg>'
_ICON_NEXT  = '<svg class="icon" aria-hidden="true"><use href="#i-next"/></svg>'
_ICON_CLOSE = '<svg class="icon" aria-hidden="true"><use href="#i-close"/></svg>'


# ── Constants ────────────────────────────────────────────────────────────────

ISSUE_SEVERITIES = audit_txt_report.ISSUE_SEVERITIES
SEVERITY_ORDER   = audit_txt_report.SEVERITY_ORDER
_SEV_WORD = {"critical": "Critical", "high": "High", "medium": "Medium",
             "low": "Low", "info": "Informational", "pass": "Passed"}
_SEV_MEANING = {
    "critical": "Broken or unsupported today.",
    "high":     "An important protection is missing or weak.",
    "medium":   "An expected practice is missing.",
    "low":      "A refinement.",
}
_CATEGORY_ORDER = ["Email", "DNS", "Routing", "TLS", "HTTP", "Website"]


# ── Public entry point ───────────────────────────────────────────────────────

def report_for(envelope: dict) -> Report:
    """3.7.0: the Report for an audit envelope (safe_run_audit() with
    ok=True), for the results page and the Markdown download alike."""
    results = envelope["results"]
    return Report(envelope.get("original_input") or envelope["domain"], envelope["audit_domain"], results,
                  envelope["timestamp"], results.get("_scan", {}).get("version", "?"))


def render_result(envelope: dict, report: Report | None = None) -> str:
    """Render the audit-result envelope as a complete HTML document.

    `envelope` is the structure returned by safe_run_audit() with ok=True;
    `report` its Report (report_for(envelope) when not given). The web
    layer routes ok=False to the error template.
    """
    if not envelope.get("ok"):
        return _render_unexpected(envelope)

    domain       = envelope["domain"]
    audit_domain = envelope["audit_domain"]
    timestamp    = envelope["timestamp"]
    duration_ms  = envelope["duration_ms"]

    data = report or report_for(envelope)
    records = data.records
    prof = data.profile                                                                     # 4.1.35
    example = bool(envelope.get("example"))

    if example:
        head = _DOC_HEAD.replace("<title>__TITLE__</title>",
                                 f"<title>{_h(_EXAMPLE_TITLE)}</title>\n" + _example_meta(), 1)
    else:
        head = _DOC_HEAD.replace("__TITLE__", _h(f"Vendor Audit — {domain}"))
    head = head.replace("__THEME__", theme.HEAD, 1)                                           # 3.5.91
    parts = [head,
             '<body><!--email_off-->',
             _render_top_bar_html(data, domain, example),
             '<div class="shell">',
             _render_side_nav_html(data, records, prof),
             '<main class="report">',
             _render_saved_note_html(data, domain, example)]
    if example:
        parts.append(_render_example_banner_html())
    parts.extend(_render_banners_html(data))
    parts.append(_render_overview_html(data, records, domain, audit_domain,
                                       timestamp, duration_ms, prof))
    parts.append(_render_checks_table_html(data, records))
    parts.append(_render_profile_html(data, records, domain, timestamp, duration_ms, prof))
    parts.append(_render_reference_html(records))
    parts.append(_render_footer_html(data, domain, example))
    parts.append('</main>')
    parts.append('</div>')
    parts.append(_render_drawers_html(records, data.report_version))
    # One first-party script, loaded last. The CSP stays at script-src
    # 'self'. The ?v= query busts the browser cache when the script changes;
    # the route ignores it. 4.1.58: data-cfasync keeps Cloudflare's Rocket
    # Loader from rewriting the tag, which left a saved copy's script dead.
    parts.append(f'<script data-cfasync="false" src="/static/result.js?v={_h(audit_txt_report.__version__)}"></script>')
    parts.append('<!--/email_off--></body></html>')
    return "\n".join(parts)


# ── Saved copy ──────────────────────────────────────────────────────────────

_SITE_ONLY_RE = re.compile(r"[ \t]*<!--site-->.*?<!--/site-->\n?", re.S)
_SCRIPT_TAG_RE = re.compile(r'<script data-cfasync="false" src="/static/result\.js\?v=[^"]*"></script>')
_FAVICON_LINK = '<link rel="icon" type="image/svg+xml" href="/favicon.svg">'


def to_standalone(page: str, service_url: str, favicon_svg: str = "") -> str:
    """The saved-copy file for a rendered result page.

    `page` is render_result() output, before or after the age placeholder
    is filled. The file needs nothing from the site to display or to work:
    no request is made when it is opened.
    """
    out = _SITE_ONLY_RE.sub("", page)
    out = out.replace("<!--AGO-->", "")
    out = out.replace('<div class="banner banner-saved" hidden>', '<div class="banner banner-saved">', 1)
    icon = ""
    if favicon_svg:
        icon = ('<link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,'
                + base64.b64encode(favicon_svg.encode("utf-8")).decode("ascii") + '">')
    out = out.replace(_FAVICON_LINK, icon, 1)
    # Site links: the brand link and "audit again" point at the service.
    base = service_url.rstrip("/")
    out = out.replace('href="/', f'href="{base}/')
    # The script goes in last, so the link rewrite above never touches it.
    # It contains no "</script" (a test checks), so it cannot end the tag early.
    out = _SCRIPT_TAG_RE.sub(lambda _m: '<script data-cfasync="false">\n' + _RESULT_JS + "</script>", out, count=1)
    return out


# ── Small helpers ────────────────────────────────────────────────────────────

def _h(text) -> str:
    """html.escape with quote=True; None becomes ''."""
    if text is None:
        return ""
    return html.escape(str(text))


def _plural(n, word):
    return f"{n} {word}" + ("" if n == 1 else "s")


def _download_hrefs(domain, deep, example=False):
    """Site paths of the .md and .html downloads for this result."""
    if example:
        from . import example as ex
        return f"{ex.PATH}.md", f"{ex.PATH}.html"
    q = "?deep=1" if deep else ""
    d = quote(domain)
    return f"/audit/{_h(d)}.md{q}", f"/audit/{_h(d)}.html{q}"


def _badge(sev):
    return f'<span class="sev-badge sev-{sev}">{_SEV_WORD[sev]}</span>'


def _format_timestamp(ts: str) -> str:
    """ISO 8601 → 'Nov 19, 2026, 14:40:28 UTC'. Seconds stay: two audits of
    one domain in the same minute should not look identical."""
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt.strftime("%b %d, %Y, %H:%M:%S UTC")
    except (ValueError, AttributeError):
        return ts or ""


def _render_unexpected(envelope: dict) -> str:
    """Defensive fallback if the caller routes an ok=False envelope here."""
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<title>Vendor Audit — Error</title></head>'
        '<body><h1>Unexpected response</h1>'
        '<p>The audit engine returned a result that could not be rendered.</p>'
        '</body></html>'
    )


# ── Top bar ─────────────────────────────────────────────────────────────────

# ── Top bar ─────────────────────────────────────────────────────────────────

def _render_top_bar_html(data, domain, example=False):
    """Brand, the audited domain, the audit-another-domain form and the
    .md and .html downloads.

    The hidden `from` field carries the domain on screen. /audit compares
    it with the submitted one and, when they match, bypasses the cache so
    re-submitting the same domain runs a fresh audit.
    """
    deep = bool(data.results.get("_scan", {}).get("deep", False))
    md_href, html_href = _download_hrefs(domain, deep, example)
    checked = " checked"            # 3.5.77: Deep is on by default everywhere
    # The example's domain is fictional: no "from", so the form is a plain
    # audit of whatever is typed.
    from_field = ("" if example else
                  f'    <input type="hidden" name="from" value="{_h(domain)}">')
    return "\n".join(line for line in [
        '<header class="top-bar">',
        '  <a class="brand-link" href="/" aria-label="Vendor Audit home">',
        f'    <span class="logo">{_LOGO_SVG}</span>',
        '    <span class="brand">Vendor Audit</span>',
        '  </a>',
        f'  <span class="top-domain">{_h(domain)}</span>',
        '  <!--site-->',
        '  <div class="top-actions">',
        '  <form class="inline-audit-form" method="get" action="/audit"'
        ' aria-label="Audit another domain">',
        from_field,
        '    <input type="text" name="domain" placeholder="example.com"'
        ' aria-label="Domain to audit"'
        ' required autocomplete="off" autocapitalize="off" autocorrect="off"'
        ' spellcheck="false" data-1p-ignore data-lpignore="true"'
        ' data-form-type="other">',
        f'    <label class="inline-deep"><input type="checkbox" name="deep" value="1"{checked}>'
        '<span>Deep</span></label>',
        '    <button type="submit">Audit</button>',
        '  </form>',
        '  <span class="downloads">',
        f'  <a class="download-link" href="{md_href}" download>Download text report (.md)</a>',
        f'  <a class="download-link" href="{html_href}" download>Download web page (.html)</a>',
        '  </span>',
        '  </div>',
        '  <!--/site-->',
        f'  {theme.toggle_html()}',                    # 3.5.91: kept in the saved copy
        '</header>',
    ] if line)


# ── Side navigation ─────────────────────────────────────────────────────────

def _render_side_nav_html(data, records, prof):
    """Anchor links to the parts of this one page. No routing, no requests."""
    out = ['<nav class="side-nav" aria-label="Report sections">',
           '  <div class="nav-group">Report</div>',
           '  <a class="nav-link" href="#overview">Overview</a>']
    if data.issue_count:
        out.append(f'  <a class="nav-link" href="#checks-issues">Findings'
                   f'<span class="nav-count nav-count-issues">{data.issue_count}</span></a>')
    out.append('  <a class="nav-link" href="#maturity">IT maturity</a>')                          # 4.1.38
    out.append(f'  <a class="nav-link" href="#checks">All checks'
               f'<span class="nav-count">{len(records)}</span></a>')
    # 4.1.40: an arrow, because this one opens a page of its own with a list of its parts below it.
    out.append('  <a class="nav-link" href="#profile"><span>Full details<span class="nav-caret" aria-hidden="true"></span></span>'
               f'<span class="nav-count">{prof.facts:,}</span></a>')
    # 4.1.35: its sections, listed while it is on screen.
    out.append('  <div class="nav-profile">')
    out.append('  <div class="nav-group">On this page</div>')
    # 4.1.58: its three parts; the last one is a list of its subjects.
    for key, title in ([("providers", "Who runs what")] if prof.providers else []) + ([("standout", "What stands out")] if prof.stands_out else []) \
            + [("everything", "Everything we found")]:
        out.append(f'  <a class="nav-link" href="#profile-{key}">{title}</a>')
    out.append('  </div>')
    out.append('  <div class="nav-group">Scan</div>')
    out.append('  <a class="nav-link" href="#scan">Scan details</a>')
    out.append('  <div class="nav-group nav-ext">Other tools</div>')
    for name, url in _other_tools(data):
        out.append(f'  <a class="nav-link nav-ext" href="{_h(url)}" target="_blank" '
                   f'rel="noopener noreferrer">{_h(name)}<span class="nav-count" aria-hidden="true">↗</span>'
                   '<span class="sr-only"> (opens in a new tab)</span></a>')
    out.append('</nav>')
    return "\n".join(out)


def _other_tools(data):
    """(name, url) for other free checkers, pre-filled with this domain.

    The website tools get the audited host (after any redirect); the mail
    and DNS tools get the domain that was entered.
    """
    site = quote(data.audit_domain or data.original_domain, safe="")
    dom = quote(data.original_domain, safe="")
    return [
        ("internet.nl website", f"https://internet.nl/site/{site}/"),
        ("internet.nl email", f"https://internet.nl/mail/{dom}/"),
        ("SSL Labs", f"https://www.ssllabs.com/ssltest/analyze.html?d={site}&hideResults=on"),
        ("MDN Observatory", f"https://developer.mozilla.org/en-US/observatory/analyze?host={site}"),
        ("DNSViz", f"https://dnsviz.net/d/{dom}/dnssec/"),
        ("crt.sh", f"https://crt.sh/?q={site}"),
    ]


# ── Banners ─────────────────────────────────────────────────────────────────

def _render_saved_note_html(data, domain, example=False):
    """The note at the top of a saved copy. Rendered hidden on the site;
    to_standalone() shows it. The link runs a new audit on the site."""
    if example:
        from . import example as ex
        return ('<div class="banner banner-saved" hidden><strong>Saved copy:</strong> '
                'this file is the Vendor Audit example report as of '
                f'{_h(_format_timestamp(data.timestamp))} and does not update. '
                f'<a href="{ex.PATH}">See the current example</a>.</div>')
    deep = bool(data.results.get("_scan", {}).get("deep", False))
    again = f"/audit/result?domain={quote(domain)}" + ("&deep=1" if deep else "")
    return ('<div class="banner banner-saved" hidden><strong>Saved copy:</strong> '
            f'this file shows the scan of {_h(_format_timestamp(data.timestamp))} and does not update. '
            f'<a href="{_h(again)}">Audit {_h(domain)} again</a> for current results.</div>')


_EXAMPLE_TITLE = "Example vendor security report | Vendor Audit"
_EXAMPLE_DESCRIPTION = (
    "A complete Vendor Audit report for a fictional vendor: email authentication, DNS, routing, "
    "TLS, HTTP headers and end-of-life software, each finding rated with the fix.")


def _example_meta():
    from . import example as ex
    url = learn.SITE + ex.PATH
    return "\n".join([
        f'<meta name="description" content="{_h(_EXAMPLE_DESCRIPTION)}">',
        f'<link rel="canonical" href="{_h(url)}">',
        '<meta property="og:type" content="article">',
        '<meta property="og:site_name" content="Vendor Audit">',
        f'<meta property="og:title" content="{_h(_EXAMPLE_TITLE)}">',
        f'<meta property="og:description" content="{_h(_EXAMPLE_DESCRIPTION)}">',
        f'<meta property="og:url" content="{_h(url)}">',
    ])


def _render_example_banner_html():
    """The note at the top of the example report (web/example.py)."""
    from . import example as ex
    return ('<div class="banner" role="note"><strong>Example report:</strong> '
            f'{_h(ex.DOMAIN)} is a fictional vendor and these results are made up. '
            'The ratings, wording and layout are the live ones, produced by the same code as a real audit. '
            'Read <a href="/learn/">how each check works</a>'
            '<!--site-->, or type a domain in the box at the top to audit a real one<!--/site-->.</div>')


def _render_banners_html(data):
    r = data.results
    out = []
    # Partial results: run_audit hit its wall-clock deadline. Shown first so
    # the report is not read as a complete audit.
    if r.get("_partial"):
        out.append('<div class="banner banner-bad" role="alert"><strong>Partial audit:</strong> '
                   f'{_h(r.get("_partial_reason") or "Some checks did not complete.")}</div>')
    # An MX-only or DNS-only domain has no website to audit.
    if r.get("_no_web_note"):
        out.append('<div class="banner" role="note"><strong>Mail-only / DNS-only domain:</strong> '
                   f'{_h(r.get("_no_web_note"))}</div>')
    # The site answered with a bot challenge, so the page that was read is
    # the challenge, not the site.
    note = bot_challenge_note(r.get("server_header"))
    if note:
        (head, lines), (text, words, url) = note, LET_IN
        out.append(f'<div class="banner banner-warn" role="note"><strong>{_h(head)}:</strong> '
                   f'{_h(" ".join(lines))} {_h(text)}<a href="{_h(url)}" target="_blank" rel="noopener">{_h(words)}</a>.</div>')
    note = ipv6_only_note(r)
    if note:
        head, lines = note
        out.append(f'<div class="banner banner-warn" role="note"><strong>{_h(head)}:</strong> '
                   f'{_h(" ".join(lines))}</div>')
    # 3.5.73; 3.5.89
    for note in (home_page_note(r, data.audit_domain), site_down_note(r)):
        if not note:
            continue
        head, lines = note
        out.append(f'<div class="banner banner-warn" role="note"><strong>{_h(head)}:</strong> '
                   f'{_h(" ".join(lines))}</div>')
    return out


# ── Overview ────────────────────────────────────────────────────────────────

def _headline(data, domain):
    """'example.com has 2 critical and 4 high findings' — a rule on the
    counts: the two most serious severities present."""
    present = [(s, data.counts[s]) for s in ISSUE_SEVERITIES if data.counts[s]]
    if not present:
        return f"{domain} has no findings"
    top = present[:2]
    phrase = " and ".join(f"{n} {s}" for s, n in top)
    noun = "finding" if sum(n for _, n in top) == 1 else "findings"
    return f"{domain} has {phrase} {noun}"


def _ring_html(counts):
    """The pass-rate ring: passed checks against the checks that raised a
    finding. Informational rows are in neither. Plain SVG circles; each
    segment's length is its share of a path normalised to 100."""
    assessed = counts["pass"] + sum(counts[s] for s in ISSUE_SEVERITIES)
    pct = audit_txt_report.passed_pct(counts)
    if not assessed or pct is None:
        return ""
    order = ["pass"] + list(ISSUE_SEVERITIES)
    present = [s for s in order if counts[s]]
    gap = 1.2 if len(present) > 1 else 0.0
    segs, start = [], 0.0
    for sev in present:
        share = counts[sev] * 100.0 / assessed
        length = max(share - gap, 0.4)
        segs.append(
            f'<circle class="ring-seg ring-{sev}" cx="60" cy="60" r="50" pathLength="100" '
            f'stroke-dasharray="{length:.2f} {100 - length:.2f}" '
            f'stroke-dashoffset="{-(start + gap / 2):.2f}"/>')
        start += share
    label = f'{pct}% of {assessed} assessed checks passed'
    return (
        '<div class="ring-wrap">'
        f'<svg class="ring" viewBox="0 0 120 120" role="img" aria-label="{_h(label)}">'
        '<circle class="ring-track" cx="60" cy="60" r="50"/>'
        '<g transform="rotate(-90 60 60)">' + "".join(segs) + '</g></svg>'
        '<div class="ring-center" aria-hidden="true">'
        f'<span class="ring-pct">{pct}%</span>'
        '<span class="ring-sub">passed</span>'
        '</div></div>')


def _findings_band_html(data):
    """The grade and pass rate, then a tile for each category."""
    counts, sev = data.counts, data.grade_severity or "pass"
    out = ['  <section class="ov-band" aria-label="Findings">',
           '    <div class="ov-side"><h2>Findings</h2><p class="ov-sub">How serious the problems are</p>',
           f'      <a class="grade" href="#checks-{"issues" if data.grade_severity else "pass"}" '
           f'aria-label="Grade {_h(data.grade)}: {_h(data.grade_reason)}">'
           f'<span class="grade-letter grade-{sev}">{_h(data.grade)}</span></a>',
           '      ' + _ring_html(counts),
           f'      <p class="ov-why"><strong>{_h(data.grade_reason)}</strong><br>'
           f'{counts["pass"]} of {data.issue_count + counts["pass"]} assessed checks passed</p>',
           '    </div>',
           '    <ul class="ov-tiles ov-cats" id="categories">']
    for r in data.category_rows:
        if r.get("not_checked"):
            why = ("Home page couldn't be fetched" if getattr(data, "home_page_missing", False)
                   else "Site unreachable from this audit server (no IPv6)")
            out.append(f'      <li class="ov-tile"><h3>{_h(r["category"])}</h3><p class="ov-note">Not checked. {why}</p></li>')
            continue
        found = [(s, f'{r["counts"][s]} {s}') for s in ISSUE_SEVERITIES if r["counts"].get(s)] or [("pass", "No findings")]
        out.append(f'      <li><a class="ov-tile" href="#checks-issues"><h3>{_h(r["category"])}</h3><span class="ov-found">'
                   + "".join(f'<span><span class="dot seg-{s}" aria-hidden="true"></span>{words}</span>' for s, words in found)
                   + f'</span><span class="ov-passed">{r["passed"]} passed</span></a></li>')
    out += ['    </ul>', '  </section>']
    return "\n".join(out)


_LEVEL_COLOR = {maturity.STRONG: "pass", maturity.GOOD: "pass", maturity.MIXED: "medium", maturity.WEAK: "high",
                maturity.POOR: "critical", maturity.UNKNOWN: "info"}


_SIGN_KINDS = {True: ("good", "Good sign"), False: ("bad", "Bad sign"), None: ("dash", "Not counted")}
TILE_LINES = 8


def _maturity_band_html(m, records):
    """The IT maturity result (4.1.37), then a tile for each area with the
    signs behind it, bad ones first."""
    by_label = {rec["label"]: rec for rec in records}
    steps, known = [level for _least, level in reversed(maturity.LEVELS)], m.result != maturity.UNKNOWN
    color = _LEVEL_COLOR[m.result]
    where = (f"{m.result}, step {steps.index(m.result) + 1} of {len(steps)} from {steps[0]} to {steps[-1]}" if known
             else m.headline)
    signs = f'{_plural(m.signs, "sign")} anyone can see from outside'
    out = ['  <section class="ov-band" id="maturity" aria-label="IT maturity">',
           '    <div class="ov-side"><h2>IT maturity</h2><p class="ov-sub">How well things are looked after</p>',
           f'      <p class="ov-level grade-{color}">{_h(m.result if known else maturity.NOT_RATED)}</p>',
           f'      <div class="ov-scale" role="img" aria-label="{_h(where)}">'
           + "".join(f'<span class="ov-step{" ov-on" if s == m.result else ""}"><i class="{f"seg-{color}" if s == m.result else ""}">'
                     f'</i>{s}</span>' for s in steps) + '</div>',
           f'      <p class="ov-why"><strong>{_h(m.score.split(" (")[0] if known else m.headline)}</strong><br>{signs}</p>']
    for note in (m.cap, m.rated):
        if note:
            out.append(f'      <p class="ov-note">{_h(note)}</p>')
    others = maturity.others(m, records)
    if others:
        out.append(f'      <p class="ov-note"><a href="#checks-issues">{_h(others)}</a></p>')
    out += ['    </div>', '    <ul class="ov-tiles">']
    for a in m.areas:
        items, passing = [], sum(s.good is True for s in a.signs)
        for s in a.signs:
            rec = by_label.get(s.check)
            # "256-bit" stays on one line.
            text = re.sub(r"\d+-bit", lambda x: f'<span class="nowrap">{x[0]}</span>', _h(s.text))
            if rec:
                text = f'<a href="#check-{rec["id"]}">{text}</a>'
            kind, word = _SIGN_KINDS[s.good]
            items.append(f'<li class="pf-{kind}"><span class="sr-only">{word}: </span>{text}</li>')
        # 4.1.43: a long tile shows everything that isn't a pass, and folds the passes past the limit.
        fold = min(passing, len(items) - TILE_LINES) if len(items) > TILE_LINES + 1 else 0
        shown, rest = items[:len(items) - fold], items[len(items) - fold:]
        out.append(f'      <li class="ov-tile"><div class="ov-head"><h3>{_h(a.name)}</h3>'
                   f'<span class="sev-badge sev-{_MATURITY_BADGE[a.result]}">{_h(a.result)}</span></div>'
                   + (f'<ul class="pf-signs">{"".join(shown)}</ul>' if shown else "")
                   + (f'<details class="ov-more"><summary>+{fold} {"more " if fold < passing else ""}passing</summary>'
                      f'<ul class="pf-signs">{"".join(rest)}</ul></details>' if fold else "")
                   + (f'<p class="ov-note">{_h(a.why)}</p>' if a.why else "") + '</li>')
    out += ['    </ul>', '  </section>']
    return "\n".join(out)


def _card_foot_html(prof):
    """What the ratings mean and how maturity is worked out, folded, and the way to Full details."""
    m = prof.maturity
    how = f"{m.how} {maturity.NOT_THE_GRADE}"
    rows = [(_SEV_WORD[s], _SEV_MEANING[s]) for s in ISSUE_SEVERITIES]
    rows.append(("Informational", "Optional or undetermined. Listed, never counted."))
    return "\n".join([
        '  <div class="ov-foot">',
        '    <details><summary>What the ratings mean</summary><dl class="sev-defs">'
        + "".join(f'<div><dt>{word}</dt><dd>{_h(text)}</dd></div>' for word, text in rows) + '</dl></details>',
        f'    <details><summary>How IT maturity is worked out</summary><p class="pf-rule">{_h(how)} '
        f'<a href="{_h(learn.SITE + learn.MATURITY_PATH)}">Guide to IT maturity</a></p></details>',
        f'    <a class="pf-more" href="#profile">Full details: {prof.facts:,} technical facts →</a>',
        '  </div>'])


def _render_overview_html(data, records, domain, audit_domain, timestamp, duration_ms, prof):
    results = data.results
    counts = data.counts
    total = len(records)
    deep = bool(results.get("_scan", {}).get("deep", False))
    redirect_envelope = results.get("redirect", {}) or {}
    www_fallback = bool(redirect_envelope.get("www_fallback"))
    redirected = bool(audit_domain and audit_domain != domain)

    out = ['<section class="overview" id="overview" aria-label="Overview">']

    # ── Kicker, headline, verdict, summary ──
    # <!--AGO--> is substituted at serve time with " · N minutes ago", so the
    # HTML can be cached once per domain and still show each visitor the age.
    kicker = (f'Vendor Audit report · {_h(_format_timestamp(timestamp))}'
              f'<span class="scan-age"><!--AGO--></span> · {duration_ms} ms')
    if deep:
        kicker += ' · <span class="flag">deep</span>'
    out.append(f'  <p class="kicker">{kicker}</p>')
    out.append(f'  <h1 class="headline">{_h(_headline(data, domain))}</h1>')
    # 4.1.1: no verdict line here; the headline and the summary say it.
    main = main_domain_of(domain)
    if main:                            # 4.1.30: who the name really belongs under
        out.append(f'  <p class="summary-line">Main domain: <strong>{_h(main)}</strong></p>')
    if www_fallback:
        fb_host = redirect_envelope.get("www_fallback_host") or audit_domain
        out.append(f'  <p class="redirect-notice">Apex <strong>{_h(domain)}</strong> has no DNS records — '
                   f'web and TLS audited against <strong>{_h(fb_host)}</strong>; '
                   f'email still audited against the apex.</p>')
    elif redirected:
        out.append(f'  <p class="redirect-notice">Redirects to <strong>{_h(audit_domain)}</strong> — '
                   f'email is audited for both domains; web and TLS reflect the destination.</p>')
    if data.issue_count:
        summary = (f'{_plural(total, "check")} ran. <strong>{data.issue_count} raised a finding</strong>: '
                   f'{_h(audit_txt_report.severity_summary(counts, ", "))}. ')
    else:
        summary = f'{_plural(total, "check")} ran and none raised a finding. '
    summary += f'{counts["pass"]} passed'
    if counts["info"]:
        summary += f' and {counts["info"]} {"is" if counts["info"] == 1 else "are"} informational'
    out.append(f'  <p class="summary-line">{summary}.</p>')

    # 4.1.40: findings and IT maturity in one card, a band each: the result
    # on the left, what it is made of on the right. The findings band holds
    # what the Categories section showed; the counts are in the summary above.
    out.append('  <div class="panel ov-card">')
    out.append(_findings_band_html(data))
    out.append(_maturity_band_html(prof.maturity, records))
    out.append(_card_foot_html(prof))
    out.append('  </div>')

    out.append('</section>')
    return "\n".join(out)


def _meta_line(rec):
    return " · ".join(b for b in (rec["category"], rec["standard"]) if b)


# ── All checks ──────────────────────────────────────────────────────────────

def _render_checks_table_html(data, records):
    """One row per check. Without the script every row is listed. The script
    shows the filter bar and opens on Findings: the issues, then the
    informational rows under a divider."""
    counts = data.counts
    out = ['<section class="block" id="checks" aria-label="All checks">']
    # Anchors for the view links, so they still land here without the script.
    for key in ("issues", "pass", "all"):
        out.append(f'  <span class="anchor" id="checks-{key}"></span>')
    out.append('  <div class="block-head"><h2>All checks</h2>'
               f'<span class="checks-tools"><button type="button" class="filter-clear" id="filter-clear" hidden>Clear filters</button>'
               f'<span class="checks-count" id="checks-count" aria-live="polite">'
               f'{_plural(len(records), "check")}</span></span></div>')

    # 3.4.8 redesign: three buttons. 4.1.75: with severity and category under
    # them. Only these buttons set them: links elsewhere open the whole list.
    out.append('  <div class="filters" id="filters">')
    out.append('    <div class="filter-chips" role="group" aria-label="Show checks">')
    # 3.5.8: Findings, Passed, All.
    chips = [("issues", "Findings", data.issue_count), ("pass", "Passed", counts["pass"]),
             ("all", "All", len(records))]
    for key, word, n in chips:
        out.append(f'      <button type="button" class="filter-chip" data-sev="{key}" '
                   f'aria-pressed="false">{word} <span>{n}</span></button>')
    out.append('    </div>')
    have = {(rec["severity"], rec["category"]) for rec in records}
    groups = (("sev", "Severity", [(s, _SEV_WORD[s]) for s in (*ISSUE_SEVERITIES, "info") if any(s == x for x, _c in have)]),
              ("cat", "Category", [(c, c) for c in dict.fromkeys([r["category"] for r in data.category_rows]
                                                                 + [rec["category"] for rec in records]) if any(c == x for _s, x in have)]))
    for group, title, choices in groups:
        if len(choices) < 2:
            continue
        out.append(f'    <div class="filter-row" role="group" aria-labelledby="pick-{group}"><span class="filter-name" id="pick-{group}">{title}</span>')
        for value, word in choices:
            dot = f'<i class="dot seg-{value}" aria-hidden="true"></i>' if group == "sev" else ""
            out.append(f'      <button type="button" class="filter-chip" data-group="{group}" data-value="{_h(value)}" '
                       f'aria-pressed="false">{dot}{_h(word)} <span></span></button>')
        out.append('    </div>')
    out.append('  </div>')

    out.append('  <div class="table-wrap"><table class="checks-table">')
    out.append('    <thead><tr><th scope="col">Severity</th><th scope="col">Check</th>'
               '<th scope="col" class="col-cat">Category</th>'
               '<th scope="col" class="col-std">Standard</th></tr></thead>')
    out.append('    <tbody>')
    divided = False
    for rec in records:
        sev = rec["severity"]
        if sev == "info" and not divided:
            # 3.5.6: Findings lists the informational rows too, after Low,
            # under this divider. They are still not counted.
            divided = True
            out.append('      <tr class="sev-divider" id="info-divider"><th colspan="4" scope="rowgroup">'
                       'Informational <span>optional practices and checks that could not run; '
                       'not counted</span></th></tr>')
        out.append(
            f'      <tr data-sev="{sev}" data-id="{rec["id"]}">'
            f'<td>{_badge(sev)}</td>'
            f'<td><a class="row-link" href="#check-{rec["id"]}">{_h(rec["title"])}</a>'
            f'<span class="row-sub">{_h(rec["label"])}</span></td>'
            f'<td class="col-cat">{_h(rec["category"])}</td>'
            f'<td class="col-std">{_h(rec["standard"])}</td></tr>')
    out.append('    </tbody>')
    out.append('  </table></div>')
    out.append('  <p class="no-match" id="no-match" hidden>No checks match these filters.</p>')
    out.append('</section>')
    return "\n".join(out)


# ── Full details and IT maturity (4.1.35) ─────────────────────────────────────────────────

def _cell_html(cell, by_label):
    """One profile table cell. A rated value links to its check: a short one
    as a badge in the rating's color, a sentence with a dot beside it."""
    if isinstance(cell, list):
        return "".join(_cell_html(c, by_label) for c in cell if c)
    if not isinstance(cell, vendor_profile.Cell):
        return _h(cell)
    text = f'<code>{_h(cell.text)}</code>' if cell.code else _h(cell.text)
    rec = by_label.get(cell.check) if cell.check else None
    if rec is None:
        return text
    sev = "pass" if cell.good else rec["severity"]
    word = f'<span class="sr-only"> ({_SEV_WORD[sev]})</span>'
    if len(cell.text) > 34:
        return (f'<a class="pf-finding" href="#check-{rec["id"]}"><span class="dot seg-{sev}" aria-hidden="true"></span>'
                f'<span>{text}{word}</span></a>')
    return f'<a class="sev-badge sev-{sev} pf-badge" href="#check-{rec["id"]}">{text}{word}</a>'


def _findings_in(cell, by_label):
    """4.1.58: the checks a cell links to that found something: {check's id: severity}."""
    if isinstance(cell, list):
        return {k: v for c in cell for k, v in _findings_in(c, by_label).items()}
    rec = by_label.get(cell.check) if isinstance(cell, vendor_profile.Cell) and cell.check and not cell.good else None
    return {rec["id"]: rec["severity"]} if rec and rec["severity"] in ISSUE_SEVERITIES else {}


def _profile_table_html(table, by_label, found=None, level="h5"):
    """found: a dict that collects the findings its rows link to."""
    out, rows = [], [(row, _findings_in(list(row), by_label)) for row in table.rows]
    if table.repeats:                               # 4.1.58: All checks has the rest
        rows = [(row, bad) for row, bad in rows if bad]
        table = dataclasses.replace(table, caption=table.caption + " with a finding")
    if not rows:
        return ""
    anchor = f' id="profile-{table.id}"' if table.id else ""
    if table.fold:                                                                              # 4.1.52
        out.append(f'<details class="pf-fold"{anchor}><summary>{_h(table.caption)}</summary>')
    elif table.caption:
        out.append(f'<{level} class="pf-cap"{anchor}>{_h(table.caption)}</{level}>')
    # Two columns fit a phone; more scroll sideways inside their own box.
    kind = "pf-two" if len(table.heads) == 2 else "pf-many"
    out.append(f'<div class="table-wrap pf-wrap"><table class="checks-table pf-table {kind}"><thead><tr>'
               + "".join(f'<th scope="col">{_h(h)}</th>' for h in table.heads) + '</tr></thead><tbody>')
    for row, bad in rows:
        if found is not None:
            found.update(bad)
        out.append(f'<tr{" data-f" if bad else ""}><th scope="row">{_cell_html(row[0], by_label)}</th>'
                   + "".join(f'<td>{_cell_html(c, by_label)}</td>' for c in row[1:]) + '</tr>')
    out.append('</tbody></table></div>' + ('</details>' if table.fold else ''))
    return "\n".join(out)


def _profile_line_html(key, title, summary, note, parts, by_label):
    """4.1.58: one subject: a line that says what's in it, and opens."""
    found, body, under_raw = {}, [], False
    for part in parts:
        if isinstance(part, vendor_profile.Table):
            inside = _profile_table_html(part, by_label, found)
        else:
            text = f'<pre class="pf-raw" tabindex="0">{_h(part.text)}</pre>'
            inside = (f'<details class="pf-fold"><summary>{_h(part.caption)}</summary>{text}</details>' if part.fold else
                      (f'<h5 class="pf-cap">{_h(part.caption)}</h5>' if part.caption else "") + text)
        if not inside:
            continue
        # A record's table has no caption of its own: it goes under the record's.
        if under_raw and isinstance(part, vendor_profile.Table) and not part.caption:
            body[-1] += inside
        else:
            body.append(inside)
        under_raw = isinstance(part, vendor_profile.Raw) and not part.fold
    bad = list(found.values())
    flags = "".join(f'<span class="sev-badge sev-{s}">{bad.count(s)} {_SEV_WORD[s].lower()}</span>' for s in ISSUE_SEVERITIES if s in bad)
    return "\n".join([
        f'  <details class="pf-line" id="profile-{key}"><summary><h4 class="pf-name">{_h(title)}</h4>'
        f'<span class="pf-sum">{_h(summary)}</span><span class="pf-flags">{flags}</span></summary>',
        f'  <div class="pf-body"><p class="pf-note">{_h(note)}</p>', *(f'<div class="pf-part">{x}</div>' for x in body), '  </div></details>'])


_MATURITY_BADGE = {maturity.STRONG: "pass", maturity.MIXED: "medium", maturity.WEAK: "high", maturity.NOT_RATED: "info"}


def _render_profile_html(data, records, domain, timestamp, duration_ms, prof):
    """Everything the audit learned, by subject instead of by check."""
    by_label = {rec["label"]: rec for rec in records}
    took = f"{duration_ms / 1000:.1f} seconds" if duration_ms else "one audit"
    out = ['<section class="profile" id="profile" aria-label="Full details">',
           f'  <p class="kicker">{_h(domain)} · {_h(_format_timestamp(timestamp))}</p>',
           '  <h2 class="headline">Full details</h2>',
           f'  <p class="summary-line"><strong>{prof.facts:,} facts, collected in {took}</strong> from what this domain '
           'shows anyone who asks.</p>']
    lines = []
    if prof.providers:
        lines.append(_profile_line_html("evidence", "How we know", "The evidence for each company in Who runs what",
                                        "The companies behind the website, email and DNS.", [prof.providers], by_label))
    if prof.services:
        lines.append(_profile_line_html("services", "Services named in DNS", prof.services_summary, vendor_profile.SERVICES_NOTE,
                                        [prof.services], by_label))
    lines += [_profile_line_html(s.id, s.title, s.summary, s.note, s.parts, by_label) for s in prof.sections]
    everything = "\n".join(lines)
    # 4.1.58: the search box needs the script, so the page shows it only when the script runs.
    out.append('  <div class="pf-find"><input type="search" id="pf-q" aria-label="Search the facts" placeholder="Search, for example microsoft" '
               'autocomplete="off" spellcheck="false">')
    n = everything.count("<tr data-f>")
    if n:
        out.append('  <div class="filter-chips"><button type="button" class="filter-chip" data-only="" aria-pressed="true">Everything</button>'
                   f'<button type="button" class="filter-chip" data-only="1" aria-pressed="false">With a finding<span>{n}</span></button></div>')
    out.append('  <span class="pf-told" id="pf-told" role="status"></span></div>')
    if prof.providers:
        out.append('  <section class="block pf-block pf-top" id="profile-providers"><h3>Who runs what</h3><dl class="pf-roles">'
                   + "".join(f'<div><dt>{_h(role)}</dt><dd>{_h(names)}</dd></div>' for role, names, *_how in prof.providers.rows) + '</dl></section>')
    if prof.stands_out:
        out.append('  <section class="block pf-block pf-top" id="profile-standout"><h3>What stands out</h3><ul class="pf-out">'
                   + "".join(f'<li>{_cell_html(x, by_label)}</li>' for x in prof.stands_out) + '</ul></section>')
    out.append('  <section class="block pf-block" id="profile-everything"><div class="pf-head"><h3>Everything we found</h3>'
               '<button type="button" class="filter-chip pf-all">Open all</button></div>'
               '<p class="pf-note">Open a line to see its facts.</p>')
    out += ['  <div class="pf-list">', everything, '  </div></section>', '</section>']
    return "\n".join(out)


# ── Check detail drawers ────────────────────────────────────────────────────

def _evidence_html(items):
    out = []
    for item in items:
        kind = item[0]
        if kind == "kv":
            out.append('<dl class="kv">')
            for k, v in item[1]:
                if k == "Source" and v.startswith("https://") and " " not in v:
                    value = f'<a href="{_h(v)}" rel="noopener noreferrer">{_h(v)}</a>'
                else:
                    value = _h(v)
                out.append(f'<div><dt>{_h(k)}</dt><dd>{value}</dd></div>')
            out.append('</dl>')
        elif kind == "code":
            out.append(f'<p class="ev-cap">{_h(item[1])}</p><pre class="ev-code">{_h(item[2])}</pre>')
        elif kind == "list":
            out.append(f'<p class="ev-cap">{_h(item[1])}</p><ul class="ev-list">'
                       + "".join(f'<li>{_h(i)}</li>' for i in item[2]) + '</ul>')
        elif kind == "note":
            out.append(f'<p class="ev-note">{_h(item[1])}</p>')
    return "\n".join(out)


def _render_drawers_html(records, version):
    """One detail panel per check. Hidden until its id is the page target
    (no script) or the script opens it."""
    by_topic = {}
    for rec in records:
        if rec["topic"]:
            by_topic.setdefault(rec["topic"], []).append(rec)

    out = ['<div class="drawers">', _ICON_DEFS]
    total = len(records)
    for i, rec in enumerate(records):
        rid, sev = rec["id"], rec["severity"]
        prev_id = records[i - 1]["id"] if i > 0 else None
        next_id = records[i + 1]["id"] if i + 1 < total else None

        def nav(target, which, label, icon):
            if target:
                return (f'<a class="icon-btn" data-nav="{which}" href="#check-{target}" '
                        f'aria-label="{label}">{icon}</a>')
            return (f'<span class="icon-btn is-disabled" data-nav="{which}" '
                    f'aria-hidden="true">{icon}</span>')

        out.append(f'<div class="drawer" id="check-{rid}">')
        out.append('<a class="drawer-backdrop" href="#checks" data-nav="close" '
                   'aria-hidden="true" tabindex="-1"></a>')
        out.append(f'<article class="drawer-panel" role="dialog" aria-modal="true" '
                   f'aria-labelledby="title-{rid}" tabindex="-1">')
        out.append('<div class="drawer-bar">')
        out.append(f'{_badge(sev)}<span class="drawer-meta">{_h(_meta_line(rec))}</span>')
        out.append(f'<span class="drawer-pos">{i + 1} of {total}</span>')
        out.append(nav(prev_id, "prev", "Previous check", _ICON_PREV))
        out.append(nav(next_id, "next", "Next check", _ICON_NEXT))
        out.append(f'<a class="icon-btn" data-nav="close" href="#checks" '
                   f'aria-label="Close">{_ICON_CLOSE}</a>')
        out.append('</div>')
        out.append(f'<h2 class="drawer-title" id="title-{rid}">{_h(rec["title"])}</h2>')
        out.append(f'<p class="drawer-label">Check: {_h(rec["label"])}</p>')

        evidence = _evidence_html(rec["evidence"])
        if evidence:
            out.append('<section><h3>What Vendor Audit found</h3>')
            out.append(evidence)
            out.append('</section>')
        # A line break in the explanation text is kept (3.5.1).
        def para(text):
            return _h(text).replace("\n", "<br>")
        if rec["what"]:
            out.append(f'<section><h3>What it is</h3><p>{para(rec["what"])}</p></section>')
        if rec["why"]:
            out.append(f'<section><h3>Why it matters</h3><p>{para(rec["why"])}</p></section>')
        if rec["fix"] and sev != "pass":
            heading = "How to fix" if sev in ISSUE_SEVERITIES else "How to adopt it"
            out.append(f'<section><h3>{heading}</h3><p>{para(rec["fix"])}</p></section>')

        # 4.1.46: the pages behind the advice.
        sources = checks.sources_for(rec["label"], rec["outcome"])
        if sources:
            out.append('<section><h3>Sources</h3><ul class="sources">' + "".join(
                f'<li><a href="{_h(url)}" target="_blank" rel="noopener noreferrer">{_h(title)}'
                '<span class="sr-only"> (opens in a new tab)</span></a></li>' for title, url in sources) + '</ul></section>')

        related = [r for r in by_topic.get(rec["topic"], []) if r["id"] != rid][:5]
        if related:
            out.append('<section><h3>Related on this domain</h3><ul class="related">')
            for r in related:
                out.append(f'<li><a href="#check-{r["id"]}">{_badge(r["severity"])}'
                           f'<span>{_h(r["title"])}</span></a></li>')
            out.append('</ul></section>')

        topic = rec["topic"]
        more = []
        if topic and (audit_txt_report.EXPLANATIONS.get(topic) or {}).get("details"):
            name = audit_records.TOPIC_TITLES.get(topic, "this check")
            more.append(f'<a class="more-link" href="#about-{_h(topic)}" '
                        f'data-about="{_h(topic)}">More about {_h(name)}</a>')
        # 3.5.14: the check's section on its public explainer page (absolute,
        # so it also works in a downloaded report).
        guide = learn.url_for_check(rec["label"]) or (learn.url_for_topic(topic) if topic else None)
        if guide:
            more.append(f'<a class="guide-link" href="{_h(guide)}">Guide to this check</a>')
        wrong = audit_txt_report.wrong_result_url(version, (rec["label"].removeprefix("redirect target: "), rec["outcome"]))          # 4.1.62
        more.append(f'<a href="{_h(wrong)}">Is this wrong? Tell us on GitHub</a>')
        if more:
            out.append('<p class="more">' + " · ".join(more) + '</p>')
        out.append('</article>')
        out.append('</div>')
    out.append('</div>')
    return "\n".join(out)


# ── Background reading ──────────────────────────────────────────────────────

def _render_reference_html(records):
    """The long-form explanation for each topic on this page, once. A check's
    panel links here; the script shows the text inside the panel instead and
    hides this section."""
    topics = []
    for rec in records:
        if rec["topic"] and rec["topic"] not in topics:
            topics.append(rec["topic"])
    blocks = []
    for topic in topics:
        paras = (audit_txt_report.EXPLANATIONS.get(topic) or {}).get("details") or []
        if not paras:
            continue
        name = audit_records.TOPIC_TITLES.get(topic, topic)
        blocks.append(f'  <details id="about-{_h(topic)}"><summary>{_h(name)}</summary>'
                      '<div class="about-body">'
                      + "".join(_about_para(p) for p in paras) + '</div></details>')
    if not blocks:
        return ""
    return "\n".join(['<section class="block reference" id="reference" aria-label="Background reading">',
                      '  <div class="block-head"><h2>Background reading</h2></div>']
                     + blocks + ['</section>'])


def _about_para(p):
    """One background paragraph; a (heading, text) pair gets a bold lead-in,
    and a {"lead", "items"} block a bulleted list (3.5.69)."""
    if isinstance(p, dict):
        return (f'<p>{_h(p["lead"])}</p><ul>' + "".join(f"<li>{_h(x)}</li>" for x in p["items"]) + "</ul>")
    if isinstance(p, tuple):
        heading, text = p
        return f'<p><strong>{_h(heading)}</strong> {_h(text)}</p>'
    return f'<p>{_h(p)}</p>'


# ── Footer: scan details ────────────────────────────────────────────────────

def _page_facts(results):
    """Things the audit observed that are not rated as checks."""
    rows = []
    red = results.get("redirect") or {}
    if red.get("elapsed_ms") is not None:
        rows.append(("Response time", f'{red["elapsed_ms"]:.0f} ms (includes DNS, TCP and TLS setup)'))
    sh = results.get("server_header") or {}
    if sh.get("status_code"):
        rows.append(("Home page status", f'HTTP {sh["status_code"]}'))
    p = results.get("page_signals") or {}
    if p.get("parsed"):
        rows.append(("Page inspected", f'{(p.get("body_bytes") or 0) / 1024:.0f} KB, '
                     f'{p.get("scripts_total", 0)} scripts, {p.get("stylesheets_total", 0)} stylesheets, '
                     f'{p.get("iframe_count", 0)} frames'))
        if p.get("third_party_origins"):
            rows.append(("Third-party origins", ", ".join(p["third_party_origins"])))
        a = p.get("a11y") or {}
        if a:
            rows.append(("Page language", a.get("html_lang") or "not declared"))
            rows.append(("Images without alt text", f'{a.get("images_missing_alt", 0)} of {a.get("images_total", 0)}'))
            rows.append(("Form inputs without a label", f'{a.get("inputs_unlabeled", 0)} of {a.get("inputs_total", 0)}'))
            rows.append(("Empty links or buttons", str(a.get("empty_links", 0) + a.get("empty_buttons", 0))))
    return rows


def _render_footer_html(data, domain, example=False):
    scan = data.results.get("_scan", {})
    timings = scan.get("check_timings", {})
    slow = sorted(
        ((k, v) for k, v in timings.items()
         if not k.startswith("_") and isinstance(v, (int, float)) and v >= 0.5),
        key=lambda kv: -kv[1],
    )[:5]
    deep = bool(scan.get("deep", False))
    md_href, html_href = _download_hrefs(domain, deep, example)

    out = ['<footer class="report-footer" id="scan">',
           '  <div class="block-head"><h2>Scan details</h2></div>']
    facts = _page_facts(data.results)
    if facts:
        out.append('  <dl class="kv facts">')
        for k, v in facts:
            out.append(f'    <div><dt>{_h(k)}</dt><dd>{_h(v)}</dd></div>')
        out.append('  </dl>')
        out.append('  <p class="block-note">Observed for awareness. These are not rated as checks.</p>')
    # On phones the side nav is a single row of section links, so the
    # Other tools links are shown here instead (CSS picks one or the other).
    out.append('  <div class="phone-tools">')
    out.append('    <h3 class="phone-tools-title">Other tools</h3>')
    out.append('    <div class="phone-tools-links">')
    for name, url in _other_tools(data):
        out.append(f'      <a href="{_h(url)}" target="_blank" rel="noopener noreferrer">{_h(name)} ↗'
                   '<span class="sr-only"> (opens in a new tab)</span></a>')
    out.append('    </div>')
    out.append('  </div>')
    out.append('  <!--site-->')
    out.append('  <div class="footer-actions">')
    out.append(f'    <a class="download-link" href="{md_href}" download>Download text report (.md)</a>')
    out.append(f'    <a class="download-link" href="{html_href}" download>Download web page (.html)</a>')
    out.append('    <a href="/">Audit another domain</a>')
    out.append('  </div>')
    out.append('  <!--/site-->')
    out.append('  <div class="footer-info">')
    out.append(f'    <span>Vendor Audit v{_h(data.report_version)}</span>'
               f'<span>{"Deep scan" if deep else "Standard scan"}</span>'
               '<span><a href="https://github.com/chrono1313/Vendor-Audit">Source on GitHub</a></span>')
    out.append('  </div>')
    if slow:
        out.append('  <div class="timings"><span class="timings-label">Slowest checks:</span>'
                   + "".join(f'<span class="timing">{_h(k)} ({v:.1f}s)</span>' for k, v in slow)
                   + '</div>')
    # 3.5.80: what came from the shared cache.
    from ..audit_checks import cache_summary
    cached = cache_summary((data.results.get("_scan") or {}).get("cache"))
    if cached:
        out.append(f'  <div class="timings"><span class="timings-label">From cache:</span>'
                   f'<span class="timing">{_h(cached)}</span></div>')
    out.append('</footer>')
    return "\n".join(out)


# ── Script ───────────────────────────────────────────────────────────────────
# Served by app.py at /static/result.js so the result-page CSP can stay at
# script-src 'self' — own origin only, no inline script, no eval.

_RESULT_JS = """\
(function () {
  'use strict';
  var doc = document, root = doc.documentElement;
  root.className += ' js';

  // 3.5.82: the waiting page's progress token (p=) has done its job once
  // the report is here, so it leaves the address bar: the address left is
  // the one to bookmark or share.
  try {
    var here = new URL(location.href);
    if (here.searchParams.has('p')) {
      here.searchParams.delete('p');
      history.replaceState(history.state, '', here.pathname + here.search + here.hash);
    }
  } catch (e) { /* an old browser keeps the token; it does no harm */ }

  var ISSUE = { critical: 1, high: 1, medium: 1, low: 1 };
  var rows = [].slice.call(doc.querySelectorAll('.checks-table tbody tr[data-id]'));
  var infoDivider = doc.getElementById('info-divider');
  var chips = [].slice.call(doc.querySelectorAll('.filter-chip[data-sev]'));
  var countEl = doc.getElementById('checks-count');
  var noMatch = doc.getElementById('no-match');
  var section = doc.getElementById('checks');
  var hasIssues = rows.some(function (tr) { return ISSUE[tr.getAttribute('data-sev')]; });
  // sev: the button pressed (issues / all / pass); issues (Findings) shows
  // the informational rows too, after the counted ones.
  // picks (4.1.75): the severities and categories pressed. None pressed in a
  // group means any; two pressed in one group means either.
  var state = { sev: hasIssues ? 'issues' : 'all' }, picks = { sev: [], cat: [] };
  var pickers = [].slice.call(doc.querySelectorAll('.filter-chip[data-group]')), clearBtn = doc.getElementById('filter-clear');

  // -- Filters ---------------------------------------------------------
  rows.forEach(function (tr) { tr.cat = tr.querySelector('.col-cat').textContent; });

  function fits(list, value) { return !list.length || list.indexOf(value) !== -1; }

  function matches(tr, sevs, cats) {
    var sev = tr.getAttribute('data-sev');
    if (!fits(cats || picks.cat, tr.cat) || !fits(sevs || picks.sev, sev)) { return false; }
    if (state.sev === 'issues') { return !!(ISSUE[sev] || sev === 'info'); }
    return state.sev === 'all' || sev === state.sev;
  }

  function clearPicks() { picks = { sev: [], cat: [] }; }

  // Each button's number is what pressing it alone in its group would show.
  // Informational rows aren't counted under Findings.
  function count(b) {
    var group = b.getAttribute('data-group'), value = b.getAttribute('data-value'), n = 0, any = false;
    rows.forEach(function (tr) {
      var sev = tr.getAttribute('data-sev');
      if (group === 'sev' ? sev === value && fits(picks.cat, tr.cat) : matches(tr, null, [value])) {
        any = true;
        if (group === 'sev' || sev !== 'info' || state.sev !== 'issues' || picks.sev.length) { n++; }
      }
    });
    var on = picks[group].indexOf(value) !== -1;
    b.querySelector('span').textContent = n;
    b.setAttribute('aria-pressed', on ? 'true' : 'false');
    b.disabled = !any && !on;
  }

  function apply() {
    var shown = 0, shownIssue = false, shownInfo = false;
    rows.forEach(function (tr) {
      var ok = matches(tr);
      tr.hidden = !ok;
      if (ok) {
        shown++;
        if (ISSUE[tr.getAttribute('data-sev')]) { shownIssue = true; }
        if (tr.getAttribute('data-sev') === 'info') { shownInfo = true; }
      }
    });
    // The divider separates the counted findings from the informational
    // rows, so it shows only when both are on screen.
    if (infoDivider) { infoDivider.hidden = !(shownIssue && shownInfo); }
    chips.forEach(function (b) {
      b.setAttribute('aria-pressed', b.getAttribute('data-sev') === state.sev ? 'true' : 'false');
    });
    if (countEl) {
      countEl.textContent = shown === rows.length
        ? rows.length + ' checks' : 'Showing ' + shown + ' of ' + rows.length;
    }
    if (noMatch) { noMatch.hidden = shown !== 0; }
    pickers.forEach(count);
    if (clearBtn) { clearBtn.hidden = !(picks.sev.length || picks.cat.length); }
  }

  chips.forEach(function (b) {
    b.addEventListener('click', function () {
      state.sev = b.getAttribute('data-sev');
      if (state.sev === 'pass') { picks.sev = []; }           // a passed check has no severity
      apply();
    });
  });
  pickers.forEach(function (b) {
    b.addEventListener('click', function () {
      var group = b.getAttribute('data-group'), value = b.getAttribute('data-value'), at = picks[group].indexOf(value);
      if (at === -1) { picks[group].push(value); } else { picks[group].splice(at, 1); }
      if (group === 'sev' && state.sev === 'pass') { state.sev = 'issues'; }
      apply();
    });
  });
  if (clearBtn) {
    clearBtn.addEventListener('click', function () { clearPicks(); apply(); if (chips[0]) { chips[0].focus(); } });
  }

  // -- Check detail drawer ---------------------------------------------
  var current = null, lastFocus = null, openedHere = false, savedY = 0, routed = null;

  // The page keeps its own scroll position while a panel opens and closes.
  // Handing restoration back on the way out lets the browser restore the
  // position when the reader returns from another page.
  if ('scrollRestoration' in history) {
    history.scrollRestoration = 'manual';
    window.addEventListener('pagehide', function () { history.scrollRestoration = 'auto'; });
  }

  function ids() {
    var visible = rows.filter(function (tr) { return !tr.hidden; })
                      .map(function (tr) { return tr.getAttribute('data-id'); });
    var id = current ? current.id.slice(6) : '';
    if (visible.indexOf(id) !== -1) { return visible; }
    return rows.map(function (tr) { return tr.getAttribute('data-id'); });
  }

  function setNav(el, target) {
    if (!el) { return; }
    if (target) {
      el.setAttribute('href', '#check-' + target);
      el.classList.remove('is-disabled');
      el.removeAttribute('aria-disabled');
    } else {
      el.removeAttribute('href');
      el.classList.add('is-disabled');
      el.setAttribute('aria-disabled', 'true');
    }
  }

  function openDrawer(el) {
    if (current && current !== el) { current.classList.remove('open'); }
    if (!current) { lastFocus = doc.activeElement; savedY = window.pageYOffset; }
    current = el;
    el.classList.add('open');
    root.classList.add('drawer-open');
    var list = ids(), at = list.indexOf(el.id.slice(6));
    var pos = el.querySelector('.drawer-pos');
    if (pos && at !== -1) { pos.textContent = (at + 1) + ' of ' + list.length; }
    var prev = el.querySelector('a[data-nav="prev"]'), next = el.querySelector('a[data-nav="next"]');
    setNav(prev, at > 0 ? list[at - 1] : null);
    setNav(next, at !== -1 && at < list.length - 1 ? list[at + 1] : null);
    var panel = el.querySelector('.drawer-panel');
    if (panel) { panel.scrollTop = 0; panel.focus(); }
  }

  function closeDrawer() {
    if (!current) { return; }
    current.classList.remove('open');
    current = null;
    root.classList.remove('drawer-open');
    if (lastFocus && lastFocus.focus) {
      try { lastFocus.focus({ preventScroll: true }); } catch (e) { lastFocus.focus(); }
    }
    lastFocus = null;
    window.scrollTo(0, savedY);
  }

  function requestClose() {
    if (openedHere) { openedHere = false; history.back(); return; }
    routed = root.classList.contains('show-profile') ? 'profile' : '';
    history.replaceState(null, '', location.pathname + location.search + (routed ? '#' + routed : ''));
    closeDrawer();
  }

  // -- Two pages in one file: the report and Full details (4.1.35) --
  var profile = doc.getElementById('profile'), reportY = 0;
  function inProfile(hash) { return hash === 'profile' || hash.indexOf('profile-') === 0; }

  function showView(hash) {
    var want = !!profile && inProfile(hash), have = root.classList.contains('show-profile');
    [].forEach.call(doc.querySelectorAll('.side-nav a[href="#profile"]'), function (a) {
      if (want) { a.setAttribute('aria-current', 'page'); } else { a.removeAttribute('aria-current'); }
    });
    if (want === have && !want) { return; }
    if (want && !have) { reportY = window.pageYOffset; }
    root.classList.toggle('show-profile', want);
    // The browser can't scroll to a part that was hidden when it was asked
    // to, and doesn't on Back.
    var el = hash && hash !== 'profile' ? doc.getElementById(hash) : null;
    if (el && want) {                              // 4.1.58: show the line it's in
      stopFinding();
      for (var up = el; up && up !== profile; up = up.parentNode) { if (up.tagName === 'DETAILS') { up.open = true; } }
    }
    if (el) { el.scrollIntoView(); } else { window.scrollTo(0, want ? 0 : reportY); }
  }

  // -- Full details: the search box and "With a finding" (4.1.58) --
  var box = doc.getElementById('pf-q'), told = doc.getElementById('pf-told'), only = false, opened = null;
  function all(el, sel) { return [].slice.call(el.querySelectorAll(sel)); }
  var lines = all(doc, '.pf-line'), folds = all(doc, '.pf-line, .pf-line .pf-fold'), onlyChips = all(doc, '.filter-chip[data-only]');
  all(doc, '.pf-raw').forEach(function (pre) { pre.full = pre.textContent; });

  function find() {
    var words = box.value.toLowerCase().split(/\\s+/).filter(Boolean), on = only || words.length > 0, n = 0;
    function has(text) { text = text.toLowerCase(); return words.every(function (w) { return text.indexOf(w) !== -1; }); }
    if (on && !opened) { opened = folds.map(function (d) { return d.open; }); }
    profile.classList.toggle('pf-on', on);
    lines.forEach(function (line) {
      var title = line.querySelector('.pf-name').textContent, any = false;
      all(line, '.pf-part').forEach(function (part) {
        var cap = part.querySelector('.pf-cap, summary'), lead = title + ' ' + (cap ? cap.textContent : '') + ' ', here = 0;
        all(part, '.pf-wrap').forEach(function (wrap) {
          var before = here;
          all(wrap, 'tbody tr').forEach(function (tr) {
            var ok = (!only || tr.hasAttribute('data-f')) &&
                     has(lead + [].map.call(tr.cells, function (c) { return c.textContent; }).join(' '));
            tr.hidden = !ok;
            if (ok) { here++; }
          });
          wrap.hidden = here === before;
        });
        all(part, '.pf-raw').forEach(function (pre) {
          var kept = pre.full.split('\\n').filter(function (x) { return !on || (!only && x && has(lead + x)); });
          pre.textContent = kept.join('\\n');
          pre.hidden = !kept.length;
          here += kept.length;
        });
        part.hidden = !here;
        if (here) { any = true; n += here; }
      });
      line.hidden = !any;
    });
    folds.forEach(function (d, i) { if (on) { d.open = true; } else if (opened) { d.open = opened[i]; } });
    if (!on) { opened = null; }
    onlyChips.forEach(function (b) { b.setAttribute('aria-pressed', !!b.getAttribute('data-only') === only ? 'true' : 'false'); });
    told.textContent = !on ? '' : !n ? 'Nothing matches' : n === 1 ? '1 row' : n + ' rows';
    mark(words);
  }

  // Marks the words without touching the page's text, where the browser can.
  function mark(words) {
    if (!window.CSS || !CSS.highlights || !window.Highlight) { return; }
    var marks = new Highlight();
    if (words.length) {
      lines.forEach(function (line) {
        if (line.hidden) { return; }
        var walk = doc.createTreeWalker(line, NodeFilter.SHOW_TEXT), node;
        while ((node = walk.nextNode())) {
          var text = node.data.toLowerCase();
          words.forEach(function (w) {
            for (var at = text.indexOf(w); at !== -1 && text.length === node.data.length; at = text.indexOf(w, at + w.length)) {
              var r = new Range();
              r.setStart(node, at); r.setEnd(node, at + w.length);
              marks.add(r);
            }
          });
        }
      });
    }
    CSS.highlights.set('pf', marks);
  }

  function stopFinding() {
    if (box && (only || box.value)) { box.value = ''; only = false; find(); }
  }

  if (box) {
    box.addEventListener('input', find);
    box.addEventListener('keydown', function (ev) { if (ev.key === 'Escape' && !current) { stopFinding(); } });
    onlyChips.forEach(function (b) {
      b.addEventListener('click', function () { only = !!b.getAttribute('data-only'); find(); });
    });
    // A browser can put back what was typed when the reader returns.
    window.addEventListener('pageshow', function () { if (box.value) { find(); } });
  }
  var openAll = doc.querySelector('.pf-all');
  if (openAll) {
    openAll.addEventListener('click', function () {
      var open = lines.some(function (d) { return !d.open; });
      folds.forEach(function (d) { d.open = open; });
    });
    lines.forEach(function (d) {
      d.addEventListener('toggle', function () {
        openAll.textContent = lines.every(function (x) { return x.open; }) ? 'Close all' : 'Open all';
      });
    });
  }

  // -- Routing: the hash decides what is shown ---------------------------
  function route(force) {
    var hash = decodeURIComponent((location.hash || '').slice(1));
    // Back and Forward can report one change twice (popstate and hashchange).
    if (force !== true && hash === routed) { return; }
    routed = hash;
    var el = hash.indexOf('check-') === 0 ? doc.getElementById(hash) : null;
    if (el && el.classList.contains('drawer')) { openDrawer(el); return; }
    // Closing a panel can land back on a filter link's hash. That is a
    // return to where the reader was, not a new request to filter and scroll.
    var wasOpen = !!current;
    closeDrawer();
    if (wasOpen) { return; }
    showView(hash);
    // 4.1.75: a link to the list opens all of it, whatever was filtered.
    if (hash === 'checks' && (picks.sev.length || picks.cat.length)) { clearPicks(); apply(); }
    if (hash.indexOf('checks-') === 0) {
      clearPicks();
      // #checks-issues, #checks-pass, #checks-all pick that view. An older
      // link to a category or severity (#checks-email, #checks-high) opens
      // Findings.
      var key = hash.slice(7), known = false;
      chips.forEach(function (b) { if (b.getAttribute('data-sev') === key) { known = true; } });
      state.sev = known ? key : 'issues';
      apply();
      if (section) { section.scrollIntoView(); }
    }
  }

  doc.addEventListener('click', function (ev) {
    var a = ev.target.closest ? ev.target.closest('a') : null;
    if (!a) { return; }
    var nav = a.getAttribute('data-nav');
    if (nav === 'close') { ev.preventDefault(); requestClose(); return; }
    if (a.classList.contains('is-disabled')) { ev.preventDefault(); return; }
    var href = a.getAttribute('href') || '';
    if (a.classList.contains('more-link')) {
      var src = doc.getElementById('about-' + a.getAttribute('data-about'));
      var body = src ? src.querySelector('.about-body') : null;
      if (body) {
        ev.preventDefault();
        var copy = body.cloneNode(true);
        copy.className = 'about-body about-inline';
        a.parentNode.parentNode.insertBefore(copy, a.parentNode.nextSibling);
        a.parentNode.hidden = true;
      }
      return;
    }
    if (href.indexOf('#check-') === 0) {
      // Opening adds one history entry, so Back closes the panel. Moving
      // between checks replaces it, so one Back still closes.
      ev.preventDefault();
      if (current) {
        history.replaceState(null, '', href);
      } else {
        history.pushState(null, '', href);
        openedHere = true;
      }
      route(true);
    } else if (href.indexOf('#checks-') === 0 && location.hash === href) {
      ev.preventDefault();
      route(true);
    }
  });

  doc.addEventListener('keydown', function (ev) {
    if (!current) { return; }
    var tag = (ev.target.tagName || '').toLowerCase();
    if (ev.key === 'Escape') { ev.preventDefault(); requestClose(); return; }
    if (tag === 'input' || tag === 'select' || tag === 'textarea') { return; }
    if (ev.key === 'ArrowLeft' || ev.key === 'ArrowRight') {
      var link = current.querySelector('a[data-nav="' + (ev.key === 'ArrowLeft' ? 'prev' : 'next') + '"]');
      if (link && link.getAttribute('href')) {
        ev.preventDefault();
        history.replaceState(null, '', link.getAttribute('href'));
        route(true);
      }
      return;
    }
    if (ev.key === 'Tab') {
      // Keep focus inside the open panel.
      var f = [].slice.call(current.querySelectorAll('.drawer-panel a[href], .drawer-panel button'));
      if (!f.length) { return; }
      var first = f[0], last = f[f.length - 1], active = doc.activeElement;
      if (ev.shiftKey && (active === first || !current.contains(active) ||
                          active === current.querySelector('.drawer-panel'))) {
        ev.preventDefault(); last.focus();
      } else if (!ev.shiftKey && (active === last || !current.contains(active))) {
        ev.preventDefault(); first.focus();
      }
    }
  });

  window.addEventListener('hashchange', route);
  window.addEventListener('popstate', route);
  apply();
  route(true);
})();
"""


# ── Document head + embedded CSS ─────────────────────────────────────────────

_DOC_HEAD = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<style>
:root {
  --bg:            rgb(34, 34, 33);
  --surface:       rgb(44, 44, 42);
  --surface-2:     rgb(52, 52, 49);
  --surface-hover: rgb(56, 56, 53);
  --fg:            #ededeb;   /* ~14.5:1 on --bg */
  --muted:         #bdbdba;   /* ~6.6:1 on --bg */
  --border:        #57574f;
  --border-soft:   #3e3e3a;
  --accent:        #7eb6ff;
  --accent-hover:  #a3cbff;
  --pass:          #4ade80;   --pass-bg:     #1f3d2a;
  --critical:      #f87171;   --critical-bg: #4a2626;
  --high:          #fb923c;   --high-bg:     #4a2f14;
  --medium:        #fbbf24;   --medium-bg:   #4a3a14;
  --low:           #93c5fd;   --low-bg:      #1f3350;
  --info:          #8a8a84;   --info-bg:     #38383a;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
html { scrollbar-gutter: stable; }
html.drawer-open { overflow: hidden; }
body {
  font: 15px/1.55 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  color: var(--fg);
  background: var(--bg);
  margin: 0;
  -webkit-font-smoothing: antialiased;
  -moz-osx-font-smoothing: grayscale;
}
a { color: var(--accent); }
a:hover { color: var(--accent-hover); }
h1, h2, h3 { text-wrap: balance; }
[hidden] { display: none !important; }
.sr-only {
  position: absolute; width: 1px; height: 1px; overflow: hidden;
  clip-path: inset(50%); white-space: nowrap;
}
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 3px; }

/* ── Top bar ─────────────────────────────────────────────────────────── */
.top-bar {
  display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem 1rem;
  padding: 0.55rem 1.2rem;
  border-bottom: 1px solid var(--border-soft);
  background: var(--topbar, rgb(38, 38, 37));
}
.brand-link { display: flex; align-items: center; gap: 0.55rem; min-height: 44px; color: inherit; text-decoration: none; }
.brand-link:hover .brand { color: var(--accent); }
.logo { display: block; width: 28px; height: 28px; color: var(--fg); }
.logo svg { display: block; width: 100%; height: 100%; }
.brand { font-size: 1.05rem; font-weight: 700; }
.top-domain {
  font: 600 0.95rem var(--mono);
  padding-left: 1rem; border-left: 1px solid var(--border-soft);
  overflow-wrap: anywhere;
}
.top-actions { margin-left: auto; display: flex; align-items: center; gap: 0.5rem 1rem; }
.inline-audit-form { display: flex; align-items: center; gap: 0.5rem; margin: 0; }
.inline-audit-form input[type="text"] {
  flex: 0 1 200px; min-width: 0; width: 200px;
  font: inherit; font-size: 0.92rem; padding: 0.45rem 0.7rem;
  border: 1px solid var(--border); border-radius: 5px;
  background: var(--surface); color: var(--fg);
}
.inline-audit-form input[type="text"]::placeholder { color: var(--muted); opacity: 0.75; }
.inline-audit-form input[type="text"]:focus { outline: 2px solid var(--accent); outline-offset: -1px; border-color: var(--accent); }
.inline-deep {
  display: inline-flex; align-items: center; gap: 0.35rem; cursor: pointer;
  color: var(--muted); font-size: 0.85rem; white-space: nowrap; padding: 0.2rem 0.4rem;
}
.inline-deep input { margin: 0; accent-color: var(--accent); cursor: pointer; }
.inline-deep:hover { color: var(--fg); }
.inline-audit-form button {
  font: inherit; font-size: 0.92rem; font-weight: 600; padding: 0.45rem 1rem;
  background: var(--accent); color: var(--on-accent, rgb(20, 22, 28));
  border: none; border-radius: 5px; cursor: pointer; white-space: nowrap;
}
.inline-audit-form button:hover { background: var(--accent-hover); }
.download-link { font-weight: 600; white-space: nowrap; }
.downloads { display: flex; gap: 0.4rem 1rem; flex-wrap: wrap; }
.banner-saved { border-left-color: var(--accent); }

/* ── Shell and side navigation ───────────────────────────────────────── */
.shell { display: flex; align-items: flex-start; max-width: 1360px; margin: 0 auto; }
.report { flex: 1 1 0; min-width: 0; max-width: 1120px; padding: 1.6rem 2rem 4rem; }
.side-nav {
  flex: 0 0 216px; position: sticky; top: 0;
  max-height: 100vh; overflow-y: auto;
  padding: 1.2rem 0.7rem 2rem;
  display: flex; flex-direction: column; gap: 2px;
}
.nav-group {
  padding: 0.9rem 0.7rem 0.3rem;
  font: 0.68rem var(--mono); letter-spacing: 0.12em; text-transform: uppercase; color: var(--muted);
}
.nav-group:first-child { padding-top: 0; }
/* Other tools leave the page, so they sit apart from the section links. */
.nav-group.nav-ext {
  margin: 2.4rem 0.7rem 0; padding: 1.1rem 0 0.3rem;
  border-top: 1px solid var(--border-soft);
}
.nav-link {
  display: flex; align-items: center; justify-content: space-between; gap: 0.5rem;
  min-height: 36px; padding: 0 0.7rem; border-radius: 7px;
  color: var(--fg); text-decoration: none; font-size: 0.92rem;
}
.nav-link:hover { background: var(--surface-hover); color: var(--fg); }
.nav-count { font: 0.8rem var(--mono); color: var(--muted); font-variant-numeric: tabular-nums; }
.nav-count-issues { color: var(--critical); }

/* ── Banners ─────────────────────────────────────────────────────────── */
.banner {
  background: var(--info-bg); color: var(--fg);
  padding: 0.7rem 1rem; margin: 0 0 1rem;
  border-left: 4px solid var(--info); border-radius: 0 6px 6px 0; font-size: 0.95rem;
}
.banner strong { margin-right: 0.3rem; }
.banner-bad  { background: var(--critical-bg); border-left-color: var(--critical); }
.banner-warn { background: var(--medium-bg);   border-left-color: var(--medium); }
.redirect-notice {
  background: var(--medium-bg); color: var(--fg);
  padding: 0.5rem 0.85rem; margin: 0 0 0.6rem;
  border-left: 3px solid var(--medium); border-radius: 0 4px 4px 0; font-size: 0.92rem;
}
.redirect-notice strong { font-family: var(--mono); }

/* ── Overview ────────────────────────────────────────────────────────── */
.overview { margin-bottom: 2.2rem; scroll-margin-top: 2000px; }          /* its link goes to the top of the page */
.kicker {
  margin: 0 0 0.6rem;
  font: 0.72rem var(--mono); letter-spacing: 0.12em; text-transform: uppercase; color: var(--muted);
}
.kicker .flag { color: var(--medium); }
.headline { margin: 0 0 0.5rem; font-size: 1.9rem; line-height: 1.15; letter-spacing: -0.015em; overflow-wrap: anywhere; }
.summary-line { margin: 0 0 1.3rem; color: var(--muted); max-width: 46rem; }
.summary-line strong { color: var(--fg); }

.panel {
  border: 1px solid var(--border-soft); border-radius: 12px; background: var(--surface);
}
.grade-critical { color: var(--critical); } .grade-high { color: var(--high); }
.grade-medium { color: var(--medium); } .grade-low { color: var(--low); } .grade-pass { color: var(--pass); }
.dot { display: inline-block; width: 0.55rem; height: 0.55rem; border-radius: 50%; margin-right: 0.4rem; flex: none; }

.panel { min-width: 0; padding: 1.2rem 1.3rem; }
/* One card, two bands: the result on the left, its tiles on the right (4.1.40). */
.ov-band { display: grid; grid-template-columns: 15rem minmax(0, 1fr); gap: 1.6rem; scroll-margin-top: 1rem; }
.ov-band + .ov-band { margin-top: 1.3rem; padding-top: 1.3rem; border-top: 1px solid var(--border-soft); }
.ov-side { display: flex; flex-wrap: wrap; align-content: flex-start; align-items: center; justify-content: space-between; }
.ov-side > :not(.grade):not(.ring-wrap) { flex: 1 0 100%; }
.ov-side h2 { margin: 0; font-size: 1.25rem; }
.ov-sub { margin: 0.1rem 0 1rem; color: var(--muted); font-size: 0.9rem; }
.ov-why { margin: 0.8rem 0 0; color: var(--muted); font-size: 0.88rem; line-height: 1.5; }
.ov-why strong { color: var(--fg); font-size: 0.98rem; }
.ov-note { margin: 0.7rem 0 0; color: var(--muted); font-size: 0.9rem; line-height: 1.5; }
.ov-level { margin: 0; font-size: 2.7rem; font-weight: 800; line-height: 1.1; letter-spacing: -0.015em; }
.ov-level.grade-info { color: var(--muted); font-size: 2.1rem; }
.ov-scale { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 3px; margin-top: 0.8rem; }
.ov-step { color: var(--muted); font-size: 0.72rem; text-align: center; }
.ov-step i { display: block; height: 8px; margin-bottom: 0.3rem; border-radius: 4px; box-shadow: inset 0 0 0 1px var(--border-soft); }
.ov-on { color: var(--fg); font-weight: 700; }
.ov-tiles { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 0.7rem; }
.ov-tile {
  display: flex; flex-direction: column; box-sizing: border-box; height: 100%; min-width: 0; padding: 0.7rem 0.75rem;
  border: 1px solid var(--border-soft); border-radius: 10px; color: var(--fg); font-size: 0.9rem; text-decoration: none;
}
a.ov-tile:hover { background: var(--surface-hover); color: var(--fg); }
.ov-tile h3 { margin: 0 0 0.45rem; font-size: 0.9rem; line-height: 1.5; }
.ov-tile .ov-note { margin: 0; }
.ov-tile .pf-signs + .ov-note { margin-top: 0.3rem; }
.ov-side .ov-note a { color: inherit; }
.ov-side .ov-note a:hover { color: var(--fg); }
.ov-more { margin-top: 0.3rem; }
.ov-more summary { cursor: pointer; color: var(--muted); }
.ov-more summary:hover { color: var(--fg); }
.ov-more .pf-signs { margin-top: 0.3rem; }
.ov-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 0.4rem; }
.ov-found { flex: 1; display: flex; flex-direction: column; gap: 0.2rem; margin-bottom: 0.4rem; }
.ov-found > span { display: flex; align-items: center; }
.ov-passed { color: var(--muted); font-size: 0.86rem; }
.ov-foot { display: flex; flex-wrap: wrap; align-items: baseline; gap: 0.5rem 2rem; margin-top: 1.1rem; font-size: 0.9rem; }
.ov-foot summary { cursor: pointer; color: var(--muted); }
.ov-foot summary:hover { color: var(--fg); }
.ov-foot details[open] { flex: 1 0 100%; }
.ov-foot .sev-defs { margin: 0.6rem 0 0.4rem; }
.ov-foot .pf-more { margin-left: auto; }
.nowrap { white-space: nowrap; }
.grade { color: inherit; text-decoration: none; }
.grade:hover .grade-letter { text-decoration: underline; }
.grade-letter { display: block; font-size: 4.2rem; font-weight: 800; line-height: 1; }
.ring-wrap { position: relative; flex: none; width: 92px; height: 92px; margin-right: 1rem; }
.ring { display: block; width: 100%; height: 100%; }
.ring-track, .ring-seg { fill: none; stroke-width: 11; }
.ring-track { stroke: var(--surface-2); }
.ring-pass     { stroke: var(--pass); }
.ring-critical { stroke: var(--critical); }
.ring-high     { stroke: var(--high); }
.ring-medium   { stroke: var(--medium); }
.ring-low      { stroke: var(--low); }
.ring-center {
  position: absolute; inset: 0; display: flex; flex-direction: column;
  align-items: center; justify-content: center; text-align: center;
}
.ring-pct { font-size: 1.25rem; font-weight: 700; line-height: 1; letter-spacing: -0.02em; font-variant-numeric: tabular-nums; }
.ring-sub { margin-top: 0.2rem; color: var(--muted); font-size: 0.62rem; line-height: 1.3; }
.seg-critical { background: var(--critical); }
.seg-high     { background: var(--high); }
.seg-medium   { background: var(--medium); }
.seg-low      { background: var(--low); }
.seg-info     { background: var(--info); }
.seg-pass     { background: var(--pass); }
.sev-defs { margin: 1rem 0 0; display: grid; gap: 0.25rem; font-size: 0.86rem; }
.sev-defs div { display: grid; grid-template-columns: 6.6rem 1fr; gap: 0.6rem; }
.sev-defs dt { font-weight: 600; }
.sev-defs dd { margin: 0; color: var(--muted); }

.sev-badge {
  display: inline-block; padding: 0.12rem 0.55rem; border-radius: 6px;
  font-size: 0.78rem; font-weight: 600; white-space: nowrap;
}
.sev-badge.sev-critical { background: var(--critical-bg); color: var(--critical-fg, #ffb4b4); }
.sev-badge.sev-high     { background: var(--high-bg);     color: var(--high-fg, #ffc48a); }
.sev-badge.sev-medium   { background: var(--medium-bg);   color: var(--medium-fg, #ffd978); }
.sev-badge.sev-low      { background: var(--low-bg);      color: var(--low-fg, #c3dcff); }
.sev-badge.sev-info     { background: var(--info-bg);     color: var(--info-fg, #d6d6d2); }
.sev-badge.sev-pass     { background: var(--pass-bg);     color: var(--pass-fg, #9af0b8); }

/* ── Blocks: fix first, categories, checks ───────────────────────────── */
.block { margin-bottom: 2.2rem; scroll-margin-top: 1rem; }
.block-head { display: flex; align-items: baseline; justify-content: space-between; gap: 1rem; margin-bottom: 0.7rem; }
.block-head h2 { margin: 0; font-size: 1.15rem; }
.block-head a { font-size: 0.9rem; text-decoration: none; white-space: nowrap; }
.block-note { margin: 0.6rem 0 0; color: var(--muted); font-size: 0.84rem; }

.anchor { display: block; height: 0; }
.checks-count { font: 0.8rem var(--mono); color: var(--muted); }
.filters { display: none; }
html.js .filters { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.6rem 1rem; margin-bottom: 0.7rem; }
.filter-chips { display: flex; flex-wrap: wrap; gap: 0.35rem; }
.filter-chip {
  font: inherit; font-size: 0.86rem; padding: 0.3rem 0.7rem; min-height: 34px;
  border: 1px solid var(--border-soft); border-radius: 999px;
  background: transparent; color: var(--fg); cursor: pointer; white-space: nowrap;
}
.filter-row { display: flex; flex-wrap: wrap; align-items: center; gap: 0.35rem; flex-basis: 100%; }
.filter-name { width: 5.6rem; font: 0.68rem var(--mono); letter-spacing: 0.12em; text-transform: uppercase; color: var(--muted); }
.filter-chip .dot { margin-right: 0.4rem; }
@media (max-width: 560px) {                 /* the buttons say it themselves, and the room is needed */
  .filter-name { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
  .filter-row .filter-chip { padding: 0.3rem 0.55rem; font-size: 0.82rem; }
}
.filter-chip:disabled { opacity: 0.45; cursor: default; }
.checks-tools { display: flex; align-items: baseline; gap: 0.9rem; }
.filter-clear { font: inherit; font-size: 0.86rem; padding: 0; border: none; background: none; color: var(--muted); text-decoration: underline; cursor: pointer; }
.filter-clear:hover { color: var(--fg); }
.filter-chip span { margin-left: 0.25rem; color: var(--muted); font-variant-numeric: tabular-nums; }
.filter-chip:hover { background: var(--surface-hover); }
.filter-chip[aria-pressed="true"] { background: var(--fg); border-color: var(--fg); color: var(--on-fg, rgb(28, 28, 27)); font-weight: 600; }
.filter-chip[aria-pressed="true"] span { color: var(--on-fg-muted, rgb(70, 70, 66)); }

.table-wrap { border: 1px solid var(--border-soft); border-radius: 12px; background: var(--surface); overflow: hidden; }
.checks-table { width: 100%; border-collapse: collapse; font-size: 0.92rem; }
.checks-table th {
  text-align: left; padding: 0.6rem 1rem;
  font: 0.68rem var(--mono); letter-spacing: 0.12em; text-transform: uppercase; color: var(--muted);
  border-bottom: 1px solid var(--border-soft);
}
.checks-table td { padding: 0.65rem 1rem; vertical-align: top; border-top: 1px solid var(--border-soft); }
.checks-table tbody tr:first-child td { border-top: none; }
.checks-table tbody tr { position: relative; }
.checks-table tbody tr:hover { background: var(--surface-hover); }
.checks-table tr.sev-divider:hover { background: none; }
.checks-table tr.sev-divider th {
  width: auto; padding: 1.1rem 1rem 0.5rem; border-top: 1px solid var(--border);
  border-bottom: 1px solid var(--border-soft); color: var(--fg);
}
.checks-table tr.sev-divider th span { margin-left: 0.6rem; letter-spacing: 0.04em; text-transform: none; color: var(--muted); }
.checks-table tr.sev-divider + tr td { border-top: none; }
.checks-table td:first-child, .checks-table th:first-child { width: 7.6rem; }
.col-cat { width: 6rem; white-space: nowrap; color: var(--muted); }
.col-std { width: 11rem; font: 0.8rem var(--mono); color: var(--muted); }
.row-link { color: var(--fg); font-weight: 600; text-decoration: none; }
.row-link::after { content: ""; position: absolute; inset: 0; }
.row-link:hover { color: var(--fg); }
.row-sub { display: block; margin-top: 0.1rem; color: var(--muted); font-size: 0.82rem; }
.no-match { margin: 0.8rem 0 0; color: var(--muted); }

/* ── Background reading (shown only when the script is not running) ──── */
html.js .reference { display: none; }
.reference details { border: 1px solid var(--border-soft); border-radius: 10px; background: var(--surface); margin-bottom: 0.4rem; }
.reference summary { cursor: pointer; padding: 0.6rem 1rem; font-weight: 600; }
.about-body { padding: 0 1rem 0.6rem; }
.about-body p { margin: 0 0 0.7rem; line-height: 1.6; font-size: 0.92rem; }
.about-inline { padding: 0; }

/* ── Check detail drawer ─────────────────────────────────────────────── */
.drawer { display: none; position: fixed; inset: 0; z-index: 20; }
html:not(.js) .drawer:target, .drawer.open { display: flex; }
.drawer-backdrop { flex: 1 1 auto; background: rgba(10, 10, 10, 0.55); cursor: default; }
.drawer-panel {
  flex: 0 0 auto; width: min(720px, 100%); height: 100%; overflow-y: auto;
  padding: 1.1rem 1.6rem 2.5rem;
  background: var(--topbar, rgb(38, 38, 37)); border-left: 1px solid var(--border);
  box-shadow: -12px 0 32px rgba(0, 0, 0, 0.35);
  overscroll-behavior: contain;
}
.drawer-panel:focus { outline: none; }
.drawer-bar { display: flex; align-items: center; gap: 0.6rem; margin-bottom: 0.9rem; }
.drawer-meta { font: 0.78rem var(--mono); color: var(--muted); min-width: 0; overflow-wrap: anywhere; }
.drawer-pos { margin-left: auto; font: 0.78rem var(--mono); color: var(--muted); white-space: nowrap; font-variant-numeric: tabular-nums; }
.icon-btn {
  flex: none; display: flex; align-items: center; justify-content: center;
  width: 40px; height: 40px; border: 1px solid var(--border); border-radius: 8px;
  color: var(--fg); text-decoration: none;
}
a.icon-btn:hover { background: var(--surface-hover); color: var(--fg); }
.icon-btn.is-disabled { opacity: 0.35; cursor: default; }
.icon { width: 16px; height: 16px; fill: none; stroke: currentColor; stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round; }
.icon-defs { position: absolute; }
.drawer-title { margin: 0 0 0.3rem; font-size: 1.45rem; line-height: 1.25; }
.drawer-label { margin: 0 0 1.3rem; color: var(--muted); font-size: 0.88rem; }
.drawer-panel section { margin-bottom: 1.3rem; }
.drawer-panel h3 {
  margin: 0 0 0.45rem;
  font: 600 0.68rem var(--mono); letter-spacing: 0.14em; text-transform: uppercase; color: var(--muted);
}
.drawer-panel section > p { margin: 0; }
.kv { margin: 0 0 0.5rem; border: 1px solid var(--border-soft); border-radius: 10px; background: var(--surface); overflow: hidden; }
.kv div { display: grid; grid-template-columns: minmax(8rem, 38%) 1fr; gap: 0.8rem; padding: 0.45rem 0.8rem; }
.kv div + div { border-top: 1px solid var(--border-soft); }
.kv dt { color: var(--muted); font-size: 0.88rem; }
.kv dd { margin: 0; font: 0.84rem/1.5 var(--mono); overflow-wrap: anywhere; }
.ev-cap { margin: 0.7rem 0 0.3rem !important; color: var(--muted); font-size: 0.88rem; }
.ev-code, .ev-list {
  margin: 0 0 0.5rem; padding: 0.6rem 0.8rem;
  border: 1px solid var(--border-soft); border-radius: 10px; background: var(--surface);
  font: 0.82rem/1.55 var(--mono); white-space: pre-wrap; overflow-wrap: anywhere;
}
.ev-list { list-style: none; }
.ev-note { color: var(--muted); font-size: 0.9rem; }
.sources { margin: 0; padding-left: 1.1rem; }
.sources li { margin: 0.2rem 0; overflow-wrap: anywhere; }
.related { list-style: none; margin: 0; padding: 0; border: 1px solid var(--border-soft); border-radius: 10px; background: var(--surface); overflow: hidden; }
.related li + li { border-top: 1px solid var(--border-soft); }
.related a { display: flex; align-items: baseline; gap: 0.7rem; padding: 0.5rem 0.8rem; color: var(--fg); text-decoration: none; font-size: 0.92rem; }
.related a:hover { background: var(--surface-hover); }
.more { margin: 0 0 0.8rem; }

/* ── Footer ──────────────────────────────────────────────────────────── */
.report-footer { padding-top: 1.4rem; border-top: 1px solid var(--border-soft); font-size: 0.88rem; color: var(--muted); scroll-margin-top: 1rem; }
.report-footer .block-head h2 { color: var(--fg); }
.facts { max-width: 46rem; }
.facts dd { color: var(--fg); }
.footer-actions { margin: 1.1rem 0 0.6rem; display: flex; flex-wrap: wrap; gap: 0.4rem 1.2rem; }
.phone-tools { display: none; margin: 1.4rem 0 0.4rem; padding-top: 1rem; border-top: 1px solid var(--border-soft); }
.phone-tools-title {
  margin: 0 0 0.6rem;
  font: 0.68rem var(--mono); letter-spacing: 0.12em; text-transform: uppercase; color: var(--muted);
}
.phone-tools-links { display: flex; flex-wrap: wrap; gap: 0.2rem 1.2rem; }
.phone-tools-links a { display: inline-flex; align-items: center; min-height: 44px; text-decoration: none; }
.footer-actions a { text-decoration: none; }
.footer-info { display: flex; flex-wrap: wrap; gap: 0.3rem 1.2rem; }
.footer-info a { color: var(--muted); }
.timings { margin-top: 0.7rem; font: 0.78rem var(--mono); }
.timings span { margin-right: 0.6rem; }

/* ── Narrow screens ──────────────────────────────────────────────────── */
/* ── Full details and IT maturity (4.1.35) ─────────────────────────────────────────── */
.js:not(.show-profile) .profile { display: none; }
.js .profile { scroll-margin-top: 2000px; }          /* its link goes to the top of the page */
.js.show-profile .report > :not(.profile):not(.banner) { display: none; }
.nav-profile { display: none; flex-direction: column; gap: 2px; }
.show-profile .nav-profile { display: flex; }
.nav-profile .nav-group:first-child { padding-top: 0.9rem; }
.nav-link[aria-current="page"] { background: var(--surface-2); font-weight: 600; }
.profile > .headline { font-size: 1.9rem; }
.pf-block h3 { margin: 0 0 0.2rem; font-size: 1.15rem; }
.pf-find, .pf-all { display: none; }
.js .pf-find { display: flex; flex-wrap: wrap; align-items: center; gap: 0.6rem 1rem; margin: 0 0 1.5rem; }
.js .pf-all { display: block; }
.pf-find input {
  flex: 0 1 22rem; min-width: 0; min-height: 40px; padding: 0.4rem 0.8rem; font: inherit;
  border: 1px solid var(--border); border-radius: 8px; background: var(--surface); color: var(--fg);
}
.pf-find input::placeholder { color: var(--muted); opacity: 1; }
.pf-told { color: var(--muted); font-size: 0.9rem; }
.pf-on .pf-top, .pf-on .pf-all, .pf-on .pf-note { display: none; }
::highlight(pf) { background: #ffe58a; color: #1a1a1a; }
.pf-roles {
  display: grid; grid-template-columns: repeat(auto-fill, minmax(13rem, 1fr)); margin: 0.6rem 0 0; overflow: hidden;
  border: 1px solid var(--border-soft); border-radius: 12px; background: var(--surface);
}
.pf-roles div { min-width: 0; padding: 0.65rem 1rem; box-shadow: 1px 0 var(--border-soft), 0 1px var(--border-soft); }
.pf-roles dt { color: var(--muted); font-size: 0.84rem; }
.pf-roles dd { margin: 0.1rem 0 0; font-weight: 600; overflow-wrap: anywhere; }
.pf-out { margin: 0.4rem 0 0; padding-left: 1.1rem; }
.pf-out li { margin: 0.3rem 0; }
.pf-out code { font: 0.9rem var(--mono); }
.pf-head { display: flex; align-items: center; justify-content: space-between; gap: 1rem; }
.pf-list { overflow: hidden; border: 1px solid var(--border-soft); border-radius: 12px; background: var(--surface); }
.pf-line { scroll-margin-top: 1rem; }
.pf-line + .pf-line { border-top: 1px solid var(--border-soft); }
.pf-line > summary {
  display: grid; grid-template-columns: 0.8rem 12.5rem minmax(0, 1fr) auto; gap: 0.2rem 0.8rem; align-items: baseline;
  padding: 0.75rem 1rem; cursor: pointer; list-style: none;
}
.pf-line > summary::-webkit-details-marker { display: none; }
.pf-line > summary::before {
  content: ""; width: 0.42rem; height: 0.42rem; align-self: center; border: solid var(--muted); border-width: 0 1.5px 1.5px 0;
  transform: rotate(-45deg);
}
.pf-line[open] > summary::before { transform: rotate(45deg); }
.pf-line > summary:hover, .pf-line[open] > summary { background: var(--surface-hover); }
.pf-line > summary:focus-visible { outline-offset: -2px; }
.pf-name { margin: 0; font-size: 0.95rem; }
.pf-sum { color: var(--muted); font-size: 0.92rem; }
.pf-flags { display: flex; gap: 0.35rem; }
.pf-body { display: grid; grid-template-columns: minmax(0, 1fr); gap: 0.9rem; padding: 0.9rem 1rem 1.3rem; border-top: 1px solid var(--border-soft); }
.pf-body .pf-note { margin: 0; }
.pf-raw + .pf-wrap { margin-top: 0.75rem; }
.pf-more { font-weight: 600; text-decoration: none; }
.nav-caret {
  display: inline-block; width: 0.38rem; height: 0.38rem; margin-left: 0.55rem; vertical-align: 0.18rem;
  border: solid var(--muted); border-width: 0 1.5px 1.5px 0; transform: rotate(45deg);
}
.nav-link:hover .nav-caret { border-color: var(--fg); }
.pf-rule { max-width: 54rem; margin: 0.6rem 0 0.4rem; color: var(--muted); }
.pf-signs { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: minmax(0, 1fr); gap: 0.15rem; }
.pf-signs li { position: relative; padding-left: 1.3rem; }
.pf-signs li::before { position: absolute; left: 0; font-weight: 700; }
.pf-good::before { content: "✓"; color: var(--pass); }
.pf-dash::before { content: "–"; color: var(--muted); }
.pf-bad::before { content: "✗"; color: var(--high); }
.pf-signs a { color: var(--fg); text-decoration: none; }
.pf-signs a:hover { text-decoration: underline; }
.pf-note { margin: 0 0 0.8rem; color: var(--muted); font-size: 0.9rem; max-width: 48rem; }
.pf-cap { margin: 0 0 0.5rem; font-size: 0.95rem; scroll-margin-top: 1rem; }
.pf-fold summary { cursor: pointer; font-size: 0.95rem; font-weight: 700; }
.pf-fold[open] summary { margin-bottom: 0.5rem; }
.pf-wrap { overflow-x: auto; }
.pf-table tbody tr:hover { background: none; }
.pf-table tbody th, .pf-table tbody td {
  padding: 0.55rem 1rem; vertical-align: top; text-align: left; border-top: 1px solid var(--border-soft);
  border-bottom: 0; background: none;
  font: inherit; letter-spacing: normal; text-transform: none; color: var(--fg); overflow-wrap: break-word;
}
.pf-table tbody th { font-weight: 600; }
.pf-table tbody tr:first-child th { border-top: none; }
.pf-table td:first-child, .pf-table th:first-child { width: auto; }
.pf-two th:first-child { width: 30%; }
.pf-many th:first-child { min-width: 9.5rem; }
.pf-many { min-width: 640px; }
.pf-table code { font: 0.86rem/1.5 var(--mono); }
.pf-table td code { overflow-wrap: anywhere; }
.pf-badge { text-decoration: none; }
.pf-badge:hover { text-decoration: underline; }
.pf-finding { display: inline-flex; align-items: baseline; gap: 0.1rem; color: var(--fg); text-decoration: none; }
.pf-finding:hover { color: var(--fg); text-decoration: underline; }
.pf-raw {
  margin: 0; padding: 0.8rem 1rem; overflow-x: auto; border: 1px solid var(--border-soft); border-radius: 12px;
  background: var(--surface); color: var(--fg); font: 0.82rem/1.65 var(--mono);
}

@media (max-width: 1160px) {
  .ov-band { grid-template-columns: minmax(0, 1fr); gap: 1.1rem; }
  .ov-side { max-width: 24rem; }
}
@media (max-width: 760px) { .ov-tiles { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
@media (max-width: 560px) { .ov-tiles:not(.ov-cats) { grid-template-columns: minmax(0, 1fr); } }
@media (max-width: 900px) {
  .shell { display: block; }
  .side-nav {
    position: static; max-height: none; flex-direction: row; overflow-x: auto; white-space: nowrap;
    padding: 0.5rem 0.7rem; border-bottom: 1px solid var(--border-soft);
  }
  .nav-group, .show-profile .nav-profile { display: none; }
  .profile > .headline { font-size: 1.45rem; }
  .pf-find input { flex-basis: 100%; }
  .pf-roles { grid-template-columns: repeat(auto-fill, minmax(9.5rem, 1fr)); }
  .pf-line > summary { grid-template-columns: 0.8rem minmax(0, 1fr) auto; }
  .pf-line > summary::before { grid-row: 1; }
  .pf-flags { grid-area: 1 / 3; }
  .pf-sum { grid-area: 2 / 2 / auto / 4; }
  .pf-body { padding: 0.8rem 0.7rem 1.1rem; }
  .nav-link { flex: 0 0 auto; min-height: 44px; gap: 0.4rem; }
  .nav-link.nav-ext { display: none; }
  .phone-tools { display: block; }
  .report { max-width: none; padding: 1.2rem 1rem 3rem; }
  .top-actions { margin-left: 0; width: 100%; flex-wrap: wrap; }
  .inline-audit-form { flex: 1 1 260px; min-width: 0; }
  .inline-audit-form input[type="text"] { flex: 1 1 6rem; width: 6rem; }
  .headline { font-size: 1.45rem; }
  .ov-foot .pf-more { margin-left: 0; }
  .col-cat, .col-std { display: none; }
  .checks-table td:first-child, .checks-table th:first-child { width: 6.4rem; }
  .checks-table td, .checks-table th { padding-left: 0.7rem; padding-right: 0.7rem; }
  .drawer-panel { padding: 0.9rem 1rem 2rem; }
  .drawer-bar { flex-wrap: wrap; }
  .drawer-meta { order: 9; flex: 0 0 100%; }
  .drawer-title { font-size: 1.25rem; }
  .kv div { grid-template-columns: minmax(0, 1fr); gap: 0.1rem; }
  .icon-btn { width: 44px; height: 44px; }
}

/* ── Print: everything, flat ─────────────────────────────────────────── */
@media print {
  :root {
    --bg: white; --surface: white; --surface-2: #eee; --surface-hover: white;
    --fg: #1a1a1a; --muted: #4a4a47; --border: #999; --border-soft: #c0c0bc; --accent: #1d4ed8;
  }
  body { background: white; }
  .side-nav, .top-actions, .filters, .footer-actions, .phone-tools, .drawer-backdrop, .icon-btn, .drawer-pos, .more, .pf-find, .pf-all { display: none !important; }
  .shell { display: block; }
  .report { max-width: none; padding: 0; }
  .checks-table tr[data-id][hidden] { display: table-row !important; }
  .drawer { display: block; position: static; }
  .drawer-panel { width: auto; height: auto; overflow: visible; border: none; box-shadow: none; background: white; padding: 1rem 0; border-top: 1px solid #999; break-inside: avoid; }
  html.js .reference { display: block; }
  .reference details > *, .ov-foot details > *, .ov-more > * { display: revert !important; }
  details::details-content { display: block; content-visibility: visible; height: auto; }          /* 4.1.58 */
  .sev-badge { border: 1px solid #999; background: white !important; color: #1a1a1a !important; }
  a { color: inherit; text-decoration: none; }
}
@media (prefers-reduced-motion: no-preference) {
  .drawer.open .drawer-panel { animation: drawer-in 0.16s ease-out; }
  @keyframes drawer-in { from { transform: translateX(24px); opacity: 0; } }
}
</style>
__THEME__
</head>
"""
