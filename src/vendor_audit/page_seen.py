"""vendor_audit.page_seen — what else a home page shows (4.1.52).

read(page, page_url, audit_domain) sorts what the page parser noted into a
small dict for the report's Full details: the sites the page links to, the
services that code inside the page starts, where its forms send, and what the
page says about itself. Nothing here is rated or requested: it is all in the
HTML the audit already has.

Left out on purpose: people's email addresses and phone numbers, links to one
person's profile, and the text of the scripts.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from urllib.parse import parse_qs, urljoin, urlparse

MAX_LINKS = 60              # hosts kept of each kind
MAX_FORMS = 20
MAX_INLINE = 2_000_000      # characters of inline script read
MAX_JSON = 100_000          # characters of one block of structured data

# ── Profiles and apps: a host's name, without www ────────────────────────────
PROFILES = dict((
    ("facebook.com", "Facebook"), ("twitter.com", "X"), ("x.com", "X"), ("linkedin.com", "LinkedIn"),
    ("instagram.com", "Instagram"), ("youtube.com", "YouTube"), ("tiktok.com", "TikTok"), ("pinterest.com", "Pinterest"),
    ("threads.net", "Threads"), ("threads.com", "Threads"), ("bsky.app", "Bluesky"), ("github.com", "GitHub"),
    ("nextdoor.com", "Nextdoor"), ("flickr.com", "Flickr"), ("vimeo.com", "Vimeo"), ("reddit.com", "Reddit"),
    ("discord.gg", "Discord"), ("t.me", "Telegram"),
    ("apps.apple.com", "Apple App Store"), ("itunes.apple.com", "Apple App Store"), ("play.google.com", "Google Play"),
    ("apps.microsoft.com", "Microsoft Store"),
))
# How much of the address names the account: the first part, unless listed here.
_ACCOUNT_PARTS = {"LinkedIn": 2, "YouTube": 2, "Reddit": 2, "Flickr": 2, "Apple App Store": 9, "Google Play": 9,
                  "Microsoft Store": 9}
# Addresses on those sites that share a page, show one video or name one person.
_NOT_A_PROFILE = re.compile(r"^/(?:$|share|sharer|intent/|home\?|sharearticle|sharing/|pin/create|watch|embed|in/|pub/|hashtag/)", re.I)

# ── Services started by code inside the page ─────────────────────────────────
# (text that gives it away, the service, what it's for, the ID it goes by).
# Each is in the snippet the service tells its customers to paste.
INLINE = (
    ("googletagmanager.com/gtm.js", "Google Tag Manager", "Loads other tags, which Vendor Audit can't see", r"GTM-[A-Z0-9]{4,12}"),
    ("gtag(", "Google Analytics or Ads", "Visitor statistics and ads", r"\b(?:G|AW|UA|DC)-[A-Z0-9-]{6,16}\b"),
    ("google-analytics.com/analytics.js", "Google Analytics", "Visitor statistics", r"\bUA-\d{4,10}-\d{1,4}\b"),
    ("fbq(", "Meta Pixel", "Facebook and Instagram ads", None),
    ("_linkedin_partner_id", "LinkedIn Insight Tag", "LinkedIn ads", None),
    ("analytics.tiktok.com", "TikTok Pixel", "TikTok ads", None),
    ("static.ads-twitter.com", "X Pixel", "X ads", None),
    ("bat.bing.com", "Microsoft Advertising", "Bing ads", None),
    ("clarity.ms/tag", "Microsoft Clarity", "Records how visitors use the page", None),
    ("static.hotjar.com", "Hotjar", "Records how visitors use the page", None),
    ("fullstory.com/s/fs.js", "Fullstory", "Records how visitors use the page", None),
    ("cdn.segment.com", "Segment", "Collects customer data", None),
    ("cdn.mxpnl.com", "Mixpanel", "Visitor statistics", None),
    ("cdn.amplitude.com", "Amplitude", "Visitor statistics", None),
    ("cdn.heapanalytics.com", "Heap", "Visitor statistics", None),
    ("_paq.push", "Matomo", "Visitor statistics", None),
    ("js.hs-scripts.com", "HubSpot", "Marketing and sales", None),
    ("Munchkin.init", "Adobe Marketo", "Marketing", None),
    ("piAId", "Salesforce Pardot", "Marketing", None),
    ("widget.intercom.io", "Intercom", "Customer chat", None),
    ("js.driftt.com", "Drift", "Customer chat", None),
    ("client.crisp.chat", "Crisp", "Customer chat", None),
    ("embed.tawk.to", "tawk.to", "Customer chat", None),
    ("cdn.livechatinc.com", "LiveChat", "Customer chat", None),
    ("static.zdassets.com", "Zendesk", "Customer support", None),
    ("siteintercept.qualtrics.com", "Qualtrics", "Surveys", None),
    ("NREUM", "New Relic", "Performance and errors", None),
    ("ingest.sentry.io", "Sentry", "Performance and errors", None),
    ("DD_RUM", "Datadog", "Performance and errors", None),
    ("OptanonWrapper", "OneTrust", "Cookie choices", None),
    ("consent.cookiebot.com", "Cookiebot", "Cookie choices", None),
)

# ── Tags in the page that name an account or an app (4.1.59) ─────────────────
# (the <meta> name, the service, what it's for). Each is the tag the service
# tells its customers to paste. One can stay behind after an account is closed.
TAGS = (
    ("google-site-verification", "Google", "Search Console and other Google tools"),
    ("google-adsense-account", "Google", "AdSense ads"),
    ("msvalidate.01", "Microsoft", "Bing Webmaster Tools"),
    ("facebook-domain-verification", "Meta", "Facebook and Instagram business account"),
    ("p:domain_verify", "Pinterest", "Pinterest account"),
    ("yandex-verification", "Yandex", "Yandex Webmaster"),
    ("apple-itunes-app", "Apple", "Offers its iPhone app"),
)


# "© 2019–2026", "Copyright 2024".
_COPYRIGHT = re.compile(r"(?:©|\(c\)|copyright)[^\d<>]{0,20}((?:19|20)\d\d)(?:\s{0,2}[-–—]\s{0,2}((?:19|20)\d\d))?", re.I)


def copyright_year(text):
    """The latest year of a copyright line in `text`, or None."""
    m = _COPYRIGHT.search(text)
    return int(m[2] or m[1]) if m else None


def _network(host):
    """Which social network or app store a host is, or None. LinkedIn has one address per country."""
    host = host.removeprefix("www.").removeprefix("m.")
    return PROFILES.get("linkedin.com" if re.fullmatch(r"[a-z]{2}\.linkedin\.com", host) else host)


def _account(name, u, to):
    """The part of an address that names the account, or None when it names something else."""
    if _NOT_A_PROFILE.match(u.path or "/"):
        return None
    parts = [x for x in u.path.split("/") if x]
    keep = _ACCOUNT_PARTS.get(name, 1)
    if name == "YouTube" and parts[0].startswith("@"):
        keep = 1
    elif name == "Facebook" and parts[0].lower() in ("groups", "pages", "p"):
        keep = 2
    app = parse_qs(u.query).get("id", [""])[0][:80] if name == "Google Play" else ""
    return "/".join([to.removeprefix("www."), *parts[:keep]])[:160] + (f"?id={app}" if app else "")


def _links(page, base, host, org_of):
    """The sites the page's links lead to, sorted into kinds."""
    def registered(name):
        return org_of(name) or ".".join(name.split(".")[-2:])
    own, others, profiles, org = {}, {}, {}, registered(host)
    plain = host.removeprefix("www.")
    for href in page.anchors:
        try:
            u = urlparse(urljoin(base, href))
            to = (u.hostname or "").rstrip(".").lower()
        except ValueError:
            continue
        if u.scheme not in ("http", "https") or "." not in to or to.removeprefix("www.") == plain:
            continue
        name = _network(to)
        if registered(to) == org:
            own[to] = own.get(to, 0) + 1
        elif name:
            where = _account(name, u, to)
            if where:
                profiles.setdefault(where, name)
        else:
            others[to] = others.get(to, 0) + 1

    def most(found):
        return [[h, n] for h, n in sorted(found.items(), key=lambda x: (-x[1], x[0]))[:MAX_LINKS]]
    return {"own_sites": most(own), "other_sites": most(others), "other_sites_total": len(others),
            "profiles": [[name, where] for where, name in list(profiles.items())[:20]]}


def _outside(urls, base, host, org_of):
    """4.1.59: {host: how many of `urls` lead there}, for other organizations' hosts, most first."""
    def registered(name):
        return org_of(name) or ".".join(name.split(".")[-2:])
    found, org = {}, registered(host)
    for url in urls:
        try:
            u = urlparse(urljoin(base, url))
            to = (u.hostname or "").rstrip(".").lower()
        except ValueError:
            continue
        if u.scheme in ("http", "https") and "." in to and registered(to) != org:
            found[to] = found.get(to, 0) + 1
    return [[h, n] for h, n in sorted(found.items(), key=lambda x: (-x[1], x[0]))[:MAX_LINKS]]


def _inline(page):
    text, out = "\n".join(page.inline_code)[:MAX_INLINE], []
    for sign, name, use, ident in INLINE:
        if sign in text:
            ids = list(dict.fromkeys(re.findall(ident, text)))[:4] if ident else []
            if name == "Google Analytics or Ads" and not ids:
                continue                        # a page can define gtag() and never use it
            out.append([name, use, ids])
    return out


def _forms(page, base, host):
    out = {}
    for f in page.forms:
        try:
            u = urlparse(urljoin(base, f["action"]))
        except ValueError:
            continue
        if u.scheme not in ("http", "https"):
            continue
        key = ((u.hostname or host).lower(), (u.path or "/")[:120], "POST" if f["method"] == "post" else "GET", bool(f["password"]))
        out[key] = out.get(key, 0) + 1
    return [[*key, n] for key, n in list(out.items())[:MAX_FORMS]]


# ── WordPress plugins and themes (4.1.54) ────────────────────────────────────
# Their files sit under these two folders, in a folder of their own. Bounded,
# and no part can run over the next address (see page_tags.py).
_WP_FILE = re.compile(r"/wp-content/(plugins|themes)/([A-Za-z0-9][\w.-]{0,60})/([^\s\"'<>()?]{0,300})(?:\?[^\s\"'<>()]{0,100}?\bver=([\w.-]{1,40}))?")
_WP_CORE = re.compile(r"/wp-includes/[^\s\"'<>()?]{0,300}\?[^\s\"'<>()]{0,100}?\bver=(\d{1,2}(?:\.\d{1,3}){1,2})\b")
_VERSION = re.compile(r"\d{1,4}(?:\.\d{1,4}){1,3}$")
MAX_ADDONS = 60


def _wordpress(html):
    """[[kind, folder, version or None]] for each WordPress plugin and theme
    whose files the page loads. The version is the one those files' addresses
    carry. WordPress puts its own there for a plugin that gives none, so that
    number is left out, and so is one that several plugins share. With more
    than one left, which is the plugin's own can't be told."""
    html = (html or "").replace("\\/", "/")
    found, core = {}, set(_WP_CORE.findall(html))
    for kind, folder, _path, version in _WP_FILE.findall(html):
        if (kind, folder) in found or len(found) < MAX_ADDONS:
            kept = found.setdefault((kind, folder), set())
            if version and _VERSION.match(version):
                kept.add(version)
    shared = {}
    for versions in found.values():
        for v in versions:
            shared[v] = shared.get(v, 0) + 1
    core |= {v for v, n in shared.items() if n > 2}
    return [["theme" if kind == "themes" else "plugin", folder, next(iter(versions - core)) if len(versions - core) == 1 else None]
            for (kind, folder), versions in sorted(found.items(), key=lambda x: (x[0][0] != "themes", x[0][1].lower()))]


# ── Who built the site (4.1.54) ──────────────────────────────────────────────
# The link a site builder puts at the foot of its customers' pages: the start
# of its address, and the company.
CREDITS = (("connect.civicplus.com/referral", "CivicPlus"),)


def _credit(page):
    """[company, the link's address] from a "website by" link, or None."""
    for href in page.anchors:
        where = re.sub(r"^(?:https?:)?//", "", href.strip(), flags=re.I)
        for start, company in CREDITS:
            if where.lower().startswith(start):
                return [company, start]
    return None


def _organization(page):
    """The organization's name in the page's structured data (schema.org), or None."""
    def look(x, depth=0):
        if depth > 6:
            return None
        if isinstance(x, list):
            return next((n for i in x[:50] if (n := look(i, depth + 1))), None)
        if isinstance(x, dict):
            kinds = x.get("@type")
            kinds = kinds if isinstance(kinds, list) else [kinds]
            if isinstance(x.get("name"), str) and any(
                    isinstance(k, str) and k.endswith(("Organization", "Corporation", "Business")) for k in kinds):
                return x["name"]
            return next((n for v in list(x.values())[:50] if isinstance(v, (list, dict)) and (n := look(v, depth + 1))), None)
        return None
    for text in page.structured_data[:20]:
        try:
            name = look(json.loads(text[:MAX_JSON]))
        except Exception:               # noqa: BLE001 — broken or cut short: nothing to show
            continue
        if name:
            return " ".join(name.split())[:150]
    return None


def read(page, page_url, org_of, html=""):
    """What the page shows, as plain lists and strings; see the module's note.
    org_of: host -> its registered domain. html: the page's own text."""
    try:
        base = urljoin(page_url or "", page.base_href or "")
        host = (urlparse(page_url or "").hostname or "").lower()
    except ValueError:
        return {}
    meta, now = page.metas, datetime.now(timezone.utc).year
    years = [y for y in page.copyright_years if 1990 <= y <= now + 1]

    def said(*names):
        return next((" ".join(meta[n].split())[:300] for n in names if meta.get(n, "").strip()), None)
    return {**_links(page, base, host, org_of),
            "tags": [[who, use, name] for name, who, use in TAGS if meta.get(name, "").strip()],                       # 4.1.59
            "early_sites": [h for h, _n in _outside(page.hints, base, host, org_of)],
            "image_sites": _outside(page.images, base, host, org_of), "inline_services": _inline(page), "forms": _forms(page, base, host),
            "description": said("description", "og:description"), "site_name": said("og:site_name", "application-name"),
            "organization": _organization(page), "wordpress": _wordpress(html), "built_by": _credit(page), "languages": sorted(page.languages - {"x-default"})[:60],
            "feeds": page.feeds, "copyright_year": max(years) if years else None}
