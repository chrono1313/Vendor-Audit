"""vendor_audit.explain — what a header, a date or a greeting says, in plain
words, for the report's Full details (4.1.56).

Pure text in, text out: nothing here is looked up or rated, and nothing knows
about reports. profile.py decides what to show.
"""
from __future__ import annotations

import re
from datetime import timedelta

# ── Content-Security-Policy, rule by rule (CSP Level 3) ──────────────────────
CSP_RULES = {
    "default-src": "Anything without a rule of its own", "script-src": "Scripts", "script-src-elem": "Script files",
    "script-src-attr": "Scripts in the page's tags", "style-src": "Styles", "style-src-elem": "Style sheets",
    "style-src-attr": "Styles in the page's tags", "img-src": "Images", "font-src": "Fonts", "connect-src": "Data requests",
    "media-src": "Video and audio", "object-src": "Plugins", "frame-src": "Frames in the page", "child-src": "Frames and workers",
    "worker-src": "Background scripts (workers)", "manifest-src": "App manifest", "form-action": "Where forms may send",
    "frame-ancestors": "Sites that may show this one in a frame", "base-uri": "What relative links may start from",
    "navigate-to": "Where the page may lead", "prefetch-src": "Files loaded ahead of time",
}
# Rules that take no list of sites.
_CSP_ALONE = {
    "upgrade-insecure-requests": ("Files with http:// addresses", "Loaded over HTTPS instead"),
    "block-all-mixed-content": ("Files with http:// addresses", "Blocked (an outdated rule)"),
    "sandbox": ("The page itself", "Runs with restrictions"),
    "require-trusted-types-for": ("Text turned into code", "Only through checked functions (Trusted Types)"),
}
_CSP_SILENT = {"report-uri", "report-to", "trusted-types", "plugin-types", "referrer", "reflected-xss"}
_CSP_WORDS = {
    "'self'": "this site", "'none'": "nothing", "*": "any site", "data:": "data in the address itself (data:)",
    "blob:": "files the page makes (blob:)", "https:": "any https:// site", "http:": "any http:// site",
    "about:": "blank pages (about:)", "wss:": "any wss:// address", "mediastream:": "camera and microphone streams",
    "'unsafe-eval'": "text turned into code", "'wasm-unsafe-eval'": "WebAssembly",
    "'strict-dynamic'": "scripts that allowed scripts load", "'report-sample'": None, "'unsafe-hashes'": "listed code in the page's tags",
}


def csp_rules(policy):
    """[(directive, what it covers, what it allows)] for one policy."""
    out, seen = [], set()
    for part in str(policy or "").split(";"):
        words = part.split()
        name = words[0].lower() if words else ""
        if not name or name in seen or name in _CSP_SILENT:
            continue
        seen.add(name)
        if name in _CSP_ALONE:
            out.append((name, *_CSP_ALONE[name]))
            continue
        said, sites = [], []
        for v in words[1:]:
            low = v.lower()
            if low == "'unsafe-inline'":
                said.append("styles written in the page" if name.startswith("style") else "code written in the page")
            elif low.startswith("'nonce-"):
                said.append("code with this visit's one-time number")
            elif re.match(r"'sha(?:256|384|512)-", low):
                said.append("code whose fingerprint is listed")
            elif low in _CSP_WORDS:
                said.append(_CSP_WORDS[low])
            else:
                sites.append(v)
        said = list(dict.fromkeys(x for x in said if x))
        if len(sites) > 4:
            said += [*sites[:3], f"{len(sites) - 3} more sites"]
        else:
            said += sites
        text = _listed(said) or "nothing"
        out.append((name, CSP_RULES.get(name, "Not a rule browsers know"), text[0].upper() + text[1:] if not sites or said[0] != sites[0] else text))
    return out


def _listed(items):
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1] if items else ""


# ── Permissions-Policy ───────────────────────────────────────────────────────
_FEATURES = {"geolocation": "location", "interest-cohort": "ad interest groups (FLoC)", "browsing-topics": "ad topics",
             "usb": "USB devices", "midi": "MIDI devices", "xr-spatial-tracking": "VR and AR", "fullscreen": "full screen",
             "autoplay": "playing media by itself", "publickey-credentials-get": "passkeys", "display-capture": "screen sharing"}


def permissions(policy):
    """[(who may use them, the features)] from audit_checks.parse_permissions_policy's answer."""
    groups = {}
    for feature, allow in (policy or {}).items():
        if allow is None:
            continue
        sites = [a.strip('"') for a in allow if a != "self"]
        who = ("Features open to any site" if "*" in allow else "Features turned off" if not allow else "Features only this site may use"
               if not sites else "Features for " + _listed(["this site", *sites] if "self" in allow else sites))
        groups.setdefault(who, []).append(_FEATURES.get(feature, feature.replace("-", " ")))
    return [(who, ", ".join(names)) for who, names in groups.items()]


# ── Referrer-Policy ──────────────────────────────────────────────────────────
_REFERRER = {
    "no-referrer": "Nothing", "no-referrer-when-downgrade": "The full address of the page, except on the way to an http:// site",
    "origin": "Only the site's name", "origin-when-cross-origin": "Only the site's name",
    "same-origin": "Nothing", "strict-origin": "Only the site's name, and nothing on the way to an http:// site",
    "strict-origin-when-cross-origin": "Only the site's name, and nothing on the way to an http:// site",
    "unsafe-url": "The full address of the page, always",
}


def referrer(value):
    """What another site learns from a click. Browsers use the last value they know."""
    known = [w for w in re.split(r"[,\s]+", str(value or "").lower()) if w in _REFERRER]
    return _REFERRER[known[-1]] if known else None


# ── Cache-Control (RFC 9111) ─────────────────────────────────────────────────

def caching(value, span):
    """(how long a visitor's browser may keep the page, how long a CDN may),
    the second None when it's the same. span: seconds -> "2 hours"."""
    if not str(value or "").strip():
        return "Not said, so browsers decide", None
    said = {}
    for part in str(value).lower().split(","):
        name, _eq, number = part.strip().partition("=")
        said.setdefault(name.strip(), number.strip().strip('"'))

    def lasting(key):
        n = said.get(key, "")
        return int(n) if n.isascii() and n.isdigit() and len(n) < 11 else None
    if "no-store" in said:
        return "Never", None
    ask, own, shared = "Yes, but they check with the site before each use", lasting("max-age"), lasting("s-maxage")
    browser = ask if "no-cache" in said or own == 0 else f"For {span(own)}" if own else "Not said, so browsers decide"
    if "private" in said:
        return browser, "Never"
    if shared is None or browser == ask and "no-cache" in said:
        return browser, None
    return browser, f"For {span(shared)}" if shared else "Yes, but they check with the site before each use"


# ── Headers that name software ───────────────────────────────────────────────
# (header, what sends it, what that is). Only names the maker uses for its own.
HEADERS = (
    ("x-jetpack-boost-cache", "Jetpack Boost", "A WordPress plugin that makes pages load faster"),
    ("x-litespeed-cache", "LiteSpeed Cache", "Page caching in the LiteSpeed web server"),
    ("x-varnish", "Varnish", "A cache in front of the web server"),
    ("x-pantheon-styx-hostname", "Pantheon", "Hosting for Drupal and WordPress sites"),
    ("x-kinsta-cache", "Kinsta", "Hosting for WordPress sites"),
    ("x-vercel-id", "Vercel", "Website hosting"), ("x-nf-request-id", "Netlify", "Website hosting"),
    ("x-github-request-id", "GitHub", "Website hosting (GitHub Pages)"),
    ("x-shopify-stage", "Shopify", "Online stores"), ("x-wix-request-id", "Wix", "Website builder"),
    ("x-hs-hub-id", "HubSpot", "Websites and marketing"), ("x-amz-request-id", "Amazon S3", "File storage"),
    ("x-azure-ref", "Azure Front Door", "Content delivery"), ("x-nextjs-cache", "Next.js", "Software for building websites"),
    ("x-magento-cache-debug", "Magento", "Software for online stores"),
    ("x-envoy-upstream-service-time", "Envoy", "A proxy between a site's own services"),
    ("x-kong-proxy-latency", "Kong", "A gateway in front of APIs"), ("x-hacker", "Automattic", "WordPress.com hosting"),
    ("p3p", "Outdated", "A privacy label that browsers no longer read"),
    ("x-ua-compatible", "Outdated", "A setting for Internet Explorer, which Microsoft retired on June 15, 2022"),
)


def software_headers(names):
    """The rows of HEADERS whose header is among `names`."""
    have = {str(n).lower() for n in names}
    return [row for row in HEADERS if row[0] in have]


# ── Mail server greetings (RFC 5321 §3.1) ────────────────────────────────────

def greeting(banner):
    """What a mail server calls itself: its greeting without the code, the
    time and the session's number."""
    text = re.sub(r"^220(?:[ -]|$)", "", " ".join(str(banner or "").split()))
    text = re.split(r"\s+ready at\b|\s*;\s|\s+(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\s", text, maxsplit=1)[0]
    return text[:120].strip()


# ── When the next certificate is due ─────────────────────────────────────────

def renewal_day(issued, expires):
    """The day a certificate that renews by itself is usually replaced, or
    None for a long one, often renewed by hand. Let's Encrypt advises a third
    of the lifetime left, or half for one under 10 days
    (letsencrypt.org/docs/integration-guide, "When to renew")."""
    if not issued or not expires or not 0 < (life := (expires - issued).days) <= 100:
        return None
    return expires - timedelta(days=life // 2 if life < 10 else round(life / 3))
