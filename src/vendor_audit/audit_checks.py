#!/usr/bin/env python3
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
audit_checks.py — Vendor audit check functions and scoring.

Imported by vendor_audit.py and audit_render.py; not intended to be run
directly.

This module owns:
  - Network primitives (DNS resolver, HTTP session, TLS context, watchdog timer)
  - All check_* functions that interrogate a domain
  - The classifiers and parsers those checks rely on
  - assess_results(), which turns a result dict into severity findings per rubric.json

It is deliberately free of presentation logic — no print(), no ANSI colors,
no rendering. Every public function returns a plain dict.

The four .py files (vendor_audit, audit_checks, audit_render, audit_txt_report)
and rubric.json share a single version number that is enforced
at startup. See vendor_audit.py for the full versioning policy.
"""
from __future__ import annotations

from . import __version__  # noqa: E402,F401

# Every request the audit sends names the tool and where to find out about
# it, so an operator who sees it in their logs can tell who is checking
# their site (3.5.11).
USER_AGENT = f"vendor-audit/{__version__} (+https://vendoraudit.org)"

import os
import re
import ssl
import json
import random
import time
import uuid
import base64
import hashlib
import socket
import logging
import smtplib
import ipaddress
import threading
import itertools
import contextlib
import urllib.parse
from html.parser import HTMLParser
from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor

import dns.resolver
import dns.message
import dns.query
import dns.rdatatype
import dns.rdataclass
import dns.flags
import dns.rcode
import dns.exception
import dns.reversename
import dns.name

import httpx
import tldextract as _tldextract

from . import broken_keys, checks as _checks, netguard, page_seen, page_tags, tls_hello, transcript

# ── tldextract: bundled PSL only, no network and no cache writes ──────────────
# suffix_list_urls=() prevents tldextract from fetching the PSL over HTTP.
# cache_dir=None disables the cache-write attempt entirely — the service runs
# under a user with HOME=/nonexistent (defense in depth), and even though we
# never refresh the PSL, tldextract still tries to write the bundled snapshot
# to $HOME on first use. That write fails harmlessly but emits a warning per
# audit and slows startup. Disabling cache_dir avoids both.
_tld_extractor = _tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# ── Rubric loader ─────────────────────────────────────────────────────────────
# The rubric ships alongside this module. Loaded once at import time; rubric
# changes require a process restart, which is what we want — the rubric is
# config, not runtime state.

_RUBRIC_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rubric.json")

try:
    with open(_RUBRIC_PATH, encoding="utf-8") as _fh:
        RUBRIC = json.load(_fh)
except (OSError, json.JSONDecodeError) as _exc:
    raise RuntimeError(
        f"Could not load scoring rubric from {_RUBRIC_PATH}: {_exc}\n"
        f"The rubric file must sit next to audit_checks.py."
    ) from _exc

# Convenience accessors — keep call sites readable
_FINDINGS = RUBRIC["findings"]
_THRESH = RUBRIC["thresholds"]
STRONG_REFERRER_POLICIES = frozenset(RUBRIC["strong_referrer_policies"])
GOOD_PROXIES   = frozenset(RUBRIC["good_proxies"])
# 3.5.66: short Server values matched whole, not as part of a longer word:
# Google's own front ends send "gws" (Search) and "GSE" (Blogger, Sites).
GOOD_PROXIES_EXACT = frozenset(RUBRIC.get("good_proxies_exact", []))
ORIGIN_SERVERS = frozenset(RUBRIC["origin_servers"])
SSL_GRADE_ORDER = list(RUBRIC["ssl_grade_order"])

# ── Library EOL data loader ───────────────────────────────────────────────────
# library_eol.json sits next to this module. End-of-life DATES for client-side
# libraries and CMSes; check_versioned_libraries() compares them with today's
# date (see _eol_judge). Refreshed from endoflife.date by
# tools/update_eol_data.py — never fetched at audit time.
#
# The file is OPTIONAL — if it's missing or malformed, library detection still
# runs but no EOL annotations are produced. A missing rubric means we can't
# score at all; missing EOL data just means less helpful output.

_LIBRARY_EOL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "library_eol.json")

LIBRARY_EOL: dict = {}
try:
    with open(_LIBRARY_EOL_PATH, encoding="utf-8") as _fh:
        LIBRARY_EOL = json.load(_fh)
except (OSError, json.JSONDecodeError):
    # Quietly proceed without EOL annotations. Detection logic checks for
    # an empty dict and short-circuits its annotation path.
    LIBRARY_EOL = {}

# ── OS EOL data loader (2.9.0) ────────────────────────────────────────────────
# os_eol.json sits next to this module. End-of-life dates for server operating
# systems, plus the package-version → release hints used to resolve a distro
# named without a version. Same load semantics and schema as LIBRARY_EOL.
# Detection is intentionally conservative: a wrong "your OS is end of life"
# is far more painful for an operator than a wrong "your jQuery is".

_OS_EOL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "os_eol.json")

OS_EOL: dict = {}
try:
    with open(_OS_EOL_PATH, encoding="utf-8") as _fh:
        OS_EOL = json.load(_fh)
except (OSError, json.JSONDecodeError):
    OS_EOL = {}

# ── Server-side tech EOL data loader ──────────────────────────────────────────
# tech_eol.json sits next to this module. End-of-life dates for server software
# disclosed in response headers or a default error page (Apache httpd, nginx,
# OpenSSL, PHP, Tomcat, Python, ASP.NET, SharePoint, ...). Same load semantics
# and schema as LIBRARY_EOL.

_TECH_EOL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tech_eol.json")

TECH_EOL: dict = {}
try:
    with open(_TECH_EOL_PATH, encoding="utf-8") as _fh:
        TECH_EOL = json.load(_fh)
except (OSError, json.JSONDecodeError):
    TECH_EOL = {}

# ── Error-page fingerprint loader ─────────────────────────────────────────────
# error_page_fingerprints.json sits next to this module. Hand-curated set of
# fingerprints for default error pages (404 / 500 / Werkzeug debugger / Django
# DEBUG=True etc) that disclose server software, language, or framework.
# Used by check_error_page() to detect operators who haven't customised or
# stripped the default error layout. Same semantics as OS_EOL: optional file,
# malformed → check still runs but with no fingerprints (nothing matches, the
# check always reports custom_404). Fingerprints are deliberately tied to the
# *layout* of default pages (specific tags, address blocks, error-report
# titles) rather than just keyword matches, to keep false positives low — a
# blog post that mentions "nginx" must not trip the nginx detector.
#
# The file ships with body_patterns and an optional version_pattern as raw
# strings; we compile them once at import time into _ERROR_FINGERPRINTS so
# every audit pays only the JSON load cost, not per-call regex compilation.

_ERROR_PAGE_FP_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "error_page_fingerprints.json")

_ERROR_FINGERPRINTS: list = []
try:
    with open(_ERROR_PAGE_FP_PATH, encoding="utf-8") as _fh:
        _epfp_raw = json.load(_fh)
    for _fp in _epfp_raw.get("fingerprints", []):
        try:
            compiled_body = [re.compile(p, re.IGNORECASE | re.DOTALL)
                             for p in _fp.get("body_patterns", [])]
            compiled_ver = None
            if _fp.get("version_pattern"):
                compiled_ver = re.compile(_fp["version_pattern"], re.IGNORECASE | re.DOTALL)
            _ERROR_FINGERPRINTS.append({
                "name":          _fp["name"],
                "body_patterns": compiled_body,
                "version_pattern": compiled_ver,
            })
        except (re.error, KeyError):
            # Skip individual malformed entries rather than disabling the
            # whole check — same defensive posture as LIBRARY_EOL/OS_EOL.
            continue
except (OSError, json.JSONDecodeError):
    _ERROR_FINGERPRINTS = []

# ── Module configuration (set once from main(), read-only thereafter) ─────────

_dns_server: str | None = None
# Default HTTP timeouts. The connect timeout (1.5s) is what catches
# packet-dropping hosts — the only thing standing between us and a
# 20-second TCP SYN retransmission storm on misbehaving servers. The
# read timeout (3s) catches slow responses. Most well-behaved hosts
# respond in <500ms; 1.5s + 3s is plenty for legitimate traffic and
# aborts quickly on misconfigured hosts. Was 5s for both before 1.2.1;
# the change knocked typical audit wall-clock from 5–14s down to 1–4s.
_http_timeout: int = 3       # default read timeout; overridden by set_http_timeout()
_http_connect_timeout: float = 1.5  # connect timeout; not separately settable today

# Module logger. Used for per-call timing instrumentation (currently just
# RIPEstat in check_ip_routing). Lines appear in journalctl as
# "INFO vendor_audit.audit_checks: ip_routing ...".
#
# We attach our own StreamHandler for the same reason web/app.py and
# audit.py do: nothing else in the stack configures a handler that
# captures our messages, and uvicorn's own logger config doesn't pick
# up application-level loggers. Without this, log.info() calls are
# silently discarded. propagate=False prevents duplication if a future
# operator calls logging.basicConfig() elsewhere.
log = logging.getLogger(__name__)
if not log.handlers:
    _h = logging.StreamHandler()
    _h.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    log.addHandler(_h)
    log.setLevel(logging.INFO)
    log.propagate = False


def set_dns_server(server: str | None) -> None:
    """Set the global DNS server. Must be called before any worker thread runs."""
    global _dns_server
    _dns_server = server


def set_http_timeout(seconds: int) -> None:
    """Set the global HTTP timeout. Must be called before any worker thread runs.
    Also applies the value via socket.setdefaulttimeout() so blocking socket ops
    elsewhere (e.g. dnspython's UDP) honour it."""
    global _http_timeout
    _http_timeout = seconds
    socket.setdefaulttimeout(seconds)


def set_deep(enabled: bool) -> None:
    """Enable deep mode globally. Must be called before any worker thread runs."""
    global _deep_mode
    _deep_mode = bool(enabled)


def is_deep() -> bool:
    return _deep_mode


# ── Common DKIM selectors (loaded from rubric) ────────────────────────────────
# Probing arbitrary selectors is inherently incomplete because operators can
# choose any selector name. We probe the most common ones and clearly label
# the result as "partial check only" so users don't read absence as proof.

DKIM_COMMON_SELECTORS = list(RUBRIC.get("dkim_common_selectors", [
    "google", "default", "selector1", "selector2", "mail", "k1"
]))


# ── Shared TLS context — built once at import time ────────────────────────────
# check_hostname is disabled globally to tolerate www/apex mismatches; we
# inspect the cert ourselves and report mismatches as findings rather than
# refusing the handshake.
def browser_like_context():
    """4.1.23: a verifying TLS context that accepts the certificates browsers
    do. Since Python 3.13 create_default_context() also turns on OpenSSL's
    strict reading of RFC 5280, which refuses a chain over details no browser
    refuses it for: a root without a Subject Key Identifier (one in the
    trusted set, TWCA Global Root CA, has none), or a CA certificate whose
    basic constraints aren't marked critical. Those sites were rated Critical
    for a certificate that works."""
    ctx = ssl.create_default_context()
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return _talks_to_old_servers(ctx)


def _talks_to_old_servers(ctx):
    """4.1.24: OpenSSL 3 won't connect to a server that doesn't confirm secure
    renegotiation (RFC 5746); browsers do. Those sites were rated Critical for
    having no HTTPS, and the Secure renegotiation check never saw one."""
    ctx.options |= ssl.OP_LEGACY_SERVER_CONNECT
    return ctx


class _H2First(ssl.SSLContext):
    """4.1.50: offers HTTP/2 before HTTP/1.1, as browsers do. The HTTP library
    offers them the other way round, so a server that goes by the client's
    order picked HTTP/1.1, and was rated as having no HTTP/2."""

    def set_alpn_protocols(self, protocols):
        super().set_alpn_protocols(sorted(protocols, key=lambda p: p != "h2"))


def _unverified_context():
    """The context for fetching pages: certificates are the TLS checks' job.
    One per client, because the HTTP library sets the protocols it offers on
    the context."""
    ctx = _talks_to_old_servers(httpx.create_ssl_context(verify=False))
    ctx.__class__ = _H2First
    return ctx


_TLS_CTX = browser_like_context()
_TLS_CTX.check_hostname = False
_TLS_CTX.verify_mode    = ssl.CERT_REQUIRED
_TLS_CTX.set_alpn_protocols(["h2", "http/1.1"])

# ── Compiled regexes / signal lists ───────────────────────────────────────────

# 4.1.17: every search below runs over a page the audited site wrote. See
# page_tags.py for what one must not do.
_BODY_SIGNALS: list[tuple[re.Pattern, str]] = [
    (re.compile(r'/wp-content/',                    re.IGNORECASE), "WordPress"),
    (re.compile(r'/wp-includes/',                   re.IGNORECASE), "WordPress"),
    (re.compile(r'Powered by <a[^<>]+>WordPress',   re.IGNORECASE), "WordPress"),
    (re.compile(r'/sites/default/files/',           re.IGNORECASE), "Drupal"),
    (re.compile(r'jQuery\.extend\(Drupal',          re.IGNORECASE), "Drupal"),
    (re.compile(r'/media/jui/',                     re.IGNORECASE), "Joomla"),
    (re.compile(r'var\s+Joomla\s*=',                re.IGNORECASE), "Joomla"),
    (re.compile(r'<[^<>]+class="[^"<>]*shopify',    re.IGNORECASE), "Shopify"),
    (re.compile(r'Shopify\.theme',                  re.IGNORECASE), "Shopify"),
    (re.compile(r'window\.__NEXT_DATA__',           re.IGNORECASE), "Next.js"),
    (re.compile(r'__nuxt',                          re.IGNORECASE), "Nuxt.js"),
    (re.compile(r'ng-version=',                     re.IGNORECASE), "Angular"),
    (re.compile(r'data-reactroot',                  re.IGNORECASE), "React"),
    (re.compile(r'__GATSBY',                        re.IGNORECASE), "Gatsby"),
]

# Body-snippet size used by check_redirect to capture the response body. The
# default-mode consumers (server/CMS fingerprinting, versioned library
# detection) all match in the first few KB on every CMS we test against, so
# the default cap stays small. With --deep the page-level parser
# (check_page_security_signals) also runs, and we raise the cap to 5MB,
# which covers every real page we saw without producing absurd bulk-run
# bandwidth (256KB/domain × 200 domains ≈ 50MB at default).
_BODY_SNIFF_BYTES      = 262144     # 256 KB - default cap
_DEEP_BODY_SNIFF_BYTES = 5242880    # 5 MB  - --deep cap

# Known infrastructure-set cookies — CDN / WAF / bot-mitigation layers the
# domain operator doesn't control directly. Still reported, but tagged so the
# reader understands the finding may not be actionable at the origin.
_INFRA_COOKIE_PREFIXES = (
    "__cf_bm", "__cflb", "cf_clearance",          # Cloudflare
    "_abck", "ak_bmsc", "bm_sv", "bm_mi",         # Akamai Bot Manager
    "incap_ses_", "visid_incap_", "nlbi_",        # Imperva/Incapsula
    "AWSALB", "AWSALBCORS", "AWSELB",             # AWS ELB stickiness
    "fastly_",                                    # Fastly
)

# ── Thread-local resolver / HTTP client ───────────────────────────────────────
# Each worker thread gets its own resolver/client; this avoids contention on
# dnspython's internal locks and lets httpx reuse TCP/TLS connections within
# a thread (matters most for the multiple sequential RIPEstat calls).
_tls = threading.local()


def _get_resolver():
    """Return a dns.resolver.Resolver for the current thread, creating if needed."""
    if not hasattr(_tls, "resolver"):
        r = dns.resolver.Resolver()
        if _dns_server:
            r.nameservers = [_dns_server]
        _tls.resolver = r
    return _tls.resolver


def _get_client():
    """Return an httpx.Client for the current thread, creating if needed.

    Configured for "HTTP/2 preferred, HTTP/1.1 fallback":
      - http2=True  → advertise h2 in ALPN; speak HTTP/2 to any server
                       that negotiates it
      - http1=True  → fall back to HTTP/1.1 for legacy servers

    This matches the audit's recommendation: we tell vendors to support
    HTTP/2, and we ourselves prefer it, but we don't refuse to audit
    servers that haven't migrated yet (otherwise the audit becomes
    useless against the long tail of legacy infrastructure that most
    needs the recommendations).

    verify=False is set per-Client because most audit fetches go to the
    audited domain itself, and we deliberately don't validate cert
    trust at the client layer — we inspect the cert ourselves elsewhere
    and report findings. This mirrors the previous requests behavior
    (verify=False was passed per-call there too).

    follow_redirects defaults to False to match httpx's default; callers
    that want redirect-following pass follow_redirects=True per request.
    """
    if not hasattr(_tls, "client"):
        _tls.client = httpx.Client(
            # 3.5.73: the transport tallies requests to the audited site.
            transport=_CountingTransport(http2=True, http1=True, verify=_unverified_context()),
            http2=True,
            http1=True,
            verify=_unverified_context(),
            follow_redirects=False,
            headers={"User-Agent": USER_AGENT},
            # Separate connect/read timeouts so we abort quickly on
            # packet-dropping hosts without truncating slow-but-OK ones.
            # See _http_timeout / _http_connect_timeout comments.
            timeout=httpx.Timeout(_http_timeout, connect=_http_connect_timeout),
        )
    return _tls.client


# ── Requests to the audited site, answered or dropped (3.5.73) ───────────────
# Every HTTPS request the checks send through the shared client, and the TLS
# connection check, is noted here when its host is one audit.py watches for
# the current audit: answered (any response at all, even an error status) or
# dropped (reset, closed before answering, or no answer before the timeout).
# Other errors (a TLS alert, a refused connection, a name that doesn't
# resolve) are left out: the server answered, or there was nothing there.
# Measured on the server (badssl.com, 2026-12-07): two home-page fetches,
# the HSTS, header, CORS and error-page fetches and one TLS connection were
# all dropped in one scan, and nothing in the report said so.
_watch_lock = threading.Lock()
_watched: dict = {}                 # host -> [(label, why or None), ...]
_WATCH_MAX = 200                    # per host, so nothing grows without bound
_clocks: dict = {}                  # 4.1.82: host -> check_clock_skew() of the answer nearest the time now


def watch_site(hosts, reset=False):
    """Start noting requests to `hosts`; reset=True clears earlier notes."""
    with _watch_lock:
        if len(_watched) > 500:         # audits that raised before taking theirs
            _watched.clear()
        for h in hosts:
            h = (h or "").lower().rstrip(".")
            if h and (reset or h not in _watched):
                _watched[h] = []
                _clocks.pop(h, None)


def take_site_requests(hosts):
    """Stop watching `hosts` and return {host: [(label, why or None, when it
    started or None), ...]}."""
    with _watch_lock:
        return {h: _watched.pop(h, []) for h in {(x or "").lower().rstrip(".") for x in hosts} if h}


def _note_clock(host, headers):
    """4.1.82: the time an answer carries, when it's the nearest yet to now."""
    host = (host or "").lower().rstrip(".")
    if host not in _watched or not headers.get("date"):
        return
    got = check_clock_skew(headers.get("date"), headers.get("age"))
    if got["skew_seconds"] is None:
        return
    with _watch_lock:
        best = _clocks.get(host)
        if host in _watched and (best is None or abs(got["skew_seconds"]) < abs(best["skew_seconds"])):
            _clocks[host] = got


def take_site_clock(hosts):
    """The nearest of the times the hosts' answers carried, or None."""
    with _watch_lock:
        got = [c for c in (_clocks.pop((h or "").lower().rstrip("."), None) for h in set(hosts)) if c]
    return min(got, key=lambda c: abs(c["skew_seconds"]), default=None)


def settle_clock(home, nearest):
    """4.1.82: the clock result. `home` is from the home page, `nearest` from
    all of the site's answers. A home page kept in a cache that sends no Age
    (Drupal's, say) carries the time it was made, which read as a clock hours
    slow while the site's other answers had the right time."""
    if not nearest or (home or {}).get("skew_seconds") is None or home.get("outcome") == "in_sync":
        return home
    if abs(nearest["skew_seconds"]) >= abs(home["skew_seconds"]):
        return home
    return {**nearest, "home_page_time": home.get("server_time")}


def stream_reset(why):
    """4.1.65: whether a request failed because the server ended it with an
    HTTP/2 RST_STREAM (RFC 9113 §6.4). The connection works and the server
    answered: it turned this request away, as some bot filters do."""
    return "StreamReset" in str(why or "")


def _dropped_why(exc):
    """Plain words for a dropped request, or None when the error is an answer
    (a TLS alert, an HTTP/2 stream reset), nothing there (refused, no address),
    or our own limit."""
    if isinstance(exc, httpx.PoolTimeout) or stream_reset(exc):
        return None
    if isinstance(exc, (httpx.TimeoutException, socket.timeout, TimeoutError)):
        return "no answer"
    text = str(exc) or type(exc).__name__
    low = text.lower()
    if "disconnected" in low or "closed" in low or "eof" in low:
        return "closed without answering"
    if "reset" in low or "aborted" in low:
        return "reset"
    if "timed out" in low or "timeout" in low:
        return "no answer"
    return None


def _note_request(host, label, why, started=None):
    host = (host or "").lower().rstrip(".")
    with _watch_lock:
        notes = _watched.get(host)
        if notes is not None and len(notes) < _WATCH_MAX:
            notes.append((label, why, started))


# ── Sites that refuse the audit over HTTP/2 (4.1.51) ─────────────────────────
# Some bot filters go by how a client writes HTTP/2, whatever its name. One
# site (2026-12-23) answered every HTTP/2 request from the audit's web library
# with 403, and the same request over HTTP/1.1 with its home page, under all
# four names tried. So check_redirect asks for a page refused that way once
# more over HTTP/1.1, and when that gets it, the audit's other requests to
# those hosts use HTTP/1.1 too. The audit always gives its own name.
# 4.1.65: others end each HTTP/2 request without an answer (RST_STREAM), so
# that gets the one try over HTTP/1.1 as well.
_HTTP1_FOR_S = 600                  # how long a host is remembered
_http1_hosts: dict = {}             # host -> time.monotonic() it is remembered until


def _use_http1(hosts):
    now = time.monotonic()
    with _watch_lock:
        for h in [h for h, until in _http1_hosts.items() if until < now]:
            del _http1_hosts[h]
        for h in hosts:
            _http1_hosts[h.lower().rstrip(".")] = now + _HTTP1_FOR_S


def _forget_http1(hosts):
    with _watch_lock:
        for h in hosts:
            _http1_hosts.pop(h.lower().rstrip("."), None)


def needs_http1(host):
    """Whether `host` refused the audit over HTTP/2 and answered over HTTP/1.1."""
    return _http1_hosts.get((host or "").lower().rstrip("."), 0) > time.monotonic()


class _CountingTransport(httpx.HTTPTransport):
    """An HTTPTransport that notes each HTTPS request to a watched host, and
    speaks HTTP/1.1 to the ones that need it (4.1.51)."""

    _http1 = None

    def _send(self, request):
        if request.url.scheme == "https" and needs_http1(request.url.host):
            if self._http1 is None:
                self._http1 = httpx.HTTPTransport(http2=False, verify=_unverified_context())
            return self._http1.handle_request(request)
        return super().handle_request(request)

    def close(self):
        if self._http1 is not None:
            self._http1.close()
        super().close()

    def handle_request(self, request):
        log = transcript.current()
        started = time.monotonic()
        try:
            resp = self._send(request)
        except Exception as e:
            transcript.note_http(log, request, error=e)
            if request.url.scheme == "https":
                why = _dropped_why(e)
                if why:
                    _note_request(request.url.host, f"https://{request.url.host}{request.url.path}", why, started)
            raise
        if request.url.scheme == "https":
            _note_request(request.url.host, f"https://{request.url.host}{request.url.path}", None, started)
        _note_clock(request.url.host, resp.headers)
        transcript.note_http(log, request, resp)
        return resp


# Fewest requests to rate, and the dropped share for each rating.
RELIABILITY_MIN_REQUESTS = 6
RELIABILITY_MIN_DROPPED = 2
RELIABILITY_SOME = 0.2
RELIABILITY_MOST = 0.5
RELIABILITY_STOPPED = 4             # fewest dropped to call it "stopped answering"


def connection_reliability(notes):
    """3.5.73: how many of the audit's requests to the site were dropped.

    `notes` is take_site_requests' answer. Only hosts that answered at least
    once count: a host that never answered is down, not unreliable, and other
    checks report it (TLS connection, www and apex). status: "ok",
    "some_dropped", "most_dropped", "stopped", "too_few", or "unreachable" when
    no host answered.

    "stopped" (4.1.82): most were dropped, and every request answered had
    started before every one dropped. A site that drops requests at random
    answers some of the later ones; one that answers none of them has more
    likely blocked the audit, or gone down. TLS connections aren't compared: a
    block on requests often still takes connections."""
    counted = {h: n for h, n in notes.items() if any(x[1] is None for x in n)}
    noted = [x for h in sorted(counted) for x in counted[h]]
    rows = [x[:2] for x in noted]
    total = len(rows)
    started = {ok: [x[2] for x in noted if len(x) > 2 and x[2] is not None and (x[1] is None) is ok] for ok in (True, False)}
    dropped = [(label, why) for label, why in rows if why]
    groups: dict = {}
    for label, why in dropped:
        groups.setdefault(label, {}).setdefault(why, 0)
        groups[label][why] += 1
    out = {"requests": total, "dropped": len(dropped), "hosts": sorted(counted),
           "failed": [{"label": label, "why": why, "count": c}
                      for label, whys in groups.items() for why, c in whys.items()]}
    # One line per address: "no answer (3 times), reset (twice)".
    times = {1: "once", 2: "twice"}
    out["failed_by_label"] = [{"label": label, "text": ", ".join(f"{why} ({times.get(c, f'{c} times')})"
                                                                for why, c in whys.items())}
                              for label, whys in groups.items()]
    if not counted:
        out["status"] = "unreachable"
    elif total < RELIABILITY_MIN_REQUESTS:
        out["status"] = "too_few"
    elif len(dropped) >= RELIABILITY_MIN_DROPPED and len(dropped) >= RELIABILITY_MOST * total:
        stopped = started[True] and len(started[False]) >= RELIABILITY_STOPPED and max(started[True]) < min(started[False])
        out["status"] = "stopped" if stopped else "most_dropped"
    elif len(dropped) >= RELIABILITY_MIN_DROPPED and len(dropped) >= RELIABILITY_SOME * total:
        out["status"] = "some_dropped"
    else:
        out["status"] = "ok"
    return out


def home_page_missing(results):
    """3.5.73: True when the site's TLS worked but its home page couldn't be
    fetched, so the Website checks had no page to read."""
    rd, sh = results.get("redirect") or {}, results.get("server_header") or {}
    tls = results.get("tls") or {}
    return bool(rd.get("error") and sh.get("error") and tls.get("version"))


def port_state(exc):
    """4.1.67: what a port did with the audit's connection, from the error:
    "refused", "ignored" (no response at all), "accepted" (it connected, and
    the page never came), or None when nothing was tried or it can't be told."""
    text = f"{type(exc).__name__} {exc}" if isinstance(exc, BaseException) else str(exc or "")
    low = text.lower()
    if "non-public" in low or any(x in low for x in ("name resolution", "name or service", "no address associated", "nodename nor")):
        return None
    if "refused" in low:
        return "refused"
    if any(x in low for x in ("connecttimeout", "connect timeout", "no route to host", "unreachable", "timed out waiting")):
        return "ignored"
    if isinstance(exc, (httpx.ReadTimeout, httpx.WriteTimeout, httpx.ReadError, httpx.WriteError, httpx.RemoteProtocolError)) \
            or any(x in low for x in ("handshake operation timed out", "reset by peer", "unexpected_eof", "eof occurred")):
        return "accepted"
    return None


# ── Hard-deadline watchdog ────────────────────────────────────────────────────

def _run_with_hard_timeout(fn, timeout, on_timeout=None):
    """Run fn() in a background thread and enforce a wall-clock deadline.

    Returns fn's return value on success, or raises fn's exception.
    On timeout: raises TimeoutError. If on_timeout is provided, it is called
    first (to close sockets / unblock the stuck worker before the deadline
    exception is raised).

    Rationale: socket.setdefaulttimeout() does NOT cap the TCP SYN retry loop
    on Windows — the OS can spend 20+ seconds retransmitting SYNs regardless
    of any Python-level timeout. Closing the socket from outside the worker
    thread is the only reliable way to abort a stuck connect().

    Thread-leak note: when a hard timeout fires and on_timeout closes the
    underlying socket, the worker thread will unblock shortly after and exit
    naturally. Without an on_timeout callback (or if the close fails), the
    thread is a daemon and will be reaped at process exit.
    """
    result = [None]
    exc    = [None]

    def _target():
        try:
            result[0] = fn()
        except Exception as e:
            exc[0] = e

    t = threading.Thread(target=_target, daemon=True)
    t.start()
    t.join(timeout=timeout)

    if t.is_alive():
        if on_timeout is not None:
            try:
                on_timeout()
            except Exception:
                pass  # best-effort cleanup — never let this mask the original timeout
        raise TimeoutError(f"Hard timeout ({timeout}s) exceeded")

    if exc[0] is not None:
        raise exc[0]
    return result[0]


# ── Limits on every fetch (3.5.7) ─────────────────────────────────────────────
# Every network call the audit makes has a time limit, sized to the kind of
# work, and every response body it reads has a size limit:
#
#   DNS query            2 s or 5 s per query (resolver lifetime)
#   HTTP, audited site   1.5 s to connect, 3 s for each read (set_http_timeout),
#                        _FETCH_BODY_BUDGET_S for the whole body, _FETCH_MAX_BYTES
#   API call             same time limits, _API_MAX_BYTES (RIPEstat, SSL Labs,
#                        hstspreload.org; trusted, but a fault there must not
#                        fill memory either)
#   TLS handshake        _http_timeout for the connect and each step
#   SMTP (deep)          _STARTTLS_STEP_TIMEOUT per step, _STARTTLS_BUDGET per
#                        host, _SMTP_MAX_REPLY_LINES lines per reply
#   Each check           AUDIT_WALL_DEADLINE_S (audit.py), follow-ups half that;
#                        the audit returns with whatever finished
#
# The body budget is the check deadline itself, so no fetch is cut short
# that could have finished in time to count; it bounds a server that drips
# its response a byte at a time. A check cut off by its deadline can leave
# a connection open; the web service closes every one of those when the
# audit returns (netguard.close_leftover_connections).
#
# The caps are far above any real response: the largest pages we read are
# under 5 MB (the --deep page cap) and every policy file, security.txt and
# API answer we have seen is under 100 KB. Responses are decoded before
# they are counted, so a compressed bomb stops at the cap too (httpx asks
# only for gzip and deflate, at most ~1000:1 per network read).
_FETCH_MAX_BYTES     = 1 * 1024 * 1024     # anything read in full from an audited site
_API_MAX_BYTES       = 8 * 1024 * 1024     # third-party API answers
_FETCH_BODY_BUDGET_S = 15.0                # = audit.AUDIT_WALL_DEADLINE_S


def _read_capped(resp, max_bytes, budget_s=_FETCH_BODY_BUDGET_S):
    """(body, truncated) from a streaming response: at most max_bytes of
    the decoded body, and no reading past budget_s from now."""
    deadline = time.monotonic() + budget_s
    chunks, total, truncated = [], 0, False
    # No chunk_size: with one, httpx holds data back until a whole chunk
    # has arrived, and a dripping server would never reach the time check.
    for chunk in resp.iter_bytes():
        if not chunk:
            continue
        room = max_bytes - total
        if len(chunk) >= room:
            chunks.append(chunk[:room])
            truncated = True
            break
        chunks.append(chunk)
        total += len(chunk)
        if time.monotonic() > deadline:
            truncated = True
            break
    transcript.note_body(resp, b"".join(chunks))
    return b"".join(chunks), truncated


def _request_capped(client, method, url, max_bytes=_FETCH_MAX_BYTES,
                    budget_s=_FETCH_BODY_BUDGET_S, **kwargs):
    """One request whose body is read with _read_capped. Returns the httpx
    Response with .content, .text and .json() working as after a normal
    request, plus .body_truncated."""
    with client.stream(method, url, **kwargs) as resp:
        body, truncated = _read_capped(resp, max_bytes, budget_s)
    # What Response.read() would have set; .content, .text and .json()
    # read it after the stream has closed.
    resp._content = body
    resp.body_truncated = truncated
    return resp


# ── A slow site gets few requests at a time (3.5.32) ─────────────────────────
# Measured on the server (a WordPress site in Singapore): its
# homepage took 1.6 s on its own; the 9 requests the checks
# then sent it at once nearly all timed out, and five checks reported what
# our own load caused (port 80 "not reachable", security.txt and CORS "could
# not" be checked, www/apex not rated). So when the homepage, fetched first
# and alone, takes SLOW_SITE_AFTER_MS or longer, audit.py names the site's
# hosts here and every request to them waits for one of SLOW_SITE_IN_FLIGHT
# slots. A fast site is unaffected. Waiting for a slot isn't counted by a
# request's own timeouts; checks with a budget of their own lengthen it for
# a slow site (site_is_slow).
SLOW_SITE_AFTER_MS = 1000
SLOW_SITE_IN_FLIGHT = 2
_slow_site: tuple = (frozenset(), None)        # (hosts, slots), replaced whole


def set_slow_site(hosts):
    """Limit requests to `hosts` to SLOW_SITE_IN_FLIGHT at a time."""
    names = frozenset(h.lower().rstrip(".") for h in hosts if h)
    global _slow_site
    _slow_site = (names, threading.BoundedSemaphore(SLOW_SITE_IN_FLIGHT))


def clear_slow_site():
    global _slow_site
    _slow_site = (frozenset(), None)


def site_is_slow(host):
    return (host or "").lower().rstrip(".") in _slow_site[0]


def _site_slots(url):
    hosts, slots = _slow_site
    if not hosts:
        return None
    try:
        host = (httpx.URL(str(url)).host or "").lower()
    except Exception:                   # noqa: BLE001 — not a URL we gate
        return None
    return slots if host in hosts else None


@contextlib.contextmanager
def _stream_in_slot(slots, url, kwargs):
    with slots:
        with _get_client().stream("GET", url, **kwargs) as resp:
            yield resp


def _http_get(url, max_bytes=_FETCH_MAX_BYTES, **kwargs):
    """HTTP GET via the thread-local httpx client, with the body read under
    the fetch limits above (max_bytes; _API_MAX_BYTES for API calls).
    Takes httpx's keyword arguments; certificates aren't verified (the
    client is built with verify=False), and _http_stream() streams."""
    slots = _site_slots(url)
    if slots is None:
        return _request_capped(_get_client(), "GET", url, max_bytes=max_bytes, **kwargs)
    with slots:
        return _request_capped(_get_client(), "GET", url, max_bytes=max_bytes, **kwargs)


def _http_stream(url, **kwargs):
    """Streaming GET via the thread-local httpx client.

    Returns a context manager; use it with `with`. Inside the context,
    `r.iter_bytes(chunk_size=...)` yields chunks. Headers, status, and
    http_version are available immediately and remain valid after the
    context exits.

    Used by callers that need to enforce a body-size cap by reading
    chunks and breaking out early (check_redirect, check_server_header,
    check_mta_sts_policy).
    """
    slots = _site_slots(url)
    if slots is not None:
        return _stream_in_slot(slots, url, kwargs)
    return _get_client().stream("GET", url, **kwargs)


# ── DNS helpers ───────────────────────────────────────────────────────────────

def resolve(name, rtype, lifetime=None, canonical=None):
    """Return list of record strings, or []. Never raises.
    For TXT records, joins multi-string chunks via r.strings to avoid
    quoted-chunk artifacts from to_text().

    Errors are returned as a single-element list with the prefix 'ERROR:' so
    callers must check via resolve_error() before iterating.

    `lifetime` (seconds) overrides dnspython's default 5.0s lifetime for this
    one query. Useful for absence-likely probes (TLSA, DKIM common selectors)
    where a 5-second wait per failed query becomes the audit's bottleneck.
    Reverts to the resolver's default after the call.

    `canonical` (3.5.31): a list; when the lookup succeeds, the name the
    answer is for after following any CNAMEs is appended (lower case, no
    trailing dot). It differs from `name` when `name` is a CNAME. Read from
    the same answer, so finding a CNAME costs no extra query.
    """
    # 3.5.80: names outside the audited domain (providers' SPF includes, mail
    # and nameserver hosts) come from the shared cache while their TTL lasts.
    log = transcript.current()
    cache_key = None
    if _shared_db_path and outside_audit(name):
        cache_key = f"dns|{str(name).lower().rstrip('.')}|{rtype}"
        hit = shared_get(cache_key)
        if hit is not None:
            value, fetched_at = hit
            if canonical is not None:
                canonical.append(value["canonical"])
            _note_cache_use("dns", fetched_at)
            transcript.note_dns(log, name, rtype, value["records"], alias=value["canonical"], cached_at=fetched_at)
            return list(value["records"])
    resolver = _get_resolver()
    saved_lifetime = resolver.lifetime
    if lifetime is not None:
        resolver.lifetime = lifetime
    try:
        answers = resolver.resolve(name, rtype, raise_on_no_answer=False)
        canon = answers.canonical_name.to_text().rstrip(".").lower()
        if canonical is not None:
            canonical.append(canon)
        result = []
        for r in answers:
            if hasattr(r, "strings"):
                result.append(b"".join(r.strings).decode("utf-8", errors="replace"))
            else:
                result.append(r.to_text())
        if cache_key and result:
            ttls = [rrset.ttl for rrset in (answers.response.answer if answers.response else [])]
            if ttls and min(ttls) >= _SHARED_MIN_TTL:
                shared_put(cache_key, {"records": result, "canonical": canon}, min(ttls))
        transcript.note_dns(log, name, rtype, result, alias=canon)
        return result
    except dns.resolver.NXDOMAIN:
        transcript.note_dns(log, name, rtype, error="NXDOMAIN")
        return []
    except dns.resolver.NoNameservers:
        transcript.note_dns(log, name, rtype, error="the nameservers didn't give a usable answer (SERVFAIL)")
        return ["ERROR:no_nameservers"]
    except dns.resolver.Timeout:
        transcript.note_dns(log, name, rtype, error="no answer in time")
        return ["ERROR:timeout"]
    except Exception as e:
        transcript.note_dns(log, name, rtype, error=str(e))
        return [f"ERROR:{e}"]
    finally:
        # Restore the resolver's default lifetime so unrelated callers
        # sharing this thread-local resolver aren't affected.
        if lifetime is not None:
            resolver.lifetime = saved_lifetime


# ── The zone a name is in (3.5.74) ──────────────────────────────────────────
# NS, SOA, DNSKEY, DS, CDS and NSEC3PARAM exist only at the top of a zone
# (its apex). A name inside a zone, such as tenant.hosted-service.example
# in the hosted-service.example zone, has none of them, so asking for them at that
# name returned nothing and the audit rated it as having one nameserver.
_ZONE_TTL_S = 60
_zone_lock = threading.Lock()
_zone_cache: dict = {}


def zone_apex(domain):
    """The zone `domain` is in: `domain` itself when it has NS records, else
    the nearest enclosing name that does. None when a lookup failed or no
    name answered, so callers keep `domain`. A name that is a CNAME isn't
    a zone apex (RFC 1034 §3.6.2: a CNAME can't have other records)."""
    name = (domain or "").rstrip(".").lower()
    now = time.monotonic()
    with _zone_lock:
        hit = _zone_cache.get(name)
        if hit and now - hit[1] < _ZONE_TTL_S:
            return hit[0]
    labels, apex = name.split("."), None
    for i in range(len(labels) - 1):
        cand = ".".join(labels[i:])
        canon: list = []
        ns = resolve(cand, "NS", canonical=canon)
        if resolve_error(ns):
            break
        if ns and (not canon or canon[0] == cand):
            apex = cand
            break
    with _zone_lock:
        if len(_zone_cache) > 1000:
            _zone_cache.clear()
        _zone_cache[name] = (apex, now)
    return apex


def resolve_error(records):
    """Return the error string if the record list is an error sentinel, else None."""
    if records and records[0].startswith("ERROR:"):
        return records[0][6:]
    return None


def udp_query(qname, rtype, nameserver, timeout=None):
    """Send a DNS query to a specific nameserver. Returns response or None.

    Sends over UDP first; if the response comes back truncated (TC flag set),
    retries over TCP as required by the DNS spec (RFC 1035 §4.2.1). This
    matters for DNSSEC queries in particular: a DNSKEY response with its
    RRSIGs (want_dnssec=True) is frequently larger than fits in a UDP packet,
    so the server truncates it and sets TC. Without the TCP retry, the answer
    section comes back empty and the caller wrongly concludes the zone is
    unsigned — e.g. reporting that .org (which has been DNSSEC-signed since
    2009) is not signed.

    timeout defaults to the configured http timeout so all network operations
    honour the same per-operation deadline.
    """
    if timeout is None:
        timeout = _http_timeout
    log = transcript.current()
    try:
        q = dns.message.make_query(qname, rtype, want_dnssec=True)
        q.flags |= dns.flags.AD
        # udp_with_fallback sends over UDP and automatically retries over TCP
        # if the response is truncated (TC flag), per RFC 1035. Returns
        # (response, used_tcp). This is essential for DNSSEC queries: a DNSKEY
        # response with its RRSIGs is often larger than a UDP packet, so it
        # comes back truncated — without the TCP retry the answer section is
        # empty and the caller wrongly concludes the zone is unsigned (e.g.
        # reporting .org, signed since 2009, as unsigned).
        resp, _used_tcp = dns.query.udp_with_fallback(q, nameserver, timeout=timeout)
        _note_message(log, q, resp, note="DNSSEC asked for")
        return resp
    except (dns.exception.DNSException, OSError) as e:
        _note_message(log, q, None, error=e, note="DNSSEC asked for")
        return None


def _note_message(log, query, resp, server=None, error=None, note=None):
    """4.1.21: one DNS message and its answer, for the transcript: the status
    and flags as dig prints them, then the records."""
    try:
        q = query.question[0]
        rtype = dns.rdatatype.to_text(q.rdtype) + (" (CHAOS)" if q.rdclass == dns.rdataclass.CH else "")
        if resp is None:
            why = "no answer in time" if isinstance(error, dns.exception.Timeout) else str(error) or type(error).__name__
            transcript.note_dns(log, q.name.to_text(), rtype + (f", {note}" if note else ""), error=why, server=server)
            return
        lines = [f"status: {dns.rcode.to_text(resp.rcode())}; flags: {dns.flags.to_text(resp.flags).lower()}"
                 + (f"; EDNS version {resp.edns}" if resp.edns >= 0 else "; no EDNS")]
        for section, word in ((resp.answer, ""), (resp.authority, "authority: ")):
            for rrset in section:
                if word and rrset.rdtype != dns.rdatatype.NS:
                    continue
                ttl = f"{rrset.ttl} " if note and TTL_NOTE in note else ""
                lines += [f"{word}{rrset.name.to_text().rstrip('.')} {ttl}{dns.rdatatype.to_text(rrset.rdtype)} {rd.to_text()}"
                          for rd in rrset]
        transcript.note_dns(log, q.name.to_text(), rtype + (f", {note}" if note else ""), lines, server=server)
    except Exception:                   # noqa: BLE001 — a note is a bonus, never the check's problem
        pass


def _dnssec_validated(name, rtype):
    """4.1.13: True when a validating resolver marks its answer for `name` as
    DNSSEC-validated (the AD flag, RFC 4035 §3.2.3), False when it doesn't,
    None when it didn't answer or answered with an error."""
    resp = udp_query(name, rtype, _dns_server or "8.8.8.8", timeout=3.0)
    if resp is None or resp.rcode() != dns.rcode.NOERROR:
        return None
    return bool(resp.flags & dns.flags.AD)


def _org_domain(domain):
    """Return the organisational domain for `domain` using the PSL snapshot.

    Examples:
      www.example.com -> example.com
      example.co.uk   -> example.co.uk
      example.gov     -> example.gov  (no subdomain — already the org domain)
      vpn.co.sample.or.us -> co.sample.or.us  (4.1.29: a US locality name)

    Returns None if tldextract cannot parse the domain.
    """
    local = _locality_domain(domain)
    if local:
        return local
    try:
        r = _tld_extractor(domain)
        result = (getattr(r, "top_domain_under_public_suffix", None)
                  or getattr(r, "registered_domain", None))
        return result or None
    except Exception:
        return None


def main_domain_of(name):
    """4.1.30: the main domain a subdomain is under (example.com for
    app.example.com); None when `name` is a main domain itself or isn't a
    domain."""
    name = (name or "").lower().rstrip(".")
    org = _org_domain(name) if name else None
    return org if org and org != name else None


# ── US locality names (4.1.29, RFC 1480) ────────────────────────────────────
# Under .us, <state>.us and <locality>.<state>.us are run by managers, and
# the names below them belong to others: co.<locality>.<state>.us is the
# county's and ci.<locality>.<state>.us the city's. The Public Suffix List
# has the states but not the localities, so it took the locality for the
# owner's domain. The state must be a label of its own from this fixed list:
# anyone can register sampleor.us, and co.sampleor.us is only a name in it.
_US_STATES = frozenset((
    "ak al ar as az ca co ct dc de fl ga gu hi ia id il in ks ky la ma md me mi mn mo ms mt nc nd ne nh nj "
    "nm nv ny oh ok or pa pr ri sc sd tn tx ut va vi vt wa wi wv wy").split())
_LOCALITY_GOVERNMENT = frozenset(("ci", "city", "co", "county", "parish", "township"))
_LOCALITY_CATEGORIES = frozenset(("cog", "district", "dst", "gen", "mus", "tec"))


def _us_state_labels(domain):
    """The labels of a name under a US state's <state>.us, else None."""
    labels = (domain or "").lower().rstrip(".").split(".")
    return labels if len(labels) >= 3 and labels[-1] == "us" and labels[-2] in _US_STATES else None


def _locality_domain(domain):
    """co.<locality>.<state>.us and the like, or <name>.<category>.<state>.us,
    for a name at or under one; else None. state.<state>.us is the state's
    own, not a locality."""
    labels = _us_state_labels(domain)
    if not labels or len(labels) < 4 or labels[-3] == "state":
        return None
    if labels[-4] in _LOCALITY_GOVERNMENT or labels[-3] in _LOCALITY_CATEGORIES:
        return ".".join(labels[-4:])
    return None


def locality_top(domain):
    """For a name under <state>.us, the highest name its owner controls;
    None for any other name. Nothing found above it is rated as the owner's.

    <name>.<locality>.<state>.us can be a business's own domain or just a
    name in the locality's. It counts as its own when it is a zone whose
    nameservers aren't the locality's."""
    labels = _us_state_labels(domain)
    if not labels:
        return None
    main = _org_domain(domain)
    if len(labels) >= 4 and labels[-3] != "state" and main == ".".join(labels[-3:]):
        name = ".".join(labels[-4:])
        if zone_apex(name) == name:
            above, own = resolve(main, "NS"), resolve(name, "NS")
            if not resolve_error(above) and not resolve_error(own) and \
                    {x.lower() for x in above} != {x.lower() for x in own}:
                return name
    return main


def us_government_name(results):
    """The audited name when it ends in .gov or is a US locality name, else None."""
    name = ((results.get("redirect") or {}).get("original") or (results.get("spf") or {}).get("domain") or "")
    name = name.lower().rstrip(".")
    return name if name.endswith(".gov") or _us_state_labels(name) else None


def us_locality_outcome(results):
    """"gov" for a .gov name (4.1.32). For a US locality name "in_use", or
    "redirects" when its website has moved to a name outside <state>.us.
    None for any other domain."""
    name = us_government_name(results)
    if not name:
        return None
    if name.endswith(".gov"):
        return "gov"
    r = results.get("redirect") or {}
    moved = r.get("redirected") and r.get("final") and not _us_state_labels(r["final"])
    return "redirects" if moved else "in_use"


def _is_above(name, top):
    """True when `name` is above `top`: a parent, or a parent's parent."""
    return bool(top) and top.endswith(f".{name}")


def zone_to_check(domain):
    """(zone `domain` is in, True when a locality name's zone belongs to
    whoever manages the names above it, so it isn't rated)."""
    zone = zone_apex(domain) or domain
    return zone, _is_above(zone.rstrip(".").lower(), locality_top(domain))


# ── SPF ───────────────────────────────────────────────────────────────────────

# Mechanisms that each cost one DNS lookup toward the RFC 7208 limit of 10.
_SPF_DNS_MECHANISMS = frozenset(("a", "mx", "include", "exists", "ptr"))

# 4.1.18: how far an SPF record is followed. Email systems stop after 10
# lookups (RFC 7208 §4.6.4), so past these the exact number changes nothing;
# without them, a domain whose DNS answers every name with two more includes
# kept the audit walking, a thread for each, for as long as it ran.
SPF_MAX_RECORDS = 40                 # include: and redirect= records fetched
SPF_MAX_DEPTH = 10                   # records inside records
SPF_MAX_NAMES = 40                   # a and mx names looked up
SPF_MAX_NODES = 200                  # terms listed in the lookup tree
SPF_MAX_COUNT = 100                  # a higher count is reported as this


def spf_terms(record):
    """4.1.18: (the terms an SPF record is evaluated by, its all term or
    None). RFC 7208 §5.1: mechanisms after "all" are ignored; §6.1: so is
    redirect= when there is an "all" anywhere."""
    out, ending = [], None
    terms = (record or "").split()[1:]
    for term in terms:
        if term.lstrip("+~-?").lower() == "all":
            ending = term.lower()
            break
        out.append(term)
    if ending:
        out = [t for t in out if not t.lower().startswith("redirect=")]
    return out, ending


def _spf_void(name, rtypes):
    """True when `name` answers none of `rtypes` (NXDOMAIN or no data) —
    an RFC 7208 §4.6.4 void lookup. A DNS error is not counted."""
    for rtype in rtypes:
        recs = resolve(name, rtype, lifetime=2.0)
        if resolve_error(recs):
            return False
        if recs:
            return False
    return True


def spf_passes_all(record):
    """4.1.13: True when an SPF record ends in +all, or in all with no
    qualifier, which means the same (RFC 7208 §4.6.2: "The qualifier is
    optional and defaults to "+""), so every address passes."""
    return spf_terms(record)[1] in ("+all", "all")


def _spf_granting_includes(record):
    """4.1.13: the include: targets whose pass makes this record pass: with
    no qualifier or +, and before any all, since "Mechanisms after "all"
    will never be tested" (RFC 7208 §5.1)."""
    out = set()
    for term in (t.lower() for t in spf_terms(record)[0]):
        if term.lstrip("+").startswith("include:"):
            out.add(term.split(":", 1)[1].split("/")[0])
    return out


def _spf_dns_term(raw):
    """(mechanism or "redirect", its target or None) for a term that costs a
    DNS lookup, else None."""
    term = raw.lstrip("+~-?").lower()
    mech = term.split(":")[0].split("=")[0].split("/")[0]
    if mech == "redirect":
        return mech, term.split("=", 1)[1] if "=" in term else None
    if mech in _SPF_DNS_MECHANISMS:
        return mech, term.split(":", 1)[1].split("/")[0] if ":" in term else None
    return None


def _spf_fetch(record, domain):
    """4.1.18: everything an SPF record leads to, within the SPF_MAX_ limits:
    (records, voids). records: {name: its SPF record, None when it has none,
    or "ERROR:..."}; voids: {(name, rtypes): whether it is a void lookup}.

    Level by level, each level's lookups at the same time: first what the
    domain's own record names, then what those records name, and so on."""
    records: dict[str, str | None] = {}
    voids: dict[tuple, bool] = {}

    def txt(name):
        got = resolve(name, "TXT")
        if resolve_error(got):
            return got[0]
        return next((r for r in got if r.lower().startswith("v=spf1")), None)

    level = [(record, domain)]
    with ThreadPoolExecutor(max_workers=10) as ex:
        for _depth in range(SPF_MAX_DEPTH + 1):
            targets, names = {}, {}
            for text, at in level:
                for raw in spf_terms(text)[0]:
                    mech, target = _spf_dns_term(raw) or (None, None)
                    if target and "%" in target:
                        continue
                    if mech in ("include", "redirect") and target:
                        if target not in records and len(records) + len(targets) < SPF_MAX_RECORDS:
                            targets[target] = None
                    elif mech in ("a", "mx") and (target or at):
                        key = (target or at, ("A", "AAAA") if mech == "a" else ("MX",))
                        if key not in voids and len(voids) + len(names) < SPF_MAX_NAMES:
                            names[key] = None
            if not targets and not names:
                break
            got = {t: ex.submit(txt, t) for t in targets}
            void = {k: ex.submit(_spf_void, *k) for k in names}
            records.update({t: f.result() for t, f in got.items()})
            voids.update({k: f.result() for k, f in void.items()})
            level = [(records[t], t) for t in targets if records[t] and not records[t].startswith("ERROR:")]
    return records, voids


def _spf_stats(record, domain=None):
    """Count what an SPF record and the records it includes cost.

    Returns {"lookups", "void", "ptr", "missing_includes", "tree"}:
      lookups           DNS-querying terms (a, mx, include, exists, ptr,
                        redirect), counted toward the RFC 7208 limit of 10
      void              lookups that returned no records (NXDOMAIN or no
                        data): an include: target with no SPF record, or
                        an a / mx term whose name has no A/AAAA or MX.
                        RFC 7208 §4.6.4 limits these to two.
      ptr               whether any record uses the ptr mechanism, which
                        RFC 7208 §5.5 says SHOULD NOT be used
      missing_includes  include: targets that publish no SPF record. Each
                        one makes evaluation a permanent error.
      tree              (3.5.8) the lookups term by term, in record order:
                        [{"term", "lookups", "note", "children"}], where
                        lookups includes the term's own and every nested
                        one, and children is an include's or redirect's own
                        tree. Shows which term uses up the limit.
      failed            (4.1.13) include: and redirect= targets whose lookup
                        failed, so the other numbers may be too low
      open              (4.1.13) the include: targets, outermost first, that
                        lead to a record ending in +all; [] when none does.
                        RFC 7208 §5.2: an include matches when the included
                        record passes, so anyone then passes this one too
      wide              (4.1.13) ["ip4:… (in <included name>)"]: very wide
                        IPv4 ranges the included records authorize

    exists: and macro (%{...}) targets are counted as lookups but not
    resolved, since their names depend on the message being checked.

    4.1.18: a record included twice counts twice, as email systems count it:
    the limit is "a single global limit for all evaluations" (RFC 7208
    §4.1). Before, it counted once, and the numbers were kept between
    audits, so they also depended on which domains had been audited before.
    """
    records, voids = _spf_fetch(record, domain)
    done: dict[str, dict] = {}
    nodes = [0]

    def nothing():
        return {"lookups": 0, "void": 0, "ptr": False, "missing_includes": [], "tree": [],
                "failed": [], "open": [], "wide": [], "nets": []}

    def count(text, at, path):
        stats, grants = nothing(), _spf_granting_includes(text)      # 4.1.13
        stats["nets"] += spf_ip4_networks(text)                      # 4.1.35
        for raw in spf_terms(text)[0]:
            mech, target = _spf_dns_term(raw) or (None, None)
            if not mech:
                continue
            node = {"term": raw, "lookups": 1, "note": None, "children": []}
            nodes[0] += 1
            if nodes[0] <= SPF_MAX_NODES:
                stats["tree"].append(node)
            stats["lookups"] += 1
            if target and "%" in target:
                node["note"] = "not followed: the name depends on the message"
            elif mech == "ptr":
                stats["ptr"] = True
                node["note"] = "ptr: RFC 7208 says not to use it"
            elif mech == "exists":
                node["note"] = "not followed: the answer depends on the message"
            elif mech in ("a", "mx"):
                if voids.get((target or at, ("A", "AAAA") if mech == "a" else ("MX",))):
                    stats["void"] += 1
                    node["note"] = "no records at this name (a void lookup)"
            elif target:
                inside = follow(mech, target, path, node)
                if inside is None:
                    stats["void"] += 1
                    if mech == "include":
                        stats["missing_includes"].append(target)
                    continue
                for key in ("lookups", "void"):
                    stats[key] = min(stats[key] + inside[key], SPF_MAX_COUNT)
                stats["ptr"] = stats["ptr"] or inside["ptr"]
                stats["missing_includes"] += inside["missing_includes"]
                stats["failed"] += inside["failed"]
                if mech == "redirect" or target in grants:      # 4.1.13: a -include: refuses, it doesn't let in
                    stats["open"] = stats["open"] or inside["open"]
                    stats["wide"] += inside["wide"]
                    stats["nets"] += inside["nets"]
                node["lookups"] = min(node["lookups"] + inside["lookups"], SPF_MAX_COUNT)
        stats["missing_includes"] = sorted(set(stats["missing_includes"]))
        stats["failed"] = sorted(set(stats["failed"]))
        stats["wide"] = list(dict.fromkeys(stats["wide"]))
        return stats

    def follow(mech, target, path, node):
        """The numbers of the record at `target`; None when there is none."""
        if target in path:
            node["note"] = "a loop: this record is already being read"
            return nothing()
        if target not in records:
            node["note"] = "not followed: far past the limit of 10 lookups already"
            return nothing()
        text = records[target]
        if text is None:
            node["note"] = "no SPF record at this name"
            return None
        node["ipv4"] = address_count(spf_ip4_networks(text))         # 4.1.35: its own ranges, not nested ones
        if text.startswith("ERROR:"):
            node["note"] = f"lookup failed: {text[6:]}"
            return {**nothing(), "failed": [target]}
        if target in done:
            node["note"] = "included again, and its lookups count again"
            return done[target]
        inside = count(text, target, (*path, target))
        node["children"] = inside["tree"]
        # 4.1.13: what this record itself lets through, for the record that
        # includes it.
        if spf_passes_all(text):
            inside["open"] = [target]
        elif inside["open"]:
            inside["open"] = [target, *inside["open"]]
        inside["wide"] = [f"{t} (in {target})" for t in spf_wide_ranges(text) if "ip4:" in t.lower()] + inside["wide"]
        done[target] = inside
        return inside

    return count(record, domain, ())


# 3.5.62: SPF term syntax (RFC 7208 §4.6.1: "If there are any syntax errors
# anywhere in the record, check_host() returns immediately with the result
# "permerror""). Mechanisms (§5) and modifiers (§6); unknown modifiers are
# allowed and ignored, unknown mechanisms are errors.
_SPF_MECHS = {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"}
_SPF_MODIFIER = re.compile(r"^[a-z][a-z0-9_.\-]*=", re.I)
_SPF_DOMAIN = re.compile(r"^[^\s/]+$")


def _spf_cidr_ok(spec, maxlen):
    return spec.isdigit() and 0 <= int(spec) <= maxlen and (spec == "0" or not spec.startswith("0"))


def spf_syntax_errors(record):
    """3.5.62: the terms of an SPF record that make it a permerror, as written."""
    import ipaddress
    terms = (record or "").split()
    if not terms or terms[0].lower() != "v=spf1":
        return []
    bad, seen_mods = [], set()
    for term in terms[1:]:
        t = term
        if _SPF_MODIFIER.match(t) and not t[:1] in "+-~?":
            name = t.split("=", 1)[0].lower()
            if name in ("redirect", "exp"):
                if name in seen_mods or not t.split("=", 1)[1]:
                    bad.append(term)     # §6: at most once each, with a domain
                seen_mods.add(name)
            continue
        body = t[1:] if t[:1] in "+-~?" else t
        name, sep, arg = body.partition(":")
        cidr = ""
        if not sep and "/" in name:              # a/24, mx/24//64
            name, _, cidr = name.partition("/")
        elif sep and "/" in arg and name.lower() in ("a", "mx", "ip4", "ip6"):
            arg, _, cidr = arg.partition("/") if name.lower() in ("ip4", "ip6") else (arg.split("/", 1)[0], "", arg.split("/", 1)[1])
        name = name.lower()
        if name not in _SPF_MECHS:
            bad.append(term)
            continue
        if name == "all":
            ok = not sep and not cidr
        elif name in ("include", "exists"):
            ok = bool(sep and arg and _SPF_DOMAIN.match(arg)) and not cidr
        elif name == "ip4":
            try:
                ipaddress.IPv4Address(arg)
                ok = bool(sep) and (not cidr or _spf_cidr_ok(cidr, 32))
            except ValueError:
                ok = False
        elif name == "ip6":
            try:
                ipaddress.IPv6Address(arg)
                ok = bool(sep) and (not cidr or _spf_cidr_ok(cidr, 128))
            except ValueError:
                ok = False
        else:                                      # a, mx, ptr
            ok = (not sep or bool(arg and _SPF_DOMAIN.match(arg)))
            if ok and cidr:
                v4, _, v6 = cidr.partition("//")
                ok = name != "ptr" and (not v4 or _spf_cidr_ok(v4, 32)) and (not v6 or _spf_cidr_ok(v6, 128))
        if not ok:
            bad.append(term)
    return bad


def _parse_spf_record(record, domain=None):
    """Return dict with status, redirect_target, lookup_count and the walk's
    other stats (void lookups, ptr use, includes with no SPF record)."""
    result = {"redirect_target": None}
    terms, ending = spf_terms(record)            # 4.1.18: as email systems read it
    redirect = next((t for t in terms if t.lower().startswith("redirect=")), None)
    if ending == "-all":
        result["status"] = "hardfail" if terms else "null_sender"
    elif ending == "~all":
        result["status"] = "softfail"
    elif ending == "?all":
        result["status"] = "neutral"
    elif ending:                                 # 4.1.13: +all, and a bare "all" too
        result["status"] = "pass_all_DANGEROUS"
    elif redirect:
        result["redirect_target"] = redirect.split("=", 1)[1].lower()
        result["status"] = "redirect"
    else:
        result["status"] = "no_all_mechanism"
    stats = _spf_stats(record, domain)
    result["lookup_count"] = stats["lookups"]
    result["void_lookups"] = stats["void"]
    result["uses_ptr"] = stats["ptr"]
    result["missing_includes"] = sorted(set(stats["missing_includes"]))
    result["lookup_tree"] = stats["tree"]
    # 4.1.13
    result["failed_lookups"] = sorted(set(stats["failed"]))
    result["include_pass_all"] = stats["open"]
    result["include_wide"] = stats["wide"]
    result["ipv4_addresses"] = address_count(stats["nets"])          # 4.1.35
    return result


def txt_answer_size(name, records):
    """3.5.60: the size in octets of a DNS answer holding these TXT
    records for `name`: header 12, question (name + 4), and per record a
    compressed name pointer (2), type, class, TTL and length (10) and the
    strings, each up to 255 octets with a length byte. RFC 7208 §3.4: the
    SPF query's answer "SHOULD remain small enough" to fit in 512 octets,
    and every TXT record at the name counts."""
    qname = len(name.rstrip(".")) + 2
    size = 12 + qname + 4
    for r in records:
        n = len(r.encode("utf-8"))
        size += 2 + 10 + n + max(1, -(-n // 255))
    return size


def check_spf(domain):
    """SPF record for `domain`. 3.5.60: with txt_size, the size of the
    domain's TXT answer (RFC 7208 §3.4)."""
    records = resolve(domain, "TXT")
    out = _check_spf_records(domain, records)
    if records and not resolve_error(records):
        out["txt_size"] = txt_answer_size(domain, records)
        out["txt_records"] = [r[:2000] for r in records[:50]]      # 4.1.21: what the size is made of
    if out.get("record"):
        out["syntax_errors"] = spf_syntax_errors(out["record"])    # 3.5.62
    return out


def spf_ip4_networks(record):
    """4.1.35: the IPv4 ranges an SPF record itself lets send (RFC 7208 §5.6)."""
    import ipaddress
    out = []
    for term in spf_terms(record or "")[0]:
        m = re.match(r"\+?ip4:(\S+)$", term, re.I)
        if m:
            try:
                out.append(ipaddress.IPv4Network(m[1], strict=False))
            except ValueError:
                pass
    return out


def address_count(networks):
    """How many addresses the networks cover; one in two of them counts once."""
    import ipaddress
    return sum(n.num_addresses for n in ipaddress.collapse_addresses(networks))


def _check_spf_records(domain, records):
    """SPF record for `domain`, from its TXT records.

    record_count is how many TXT records start with v=spf1. RFC 7208 §3.2
    allows one: with two or more, evaluation is a permanent error and
    receivers treat the domain as having no usable SPF.
    """
    err = resolve_error(records)
    if err:
        return {"status": "error", "error": err, "record": None, "lookup_count": None}

    spf_records = [r for r in records if r.lower().startswith("v=spf1")
                   and (len(r) == 6 or r[6] == " ")]
    count = len(spf_records)

    def _stats(parsed):
        return {"void_lookups": parsed.get("void_lookups", 0),
                "uses_ptr": parsed.get("uses_ptr", False),
                "missing_includes": parsed.get("missing_includes", []),
                "lookup_tree": parsed.get("lookup_tree", []),
                "failed_lookups": parsed.get("failed_lookups", []),            # 4.1.13
                "include_pass_all": parsed.get("include_pass_all", []),
                "include_wide": parsed.get("include_wide", []),
                "ipv4_addresses": parsed.get("ipv4_addresses")}                # 4.1.35

    for record in spf_records:
        parsed = _parse_spf_record(record, domain)

        if parsed["status"] == "redirect":
            target = parsed["redirect_target"]
            sub_records = resolve(target, "TXT")

            sub_err = resolve_error(sub_records)
            if sub_err:
                return {"status": "error", "error": f"redirect target {target}: {sub_err}",
                        "record": record, "lookup_count": None, "redirect_target": target,
                        "record_count": count}
            for sub in sub_records:
                if sub.lower().startswith("v=spf1"):
                    sub_parsed = _parse_spf_record(sub, target)
                    status = sub_parsed["status"]
                    if status == "no_all_mechanism":
                        status = "redirect_no_all"
                    # 3.5.8: the domain's own walk, which counts every term
                    # of its record: the redirect= and the target's lookups,
                    # and any a / mx / include: before it, which receivers
                    # evaluate first (RFC 7208 §6.1). For a record that is
                    # only "v=spf1 redirect=..." this is 1 + the target's, as
                    # before.
                    total = parsed["lookup_count"]
                    merged = _stats(sub_parsed)
                    merged["void_lookups"] += parsed.get("void_lookups", 0)
                    merged["uses_ptr"] = merged["uses_ptr"] or parsed.get("uses_ptr", False)
                    # 3.5.8: the tree starts at the domain's own record, whose
                    # redirect= term carries the target's tree as children.
                    merged["lookup_tree"] = parsed.get("lookup_tree", [])
                    # 4.1.13: these too come from the domain's own walk,
                    # which followed the redirect.
                    for k in ("failed_lookups", "include_pass_all", "include_wide", "ipv4_addresses"):
                        merged[k] = parsed.get(k, [])
                    return {
                        "status":          status,
                        "record":          record,
                        "redirect_target": target,
                        "redirect_record": sub,
                        "lookup_count":    total,
                        "record_count":    count,
                        **merged,
                    }
            return {"status": "redirect_target_no_spf", "record": record,
                    "redirect_target": target, "lookup_count": None, "record_count": count}

        return {"status": parsed["status"], "record": record,
                "lookup_count": parsed["lookup_count"], "redirect_target": None,
                "record_count": count, **_stats(parsed)}

    # 3.4.10: the name looked up, so scoring can tell a subdomain from the
    # registered domain (see _spf_covered_by_dmarc).
    return {"status": "missing", "record": None, "lookup_count": None, "redirect_target": None,
            "record_count": 0, "domain": domain}


# ── DMARC ─────────────────────────────────────────────────────────────────────

def _parse_dmarc_record(record):
    """Parse a raw DMARC TXT record string and return a result dict.

    rua= (aggregate report URIs) and ruf= (forensic report URIs) are also
    extracted. rua is the one that matters for operations - without it the
    operator has no visibility into spoofing attempts or legitimate-mail
    rejections, so a deployment without rua is effectively flying blind.
    """
    policy = "none"
    pct    = None  # 3.5.41: None when absent; pct= was removed in RFC 9989 (Appendix A.6)
    sp     = None  # absent means subdomain inherits p=
    np     = None  # 3.5.58: absent means non-existent subdomains follow sp=, else p= (RFC 9989 §4.7)
    rua    = []    # aggregate report destinations (RFC 9989 §4.7, RFC 9990)
    ruf    = []    # forensic report destinations (less common)
    adkim  = "r"   # 3.5.25: alignment modes, relaxed unless set (RFC 9989 §4.7)
    aspf   = "r"
    testing = False  # 3.5.87: t=y, test mode (RFC 9989 §4.7)
    bad_tags = []  # 3.5.62: tags email systems ignore (unknown, or an invalid value)
    p_raw = None
    for part in record.split(";"):
        part = part.strip()
        if not part:
            continue
        # 4.1.19: spaces are allowed on either side of the "=" (RFC 9989
        # §4.8: equals = *WSP "=" *WSP). Before, "p = reject" read as no p=.
        name, eq, raw = part.partition("=")
        tag, raw = name.strip().lower(), raw.strip()
        value = raw.lower() if eq else None
        if tag not in _DMARC_TAGS or value is None:
            bad_tags.append(part)
            continue
        if tag in _DMARC_TAG_VALUES and not _DMARC_TAG_VALUES[tag](value):
            bad_tags.append(part)
        if tag == "p":
            policy = p_raw = value
        elif tag == "pct":
            # 3.5.41: kept as written when it isn't a number, so it is
            # still reported (anything but 100 is a misconfiguration).
            try:
                pct = int(raw)
            except ValueError:
                pct = raw
        elif tag == "sp":
            sp = value
        elif tag == "np":
            np = value
        elif tag == "rua":
            # Comma-separated list of mailto:/https: URIs
            rua = [u.strip() for u in raw.split(",") if u.strip()]
        elif tag == "ruf":
            ruf = [u.strip() for u in raw.split(",") if u.strip()]
        elif tag == "t":
            testing = value == "y"      # 3.5.87: RFC 9989 §4.7
        elif tag == "adkim":
            adkim = "s" if value == "s" else "r"
        elif tag == "aspf":
            aspf = "s" if value == "s" else "r"
    # 3.5.62: RFC 9989 §4.10.1: a record that "does not contain a valid "p"
    # tag, or contains an "sp" or "np" tag that is not valid" is acted on
    # as p=none when it has a valid reporting URI, else not at all.
    policy_error = None
    if p_raw is not None and p_raw not in _DMARC_POLICIES:
        policy_error = f"p={p_raw}"
    elif sp is not None and sp not in _DMARC_POLICIES:
        policy_error = f"sp={sp}"
    elif np is not None and np not in _DMARC_POLICIES:
        policy_error = f"np={np}"
    out = {"present": True, "policy": policy, "pct": pct, "sp": sp, "np": np,
           "rua": rua, "ruf": ruf, "record": record, "adkim": adkim, "aspf": aspf, "testing": testing,
           "bad_tags": [b for b in bad_tags if not policy_error or not b.lower().replace(" ", "").startswith(policy_error)],
           "rua_valid": any(_dmarc_uri_ok(u) for u in rua)}
    if policy_error:
        out.update(policy_error=policy_error, policy="none", sp=None, np=None)
    return out


# 3.5.62: RFC 9989 §4.7 tags. pct, rf and ri are "historic" (§9.3): pct has
# a check of its own, and rf and ri are left alone.
_DMARC_POLICIES = ("none", "quarantine", "reject")
_DMARC_TAGS = {"v", "p", "sp", "np", "psd", "t", "adkim", "aspf", "rua", "ruf", "fo", "pct", "rf", "ri"}
_DMARC_TAG_VALUES = {
    "v": lambda v: v == "dmarc1",
    "adkim": lambda v: v in ("r", "s"), "aspf": lambda v: v in ("r", "s"),
    "psd": lambda v: v in ("y", "n", "u"), "t": lambda v: v in ("y", "n"),
    "fo": lambda v: bool(v) and all(x.strip() in ("0", "1", "d", "s") for x in v.split(":")),
    "ruf": lambda v: all(_dmarc_uri_ok(u.strip()) for u in v.split(",") if u.strip()),
}


def _dmarc_uri_ok(uri):
    """3.5.62: a reporting URI email systems can use: mailto: with an
    address (an optional !size suffix allowed), or https:."""
    u = (uri or "").strip()
    if u.lower().startswith("mailto:"):
        addr = u[7:].split("!", 1)[0]
        return bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", addr))
    return u.lower().startswith("https://") and len(u) > 8


def dmarc_walk_targets(domain):
    """3.5.87: the names RFC 9989 §4.10's DNS Tree Walk queries after the
    domain itself, nearest first: one label removed at a time, with a name of
    more than eight labels cut to seven first, until no labels remain."""
    labels = [x for x in (domain or "").lower().rstrip(".").split(".") if x]
    out = []
    if len(labels) > 8:
        labels = labels[-7:]
        out.append(".".join(labels))
    while len(labels) > 1:
        labels = labels[1:]
        out.append(".".join(labels))
    return out


def check_dmarc(domain):
    """Check DMARC for domain. When it has no record of its own, 3.5.87
    follows RFC 9989 §4.10's DNS Tree Walk: the parent names are queried one
    label at a time, nearest first, and the first DMARC record found applies
    (its sp=, or np=, to the subdomain). Before 3.5.87 only the
    organizational domain from the Public Suffix List was tried (RFC 7489),
    which skipped the names in between.

    record_count: TXT records at _dmarc.<domain> starting with v=DMARC1.
    With more than one, they are all discarded (RFC 9989 §4.10).

    rua_external: for each rua=mailto: address outside the policy domain's
    organization, whether the receiving domain has authorized the reports
    with a <policy domain>._report._dmarc.<receiving domain> record
    (RFC 9990 §4). Without that record, reports are not sent there.
    """
    def _lookup(d):
        recs = resolve(f"_dmarc.{d}", "TXT")
        err  = resolve_error(recs)
        if err:
            return {"present": False, "policy": None, "record": None, "error": err}
        found = [rec for rec in recs if re.match(r"\s*v\s*=\s*DMARC1\s*(?:;|$)", rec, re.I)]
        # 4.1.19: "DMARC1" is the one case-sensitive value (RFC 9989 §4.7).
        exact = [rec for rec in found if "DMARC1" in rec.split(";", 1)[0]]
        if found and not exact:
            return {"present": False, "policy": None, "record": found[0], "wrong_version": found[0],
                    "rua": [], "ruf": [], "record_count": 0}
        found = exact
        if found:
            parsed = _parse_dmarc_record(found[0])
            parsed["record_count"] = len(found)
            if len(found) > 1:
                parsed["records"] = found      # 3.5.42: all of them, for the report
            return parsed
        # 3.5.62: v=DMARC1 "MUST be the first tag"; a record where it isn't
        # is ignored (RFC 9989 §4.7, §4.10 step 2).
        misplaced = [rec for rec in recs if "v=dmarc1" in rec.replace(" ", "").lower()]
        if misplaced:
            return {"present": False, "policy": None, "record": misplaced[0], "not_first": misplaced[0],
                    "rua": [], "ruf": [], "record_count": 0}
        return None

    result = None
    first = _lookup(domain)
    if first is not None:
        first.setdefault("inherited_from", None)
        if first.get("present"):
            result = first
        elif first.get("error"):
            return {**first, "inherited_from": None}
        elif first.get("not_first") or first.get("wrong_version"):
            # 3.5.62: ignored by email systems, so the domain has no DMARC
            # record of its own; reported as such.
            return {**first, "pct": None, "sp": None, "inherited_from": None}

    walked = [domain]
    outside = None
    if result is None:
        # 4.1.65: nor can anyone set the record of the public suffix their
        # domain is under, such as .gov's.
        top = locality_top(domain) or _org_domain(domain)
        for parent in dmarc_walk_targets(domain):
            walked.append(parent)
            found = _lookup(parent)
            if _is_above(parent, top):
                # 4.1.29: email systems use this record, but the domain's
                # owner can't set it, so it isn't rated as theirs.
                if found is not None and found.get("present"):
                    outside = {"name": parent, "record": found.get("record"),
                               "covers": dmarc_covers_all_mail({**found, "inherited_from": parent})}
                if found is not None and (outside or found.get("error")):
                    break
                continue
            if found is not None and found.get("present"):
                result = {**found, "inherited_from": parent}
                break
            if found is not None and found.get("error"):
                return {**found, "inherited_from": None, "walked": walked}

    if result is None:
        return {"present": False, "policy": None, "pct": None, "sp": None,
                "rua": [], "ruf": [], "record_count": 0,
                "record": None, "inherited_from": None, "walked": walked,
                **({"outside": outside} if outside else {})}
    result["walked"] = walked                  # 3.5.87: the names queried

    # 3.5.62: ruf= destinations need the same authorization (RFC 9991 §5).
    result["rua_external"] = _dmarc_external_reports(result.get("inherited_from") or domain,
                                                     (result.get("rua") or []) + (result.get("ruf") or []))
    # 3.5.60: where failure reports go (RFC 9991).
    result["ruf_outside"] = _ruf_outside(result.get("inherited_from") or domain, result.get("ruf") or [])
    return result


def _ruf_outside(policy_domain, ruf):
    """3.5.60: the domains outside the policy domain's organization that
    ruf= sends failure reports to ([] when all are its own)."""
    org = _org_domain(policy_domain) or policy_domain
    dests = set()
    for uri in ruf:
        if uri.lower().startswith("mailto:") and "@" in uri:
            dests.add(uri[7:].split("!", 1)[0].strip().rsplit("@", 1)[1].lower().rstrip("."))
    return sorted(x for x in dests if (_org_domain(x) or x) != org)


def dmarc_reports_arrive(dmarc):
    """4.1.57: whether at least one rua= address can receive reports, as far as
    the audit knows: one in the domain's own organization, or at another that
    has agreed to them (RFC 9990 §4). False when every address is at a domain
    that hasn't, or whose record couldn't be read."""
    outside = {e.get("domain"): e.get("authorized") for e in dmarc.get("rua_external") or []}
    for uri in dmarc.get("rua") or []:
        if _dmarc_uri_ok(uri):
            dest = str(uri).split("!", 1)[0].rpartition("@")[2].strip().lower().rstrip(".")
            if outside.get(dest, True):
                return True
    return False


def dmarc_external_outcome(dmarc):
    """4.1.76: the result for report addresses at other organizations, or None
    when there are none. "unauthorized_all": every usable rua= address is at a
    domain known not to have agreed, so no aggregate report is sent at all."""
    agreed = {e.get("domain"): e.get("authorized") for e in dmarc.get("rua_external") or []}
    if not agreed:
        return None
    if False not in agreed.values():
        return "unchecked" if None in agreed.values() else "authorized"          # 4.1.13
    # An address with no entry is the domain's own, or past the lookup limit.
    dests = [agreed.get(str(uri).split("!", 1)[0].rpartition("@")[2].strip().lower().rstrip("."), True)
             for uri in dmarc.get("rua") or [] if _dmarc_uri_ok(uri)]
    return "unauthorized_all" if dests and all(a is False for a in dests) else "unauthorized"


NO_SEMICOLON = "There's no semicolon after v=DMARC1"


def dmarc_start_problem(record):
    """4.1.76: what is wrong at the start of a DMARC record that has v=DMARC1
    in it but doesn't begin with it, in words."""
    m = re.search(r"v\s*=\s*DMARC1", record, re.I)
    if not m:
        return "v=DMARC1 isn't written exactly that way"
    before = record[:m.start()].strip()
    if not before:
        version = re.match(r"\w+", record[m.start():].partition("=")[2].strip())[0]
        return (NO_SEMICOLON if version.upper() == "DMARC1"
                else f"The version is {version[:40]}, not DMARC1")
    if not any(c.isprintable() for c in before):
        return f"An invisible character (U+{ord(before[0]):04X}) comes before v=DMARC1"
    if not before.strip("\"'“”‘’"):
        return "A quotation mark comes before v=DMARC1, inside the record itself"
    shown = "".join(c if c.isprintable() else f"(U+{ord(c):04X})" for c in before)
    return f'"{shown[:100] + "…" if len(shown) > 100 else shown}" comes before v=DMARC1'


def _dmarc_external_reports(policy_domain, rua):
    """[{address, domain, authorized}] for rua addresses outside the policy
    domain's organisation. authorized is None when the lookup failed."""
    org = _org_domain(policy_domain) or policy_domain
    out, seen = [], set()
    for uri in rua:
        if not uri.lower().startswith("mailto:"):
            continue
        address = uri[7:].split("!", 1)[0].strip()       # drop a !size limit
        if "@" not in address:
            continue
        dest = address.rsplit("@", 1)[1].lower().rstrip(".")
        if dest in seen or (_org_domain(dest) or dest) == org:
            continue
        if len(seen) >= 3:              # bound the lookups; three is plenty
            break
        seen.add(dest)
        recs = resolve(f"{policy_domain}._report._dmarc.{dest}", "TXT", lifetime=2.0)
        if resolve_error(recs):
            authorized = None
        else:
            authorized = any(r.replace(" ", "").lower().startswith("v=dmarc1") for r in recs)
        out.append({"address": address, "domain": dest, "authorized": authorized})
    return out


# ── MX ────────────────────────────────────────────────────────────────────────

def check_mx(domain):
    """Return MX records for the domain.

    Detects RFC 7505 null MX ('0 .') and sets 'null_mx': True in the result.
    A null MX is an explicit declaration that the domain sends and receives no mail.

    Also flags two RFC 2181 §10.3 violations that occasionally trip up real
    deployments:

      - mx_is_ip: an MX target that's an IP literal (e.g. '10 192.0.2.1').
        RFC strictly prohibits IP literals in the MX RDATA: the field is a
        domain name, not an address. Some sending MTAs refuse such targets
        outright; others accept them but skip MX-related TLS/SPF logic
        because there's no hostname to authenticate.

      - mx_is_cname: an MX target that's itself a CNAME (e.g. mx.example.com
        is CNAMEd to mail.provider.net). RFC 2181 §10.3 forbids CNAMEs at
        names referenced by other DNS records (NS, MX, etc.). Postfix and
        Exim warn; some receivers may bounce.

    3.5.31: a CNAME shows in the answer to the host's A or AAAA lookup (its
    canonical name differs), so there's no separate CNAME query. Measured
    on the server: Microsoft 365's mail hosts (*.mail.protection.outlook.com)
    answer A and AAAA in 0.08 s but never answer a CNAME query properly
    (a 2.1 s timeout, or a failure after 0.4-0.5 s), which was most of this
    check's time. A and AAAA, and the reverse lookups, run in parallel.

    mx_hosts (3.4): for each MX host (first five), its addresses and
    whether they have reverse DNS that maps back:
      {"mail.example.com": {"v4": [...], "v6": [...], "resolves": True,
                            "ptr": [{"address", "name", "confirmed"}]}}
    resolves is False when the host has no A or AAAA record (mail to it
    bounces) and None when the lookups failed. A reverse name is
    "confirmed" when it resolves back to the same address (forward-
    confirmed reverse DNS, which large mail providers check).
    """
    names: list[str] = []
    records = resolve(domain, "MX", canonical=names)
    err = resolve_error(records)
    if err:
        return {"error": err, "entries": [], "null_mx": False,
                "mx_targets_ip": [], "mx_targets_cname": []}
    alias = next((n for n in names if n != domain.lower().rstrip(".")), None)       # 4.1.65

    for record in records:
        parts = record.split()
        if len(parts) == 2 and parts[0] == "0" and parts[1] in (".", ""):
            return {"entries": [], "null_mx": True,
                    "mx_targets_ip": [], "mx_targets_cname": []}

    parsed = []
    for record in records:
        parts = record.split()
        if len(parts) < 2 or not parts[1].rstrip("."):
            continue
        try:
            priority = int(parts[0])
        except ValueError:
            continue
        host = parts[1].rstrip(".")
        parsed.append({"priority": priority, "host": host})
    parsed.sort(key=lambda x: x["priority"])

    # RFC 2181 §10.3 / RFC 5321 §5.1: MX RDATA must be a domain name, not
    # a literal IP. Some operators try to put an IP in there; sending
    # MTAs behave unpredictably (Postfix refuses; some accept but skip
    # the hostname-keyed checks).
    mx_targets_ip = []
    for entry in parsed:
        host = entry["host"]
        try:
            ipaddress.ip_address(host)
            mx_targets_ip.append(host)
        except (ValueError, TypeError):
            pass

    # RFC 2181 §10.3: a name referenced by an MX MUST resolve to A/AAAA
    # records directly, NOT via a CNAME. Detect by querying for CNAME on
    # each MX target; a non-empty CNAME RRset is the violation.
    # We run these in parallel — for a domain with many MX, sequential
    # CNAME queries would dominate the audit budget.
    mx_targets_cname: list[str] = []
    cname_lock = threading.Lock()

    mx_hosts: dict = {}

    def _note_cname(host, names):
        if any(n != host.lower() for n in names):
            with cname_lock:
                mx_targets_cname.append(host)

    def _probe_cname(host):
        # MX hosts past the first five: only the CNAME question, answered
        # by an A lookup. IP-literal targets can't be CNAMEs.
        try:
            ipaddress.ip_address(host)
            return
        except (ValueError, TypeError):
            pass
        names = []
        resolve(host, "A", lifetime=1.5, canonical=names)
        _note_cname(host, names)

    def _probe_host(host):
        try:
            ipaddress.ip_address(host)
            return
        except (ValueError, TypeError):
            pass
        info = {"v4": [], "v6": [], "resolves": None, "ptr": []}
        n4, n6 = [], []
        with ThreadPoolExecutor(max_workers=2) as px:
            fa = px.submit(resolve, host, "A", lifetime=1.5, canonical=n4)
            f6 = px.submit(resolve, host, "AAAA", lifetime=1.5, canonical=n6)
        a, aaaa = fa.result(), f6.result()
        _note_cname(host, n4 + n6)
        a_err, aaaa_err = resolve_error(a), resolve_error(aaaa)
        info["v4"] = [] if a_err else a
        info["v6"] = [] if aaaa_err else aaaa
        if info["v4"] or info["v6"]:
            info["resolves"] = True
        elif not a_err and not aaaa_err:
            info["resolves"] = False
        addrs = info["v4"][:1] + info["v6"][:1]
        if addrs:
            with ThreadPoolExecutor(max_workers=len(addrs)) as px:
                info["ptr"] = list(px.map(_reverse_dns, addrs))
        with cname_lock:
            mx_hosts[host] = info

    threads = []
    for entry in parsed[5:]:
        t = threading.Thread(target=_probe_cname, args=(entry["host"],),
                             daemon=True)
        t.start()
        threads.append(t)
    for entry in parsed[:5]:
        t = threading.Thread(target=_probe_host, args=(entry["host"],), daemon=True)
        t.start()
        threads.append(t)
    deadline = time.monotonic() + 4.0
    for t in threads:
        t.join(timeout=max(0.0, deadline - time.monotonic()))

    with cname_lock:
        hosts = dict(mx_hosts)
    return {
        "entries":          parsed,
        "null_mx":          False,
        "mx_targets_ip":    sorted(set(mx_targets_ip)),
        "mx_targets_cname": sorted(set(mx_targets_cname)),
        "mx_hosts":         hosts,
        **({"alias_of": alias} if alias else {}),
    }


def _reverse_dns(address):
    """{"address", "name", "confirmed"} for one IP: its PTR name, and whether
    that name resolves back to the address. name is None with no PTR record;
    confirmed is None when a lookup failed."""
    out = {"address": address, "name": None, "confirmed": None}
    try:
        rev = dns.reversename.from_address(address).to_text()
    except Exception:
        return out
    ptr = resolve(rev, "PTR", lifetime=1.5)
    if resolve_error(ptr):
        return out
    if not ptr:
        out["confirmed"] = False
        return out
    name = ptr[0].rstrip(".")
    out["name"] = name
    rtype = "AAAA" if ":" in address else "A"
    fwd = resolve(name, rtype, lifetime=1.5)
    if resolve_error(fwd):
        return out
    want = ipaddress.ip_address(address)
    out["confirmed"] = any(_same_ip(f, want) for f in fwd)
    return out


def _same_ip(text, want):
    try:
        return ipaddress.ip_address(text) == want
    except ValueError:
        return False


# ── CAA records ──────────────────────────────────────────────────────────────
# CAA (RFC 8659) lets a domain restrict which Certificate Authorities can
# issue certs for it. Missing CAA = any public CA can issue. Detection is a
# single TXT-style DNS query; analysis is pure parsing.

def caa_binding_outcome(caa):
    """3.5.67: "bound" when every CAA issue/issuewild record that allows a
    CA carries accounturi= (RFC 8657 §3), so only your ACME account can get
    certificates; "not_bound"; None when no record allows a CA."""
    if caa.get("error") or not caa.get("present"):
        return None
    allowing = [v for v in (caa.get("issue") or []) + (caa.get("issue_wild") or []) if v.split(";")[0].strip()]
    if not allowing:
        return None
    return "bound" if all(re.search(r";\s*accounturi\s*=", v, re.I) for v in allowing) else "not_bound"


def check_caa(domain):
    """Look up CAA records for the domain (and walk up to org domain if absent).

    Returns:
      present:        bool — at least one CAA record found
      issue:          list of authorised issue= values (empty list = none allowed)
      issue_wild:     list of authorised issuewild= values
      iodef:          list of iodef= reporting URIs (RFC 8659 §4.4)
      records:        raw record strings
      inherited_from: domain we found CAA on (per RFC 8659 §3.1, parents apply)
      error:          DNS error string if lookup failed
    """
    def _query(name):
        recs = resolve(name, "CAA")
        err  = resolve_error(recs)
        return recs, err

    # CAA inheritance: if the domain itself has no CAA, walk up the labels
    # until we find one or hit the public suffix boundary.
    parts = domain.split(".")
    candidates = [".".join(parts[i:]) for i in range(len(parts) - 1)]
    org = _org_domain(domain)
    if org and org not in candidates:
        candidates.append(org)

    last_err = outside = None
    top = None
    for name in candidates:
        recs, err = _query(name)
        if not recs and name == domain:
            top = locality_top(domain)
        if err and _is_above(name, top):
            break
        if err:
            # 4.1.19: this name's own records come before a parent's (RFC
            # 8659 §3), so without them the answer isn't known.
            last_err = err
            break
        if not recs:
            continue
        issue, issue_wild, iodef = [], [], []
        for r in recs:
            # dnspython returns CAA as: "0 issue \"letsencrypt.org\""
            m = re.match(r'^\s*(\d+)\s+(\S+)\s+"?([^"]*)"?\s*$', r)
            if not m:
                continue
            tag = m.group(2).lower()
            val = m.group(3).strip()
            if tag == "issue":
                issue.append(val)
            elif tag == "issuewild":
                issue_wild.append(val)
            elif tag == "iodef":
                iodef.append(val)
        if _is_above(name, top):
            # 4.1.29: CAs use these records, but the owner of a locality
            # name can't set them, so they aren't rated as theirs.
            outside = {"name": name, "records": recs, "covers": bool(issue)}
            break
        return {
            "present":         True,
            "issue":           issue,
            "issue_wild":      issue_wild,
            "iodef":           iodef,
            "records":         recs,
            "inherited_from":  None if name == domain else name,
        }
    return {
        "present":        False,
        "issue":          [],
        "issue_wild":     [],
        "iodef":          [],
        "records":        [],
        "inherited_from": None,
        "error":          last_err,
        **({"outside": outside} if outside else {}),
    }


# ── MTA-STS (RFC 8461) ───────────────────────────────────────────────────────
# Default-mode check: is the _mta-sts.<domain> TXT record present and what is
# its declared mode? Fetching the actual policy file is a separate (deep-mode)
# concern in check_mta_sts_policy() because it requires an HTTPS GET.

def check_mta_sts(domain):
    """Check for an MTA-STS TXT record at _mta-sts.<domain>.

    The TXT record format (RFC 8461 §3.1): v=STSv1; id=<arbitrary-id>
    The actual policy file (mode=enforce|testing|none) lives at
    https://mta-sts.<domain>/.well-known/mta-sts.txt and is only fetched in
    deep mode by check_mta_sts_policy().
    """
    recs = resolve(f"_mta-sts.{domain}", "TXT")
    err  = resolve_error(recs)
    if err:
        return {"present": False, "id": None, "error": err}
    # 4.1.19: RFC 8461 §3.1: records that don't begin with v=STSv1 are
    # discarded, and when the number left isn't one, or the one left isn't
    # valid, sending servers act as if there were none.
    found = [r for r in recs if re.match(r"\s*v=STSv1\s*(?:;|$)", r)]
    if not found:
        return {"present": False, "id": None, "record": None}
    id_match = re.search(r";\s*id\s*=\s*([^;\s]+)", found[0])
    invalid = (f"{len(found)} records, where one is allowed" if len(found) > 1
               else None if id_match else "no id= tag")
    return {"present": True, "id": id_match.group(1) if id_match else None, "record": found[0], "invalid": invalid}


# check_mta_sts_policy failures that mean sending servers can't use the
# policy either ("unreachable" and "blocked" may be the audit's own view).
_MTA_STS_BROKEN = {"no_host", "http_error", "bad_cert"}


def check_mta_sts_policy(domain):
    """Fetch the MTA-STS policy file (every scan, when the domain has MX).

    Returns {"fetched": True, "mode", "max_age", "mx", "problems"} when the
    file was read, else {"fetched": False, "error", "failure"}.

    RFC 8461 §3.3: sending servers fetch the policy over HTTPS from
    mta-sts.<domain> with a valid certificate, and ignore a policy they
    can't fetch or parse. So what decides the result is why a fetch failed:

      failure "unreachable"  timeout, refused or reset. A firewall in front
                             of the audit (not of mail servers) looks like
                             this, so the published record is taken at its
                             word and the check passes as "published".
      failure "blocked"      a bot challenge or block page answered. Same
                             reasoning: the policy is probably there.
      failure "no_host"      mta-sts.<domain> has no A/AAAA record.
      failure "http_error"   the server answered with an error status.
      failure "bad_cert"     the certificate doesn't validate.
      "problems" non-empty   the file was read but isn't a usable policy.

    The last four mean sending servers can't use the policy either.
    """
    host = f"mta-sts.{domain}"
    url = f"https://{host}/.well-known/mta-sts.txt"
    if _has_a_or_aaaa(host) is False:
        return {"fetched": False, "failure": "no_host", "error": f"{host} has no A/AAAA record"}
    log = transcript.current()
    try:
        # RFC 8461 §3.3: no redirects, and the certificate must validate —
        # so this one fetch uses a verifying client, unlike the shared one.
        def fetch(http2):
            with httpx.Client(http2=http2, verify=browser_like_context(), follow_redirects=False,
                              headers={"User-Agent": USER_AGENT},
                              timeout=httpx.Timeout(_http_timeout, connect=_http_connect_timeout)) as client:
                got = _request_capped(client, "GET", url)
            transcript.note_http(log, httpx.Request("GET", url), got)       # 4.1.21
            transcript.note_body(got, got.content)
            return got
        resp = fetch(True)
        if resp.status_code == 403 and resp.http_version == "HTTP/2" and not _bot_defence_kind(resp, resp.text):
            again = fetch(False)                # 4.1.51, as for the home page
            resp = again if again.is_success else resp
    except Exception as e:
        transcript.note_http(log, httpx.Request("GET", url), error=e)
        msg = str(e) or e.__class__.__name__
        low = msg.lower()
        if "certificate" in low or "ssl" in low or "tls" in low or "hostname mismatch" in low:
            return {"fetched": False, "failure": "bad_cert", "error": msg}
        return {"fetched": False, "failure": "unreachable", "error": msg}
    body = resp.text or ""
    if _bot_defence_kind(resp, body):
        return {"fetched": False, "failure": "blocked",
                "error": f"HTTP {resp.status_code} ({_bot_defence_kind(resp, body)} page)"}
    if not resp.is_success:
        return {"fetched": False, "failure": "http_error", "error": f"HTTP {resp.status_code}"}
    version = mode = max_age = None
    mx = []
    for line in body.splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        k, v = (x.strip() for x in line.split(":", 1))
        kl = k.lower()
        if kl == "version":
            version = v
        elif kl == "mode":
            mode = v.lower()
        elif kl == "max_age":
            try:
                max_age = int(v)
            except ValueError:
                pass
        elif kl == "mx":
            mx.append(v)
    problems = []
    if version != "STSv1":
        problems.append("no 'version: STSv1' line")
    if mode not in ("enforce", "testing", "none"):
        problems.append(f"mode is {mode!r}" if mode else "no mode line")
    if max_age is None:
        problems.append("no valid max_age")
    elif max_age > 31557600:
        problems.append(f"max_age {max_age} is over the RFC 8461 maximum of 31557600")
    if mode in ("enforce", "testing") and not mx:
        problems.append("no mx lines")
    return {"fetched": True, "mode": mode, "max_age": max_age, "mx": mx, "problems": problems}


# ── TLS-RPT (RFC 8460) ───────────────────────────────────────────────────────

def check_tls_rpt(domain):
    """Check for a TLS-RPT TXT record at _smtp._tls.<domain>.

    Format (RFC 8460 §3): v=TLSRPTv1; rua=mailto:reports@example.com
    """
    recs = resolve(f"_smtp._tls.{domain}", "TXT")
    err  = resolve_error(recs)
    if err:
        return {"present": False, "rua": None, "error": err}
    # 4.1.19: RFC 8460 §3: as for MTA-STS, more than one record counts as none.
    found = [r for r in recs if re.match(r"\s*v=TLSRPTv1\s*(?:;|$)", r)]
    if not found:
        return {"present": False, "rua": None, "record": None}
    rua_match = re.search(r"rua\s*=\s*([^;]+)", found[0])
    return {"present": True, "rua": rua_match.group(1).strip() if rua_match else None, "record": found[0],
            "record_count": len(found)}


# ── Mail client settings: SRV records (RFC 6186, RFC 8314) ───────────────────
# Email apps can find a domain's mail servers from SRV records. RFC 8314
# §4.5.2: providers "SHOULD advertise SRV records" and "SHOULD advertise
# servers that support Implicit TLS in preference to servers that support
# cleartext and/or STARTTLS operation". A target of "." says the service
# isn't offered (RFC 6186 §4).
MAIL_SRV_IMPLICIT = ("_submissions._tcp", "_imaps._tcp", "_pop3s._tcp")    # encrypted from the start
MAIL_SRV_STARTTLS = ("_submission._tcp", "_imap._tcp", "_pop3._tcp")       # start unencrypted


def check_mail_srv(domain):
    """3.5.86: the mail client SRV records published for `domain`.
    {"services": {label: [{"priority", "weight", "port", "target"}]},
     "error": str | None}; a label with no record, or only a "." target, is
    left out."""
    out = {"services": {}, "error": None}
    for label in MAIL_SRV_IMPLICIT + MAIL_SRV_STARTTLS:
        recs = resolve(f"{label}.{domain}", "SRV", lifetime=3.0)
        err = resolve_error(recs)
        if err:
            if not out["error"]:
                out["error"] = f"{label}: {err}"
            continue
        found = []
        for r in recs:
            parts = r.split()
            if len(parts) != 4 or parts[3] == ".":
                continue
            try:
                found.append({"priority": int(parts[0]), "weight": int(parts[1]), "port": int(parts[2]),
                              "target": parts[3].rstrip(".").lower()})
            except ValueError:
                continue
        if found:
            out["services"][label] = sorted(found, key=lambda x: (x["priority"], -x["weight"]))
    return out


# 4.1.56: the DNS names Microsoft tells its customers to set up, where each
# points (its commercial and US government clouds), and what it's for:
# learn.microsoft.com/microsoft-365/enterprise/external-domain-name-system-records
# and .../microsoft-365/domains/create-dns-records-at-cloudflare.
MS_SETUP = (
    ("autodiscover", "CNAME", ("outlook.com", "office365.us"), "Microsoft 365", "Setting up Outlook"),
    ("enterpriseregistration", "CNAME", ("windows.net", "microsoftonline.us"), "Microsoft Entra ID", "Registering staff devices"),
    ("enterpriseenrollment", "CNAME", ("manage.microsoft.com", "manage.microsoft.us"), "Microsoft Intune", "Managing staff devices"),
    ("_sipfederationtls._tcp", "SRV", ("lync.com", "skypeforbusiness.us"), "Microsoft Teams", "Chat with other organizations"),
)


def check_ms_setup(domain):
    """4.1.56: which of the names in MS_SETUP lead to Microsoft, for the
    report's Full details; no check rates it. {"names": [[name, record type,
    target, service, what it's for]], "error": str | None}. One that leads
    elsewhere, as every name does under a wildcard record, is left out."""
    def ask(label, kind):
        name = f"{label}.{domain}"
        if kind == "CNAME":
            chain, end = _cname_chain(name)
            return chain, end == "error"
        recs = resolve(name, kind, lifetime=3.0)
        failed = bool(resolve_error(recs))
        return [] if failed else [r.split()[-1].rstrip(".").lower() for r in recs if r.split()], failed
    got = _run_bounded({label: (ask, (label, kind)) for label, kind, *_rest in MS_SETUP}, 4.0, len(MS_SETUP))
    out = {"names": [], "error": None}
    for label, kind, ends, service, use in MS_SETUP:
        res = got.get(label)
        targets, failed = res if isinstance(res, tuple) else ([], True)
        if failed:
            out["error"] = out["error"] or f"{label}: the lookup failed"
        target = next((t for t in targets if any(t == e or t.endswith("." + e) for e in ends)), None)
        if target:
            out["names"].append([label, kind, target, service, use])
    return out


def check_site_names(domain):
    """4.1.56: the name the website's first IPv4 and IPv6 addresses go by in
    reverse DNS, which often names the hosting company. For Full details; not
    rated."""
    addresses = []
    for rtype in ("A", "AAAA"):
        got = resolve(domain, rtype)
        addresses += [] if resolve_error(got) else [a for a in got if _is_global(a)][:1]
    got = _run_bounded({a: (_reverse_dns, (a,)) for a in addresses}, 3.0, 2)
    return {"names": [got[a] for a in addresses if isinstance(got.get(a), dict)]}


def _is_global(address):
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False


def mail_srv_outcome(srv):
    """3.5.86: "implicit_tls" when the SRV records offer a service encrypted
    from the start, "starttls_only" when they only offer ones that start
    unencrypted, None when there are none (most domains: their provider's
    own setup tells email apps where to connect)."""
    services = (srv or {}).get("services") or {}
    if any(services.get(k) for k in MAIL_SRV_IMPLICIT):
        return "implicit_tls"
    if any(services.get(k) for k in MAIL_SRV_STARTTLS):
        return "starttls_only"
    return None


# ── BIMI (Brand Indicators for Message Identification) ───────────────────────
# BIMI lets mail providers display a brand's logo beside authenticated
# messages in the inbox. It's published as a TXT record at
# default._bimi.<domain> with the form:
#
#   v=BIMI1; l=https://example.com/logo.svg; a=https://example.com/vmc.pem
#
#   l=  the logo: an HTTPS URL to a Tiny-PS-profile SVG. Required (an empty
#       l= is a valid "self-asserting opt-out", but a record with neither
#       l= nor a= is malformed).
#   a=  the VMC (Verified Mark Certificate) or CMC: an HTTPS URL to the
#       PEM-encoded cert proving trademark ownership. Optional in the spec,
#       but Gmail and Apple Mail require it to actually display the logo.
#
# BIMI has a hard prerequisite: DMARC must be at enforcement (p=quarantine
# or p=reject, with sufficient pct). Mail providers refuse to display a
# BIMI logo for a domain whose DMARC is p=none. So a BIMI record on a
# domain with weak DMARC is a misconfiguration — the record exists but
# will never render. We cross-reference the DMARC result to surface that.
#
# This is DNS-only: a single TXT lookup, joining the other email checks in
# the DNS-worker phase. We deliberately do NOT fetch the logo URL or
# validate the SVG profile / VMC chain here — that's real HTTP work and
# extra latency per audit, out of scope for the cheap DNS-level signal.
# The parsed l= / a= presence is enough to tell the operator whether their
# record is structurally complete.

def check_bimi(domain):
    """Check for a BIMI record at default._bimi.<domain>.

    Returns:
      present:    bool — a v=BIMI1 record was found
      has_logo:   bool — the record carries a non-empty l= (logo URL)
      has_vmc:    bool — the record carries a non-empty a= (VMC/CMC URL)
      logo_url:   str | None
      vmc_url:    str | None
      selfassert: bool — record present but l= empty (self-asserting opt-out)
      record:     the raw TXT string, or None
      error:      resolver error string, or None

    Never raises.
    """
    recs = resolve(f"default._bimi.{domain}", "TXT")
    err  = resolve_error(recs)
    if err:
        return {"present": False, "has_logo": False, "has_vmc": False,
                "logo_url": None, "vmc_url": None, "selfassert": False,
                "record": None, "error": err}

    for r in recs:
        # BIMI records start with v=BIMI1 (case-insensitive per spec).
        if re.match(r"\s*v\s*=\s*BIMI1\b", r, re.IGNORECASE):
            l_match = re.search(r"\bl\s*=\s*([^;]*)", r, re.IGNORECASE)
            a_match = re.search(r"\ba\s*=\s*([^;]*)", r, re.IGNORECASE)
            logo = (l_match.group(1).strip() if l_match else "") or ""
            vmc  = (a_match.group(1).strip() if a_match else "") or ""
            has_logo = bool(logo)
            has_vmc  = bool(vmc)
            # l= present but empty is the spec's "self-asserting opt-out"
            # (the domain declares BIMI participation without a logo).
            selfassert = (l_match is not None) and not has_logo
            return {
                "present":    True,
                "has_logo":   has_logo,
                "has_vmc":    has_vmc,
                "logo_url":   logo or None,
                "vmc_url":    vmc or None,
                "selfassert": selfassert,
                "record":     r,
                "error":      None,
            }

    return {"present": False, "has_logo": False, "has_vmc": False,
            "logo_url": None, "vmc_url": None, "selfassert": False,
            "record": None, "error": None}

def check_dane(domain, mx_entries):
    """For each MX host, look up TLSA records at _25._tcp.<mx-host>.

    Returns:
      mx_count:     total MX hosts checked
      with_tlsa:    list of MX hosts that returned TLSA records
      without_tlsa: list of MX hosts that did not
      failed:       (4.1.13) MX hosts whose lookup failed: in neither list
      secure:       (4.1.13) dict mx_host -> whether a validating resolver
                    says the host's TLSA records are DNSSEC-signed (None
                    when it didn't answer). Senders ignore records that
                    aren't (RFC 7672 §2.2)
      records:      dict mx_host -> list of TLSA record strings
    """
    if not mx_entries:
        return {"mx_count": 0, "with_tlsa": [], "without_tlsa": [], "failed": [], "secure": {}, "records": {}}
    mx_entries = mx_entries[:MAX_SERVERS_ASKED]

    # Cap concurrency at 8 — a domain with hundreds of MX hosts is exotic but
    # we don't want to blow up the thread pool.
    hosts = [e["host"] for e in mx_entries]
    results = {}

    def _check_one(host):
        # 5s lifetime — DANE is now --deep-gated, so we can afford to wait
        # for resolvers that handle TLSA queries slowly (the common case
        # when the MX host's zone isn't DNSSEC-signed). False negatives
        # under a tighter budget would have under-reported DANE coverage,
        # which we'd rather not do when the user explicitly asked for the
        # heavy probe by passing --deep.
        recs = resolve(f"_25._tcp.{host}", "TLSA", lifetime=5.0)
        if resolve_error(recs):
            return host, None, None              # 4.1.13: not known, rather than none
        # Filter to only records that look like TLSA (4 fields: usage, selector,
        # matching-type, certificate-association-data). dnspython returns them
        # already formatted but DNS errors elsewhere could leak through.
        tlsa = [r for r in recs if len(r.split()) >= 4]
        return host, tlsa, _dnssec_validated(f"_25._tcp.{host}", "TLSA") if tlsa else None

    secure = {}
    with ThreadPoolExecutor(max_workers=min(8, len(hosts))) as ex:
        for host, tlsa, signed in ex.map(_check_one, hosts):
            results[host] = tlsa
            if tlsa:
                secure[host] = signed

    with_tlsa    = [h for h, t in results.items() if t]
    without_tlsa = [h for h, t in results.items() if t == []]
    return {
        "mx_count":      len(hosts),
        "with_tlsa":     with_tlsa,
        "without_tlsa":  without_tlsa,
        "failed":        [h for h, t in results.items() if t is None],
        "secure":        secure,
        "records":       {h: t or [] for h, t in results.items()},
    }


# ── DKIM probing (common selectors only — partial check) ─────────────────────

def _parse_dkim_record(rec):
    """Parse a DKIM TXT record into key strength fields.

    Returns dict:
      algorithm:  'rsa' | 'ed25519' | 'unknown'
      bits:       int (RSA modulus bit length) or None for ed25519/unknown
      strength:   'good' | 'weak' | 'broken' | 'unparseable' | 'revoked'

    DKIM record format (RFC 6376 §3.6.1) is tag=value; tags separated by
    semicolons. Tags relevant here:
      v=DKIM1     version (must be present; we already verified upstream)
      k=rsa|ed25519   key type, default 'rsa' if absent
      p=<base64>  public key data; empty string means revoked key
      h=          permitted hash algorithms (informational, not scored)

    For RSA we decode the SubjectPublicKeyInfo DER and walk to the modulus.
    The structure is fixed (RFC 8017 §A.1.1): SPKI → AlgorithmIdentifier +
    BIT STRING containing RSAPublicKey (SEQUENCE of two INTEGERs: modulus,
    exponent). We only need the modulus length, so a small DER walk is
    sufficient — no need for the cryptography library.

    For Ed25519 the public key is always 32 bytes (256 bits), so 'bits' is
    None and the algorithm itself implies the strength.
    """
    out = {"algorithm": "unknown", "bits": None, "strength": "unparseable"}

    # Parse tag=value pairs. Whitespace and tag case-insensitivity per RFC.
    tags = {}
    for part in rec.split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        tags[k.strip().lower()] = v.strip()

    k_tag = tags.get("k", "rsa").lower()
    p_tag = tags.get("p", "")
    # 3.5.35 (RFC 6376 §3.6.1): t=y marks a key in testing mode, which
    # verifiers "MUST NOT treat ... differently from unsigned email"; h=
    # lists the hash algorithms the key may be used with (all when absent).
    out["testing"] = "y" in [f.strip().lower() for f in tags.get("t", "").split(":")]
    out["hashes"] = [x.strip().lower() for x in tags.get("h", "").split(":") if x.strip()] or None

    if p_tag == "":
        # Empty p= means key revoked per RFC 6376 §3.6.1 — operator has
        # explicitly disabled this selector. Treat as not-a-finding for
        # scoring purposes; surface the state in the result.
        out["algorithm"] = k_tag if k_tag in ("rsa", "ed25519") else "unknown"
        out["strength"]  = "revoked"
        return out

    if k_tag == "ed25519":
        out["algorithm"] = "ed25519"
        out["strength"]  = "good"
        return out

    if k_tag != "rsa":
        # Unknown algorithm tag (RFC reserves 'k=' for future use). Don't
        # guess. Report as unparseable so it scores as no-signal.
        return out

    out["algorithm"] = "rsa"

    # Decode and walk the DER. Tolerate whitespace in the base64 (some
    # operators wrap long records).
    try:
        der = base64.b64decode("".join(p_tag.split()), validate=False)
    except Exception:
        return out  # strength stays 'unparseable'

    # Walk: SEQUENCE { SEQUENCE { algorithm OID, params }, BIT STRING { ... } }
    # Inside the BIT STRING, after the unused-bits leading byte, there's
    # another SEQUENCE { INTEGER modulus, INTEGER exponent }.
    def _read_len(buf, i):
        """Return (length, next_index). Handles short and long form."""
        b = buf[i]
        i += 1
        if b < 0x80:
            return b, i
        n = b & 0x7f
        if n == 0 or i + n > len(buf):
            raise ValueError("bad DER length")
        L = 0
        for _ in range(n):
            L = (L << 8) | buf[i]
            i += 1
        return L, i

    try:
        i = 0
        if der[i] != 0x30:  # outer SEQUENCE
            return out
        i += 1
        _, i = _read_len(der, i)
        if der[i] != 0x30:  # AlgorithmIdentifier SEQUENCE
            return out
        i += 1
        algo_len, i = _read_len(der, i)
        i += algo_len  # skip past AlgorithmIdentifier
        if der[i] != 0x03:  # BIT STRING
            return out
        i += 1
        bs_len, i = _read_len(der, i)
        # First byte of BIT STRING content is "unused bits" count; skip it.
        i += 1
        if der[i] != 0x30:  # inner SEQUENCE { modulus, exponent }
            return out
        i += 1
        _, i = _read_len(der, i)
        if der[i] != 0x02:  # INTEGER (modulus)
            return out
        i += 1
        mod_len, i = _read_len(der, i)
        # Strip leading 0x00 sign-padding byte if present (DER encodes
        # positive integers with high bit set as N+1 bytes).
        if mod_len > 0 and der[i] == 0x00:
            mod_len -= 1
        bits = mod_len * 8
        out["bits"] = bits
        out["fault"] = broken_keys.fault(broken_keys.dkim_modulus(der)) or "none"      # 4.1.60
    except (IndexError, ValueError):
        return out

    # Strength buckets per RFC 8301 (which deprecated <1024) and current
    # NIST SP 800-57 guidance (2048+ acceptable through 2030+).
    if bits >= 2048:
        out["strength"] = "good"
    elif bits >= 1024:
        out["strength"] = "weak"
    else:
        out["strength"] = "broken"
    return out


# 3.5.67: mail providers whose DKIM selectors are fixed, found by their MX
# hosts. Microsoft 365 uses selector1 and selector2 (MX under
# mail.protection.outlook.com, or mx.microsoft with DNSSEC); Fastmail fm1-fm3
# (messagingengine.com); Proton protonmail, protonmail2, protonmail3
# (protonmail.ch). iCloud's sig1 is left out: its key isn't reliably
# answered over DNS, so a missing key there proves nothing.
_DKIM_PROVIDERS = (
    ("Microsoft 365", (".mail.protection.outlook.com", ".mx.microsoft"), ("selector1", "selector2")),
    ("Fastmail", (".messagingengine.com",), ("fm1", "fm2", "fm3")),
    ("Proton Mail", (".protonmail.ch",), ("protonmail", "protonmail2", "protonmail3")),
)


def dkim_provider(mx):
    """3.5.67: (provider, selectors) for the first MX host at a provider in
    _DKIM_PROVIDERS, or (None, ())."""
    for e in (mx or {}).get("entries") or []:
        host = "." + str(e.get("host") or "").lower().rstrip(".")
        for name, suffixes, selectors in _DKIM_PROVIDERS:
            if host.endswith(suffixes):
                return name, selectors
    return None, ()


def dkim_selector_outcome(dkim, mx):
    """"found", "not_found", or "provider_missing" (3.5.67): the MX shows a
    provider with fixed selectors, and none of them has a key. "unchecked"
    (4.1.13) when no key was found and a lookup that could have found one
    failed."""
    provider, selectors = dkim_provider(mx)
    found = set(dkim.get("found") or [])
    failed = set(dkim.get("failed") or [])               # 4.1.13
    # 4.1.65: a name that is a CNAME shows the MX records of the name it points
    # to. The provider signs that name's mail, so keys are missing only there.
    if provider and not found & set(selectors) and not (mx or {}).get("alias_of"):
        return "unchecked" if failed & set(selectors) else "provider_missing"
    return "found" if found else "unchecked" if failed else "not_found"


def _score_dkim(dkim, mx, _p):
    """The four DKIM checks for one mail domain (4.1.57: a redirect target's too)."""
    dkim = dkim or {}
    if dkim.get("checked"):
        _p("DKIM (common selectors)", dkim_selector_outcome(dkim, mx))
        # Key strength is scored only when at least one selector was
        # found — otherwise we have no key to evaluate. Maps the
        # check's worst_strength directly to a rubric outcome key.
        ws = dkim.get("worst_strength")
        # 3.4.6: a 1024-bit key published beside a 2048-bit one is the
        # usual trace of a key rotation (Microsoft 365 alternates
        # selector1 and selector2); the stronger key is likely the one
        # in use. Still worth retiring, so Low rather than Medium.
        if ws == "weak" and any((k or {}).get("strength") == "good" for k in (dkim.get("keys") or {}).values()):
            ws = "weak_rotation"
        if ws in ("good", "weak", "weak_rotation", "broken", "unparseable", "revoked"):
            _p("DKIM key strength", ws)
        # 3.5.35: testing mode (t=y) and hash algorithms (h=).
        for label, outcome in (("DKIM testing mode", dkim_testing_outcome(dkim)), ("DKIM hash algorithm", dkim_hash_outcome(dkim))):
            if outcome:
                _p(label, outcome)
        # ws is None → no found selectors; not scored (consistent with
        # 'not_found' on the parent DKIM check).
    elif dkim.get("error"):
        _p("DKIM (common selectors)", "unchecked")               # 4.1.13


def is_dkim_key(record):
    """4.1.19: whether a TXT record is a DKIM key: it has a p= tag, and v= is
    DKIM1 or left out (RFC 6376 §3.6.1: v= is only recommended). Before, a
    key without v= wasn't found."""
    tags = {}
    for part in (record or "").split(";"):
        name, eq, value = part.partition("=")
        if eq:
            tags.setdefault(name.strip().lower(), value.strip())
    return "p" in tags and tags.get("v", "DKIM1") == "DKIM1"


def check_dkim_common(domain):
    """Probe a small list of common DKIM selectors.

    DKIM keys live at <selector>._domainkey.<domain>. Selector names are
    arbitrary, so absence proves nothing — this is a positive-only signal.
    The render layer must present the result with the partial-check caveat
    front and centre.

    Returns:
      checked:     list of selectors probed
      found:       list of selectors that returned a v=DKIM1 record
      records:     dict selector -> raw record string
      keys:        dict selector -> parsed key info (algorithm, bits, strength)
      worst_strength: 'good' | 'weak' | 'broken' | 'unparseable' | 'revoked'
                      | None (if no keys found)
      failed:      (4.1.13) selectors whose lookup failed
    """
    found, recs, keys, failed = [], {}, {}, []

    def _probe(selector):
        # 2s lifetime — DKIM common-selector probes are NXDOMAIN-likely for
        # most domains (selectors are operator-chosen and arbitrary), so the
        # default 5s wait per missing selector is wasted time. Same trade-off
        # as DANE: false negatives only under-report a partial check that's
        # already explicitly labelled as partial in the report.
        result = resolve(f"{selector}._domainkey.{domain}", "TXT", lifetime=2.0)
        if resolve_error(result):
            return selector, False
        for r in result:
            if is_dkim_key(r):
                return selector, r
        return selector, None

    with ThreadPoolExecutor(max_workers=min(16, len(DKIM_COMMON_SELECTORS))) as ex:
        for selector, rec in ex.map(_probe, DKIM_COMMON_SELECTORS):
            if rec:
                found.append(selector)
                recs[selector] = rec
                keys[selector] = _parse_dkim_record(rec)
            elif rec is False:
                failed.append(selector)

    # Aggregate worst observed strength across found selectors. Severity
    # ordering (worst → best): broken > weak > unparseable > revoked > good.
    # Revoked ranks better than unparseable because revocation is a
    # deliberate operator action; unparseable means we couldn't read the key.
    severity = {"broken": 4, "weak": 3, "unparseable": 2, "revoked": 1, "good": 0}
    worst = None
    for k in keys.values():
        s = k.get("strength")
        if s is None:
            continue
        if worst is None or severity.get(s, -1) > severity.get(worst, -1):
            worst = s

    return {
        "checked":        list(DKIM_COMMON_SELECTORS),
        "found":          found,
        "records":        recs,
        "keys":           keys,
        "worst_strength": worst,
        "failed":         failed,
    }


# ── DNS hygiene: NS and SOA ──────────────────────────────────────────────────

def check_ns_soa(domain):
    """Check authoritative NS list and SOA serial for the domain.

    RFC 1034 §4.1 recommends at least two nameservers for redundancy.
    SOA serial is informational — useful for change tracking.
    """
    # 3.5.74: the zone's nameservers when `domain` is a name inside a zone.
    zone, outside = zone_to_check(domain)
    ns_records  = resolve(zone, "NS")
    soa_records = resolve(zone, "SOA")

    ns_err  = resolve_error(ns_records)
    soa_err = resolve_error(soa_records)

    nameservers = []
    if not ns_err:
        nameservers = sorted(set(r.rstrip(".").lower() for r in ns_records))

    soa = None
    if not soa_err and soa_records:
        # SOA format: "primary admin serial refresh retry expire minimum"
        parts = soa_records[0].split()
        if len(parts) >= 7:
            try:
                soa = {
                    "primary":  parts[0].rstrip("."),
                    "admin":    parts[1].rstrip("."),
                    "serial":   int(parts[2]),
                    "refresh":  int(parts[3]),
                    "retry":    int(parts[4]),
                    "expire":   int(parts[5]),
                    "minimum":  int(parts[6]),
                }
            except (ValueError, IndexError):
                pass

    return {
        "nameservers":   nameservers,
        "ns_count":      len(nameservers),
        "ns_error":      ns_err,
        "soa":           soa,
        "soa_error":     soa_err,
        "zone":          zone,          # 3.5.74
        "name":          domain.rstrip(".").lower(),
        **({"outside": True} if outside else {}),               # 4.1.29
    }


# ── NS health: lame delegation + open recursive resolver ─────────────────────

# 4.1.18: the most nameservers, and mail servers, one audit asks. Far more
# than any real domain has; a domain can list hundreds, all of them other
# people's.
MAX_SERVERS_ASKED = 20


# 4.1.77: said of the questions whose answers are read for their TTLs.
TTL_NOTE = "for its TTL"


def check_ns_health(domain, *, ns_list=None, timeout=2.5):
    """For each authoritative NS of `domain`, check two things:

    1. Lame delegation (RFC 1034 §4.2): the NS, when queried directly for
       NS records of this zone, MUST set the AA (Authoritative Answer) flag
       in its response. An NS that doesn't is "lame" — it's listed at the
       parent but doesn't actually serve this zone. Common cause: an old
       NS left in the registrar's delegation after a DNS provider move.

    2. Open recursive resolver (RFC 5358 / BCP 140): an authoritative-only
       NS should NOT recursively resolve queries for unrelated zones from
       arbitrary clients. An NS that does is usable for DNS amplification
       attacks. We probe by querying for a well-known third-party zone
       (cloudflare.com A) with the RD (Recursion Desired) bit set, and
       checking whether the response has the RA (Recursion Available) flag
       AND actually contains an answer for the third-party zone.

    Both probes are direct UDP queries to the NS (one each), parallelised
    across NS. Each NS hostname is resolved to an IP first via the system
    resolver; if resolution fails the NS is skipped with an error.

    Returns:
      lame_ns:        list of NS hostnames that didn't set AA on the
                      NS-for-own-zone query
      open_resolver_ns: list of NS hostnames that recursively answered
                      the cloudflare.com probe
      probed:         total NS that were successfully probed
      unprobed:       list of (ns_hostname, reason) for NS we couldn't
                      reach (DNS resolution failed, UDP timeout, etc.)
      ns_list:        the NS list we tested (echo back for renderers)
      error:          set only if we couldn't get the NS list at all

    3.5.12 adds, from the same probes plus one query to the parent zone:
      ns_sets:        {ns_hostname: [NS names it serves for the zone]},
                      from the authoritative answer to the step-2 query
      serials:        {ns_hostname: SOA serial it serves}
      parent:         {"zone", "server", "ns": [names]} — the delegation
                      the parent zone's server hands out (RFC 1034 §4.2.2:
                      both sides of a zone cut should list the same NS
                      records), or {"error"} when it couldn't be read
    """
    # 3.5.74: probe the zone the name is in; its servers answer for the zone.
    asked = domain.rstrip(".").lower()
    domain, outside = zone_to_check(domain)
    if outside:                         # 4.1.29: someone else's servers, not rated or probed
        return {"error": None, "outside": True, "lame_ns": [], "open_resolver_ns": [],
                "probed": 0, "unprobed": [], "ns_list": []}
    # Get the NS list to probe. Caller can pre-supply (saves a DNS query
    # when check_ns_soa already ran in this audit) or we fetch it ourselves.
    if ns_list is None:
        ns_records = resolve(domain, "NS")
        ns_err     = resolve_error(ns_records)
        if ns_err:
            return {
                "error":       ns_err,
                "lame_ns":     [],
                "open_resolver_ns": [],
                "probed":      0,
                "unprobed":    [],
                "ns_list":     [],
            }
        ns_list = sorted(set(r.rstrip(".").lower() for r in ns_records))
    ns_list = list(ns_list)[:MAX_SERVERS_ASKED]

    if not ns_list:
        return {
            "error":       "no_nameservers",
            "lame_ns":     [],
            "open_resolver_ns": [],
            "probed":      0,
            "unprobed":    [],
            "ns_list":     [],
        }

    # Probe target for the open-recursor test. cloudflare.com is a stable,
    # high-availability zone that any open resolver can answer — and one
    # that no authoritative NS for `domain` should answer for (cloudflare.com
    # is not their zone). Using a third-party zone rather than something
    # like "." or "google.com" specifically: we want a zone the NS is
    # unlikely to be authoritative for AND a zone whose answer is small
    # enough not to push us into TCP fallback territory.
    RECURSION_PROBE_ZONE = "cloudflare.com"

    lame:        list[str]                 = []
    open_recur:  list[str]                 = []
    versions:    dict[str, str]            = {}
    ns_sets:     dict[str, list[str]]      = {}
    serials:     dict[str, int]            = {}
    primaries:   dict[str, str]            = {}   # 4.1.65: the primary each server's SOA names
    parent:      dict                      = {}
    tcp_ok:      dict[str, bool]           = {}   # 3.5.59: RFC 7766 §5
    edns:        dict[str, str]            = {}   # 3.5.59: RFC 6891
    soa_sigs:    dict[str, list[int]]      = {}   # 3.5.59: [inception, expiration] of the SOA RRSIG
    ns_cname:    dict[str, str]            = {}   # 3.5.62: NS names that are CNAMEs (RFC 2181 §10.3)
    behaviour_cached: dict[str, float]     = {}   # 3.5.80: when a server's cached behaviour was checked
    recursion_checked: set                 = set()
    # 4.1.77: how long the website's and mail servers' records may be saved.
    # Read from two nameservers, not a resolver, whose copy shows only the time left.
    ttls:        dict[tuple, int]          = {}
    soa_ttls:    dict[str, int]            = {}
    ns_addrs:    dict[str, dict]           = {}   # 4.1.79: {name: {"A": [...], "AAAA": [...]}}, None: the lookup failed
    ttl_servers: list[str]                 = []   # the ones chosen to be asked
    ttl_answers: list[bool]                = []
    ttl_names = [(asked, t) for t in ("A", "AAAA", "MX")] + (
        [(f"www.{asked}", t) for t in ("A", "AAAA")] if asked == domain.rstrip(".").lower() else [])
    unprobed:    list[tuple[str, str]]     = []
    results_lock = threading.Lock()

    log = transcript.current()

    def _ask(ns_host, ns_ip, send, query, wait, note=None):
        """Send one query straight to a nameserver, noted in the transcript."""
        try:
            resp = send(query, ns_ip, timeout=wait)
        except Exception as e:
            _note_message(log, query, None, server=f"{ns_host} ({ns_ip})", error=e, note=note)
            raise
        _note_message(log, query, resp, server=f"{ns_host} ({ns_ip})", note=note)
        return resp

    def _probe_one(ns_host):
        # Step 1: resolve NS hostname to an IP we can query. 3.5.25: A and
        # AAAA at the same time.
        with ThreadPoolExecutor(max_workers=3) as rx:
            fa = rx.submit(resolve, ns_host, "A", lifetime=2.0)
            f6 = rx.submit(resolve, ns_host, "AAAA", lifetime=2.0)
            # 3.5.62: RFC 2181 §10.3: an NS record's value "must not be an alias".
            fc = rx.submit(resolve, ns_host, "CNAME", lifetime=2.0)
        a, aaaa = fa.result(), f6.result()
        with results_lock:
            ns_addrs[ns_host] = {t: None if resolve_error(x) else sorted(map(_ip_text, x)) for t, x in (("A", a), ("AAAA", aaaa))}
        cname = fc.result()
        if cname and not resolve_error(cname):
            with results_lock:
                ns_cname[ns_host] = cname[0].rstrip(".").lower()
        addrs = []
        for r in a + aaaa:
            if not r.startswith("ERROR:"):
                addrs.append(r)
        if not addrs:
            with results_lock:
                unprobed.append((ns_host, "ns_unreachable"))
            return
        if netguard.installed():
            # 4.1.17: these queries go straight to the address, past the
            # guard on name lookups, so the web service checks it here: a
            # nameserver at a private address is on the service's own
            # network, not the domain's.
            addrs = [x for x in addrs if _is_public_ip(x)]
            if not addrs:
                with results_lock:
                    unprobed.append((ns_host, "ns_unreachable"))
                return
        ns_ip = addrs[0]

        # Step 2: lame-delegation probe — NS for own zone, expect AA flag.
        # Critical: dns.message.make_query sets RD by default, and some
        # nameservers (Cloudflare, others) interpret an RD-set query as
        # a recursive request and serve from cache without setting AA.
        # We're asking the NS to answer authoritatively, so RD must be
        # cleared. We also don't want want_dnssec=True confusing things.
        try:
            q1 = dns.message.make_query(domain, "NS")
            q1.flags &= ~dns.flags.RD  # clear RD — authoritative answer wanted
            t_q1 = time.monotonic()
            r1 = _ask(ns_host, ns_ip, dns.query.udp, q1, timeout)
            rtt = time.monotonic() - t_q1
            if r1.flags & dns.flags.TC and not r1.flags & dns.flags.AA:
                # 4.1.65: cut short: the answer is the one over TCP (RFC 1035
                # §4.2.1). Some DDoS filters answer every UDP question this way,
                # without AA, for a nameserver that is fine.
                r1 = _ask(ns_host, ns_ip, dns.query.tcp, q1, min(timeout, max(1.5, 8 * rtt)), "over TCP")
            aa_set = bool(r1.flags & dns.flags.AA)
            if not aa_set:
                with results_lock:
                    lame.append(ns_host)
            else:
                # 3.5.12: the NS set this server serves for the zone.
                names = sorted({rd.target.to_text().rstrip(".").lower()
                                for rrset in r1.answer if rrset.rdtype == dns.rdatatype.NS
                                for rd in rrset})
                if names:
                    with results_lock:
                        ns_sets[ns_host] = names
        except (dns.exception.DNSException, OSError, EOFError):
            with results_lock:
                unprobed.append((ns_host, "lame_probe_failed"))
            return

        # 3.5.25: the server has just answered, so its response time is
        # known. The three questions below go out together, each waiting a
        # few times that long rather than the full timeout: a server that
        # answered in 30 ms and ignores a question (Amazon Route 53 never
        # answers version.bind) would otherwise cost 2 s an audit. Recursion
        # gets longer: a resolver may have to look the answer up first.
        quick = min(timeout, max(0.4, 5 * rtt))
        recursion_wait = min(timeout, max(1.0, 5 * rtt))

        # Step 2b (3.5.12): the SOA serial this server serves. Every
        # authoritative server should serve the same one (RFC 1996; IANA's
        # name server requirements); a lagging one serves an old zone.
        def _soa():
            # 3.5.59: with the DO bit, so a signed zone's answer carries the
            # SOA's RRSIG; its validity period comes straight from the
            # authoritative server, not a resolver's cache.
            try:
                qs = dns.message.make_query(domain, "SOA", want_dnssec=True)
                qs.flags &= ~dns.flags.RD
                rs = _ask(ns_host, ns_ip, dns.query.udp, qs, quick, "DNSSEC asked for")
                if rs.flags & dns.flags.TC:
                    rs = _ask(ns_host, ns_ip, dns.query.tcp, qs, min(timeout, max(1.5, 8 * rtt)), "DNSSEC asked for, over TCP")
                if rs.flags & dns.flags.AA:
                    for rrset in rs.answer:
                        if rrset.rdtype == dns.rdatatype.SOA:
                            with results_lock:
                                serials[ns_host] = int(rrset[0].serial)
                                soa_ttls[ns_host] = int(rrset.ttl)
                                primaries[ns_host] = rrset[0].mname.to_text().rstrip(".").lower()
                        elif rrset.rdtype == dns.rdatatype.RRSIG:
                            for sig in rrset:
                                if sig.type_covered == dns.rdatatype.SOA:
                                    with results_lock:
                                        soa_sigs[ns_host] = [int(sig.inception), int(sig.expiration)]
                                    break
            except (dns.exception.DNSException, OSError, EOFError, ValueError, IndexError):
                pass

        # 3.5.59: RFC 7766 §5, "Authoritative server implementations MUST
        # support TCP". One SOA query over TCP, as a resolver sends when an
        # answer is too large for UDP.
        def _tcp():
            ok = False
            for _try in range(2):                # 4.1.65: a second time before it counts
                try:
                    qt = dns.message.make_query(domain, "SOA")
                    qt.flags &= ~dns.flags.RD
                    rt = _ask(ns_host, ns_ip, dns.query.tcp, qt, min(timeout, max(1.5, 8 * rtt)), "over TCP")
                    ok = rt.rcode() == dns.rcode.NOERROR
                except (dns.exception.DNSException, OSError, EOFError):
                    # 3.5.95: dnspython raises EOFError when the server closes
                    # the connection without answering (one provider's
                    # nameservers, 2026-12-12). Uncaught, it ended the probe and
                    # the server was left out of the TCP check.
                    ok = False
                if ok:
                    break
            with results_lock:
                tcp_ok[ns_host] = ok

        # 3.5.59: EDNS (RFC 6891). An EDNS(0) query must get an OPT record
        # back (§6.1.1); one for EDNS version 1 must get BADVERS (§6.1.3).
        # The two tests DNS Flag Day 2019 made resolvers depend on.
        def _edns():
            def ask(version, wait):
                # Set on the message: dnspython 2.4's make_query(use_edns=1)
                # treats 1 as True and sends version 0.
                q = dns.message.make_query(domain, "SOA")
                q.use_edns(version, payload=1232)
                q.flags &= ~dns.flags.RD
                return _ask(ns_host, ns_ip, dns.query.udp, q, wait, f"EDNS version {version}")
            # 4.1.65: a bad answer counts when it comes twice, and silence when
            # a question without EDNS is answered right after. One lost packet
            # or one busy moment said "broken" for servers that are fine, and
            # the cache repeated it for hours.
            # 4.1.66: a reply that can't be read counts as neither.
            bad, good, unread = [], False, False
            for wait in (quick, min(timeout, 2 * quick), min(timeout, max(1.5, 2 * quick))):
                try:
                    r0 = ask(0, wait)
                except dns.exception.Timeout:
                    continue
                except (dns.exception.DNSException, OSError):
                    unread = True
                    continue
                if r0.edns >= 0 and r0.rcode() == dns.rcode.NOERROR:
                    good = True
                    break
                if r0.flags & dns.flags.TC or r0.rcode() == dns.rcode.REFUSED:
                    return                       # a filter or a rate limit, not how it handles EDNS
                bad.append("no_edns" if r0.edns < 0 else "error")
                if len(bad) == 2:
                    break
            if good:
                outcome = "version_no_answer"
                for wait in (quick, min(timeout, 2 * quick)):
                    try:
                        r1 = ask(1, wait)
                        outcome = "ok" if r1.rcode() == dns.rcode.BADVERS else "version_ignored"
                        break
                    except dns.exception.Timeout:
                        continue
                    except (dns.exception.DNSException, OSError):
                        outcome = "version_ignored"
                        break
            elif len(bad) == 2:
                outcome = bad[-1]
            elif bad or unread:
                return
            else:
                try:
                    plain = dns.message.make_query(domain, "SOA")
                    plain.flags &= ~dns.flags.RD
                    rp = _ask(ns_host, ns_ip, dns.query.udp, plain, min(timeout, max(1.0, 2 * quick)), "no EDNS")
                except (dns.exception.DNSException, OSError):
                    return                       # it isn't answering anything now
                if not rp.flags & dns.flags.AA:
                    return                       # a filter's answer, not the nameserver's
                outcome = "no_answer"
            with results_lock:
                edns[ns_host] = outcome

        # Step 3: open-recursor probe — query for a third-party zone with
        # RD set; flag as open if the response has RA + answer + NOERROR
        # AND the answer is non-authoritative (AA flag clear). An NS that
        # happens to also be authoritative for the probe target zone is
        # NOT an open resolver — it just answered authoritatively from
        # its own data. The AA-clear check filters that out.
        def _recursion():
            try:
                q2 = dns.message.make_query(RECURSION_PROBE_ZONE, "A")
                q2.flags |= dns.flags.RD
                r2 = _ask(ns_host, ns_ip, dns.query.udp, q2, recursion_wait, "recursion asked for")
                ra_set     = bool(r2.flags & dns.flags.RA)
                aa_set     = bool(r2.flags & dns.flags.AA)
                has_answer = len(r2.answer) > 0
                # RFC 5358 / BCP 140: an open resolver is one that recursively
                # serves arbitrary clients. RA + non-empty answer + NOERROR
                # AND not-authoritative = it actually recursed for us. If AA
                # is set the NS was authoritative for the probe target, which
                # is benign.
                if (ra_set and has_answer
                        and r2.rcode() == dns.rcode.NOERROR
                        and not aa_set):
                    with results_lock:
                        open_recur.append(ns_host)
                with results_lock:
                    recursion_checked.add(ns_host)      # 3.5.80: a conclusion, either way
            except (dns.exception.DNSException, OSError):
                # Open-resolver probe failing isn't a finding either way:
                # it just means we couldn't conclude. We still scored the
                # lame check (which succeeded above).
                pass

        # Step 4 (3.5.9): version.bind, CHAOS class. BIND gives its version
        # unless told not to; most providers refuse or give a placeholder.
        # One small query, only to a public address.
        def _version():
            try:
                q3 = dns.message.make_query("version.bind", "TXT", "CH")
                q3.flags &= ~dns.flags.RD
                r3 = _ask(ns_host, ns_ip, dns.query.udp, q3, quick)
                for rrset in r3.answer:
                    for rd in rrset:
                        text = b"".join(getattr(rd, "strings", ())).decode("ascii", "replace")[:120]
                        if text:
                            with results_lock:
                                versions[ns_host] = text
                        break
                    break
            except (dns.exception.DNSException, OSError, ValueError):
                pass

        # 4.1.77: every record's TTL, for the names in the domain's own zone. A
        # CNAME can lead out of it, and what's there is someone else's to set.
        def _ttls():
            zone_name = dns.name.from_text(domain)

            def one(item):
                try:
                    q = dns.message.make_query(*item)
                    q.flags &= ~dns.flags.RD
                    r = _ask(ns_host, ns_ip, dns.query.udp, q, quick, TTL_NOTE)
                    if r.flags & dns.flags.TC:
                        r = _ask(ns_host, ns_ip, dns.query.tcp, q, min(timeout, max(1.5, 8 * rtt)), f"over TCP, {TTL_NOTE}")
                except (dns.exception.DNSException, OSError, EOFError):
                    return
                if not r.flags & dns.flags.AA:
                    return
                with results_lock:
                    ttl_answers.append(True)
                    for rrset in r.answer:
                        if rrset.name.is_subdomain(zone_name) and rrset.rdtype != dns.rdatatype.RRSIG:
                            k = (rrset.name.to_text().rstrip(".").lower(), dns.rdatatype.to_text(rrset.rdtype))
                            ttls[k] = max(ttls.get(k, 0), int(rrset.ttl))
            with ThreadPoolExecutor(max_workers=len(ttl_names)) as tx:
                list(tx.map(one, ttl_names))

        # 3.5.80: TCP, EDNS, recursion and version.bind belong to the server,
        # not the zone, so a provider's nameserver is checked once per
        # SHARED_CACHE_MAX for every domain it serves. Whether it answers
        # for this zone, and its SOA, are always checked live.
        # 4.1.65: only good results are kept, so a passing fault isn't.
        key = f"nsbehav2|{ns_host}"
        hit = shared_get(key) if (aa_set and not _ripe_fresh and outside_audit(ns_host)) else None
        if hit is not None:
            value, fetched_at = hit
            with results_lock:
                tcp_ok[ns_host] = value["tcp"]
                edns[ns_host] = value["edns"]
                if value["open"]:
                    open_recur.append(ns_host)
                if value.get("version"):
                    versions[ns_host] = value["version"]
                behaviour_cached[ns_host] = fetched_at
            _note_cache_use("nameserver", fetched_at)
            steps = [_soa]
        else:
            steps = ([_recursion] + ([_soa, _tcp, _edns] if aa_set else [])
                     + ([_version] if _is_public_ip(ns_ip) else []))
        with results_lock:
            if aa_set and len(ttl_servers) < 2:
                ttl_servers.append(ns_host)
                steps = [*steps, _ttls]
        with ThreadPoolExecutor(max_workers=len(steps)) as qx:
            for f in [qx.submit(step) for step in steps]:
                f.result()
        if hit is None and aa_set and outside_audit(ns_host):
            with results_lock:
                complete = (tcp_ok.get(ns_host) and edns.get(ns_host) not in (None, *_EDNS_BROKEN)
                            and ns_host in recursion_checked)
                value = {"tcp": tcp_ok.get(ns_host), "edns": edns.get(ns_host),
                         "open": ns_host in open_recur, "version": versions.get(ns_host)}
            if complete:
                shared_put(key, value, SHARED_CACHE_MAX)

    def _probe_parent():
        # 3.5.12: the delegation as the parent zone hands it out. One NS
        # query to one of the parent's servers, RD clear: the answer is a
        # referral whose authority section lists the delegated NS names.
        got = _parent_delegation(domain, timeout)
        with results_lock:
            parent.update(got)

    threads = []
    for target, args in [(_probe_one, (ns,)) for ns in ns_list] + [(_probe_parent, ())]:
        t = threading.Thread(target=target, args=args, daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join(timeout=timeout + 1.5)  # belt-and-braces

    probed = len(ns_list) - len(unprobed)
    glue_own, glue_old = _check_glue(domain, (parent or {}).get("glue"), dict(ns_addrs), _ask)

    # Defensive: if EVERY probed NS appears both lame AND open-resolver,
    # we're almost certainly running on a network that intercepts
    # outbound port-53 traffic and proxies it through a recursive
    # resolver. The proxy answers our authoritative-style queries
    # without setting AA (because it's recursive, not authoritative)
    # AND happily answers third-party queries with RA set (because it
    # actually IS recursive). The real-world false-positive rate for
    # "every NS of every provider is simultaneously broken in both
    # ways" is essentially zero. Sandbox/CI environments often have
    # this kind of interception (egress firewall + transparent DNS
    # proxy). Demote to unprobed so we don't dump a wall of bogus
    # findings on the audit report.
    if (probed > 0
            and len(lame) == probed
            and len(open_recur) == probed):
        return {
            "lame_ns":          [],
            "open_resolver_ns": [],
            "probed":           0,
            "unprobed":         [(ns, "intercepted_dns") for ns in ns_list],
            "ns_list":          ns_list,
            "error":            "dns_intercepted",
        }

    with results_lock:
        return {
            "lame_ns":          sorted(lame),
            "open_resolver_ns": sorted(open_recur),
            "probed":           probed,
            "unprobed":         unprobed,
            "ns_list":          ns_list,
            "versions":         dict(sorted(versions.items())),
            "ns_sets":          dict(sorted(ns_sets.items())),
            "serials":          dict(sorted(serials.items())),
            "primaries":        dict(sorted(primaries.items())),
            "tcp":              dict(sorted(tcp_ok.items())),
            "edns":             dict(sorted(edns.items())),
            "soa_sigs":         dict(sorted(soa_sigs.items())),
            "soa_ttls":         dict(sorted(soa_ttls.items())),                      # 4.1.77
            "ttls":             ([{"name": n, "type": t, "ttl": s} for (n, t), s in sorted(ttls.items())]
                                 if ttl_answers else None),
            "ttls_asked":       bool(ttl_servers),
            "ns_cname":         dict(sorted(ns_cname.items())),
            "behaviour_cached": dict(sorted(behaviour_cached.items())),     # 3.5.80
            "parent":           dict(parent) or {"error": "no_answer"},
            "glue_own":         glue_own,                                            # 4.1.79
            "glue_old":         glue_old,
            "error":            None,
        }


GLUE_NOTE = "to compare with the registry's"


def _ip_text(address):
    """One spelling for an address, so 2001:DB8::1 and 2001:db8:0::1 are the same."""
    try:
        return str(ipaddress.ip_address(address))
    except ValueError:
        return address


def _check_glue(domain, glue, looked_up, ask):
    """4.1.79: the registry's addresses for nameservers under the domain
    against the domain's own (RFC 1034 §4.2.2). ({name: {type: [own]}},
    {name: [addresses only the registry has]}), or (None, None) when there is
    nothing to compare or it couldn't be done. An address the registry lacks
    is no finding: lookups still reach the right server. A difference is
    confirmed at the domain's own nameservers, past any resolver's copy."""
    if not glue or _org_domain(domain) != domain:       # a zone inside someone's domain: no registry
        return None, None
    servers = [(h, a) for h, by in looked_up.items() for a in (by.get("A") or by.get("AAAA") or [])[:1] if _is_public_ip(a)][:2]
    own, old = {}, {}
    for host, by_type in glue.items():
        for rtype, listed in by_type.items():
            listed = set(map(_ip_text, listed))
            mine = (looked_up.get(host) or {}).get(rtype)
            if mine is None or listed - set(mine):
                mine = set()
                for name, address in servers:
                    try:
                        q = dns.message.make_query(host, rtype)
                        q.flags &= ~dns.flags.RD
                        r = ask(name, address, dns.query.udp, q, 1.5, GLUE_NOTE)
                    except (dns.exception.DNSException, OSError, EOFError):
                        continue
                    if r.flags & dns.flags.AA and not r.flags & dns.flags.TC:
                        mine |= {_ip_text(rd.address) for rrset in r.answer if rrset.rdtype == dns.rdatatype.from_text(rtype)
                                 for rd in rrset}
            if not mine:
                return None, None
            own.setdefault(host, {})[rtype] = sorted(mine)
            if listed - set(mine):
                old.setdefault(host, []).extend(sorted(listed - set(mine)))
    return own, old


def _parent_delegation(domain, timeout=2.5):
    """{"zone", "server", "ns": [names]}: the NS names the parent zone's
    servers delegate `domain` to, or {"error": reason}.

    The parent is the nearest enclosing name with NS records ("com" for
    example.com, "example.com" for a delegated dept.example.com). Up to two
    of its servers are asked, at public addresses only."""
    labels = domain.rstrip(".").lower().split(".")
    for i in range(1, len(labels)):
        zone = ".".join(labels[i:])
        servers = resolve(zone, "NS", lifetime=2.0)
        if resolve_error(servers) or not servers:
            continue
        for server in sorted(r.rstrip(".").lower() for r in servers)[:2]:
            # An IPv4 address first; AAAA only for a server without one.
            addrs = [a for a in resolve(server, "A", lifetime=1.5) if not a.startswith("ERROR:") and _is_public_ip(a)]
            if not addrs:
                addrs = [a for a in resolve(server, "AAAA", lifetime=1.5)
                         if not a.startswith("ERROR:") and _is_public_ip(a)]
            if not addrs:
                continue
            try:
                q = dns.message.make_query(domain, "NS")
                q.flags &= ~dns.flags.RD
                r = dns.query.udp(q, addrs[0], timeout=min(timeout, 2.0))
            except (dns.exception.DNSException, OSError):
                continue
            _note_message(transcript.current(), q, r, server=f"{server} ({addrs[0]})")
            want = dns.name.from_text(domain)
            names = sorted({rd.target.to_text().rstrip(".").lower()
                            for rrset in list(r.authority) + list(r.answer)
                            if rrset.rdtype == dns.rdatatype.NS and rrset.name == want
                            for rd in rrset})
            if names:
                # 4.1.79: the addresses it keeps for nameservers under the domain itself.
                glue = {}
                for rrset in r.additional if not r.flags & dns.flags.TC else ():
                    host = rrset.name.to_text().rstrip(".").lower()
                    if host in names and rrset.name.is_subdomain(want) and rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
                        glue.setdefault(host, {})[dns.rdatatype.to_text(rrset.rdtype)] = sorted(rd.address for rd in rrset)
                return {"zone": zone, "server": server, "ns": names, "glue": glue}
            return {"zone": zone, "server": server, "error": "no_delegation"}
        return {"zone": zone, "error": "parent_unreachable"}
    return {"error": "no_parent"}


# ── IP routing / RPKI ─────────────────────────────────────────────────────────

# ── RIPEstat: hedged requests and a short cache (3.5.25) ─────────────────────
# Measured on the server (tools/time_audits.sh, 20 audits): a RIPEstat answer
# takes about 0.5 s, but now and then one request gets no answer at all, and
# waiting out its timeout before retrying was most of the time in the slow
# audits (5-9 s instead of 2-3 s). So:
#   - a request that hasn't answered after RIPE_HEDGE_AFTER seconds gets a
#     second copy sent alongside it, and whichever answers first is used;
#     a request that fails outright is retried at once, as before. At most
#     two copies of a request are ever sent.
#   - answers are kept for RIPE_CACHE_TTL seconds in this process. BGP and
#     RPKI data changes rarely, and many domains share the same DNS and mail
#     providers, so a repeat lookup doesn't reach RIPEstat at all.
#
# 3.5.27, measured on the server: a request on a new connection took 0.45 s
# (DNS, TCP and TLS before the request itself); on an open HTTP/2 connection,
# 0.16 s. Every request used to open its own. So:
#   - the first copy of a request goes over a connection the worker process
#     keeps open (kept between audits, see netguard.untracked); a hedged or
#     retried copy went over a new connection of its own, so a stalled
#     kept connection couldn't hold up both (until 3.5.30, below).
#   - 3.5.28: HTTP/1.1, one request per connection at a time, up to
#     RIPE_MAX_IN_FLIGHT kept open. 3.5.27 sent them all over one HTTP/2
#     connection; measured on the server, requests there waited on each
#     other, and a stalled one never reached its read timeout (data for the
#     others kept arriving), holding its slot for 14 s. Under audit load
#     (8 at once, 5 rounds), HTTP/1.1 kept-open: 90th percentile 0.55 s,
#     1 of 40 over 1 s; HTTP/2: 0.99 s, 4 of 40.
#   - 3.5.29: HTTP/2 again, but never two requests on one connection: each
#     kept connection is its own client, lent to one request at a time
#     (_ripe_borrow), so its read timeout works as on HTTP/1.1. Up to
#     RIPE_MAX_IN_FLIGHT kept when idle, most recently used lent first.
#   - RIPEstat allows 8 requests at a time from one IP address. At most
#     RIPE_MAX_IN_FLIGHT are in flight, across all the web service's worker
#     processes (set_ripe_slots). A request waits for a free slot for at most
#     RIPE_SLOT_WAIT seconds, then goes anyway, so a slot lost with a killed
#     worker can't stop audits. The hedge waits from when a copy went out,
#     not from when it started waiting for a slot.
#   - 3.5.30, measured on the server with 3.5.29: a request on a kept
#     connection answers in 0.15-0.3 s, on a new one 0.5-0.6 s; about 1 in
#     12 took over 0.8 s, RIPEstat being slow on that one question (the
#     same ASNs, run after run), and the hedged copy then answered at
#     normal speed. So the hedge goes out after 0.8 s, not 1.2 s (about 8%
#     more requests), and over another kept connection rather than a new
#     one: each lent client is a connection of its own, so the reason for
#     a new one (one shared HTTP/2 connection, 3.5.27) is gone.
RIPESTAT_BASE = "https://stat.ripe.net/data"
RIPESTAT_SOURCEAPP = "vendoraudit-org"     # polite-usage id; no dots allowed
RIPE_HEDGE_AFTER = 0.8
# 3.5.78: answers are kept 4 hours, in memory and, in the web service, in a
# SQLite file all workers share (set_ripe_cache_file). VENDOR_AUDIT_RIPE_CACHE_TTL
# overrides it, in seconds.
RIPE_CACHE_TTL = int(os.environ.get("VENDOR_AUDIT_RIPE_CACHE_TTL", "14400"))
RIPE_CACHE_MAX = 4000
RIPE_MAX_IN_FLIGHT = 8
RIPE_SLOT_WAIT = 2.0
RIPE_KEEPALIVE = 60                         # seconds an idle shared connection stays open
_RIPE_CACHE_MAX_BYTES = 256 * 1024          # bigger answers aren't kept
_ripe_cache: dict = {}
_ripe_cache_lock = threading.Lock()
_ripe_slots = threading.BoundedSemaphore(RIPE_MAX_IN_FLIGHT)
_ripe_idle: list = []                       # kept clients not lent out, last used at the end
_ripe_idle_lock = threading.Lock()


def set_ripe_slots(slots):
    """Use `slots` (a semaphore shared by the web service's worker
    processes) for the in-flight limit instead of this process's own."""
    global _ripe_slots
    _ripe_slots = slots


def _ripe_borrow():
    """A client with one HTTP/2 connection to RIPEstat, for one request.
    Give it back with _ripe_return."""
    with _ripe_idle_lock:
        if _ripe_idle:
            return _ripe_idle.pop()
    return httpx.Client(
        http2=True, http1=True,
        headers={"User-Agent": USER_AGENT},
        limits=httpx.Limits(max_connections=1, max_keepalive_connections=1,
                            keepalive_expiry=RIPE_KEEPALIVE),
        timeout=httpx.Timeout(_http_timeout, connect=_http_connect_timeout),
    )


def _ripe_return(client):
    with _ripe_idle_lock:
        if len(_ripe_idle) < RIPE_MAX_IN_FLIGHT:
            _ripe_idle.append(client)
            return
    client.close()


def ripe_cache_clear():
    with _ripe_cache_lock:
        _ripe_cache.clear()


# ── Shared RIPEstat cache (3.5.78) ───────────────────────────────────────────
# One SQLite file for all of the web service's workers, in WAL mode: any
# number of readers at once, and one writer at a time, each write a single
# small row. Every error, and a lock held longer than _RIPE_DB_WAIT, makes
# that one lookup skip the file and ask RIPEstat as before. The data can
# always be fetched again, so writes aren't waited for.
# 4.1.64: RIPEstat's answers have a file of their own, which the service keeps
# where it outlives a restart: network blocks, network numbers and what
# RIPEstat says about them, no domain names. The other shared lookups name
# domains, and stay in a file that a restart empties.
_RIPE_DB_WAIT = 0.2
_ripe_db_path = None
_shared_db_path = None
_ripe_db_local = threading.local()
_ripe_fresh = False


def set_ripe_cache_file(path, shared=None):
    """Share RIPEstat answers with other processes through `path`, and the
    other shared lookups through `shared` (the same file when not given)."""
    global _ripe_db_path, _shared_db_path
    _ripe_db_path, _shared_db_path = path, shared or path


def tidy_ripe_cache(path):
    """4.1.64: once, as the service starts: delete what's too old to use, and
    a file that can't be read, so that it starts over. Never raises."""
    import sqlite3
    try:
        con = _cache_db(path)
        con.execute("DELETE FROM ripe WHERE fetched_at <= ?", (time.time() - RIPE_STALE_MAX,))
    except sqlite3.OperationalError as e:       # locked, or the folder can't be written to
        log.warning("RIPEstat cache not tidied: %s", e)
    except Exception as e:                      # noqa: BLE001
        log.warning("RIPEstat cache unreadable, starting over: %s", e)
        _ripe_db_local.__dict__.clear()
        for name in (path, f"{path}-wal", f"{path}-shm"):
            try:
                os.remove(name)
            except OSError:
                pass


def set_ripe_fresh(fresh):
    """3.5.78: a re-audit looks the site's own addresses up live. 3.5.80:
    and its mail servers, nameserver behaviour and HSTS preload status."""
    global _ripe_fresh
    _ripe_fresh = bool(fresh)


# ── Other shared lookups (3.5.80) ────────────────────────────────────────────
# Facts about shared providers, kept in the same file as RIPEstat's answers
# (so only in the web service): DNS answers for names outside the audited
# domain (for as long as their TTL allows, up to SHARED_CACHE_MAX), each mail
# server's STARTTLS result, each nameserver's behaviour (TCP, EDNS,
# recursion) and a domain's HSTS preload status (SHARED_CACHE_MAX each). The
# audited domain's own records are never cached. Each audit counts what it
# took from the cache, for the report.
SHARED_CACHE_MAX = RIPE_CACHE_TTL
_SHARED_MIN_TTL = 30                 # shorter DNS TTLs aren't worth keeping
_own_orgs: frozenset = frozenset()
_cache_use: dict = {}                # kind -> [count, oldest fetched_at]
_cache_use_lock = threading.Lock()


def set_own_names(names, reset=False):
    """The audited names: DNS answers under their registered domains are
    always looked up live."""
    global _own_orgs, _cache_use
    if reset:
        _own_orgs = frozenset()
        with _cache_use_lock:
            _cache_use = {}
    # 3.5.81: replaced whole, never changed in place: checks that started
    # during the home page fetch read it while the redirect target is added.
    added = set()
    for n in names:
        n = (n or "").lower().rstrip(".")
        if n:
            added.add(_org_domain(n) or n)
    _own_orgs = frozenset(_own_orgs | added)


def outside_audit(name):
    """True when `name` isn't under the audited domain (or any is set)."""
    n = (name or "").lower().rstrip(".")
    orgs = _own_orgs
    return bool(orgs) and bool(n) and not any(n == o or n.endswith("." + o) for o in orgs)


def _note_cache_use(kind, fetched_at):
    with _cache_use_lock:
        entry = _cache_use.setdefault(kind, [0, fetched_at])
        entry[0] += 1
        entry[1] = min(entry[1], fetched_at)


def cache_use():
    """{kind: {"count", "oldest"}} for this audit."""
    with _cache_use_lock:
        return {k: {"count": v[0], "oldest": v[1]} for k, v in _cache_use.items()}


def shared_get(key):
    """(value, fetched_at) for an unexpired entry, or None."""
    if not _shared_db_path:
        return None
    try:
        con = _cache_db(_shared_db_path)
        row = con.execute("SELECT value, fetched_at FROM shared WHERE key = ? AND expires > ?",
                          (key, time.time())).fetchone()
        return (json.loads(row[0]), row[1]) if row else None
    except Exception as e:              # noqa: BLE001 — the cache is optional
        log.debug("shared cache read skipped: %s", e)
        return None


def shared_put(key, value, ttl):
    if not _shared_db_path or ttl <= 0:
        return
    try:
        con = _cache_db(_shared_db_path)
        now = time.time()
        con.execute("INSERT OR REPLACE INTO shared (key, value, fetched_at, expires) VALUES (?, ?, ?, ?)",
                    (key, json.dumps(value, separators=(",", ":")), now, now + min(ttl, SHARED_CACHE_MAX)))
        if random.random() < 0.01:
            con.execute("DELETE FROM shared WHERE expires <= ?", (now,))
    except Exception as e:              # noqa: BLE001
        log.debug("shared cache write skipped: %s", e)


_CACHE_KINDS = (("dns", "DNS answer", "DNS answers", " for names outside the audited domain"),
                ("ripestat", "routing answer", "routing answers", " (RIPEstat)"),
                ("starttls", "mail server STARTTLS result", "mail server STARTTLS results", ""),
                ("nameserver", "nameserver's TCP, EDNS and recursion results",
                 "nameservers' TCP, EDNS and recursion results", ""),
                ("hstspreload", "HSTS preload status", "HSTS preload status", " (hstspreload.org)"))


def cache_summary(use):
    """3.5.80: one line on what an audit took from the shared cache, or None."""
    use = use or {}
    parts = []
    for kind, one, many, tail in _CACHE_KINDS:
        if kind in use and use[kind]["count"]:
            n = use[kind]["count"]
            parts.append(f"{n} {one if n == 1 else many}{tail}")
    if not parts:
        return None
    oldest = min(v["oldest"] for v in use.values())
    when = datetime.fromtimestamp(oldest, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return "; ".join(parts) + f". The oldest was looked up {when}."


def cached_text(fetched_at, what="looked up"):
    """'from cache (looked up 2026-12-07 17:40 UTC)'."""
    when = datetime.fromtimestamp(fetched_at, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return f"from cache ({what} {when})"


def _cache_db(path):
    """This thread's connection to the cache file at `path`, with its tables."""
    if not path:
        return None
    kept = _ripe_db_local.__dict__.setdefault("cons", {})
    if path in kept:
        return kept[path]
    import sqlite3
    con = sqlite3.connect(path, timeout=_RIPE_DB_WAIT, isolation_level=None, check_same_thread=False)
    con.execute("PRAGMA journal_mode=WAL")
    # 4.1.64: NORMAL; OFF before. A power cut may lose the last answers, and
    # can't damage a file that is there after the restart.
    con.execute("PRAGMA synchronous=NORMAL")
    con.execute("CREATE TABLE IF NOT EXISTS ripe (key TEXT PRIMARY KEY, value TEXT NOT NULL, "
                "fetched_at REAL NOT NULL)")
    # 3.5.80: other shared-provider lookups, each with its own expiry.
    con.execute("CREATE TABLE IF NOT EXISTS shared (key TEXT PRIMARY KEY, value TEXT NOT NULL, "
                "fetched_at REAL NOT NULL, expires REAL NOT NULL)")
    kept[path] = con
    return con


def _ripe_db_get(key, max_age=None):
    """(value, fetched_at) from the shared file, or None."""
    try:
        con = _cache_db(_ripe_db_path)
        if con is None:
            return None
        row = con.execute("SELECT value, fetched_at FROM ripe WHERE key = ? AND fetched_at > ?",
                          (key, time.time() - (max_age or RIPE_CACHE_TTL))).fetchone()
        return (json.loads(row[0]), row[1]) if row else None
    except Exception as e:              # noqa: BLE001 — the cache is optional
        log.debug("RIPEstat cache read skipped: %s", e)
        return None


def _ripe_db_put(key, value, fetched_at):
    try:
        con = _cache_db(_ripe_db_path)
        if con is None:
            return
        con.execute("INSERT OR REPLACE INTO ripe (key, value, fetched_at) VALUES (?, ?, ?)",
                    (key, json.dumps(value, separators=(",", ":")), fetched_at))
        if random.random() < 0.01:      # now and then, drop what has expired
            con.execute("DELETE FROM ripe WHERE fetched_at <= ?", (time.time() - RIPE_STALE_MAX,))
    except Exception as e:              # noqa: BLE001
        log.debug("RIPEstat cache write skipped: %s", e)


# 4.1.20: how old an answer may be when RIPEstat is slow or down. Routes and
# ROAs seldom change within a day, and the report says when it was looked up.
RIPE_STALE_MAX = max(RIPE_CACHE_TTL, 86400)


def ripe_resource(ip):
    """4.1.20: the address to ask RIPEstat about for `ip`: the first of its
    /24, or /48 for IPv6. Nothing smaller is routed on the internet, so the
    announced prefix and its RPKI state are the same for every address in it,
    and sites on the same hosting network share one answer."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    return str(ipaddress.ip_network(f"{ip}/{24 if a.version == 4 else 48}", strict=False).network_address)


def ripestat_json(endpoint, params, timeout, fresh=False):
    """GET a RIPEstat data call; returns (json, attempts, cached_at).

    attempts is how many copies of the request were sent (0 from the
    cache). cached_at is when a cached answer was fetched (Unix time), or
    None for a live one. fresh=True skips the cache (3.5.78), and still
    stores the new answer. Raises the last error when no copy succeeded
    within RIPE_HEDGE_AFTER + timeout seconds.

    4.1.20: without fresh, an answer up to RIPE_STALE_MAX old is used when
    RIPEstat hasn't replied within RIPE_HEDGE_AFTER, or fails. The request
    already sent still updates the cache when its answer comes."""
    import queue
    params = {**params, "sourceapp": RIPESTAT_SOURCEAPP}
    key = (endpoint, tuple(sorted((k, str(v)) for k, v in params.items())))
    db_key = json.dumps(key, separators=(",", ":"))
    if not fresh:
        now = time.time()
        with _ripe_cache_lock:
            hit = _ripe_cache.get(key)
            if hit and hit[0] > now:
                if _ripe_db_path:
                    _note_cache_use("ripestat", hit[2])     # 3.5.80
                return hit[1], 0, hit[2]
        shared = _ripe_db_get(db_key)
        if shared is not None:
            value, fetched_at = shared
            with _ripe_cache_lock:
                _ripe_cache[key] = (fetched_at + RIPE_CACHE_TTL, value, fetched_at)
            _note_cache_use("ripestat", fetched_at)
            return value, 0, fetched_at
    url = f"{RIPESTAT_BASE}/{endpoint}/data.json"
    answers = queue.Queue()
    went_out = threading.Event()
    went_out_at = []

    def keep(value):
        fetched_at = time.time()
        with _ripe_cache_lock:
            if len(_ripe_cache) >= RIPE_CACHE_MAX:
                oldest = sorted(_ripe_cache, key=lambda k: _ripe_cache[k][0])
                for k in oldest[:RIPE_CACHE_MAX // 4]:
                    del _ripe_cache[k]
            _ripe_cache[key] = (fetched_at + RIPE_CACHE_TTL, value, fetched_at)
        _ripe_db_put(db_key, value, fetched_at)

    def older():
        """(value, fetched_at) of an answer past its time but not too old."""
        if fresh:
            return None
        with _ripe_cache_lock:
            hit = _ripe_cache.get(key)
        found = (hit[1], hit[2]) if hit and hit[2] > time.time() - RIPE_STALE_MAX else \
            _ripe_db_get(db_key, RIPE_STALE_MAX)
        if found and _ripe_db_path:
            _note_cache_use("ripestat", found[1])
        return found

    def attempt(shared):
        slots = _ripe_slots
        held = slots.acquire(timeout=RIPE_SLOT_WAIT)
        if not held:
            log.warning("RIPEstat: no free request slot after %.1fs; sending anyway", RIPE_SLOT_WAIT)
        try:
            if shared:
                went_out_at.append(time.monotonic())
                went_out.set()
            # 3.5.30: every copy on a kept connection; the first is still
            # lent out, so a hedged copy gets another.
            client = _ripe_borrow()
            try:
                with netguard.untracked():
                    resp = _request_capped(client, "GET", url,
                                           max_bytes=_API_MAX_BYTES, params=params, timeout=timeout)
            finally:
                _ripe_return(client)
            resp.raise_for_status()
            value = resp.json()
            if len(resp.content) <= _RIPE_CACHE_MAX_BYTES:
                keep(value)
            answers.put((True, value))
        except Exception as e:          # noqa: BLE001 — reported below
            answers.put((False, e))
        finally:
            if held:
                slots.release()

    def start(shared):
        threading.Thread(target=attempt, args=(shared,), daemon=True).start()

    start(True)
    went_out.wait(RIPE_SLOT_WAIT + 0.5)
    first = went_out_at[0] if went_out_at else time.monotonic()
    sent, outstanding, last_exc = 1, 1, None
    deadline = first + RIPE_HEDGE_AFTER + timeout
    while outstanding:
        if sent == 1:
            wait = first + RIPE_HEDGE_AFTER - time.monotonic()
        else:
            wait = deadline - time.monotonic()
        try:
            ok, value = answers.get(timeout=max(0.01, wait))
        except queue.Empty:
            if sent == 1:               # no answer yet: an older one, or send the second copy
                if (old := older()) is not None:
                    return old[0], sent, old[1]
                start(False)
                sent, outstanding = 2, outstanding + 1
                continue
            break                       # both copies out of time
        outstanding -= 1
        if ok:
            return value, sent, None
        last_exc = value
        if sent == 1:                   # failed outright: retry at once
            start(False)
            sent, outstanding = 2, outstanding + 1
    if (old := older()) is not None:
        return old[0], sent, old[1]
    raise last_exc or TimeoutError(f"RIPEstat {endpoint} did not answer in time")


# 3.4.3: total time the website's RIPEstat lookups may take (see the
# check_ip_routing docstring). Well under the 15s audit deadline.
_IP_ROUTING_RIPE_BUDGET = 8.0


def ipv4_mapped(address):
    """4.1.82: whether an IPv6 address is an IPv4 one written as IPv6
    (::ffff:192.0.2.1, RFC 4291 §2.5.5.2). IANA's Special-Purpose Address
    Registry (RFC 6890) lists the block as not forwardable or reachable."""
    try:
        return getattr(ipaddress.ip_address(address), "ipv4_mapped", None) is not None
    except ValueError:
        return False


def check_ip_routing(domain):
    """Resolve the first IPv4 and IPv6 addresses for the domain, then for each
    query RIPEstat for BGP prefix, ASN, RPKI validity, and IRR/RIS presence.
    Never raises.

    RIPEstat-call efficiency notes:
      - Every call carries sourceapp=vendor-audit per RIPEstat's polite-
        usage convention, so RIPEstat can attribute traffic and contact
        us if we cause problems.
      - The ris-prefixes call is narrowed to (a) our address family
        only, (b) originating routes only, (c) noise prefixes filtered.
        Without these, the call returns the entire originated +
        transited prefix list for the ASN across both v4 and v6 — for
        large transit networks (Cloudflare AS13335, AWS AS16509, etc.)
        that's a megabyte-plus of JSON the server has to assemble and
        we have to parse, just to check if our specific prefix is in
        the originating list. With the narrowing it's typically
        kilobytes.
      - 3.4.3: the RIPEstat part has a budget of its own (RIPESTAT_BUDGET,
        8s). Before, each call could take 8s and be retried, in two rounds,
        so a slow RIPEstat ran this check past the 15s audit deadline; the
        whole check was then dropped and IPv6 was misreported as missing.
        Now the addresses come from DNS and are always kept, and RPKI/IRR
        that RIPEstat hasn't answered within the budget are reported as
        "could not be checked". Per-call timeout is 4s.
      - (Before 3.4.3) Per-call timeout was 8s, higher than the
        global _http_timeout default of 5s. RIPEstat's read-replica
        latency varies — most calls return in ~500ms, but on degraded
        days a single call can take 5-7s before the data arrives. With
        the 5s global timeout the first attempt timed out and the
        retry took another 6s, doubling wall time for no benefit. 8s
        absorbs the slow-but-recovering cases without forcing retries.
        Other checks (TLS, HTTP, security.txt) keep the 5s ceiling
        because they talk to the audited domain, where 5s of silence
        legitimately means "too slow."
      - Two attempts per call: RIPEstat is reliable when healthy, but
        occasional transient slowness and 5xx errors do happen, and a
        single retry recovers most of them. Since 3.5.25 the second
        attempt doesn't wait for the first to time out: it is sent after
        RIPE_HEDGE_AFTER seconds without an answer (ripestat_json), and
        answers are cached for RIPE_CACHE_TTL.
    """
    RIPESTAT = "https://stat.ripe.net/data"
    RIPESTAT_TIMEOUT = 4     # per call; the whole RIPEstat part is bounded by _IP_ROUTING_RIPE_BUDGET
    # sourceapp identifier per RIPEstat's polite-usage convention. Format
    # rules: alphanumeric, hyphens, underscores only — no dots — so we use
    # the hyphenated form of the public deployment hostname rather than
    # 'vendoraudit.org' verbatim. See
    # https://stat.ripe.net/docs/data-api/ripestat-data-api/#regular-usage
    # (RIPESTAT_SOURCEAPP, sent by ripestat_json since 3.5.25)
    timeout = RIPESTAT_TIMEOUT
    RETRIES = 2

    # Wall-clock anchor for the whole check — used to distinguish "sum of
    # all RIPEstat call elapsed" (timings, below) from "actual wall-clock
    # time the check spent waiting on RIPEstat" (which includes the
    # parallelism savings). If wall ≪ sum, parallelism is working.
    check_t0 = time.monotonic()

    # Per-call timing log. Each _ripe_get call appends a tuple of
    # (endpoint_short_name, total_elapsed_seconds, attempts, status).
    # status is "ok" / "error" / "retry-ok" (succeeded after retry).
    # Read at the end of check_ip_routing for the aggregate log line.
    timings: list[tuple[str, float, int, str]] = []

    def _short_name(url):
        # Strip the RIPESTAT base and the trailing /data.json so the
        # log line shows just the endpoint key (e.g. "prefix-overview").
        s = url.replace(RIPESTAT + "/", "").replace("/data.json", "")
        return s or url

    # 3.5.78: when the cached answers used were fetched, for the report.
    cached_times: list = []
    _cached_lock = threading.Lock()

    class _Answer:
        """What callers used from an httpx response: .json()."""
        def __init__(self, data):
            self._data = data

        def json(self):
            return self._data

    def _ripe_get(url, params):
        # 3.5.25: hedged and cached (ripestat_json).
        t0 = time.monotonic()
        try:
            # 3.5.78: a re-audit looks the site's own addresses up live.
            data, attempts, cached_at = ripestat_json(_short_name(url), params, timeout, fresh=_ripe_fresh)
        except Exception:
            timings.append((_short_name(url), time.monotonic() - t0, RETRIES, "error"))
            raise
        timings.append((_short_name(url), time.monotonic() - t0, attempts,
                        "cached" if cached_at else "retry-ok" if attempts > 1 else "ok"))
        if cached_at:
            with _cached_lock:
                cached_times.append(cached_at)
        return _Answer(data)

    def _empty_addr():
        return {
            "address":     None,
            "prefix":      None,
            "asn":         None,
            "asn_name":    None,
            "rpki_status": None,
            "rpki_detail": None,        # 3.5.78: why an invalid route is invalid
            "roas":        None,        # 3.5.87: the ROAs that validate the route
            "irr_in_ris":  False,
            "error":       None,
        }

    def _fetch_rpki(asn, prefix):
        """(status, detail, roas): see rpki_status; roas (3.5.87) are the
        ROAs RIPEstat says validate the route, each {"prefix", "max_length",
        "origin"}."""
        try:
            resp = _ripe_get(
                f"{RIPESTAT}/rpki-validation/data.json",
                params={"resource": str(asn), "prefix": prefix},
            )
            data = resp.json().get("data", {})
            roas = [{"prefix": x.get("prefix"), "max_length": x.get("max_length"), "origin": x.get("origin")}
                    for x in data.get("validating_roas") or []
                    if isinstance(x, dict) and (x.get("validity") or "valid") == "valid"]
            return (*rpki_status(data.get("status")), roas)
        except Exception:
            return "error", None, None

    def _fetch_ris(asn, afi, prefix):
        try:
            resp = _ripe_get(
                f"{RIPESTAT}/ris-prefixes/data.json",
                params={
                    "resource":       f"AS{asn}",
                    "list_prefixes":  "true",
                    # Narrow the response: our address family only,
                    # originating routes only (we don't care about
                    # transit), and filter noise prefixes (private
                    # ranges, /0). Drops typical response size from
                    # ~1MB+ to ~kilobytes for large networks.
                    "af":             "v4" if afi == "v4" else "v6",
                    "types":          "o",
                    "noise":          "filter",
                },
            )
            prefixes = resp.json().get("data", {}).get("prefixes", {})
            orig_key = "v4" if afi == "v4" else "v6"
            originating = prefixes.get(orig_key, {}).get("originating", [])
            return prefix in originating
        except Exception:
            return None                 # 4.1.19: not known; before, "not seen"

    def _lookup(ip, afi):
        r = _empty_addr()
        r["address"] = ip
        if ipv4_mapped(ip):                 # 4.1.82: never on the internet; nothing to ask
            r["error"] = _UNROUTED
            return r

        try:
            resp = _ripe_get(
                f"{RIPESTAT}/prefix-overview/data.json",
                params={"resource": ripe_resource(ip)},
            )
            data = resp.json().get("data", {})
            r["prefix"] = data.get("resource")
            asns = data.get("asns", [])
            if asns:
                r["asn"]      = asns[0].get("asn")
                r["asn_name"] = asns[0].get("holder", "")
        except Exception as e:
            r["error"] = f"prefix-overview: {e}"
            return r

        if not r["prefix"] or r["asn"] is None:
            r["error"] = "no BGP prefix announced for this IP"
            return r

        with ThreadPoolExecutor(max_workers=2) as inner:
            rpki_fut = inner.submit(_fetch_rpki, r["asn"], r["prefix"])
            ris_fut  = inner.submit(_fetch_ris,  r["asn"], afi, r["prefix"])
        r["rpki_status"], r["rpki_detail"], r["roas"] = rpki_fut.result()
        if r["rpki_status"] == "error":
            r["error"] = "rpki-validation: request failed"
        r["irr_in_ris"] = ris_fut.result()

        return r

    result = {
        "v4":    _empty_addr(),
        "v6":    _empty_addr(),
        "error": None,
    }

    with ThreadPoolExecutor(max_workers=2) as dns_ex:
        a_fut    = dns_ex.submit(resolve, domain, "A")
        aaaa_fut = dns_ex.submit(resolve, domain, "AAAA")
    a_records    = a_fut.result()
    aaaa_records = aaaa_fut.result()

    a_err    = resolve_error(a_records)
    aaaa_err = resolve_error(aaaa_records)

    v4_ip = None if (a_err or not a_records) else a_records[0]
    v6_ip = None if (aaaa_err or not aaaa_records) else aaaa_records[0]

    jobs = {}
    if v4_ip:
        jobs["v4"] = (_lookup, (v4_ip, "v4"))
    if v6_ip:
        jobs["v6"] = (_lookup, (v6_ip, "v6"))
    looked = _run_bounded(jobs, _IP_ROUTING_RIPE_BUDGET, 2)

    def _settle(af, ip):
        got = looked.get(af)
        if isinstance(got, dict):
            return got
        # RIPEstat didn't answer within the budget. The address came from
        # DNS and stands; only the routing data is unknown.
        r = _empty_addr()
        r["address"] = ip
        r["error"] = "RIPEstat did not answer in time"
        return r

    if a_err:
        result["v4"]["error"] = f"A record lookup failed: {a_err}"
    elif not a_records:
        result["v4"]["error"] = "no A record"
    else:
        result["v4"] = _settle("v4", v4_ip)

    if aaaa_err:
        result["v6"]["error"] = f"AAAA record lookup failed: {aaaa_err}"
    elif not aaaa_records:
        result["v6"]["error"] = "no AAAA record"
    else:
        result["v6"] = _settle("v6", v6_ip)
        result["v6"]["all_addresses"] = aaaa_records
    # 3.5.78: when the cached RIPEstat answers used were fetched; None when
    # every answer was live.
    result["ripe_cached_at"] = min(cached_times) if cached_times else None
    result["ripe_fresh"] = _ripe_fresh

    # Per-call timing breakdown — single line, easy to grep in journalctl.
    # Format: "ip_routing RIPEstat: <endpoint>=<elapsed>s[/<attempts>x][/error] ..."
    # Example: "ip_routing RIPEstat: prefix-overview=0.31s prefix-overview=0.28s
    #           rpki-validation=0.42s ris-prefixes=4.21s/2x rpki-validation=0.39s
    #           ris-prefixes=3.88s (total=9.49s)"
    if timings:
        parts = []
        for name, elapsed, attempts, status in timings:
            tag = f"{name}={elapsed:.2f}s"
            if attempts > 1:
                tag += f"/{attempts}x"
            if status == "error":
                tag += "/error"
            if status == "cached":
                tag = f"{name}=cached"
            parts.append(tag)
        total = sum(t[1] for t in timings)
        wall = time.monotonic() - check_t0
        log.info("ip_routing %s RIPEstat: %s (sum=%.2fs wall=%.2fs)",
                 domain, " ".join(parts), total, wall)

    return result


# ── DNSSEC ────────────────────────────────────────────────────────────────────

def _run_bounded(jobs, budget, workers):
    """Run {key: (fn, args)} in threads; return {key: result} for those that
    finish within `budget` seconds. Unfinished ones are abandoned (their own
    network timeouts end them), so a slow upstream can't hold the audit."""
    from concurrent.futures import wait as _wait
    if not jobs:
        return {}
    ex = ThreadPoolExecutor(max_workers=min(len(jobs), workers))
    try:
        futs = {ex.submit(fn, *args): key for key, (fn, args) in jobs.items()}
        done, _pending = _wait(futs, timeout=budget)
        out = {}
        for fut in done:
            try:
                out[futs[fut]] = fut.result()
            except Exception as e:      # noqa: BLE001
                out[futs[fut]] = e
        return out
    finally:
        ex.shutdown(wait=False, cancel_futures=True)


# ── Nameserver and mail server addresses (3.4) ───────────────────────────────
# The website's own address gets the full routing check (check_ip_routing).
# Nameservers and mail servers matter just as much — a domain whose mail
# servers or nameservers sit in unprotected address space can be hijacked
# the same way — so their addresses get IPv6 presence, the network (ASN)
# they sit in, and RPKI origin validation, as internet.nl does.
#
# Bounded on purpose: the first 4 nameservers and 3 MX hosts, one IPv4 and
# one IPv6 address each, at most 8 RIPEstat lookups (prefix + RPKI) — one
# per /24 or /48, since addresses in the same block share a route — all at
# once (3.5.30; 6 at a time before, which made a second round of two
# requests each on domains with 7-8 blocks), RIPEstat's limit kept by
# RIPE_MAX_IN_FLIGHT. It runs alongside check_ip_routing, which takes about as long.
# Hard budget: 1.5 s for the address lookups and 5 s for RIPEstat; lookups
# still running then are reported as failed rather than holding the audit.

_INFRA_ADDR_BUDGET = 1.5
_INFRA_RIPE_BUDGET = 5.0
_INFRA_MAX_NS = 4
_INFRA_MAX_MX = 3
_INFRA_MAX_LOOKUPS = 8


# 3.5.78: RIPEstat's rpki-validation statuses (stat.ripe.net/docs/data-api/
# api-endpoints/rpki-validation/). There is no plain "invalid": a route is
# "invalid_asn" or "invalid_length", which until 3.5.78 the audit didn't
# recognize and reported as a failed lookup.
_RPKI_DETAIL = {
    "invalid_asn": "a ROA covers this prefix, but for a different network (AS)",
    "invalid_length": "the announced prefix is more specific than the ROA's maximum length allows",
}


def rpki_status(raw):
    """(status, detail) for a RIPEstat rpki-validation status: "valid",
    "not-found", "invalid" (with what made it invalid), or "error"."""
    raw = (raw or "").strip().lower()
    if raw == "valid":
        return "valid", None
    if raw in ("unknown", "not-found", "not_found"):
        return "not-found", None
    if raw == "invalid" or raw.startswith("invalid"):
        return "invalid", _RPKI_DETAIL.get(raw)
    return "error", None


def ripe_source_text(cached_at, fresh=False):
    """3.5.78: where routing data came from, for the report and evidence."""
    if cached_at:
        when = datetime.fromtimestamp(cached_at, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        return f"RIPEstat, from cache (looked up {when})"
    return "RIPEstat, looked up live" + (" (re-audit)" if fresh else " during this audit")


def infra_cached_at(infra):
    """The oldest cached answer behind the nameserver and mail server
    routing lines, or None when every one was live."""
    times = [l["cached_at"] for k in ("ns", "mx") for l in ((infra or {}).get(k) or {}).get("lookups") or []
             if l.get("cached_at")]
    return min(times) if times else None


NOT_ANNOUNCED = "no BGP prefix announced for this address"


def _ripe_prefix_rpki(ip):
    """{"address", "prefix", "asn", "rpki_status", "error"} for one address
    from RIPEstat (prefix-overview, then rpki-validation)."""
    out = {"address": ip, "prefix": None, "asn": None, "rpki_status": None, "rpki_detail": None,
           "error": None}

    def get(endpoint, params):
        # 3.5.25: hedged and cached (ripestat_json).
        data, _attempts, cached_at = ripestat_json(endpoint, params, 2.5)
        if cached_at:
            out["cached_at"] = min(cached_at, out.get("cached_at") or cached_at)
        return data.get("data", {})

    try:
        data = get("prefix-overview", {"resource": ripe_resource(ip)})
        out["prefix"] = data.get("resource")
        asns = data.get("asns") or []
        if asns:
            out["asn"] = asns[0].get("asn")
    except Exception as e:              # noqa: BLE001
        out["error"] = f"prefix-overview: {e}"
        return out
    if not out["prefix"] or out["asn"] is None:
        out["error"] = NOT_ANNOUNCED
        return out
    try:
        data = get("rpki-validation", {"resource": str(out["asn"]), "prefix": out["prefix"]})
        out["rpki_status"], out["rpki_detail"] = rpki_status(data.get("status"))
        if out["rpki_status"] == "error":
            out["rpki_status"] = None
    except Exception as e:              # noqa: BLE001
        out["error"] = f"rpki-validation: {e}"
    return out


def check_infra_routing(domain):
    """IPv6, network and RPKI for the domain's nameservers and MX hosts.

    Returns {"ns": {...}, "mx": {...}}, each:
      {"hosts": {name: {"v4": [...], "v6": [...]}},
       "lookups": [{"host", "address", "prefix", "asn", "rpki_status", "error"}],
       "error": None}
    """
    out = {"ns": {"hosts": {}, "lookups": [], "error": None, "total": 0, "unchecked": 0},
           "mx": {"hosts": {}, "lookups": [], "error": None, "total": 0, "unchecked": 0},
           "max_lookups": _INFRA_MAX_LOOKUPS}

    # 3.5.74: nameservers are the zone's; MX records belong to the name.
    with ThreadPoolExecutor(max_workers=1) as ex:        # 4.1.20: both at once
        mx_answer = ex.submit(resolve, domain, "MX")
        out["ns"]["zone"], outside = zone_to_check(domain)
        ns = [] if outside else resolve(out["ns"]["zone"], "NS")                # 4.1.29
        mx = mx_answer.result()
    if resolve_error(ns):
        out["ns"]["error"] = resolve_error(ns)
        ns = []
    if resolve_error(mx):
        out["mx"]["error"] = resolve_error(mx)
        mx = []
    ns_all = sorted({r.rstrip(".").lower() for r in ns})
    out["ns"]["total"] = len(ns_all)
    ns_hosts = ns_all[:_INFRA_MAX_NS]
    mx_hosts = []
    for rec in sorted(mx, key=lambda r: int(r.split()[0]) if r.split()[0].isdigit() else 99):
        parts = rec.split()
        if len(parts) == 2 and parts[1] not in (".", ""):
            mx_hosts.append(parts[1].rstrip(".").lower())
    out["mx"]["total"] = len(mx_hosts)
    mx_hosts = mx_hosts[:_INFRA_MAX_MX]

    def addrs(host):
        a, aaaa = resolve(host, "A", lifetime=1.5), resolve(host, "AAAA", lifetime=1.5)
        return (host, ([] if resolve_error(a) else a), ([] if resolve_error(aaaa) else aaaa),
                bool(resolve_error(aaaa)))

    jobs = [("ns", h) for h in ns_hosts] + [("mx", h) for h in mx_hosts]
    if not jobs:
        return out
    got = _run_bounded({(kind, h): (addrs, (h,)) for kind, h in jobs}, _INFRA_ADDR_BUDGET, 8)
    targets, seen = [], set()
    for kind, h in jobs:
        res = got.get((kind, h))
        if not isinstance(res, tuple):
            continue                    # timed out: host left out rather than guessed
        host, v4, v6, v6_failed = res
        out[kind]["hosts"][host] = {"v4": v4, "v6": v6}
        if v6_failed:
            out[kind]["hosts"][host]["v6_failed"] = True         # 4.1.13: not known, rather than none
        for ip in v4[:1] + v6[:1]:
            # 4.1.19: once for the nameservers and once for the mail servers
            # (one RIPEstat lookup serves both, below). Before, a mail
            # server on a nameserver's address was left out.
            if (kind, ip) not in seen:
                seen.add((kind, ip))
                targets.append((kind, host, ip))

    # 3.4.4: one RIPEstat lookup per /24 (IPv4) or /48 (IPv6). Nothing more
    # specific is routed on the internet, so every address in one of those
    # blocks sits in the same announced prefix with the same RPKI result.
    # Nameservers and mail servers usually share a few such blocks.
    def _block(ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return ip
        return str(ipaddress.ip_network(f"{ip}/{24 if a.version == 4 else 48}", strict=False))
    lookup_for, rep = {}, {}
    for t in targets:
        b = _block(t[2])
        lookup_for[t] = b
        rep.setdefault(b, t[2])
    # Alternate NS and MX so both get lookups when the cap is reached.
    ns_t = [t for t in targets if t[0] == "ns"]
    mx_t = [t for t in targets if t[0] == "mx"]
    interleaved = [t for pair in zip(ns_t, mx_t) for t in pair]
    interleaved += ns_t[len(mx_t):] + mx_t[len(ns_t):]
    blocks = []
    for t in interleaved:
        if lookup_for[t] not in blocks:
            blocks.append(lookup_for[t])
    blocks = blocks[:_INFRA_MAX_LOOKUPS]
    if blocks:
        got = _run_bounded({b: (_ripe_prefix_rpki, (rep[b],)) for b in blocks}, _INFRA_RIPE_BUDGET, _INFRA_MAX_LOOKUPS)
        for kind, host, ip in interleaved:
            b = lookup_for[(kind, host, ip)]
            if b not in blocks:
                out[kind]["unchecked"] += 1   # over the cap
                continue
            res = got.get(b)
            if isinstance(res, dict):
                res = {**res, "address": ip}
            else:
                res = {"address": ip, "prefix": None, "asn": None, "rpki_status": None,
                       "error": "RIPEstat did not answer in time"}
            out[kind]["lookups"].append({"host": host, **res})
    return out


# ── Dangling CNAME (3.4) ─────────────────────────────────────────────────────
# A www (or apex-subdomain) CNAME that points at a name which no longer
# exists — a deleted cloud bucket, app or CDN endpoint — can often be
# claimed by whoever re-creates that name at the provider, who then serves
# content on this domain (subdomain takeover). Only an NXDOMAIN answer for
# the end of the chain counts; a timeout or SERVFAIL is "unknown".

def _cname_chain(name, max_hops=8):
    """(chain, end) for `name`: the CNAME targets followed, and how the
    chain ended: "ok" (the last name exists), "nxdomain" (it doesn't),
    "none" (name has no CNAME and exists), "absent" (name itself doesn't
    exist) or "error"."""
    res, log = _get_resolver(), transcript.current()
    chain, cur = [], name
    for _ in range(max_hops):
        try:
            ans = res.resolve(cur, "CNAME", raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            transcript.note_dns(log, cur, "CNAME", error="NXDOMAIN")
            return chain, ("nxdomain" if chain else "absent")
        except Exception:               # noqa: BLE001 — timeouts, SERVFAIL
            return chain, "error"
        transcript.note_answer(log, cur, "CNAME", ans)
        if ans.rrset:
            cur = ans.rrset[0].target.to_text().rstrip(".").lower()
            chain.append(cur)
            continue
        break
    if not chain:
        return chain, "none"
    try:
        res.resolve(cur, "A", raise_on_no_answer=False)
    except dns.resolver.NXDOMAIN:
        transcript.note_dns(log, cur, "A", error="NXDOMAIN")
        return chain, "nxdomain"
    except Exception:                   # noqa: BLE001
        return chain, "error"
    return chain, "ok"


def check_dangling_cname(domain):
    """CNAME chains for the domain and its www form.

    Returns {"names": {name: {"chain": [...], "end": ...}}, "dangling": [names]}.
    """
    d = (domain or "").lower().rstrip(".")
    apex = d[4:] if d.startswith("www.") else d
    names = sorted({d, f"www.{apex}"})
    out = {"names": {}, "dangling": []}
    got = _run_bounded({n: (_cname_chain, (n,)) for n in names}, 3.0, len(names))
    for n in names:
        res = got.get(n)
        chain, end = res if isinstance(res, tuple) else ([], "error")
        out["names"][n] = {"chain": chain, "end": end}
        if end == "nxdomain":
            out["dangling"].append(n)
    return out


def http3_offered(results):
    """Whether the site tells browsers it speaks HTTP/3: in the Alt-Svc header
    (RFC 9114 §3.1.1) or, since 4.1.34, in its HTTPS DNS record's alpn list
    (RFC 9460 §7.1). True, False, or None when neither could be read."""
    header = (results.get("server_header") or {}).get("http3_advertised")
    if header or "h3" in ((results.get("https_rr") or {}).get("alpn") or []):
        return True
    return header


def check_https_rr(domain):
    """The HTTPS (SVCB) DNS record (RFC 9460) for the domain, if any.

    It tells browsers before they connect that the site speaks HTTPS and
    which protocols it offers (h2, h3), and carries the key for Encrypted
    ClientHello. Returns {"present", "records", "alpn", "ech", "error"}."""
    recs = resolve(domain, "HTTPS", lifetime=2.0)
    err = resolve_error(recs)
    if err:
        return {"present": None, "records": [], "alpn": [], "ech": False, "error": err}
    alpn = set()
    for r in recs:
        m = re.search(r'alpn="?([^"\s]+)"?', r)
        if m:
            alpn.update(x for x in m.group(1).split(",") if x)
    return {"present": bool(recs), "records": recs, "alpn": sorted(alpn),
            "ech": any("ech=" in r for r in recs), "error": None}


def check_wildcard_dns(domain):
    """3.5.25: does a name that can't exist under the domain resolve?

    Looks up one random label (A and AAAA) under the domain. An answer
    means a wildcard record (RFC 4592): every name under the domain
    resolves, including mistyped ones. Returns {"wildcard": True/False/None,
    "name", "addresses", "error"}; None when the lookups failed."""
    name = f"va-{uuid.uuid4().hex[:12]}.{domain}"
    a = resolve(name, "A", lifetime=2.0)
    aaaa = resolve(name, "AAAA", lifetime=2.0)
    err = resolve_error(a) or resolve_error(aaaa)
    if resolve_error(a) and resolve_error(aaaa):
        return {"wildcard": None, "name": name, "addresses": [], "error": err}
    addrs = [x for x in (a + aaaa) if not x.startswith("ERROR:")]
    return {"wildcard": bool(addrs), "name": name, "addresses": addrs, "error": None}


# 3.5.59: RSA algorithms (RSAMD5 1, RSASHA1 5, RSASHA1-NSEC3-SHA1 7,
# RSASHA256 8, RSASHA512 10).
_DNSSEC_RSA_ALGS = {1, 5, 7, 8, 10}


def _rsa_dnskey_bits(b64):
    """3.5.59: the modulus length of an RSA DNSKEY (RFC 3110 §2: an exponent
    length of one byte, or a zero byte and two bytes, then the exponent,
    then the modulus), or None when it can't be read."""
    import base64
    try:
        b = base64.b64decode(b64)
        if b[0] == 0:
            elen, off = int.from_bytes(b[1:3], "big"), 3
        else:
            elen, off = b[0], 1
        mod = b[off + elen:]
        return int.from_bytes(mod, "big").bit_length() or None
    except (ValueError, IndexError):
        return None


def check_dnssec(domain):
    """Check DNSSEC at TLD level (parent zone signing) and at the domain
    itself (DNSKEY presence + AD flag from a validating resolver).
    """
    result = {
        "tld":    {"signed": False, "tld": None, "error": None},
        "domain": {"dnskey": False, "ad_flag": False, "error": None},
        "name":   domain.rstrip(".").lower(),     # 3.5.74
    }

    parts = domain.split(".")
    tld = parts[-1] if len(parts) >= 2 else domain
    result["tld"]["tld"] = tld
    ns = _dns_server or "8.8.8.8"
    # 3.5.74: keys, DS, CDS and NSEC3PARAM live at the zone's apex.
    zone, outside = zone_to_check(domain)
    result["domain"]["zone"] = zone
    if outside:
        result["domain"]["outside"] = True                      # 4.1.29

    def _check_tld():
        resp = udp_query(tld, dns.rdatatype.DNSKEY, ns)
        if resp is None:
            return {"error": "timeout_or_unreachable"}
        if resp.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
            return {"error": dns.rcode.to_text(resp.rcode())}       # 4.1.23: not an answer
        has_dnskey = any(
            rrset.rdtype == dns.rdatatype.DNSKEY
            for rrset in resp.answer
        )
        return {"signed": has_dnskey or bool(resp.flags & dns.flags.AD)}

    def _check_domain_dnskey():
        records = resolve(zone, "DNSKEY")
        if records and not resolve_error(records):
            # "flags protocol algorithm key" — keep the algorithm numbers.
            algs = set()
            rsa_bits, key_faults = [], []
            for rec in records:
                parts = rec.split()
                if len(parts) >= 3 and parts[2].isdigit():
                    algs.add(int(parts[2]))
                    # 3.5.59: RSA modulus length (RFC 3110 §2 key format).
                    if int(parts[2]) in _DNSSEC_RSA_ALGS:
                        bits = _rsa_dnskey_bits("".join(parts[3:]))
                        if bits:
                            rsa_bits.append(bits)
                            key_faults.append([bits, broken_keys.fault(broken_keys.dnskey_modulus("".join(parts[3:]))) or "none"])
            result["domain"]["algorithms"] = sorted(algs)
            if rsa_bits:
                result["domain"]["rsa_bits"] = sorted(rsa_bits)
                result["domain"]["key_faults"] = key_faults                 # 4.1.60
        err = resolve_error(records)
        if err:
            return {"error": err, "dnskey": False}
        return {"dnskey": bool(records), "error": None}

    def _check_domain_ad():
        # 4.1.23: asked of the zone's SOA. The A record of a name inside it,
        # or of www, can be a CNAME to a provider that doesn't sign its zone,
        # and then the answer isn't validated though this zone is fine.
        resp = udp_query(zone, dns.rdatatype.SOA, ns)
        if resp is None:
            return {"ad_error": "timeout_or_unreachable"}
        if resp.rcode() != dns.rcode.NOERROR:
            return {"ad_error": dns.rcode.to_text(resp.rcode())}
        return {"ad_flag": bool(resp.flags & dns.flags.AD)}

    def _check_domain_ds():
        # 3.5.12: the digest types of the DS records in the parent zone
        # ("key tag, algorithm, digest type, digest"). RFC 8624 §3.3 and
        # RFC 9905: SHA-1 (1) and GOST (3) must not be used for new DS.
        records = resolve(zone, "DS", lifetime=3.0)
        if resolve_error(records):
            return
        types = set()
        for rec in records:
            parts = rec.split()
            if len(parts) >= 3 and parts[2].isdigit():
                types.add(int(parts[2]))
        result["domain"]["ds_digest_types"] = sorted(types)

    def _check_cds():
        # 3.5.59: CDS/CDNSKEY (RFC 7344, RFC 8078) ask the parent to set
        # the DS record to match; algorithm 0 asks it to remove DNSSEC.
        cds = resolve(zone, "CDS", lifetime=3.0)
        cdnskey = resolve(zone, "CDNSKEY", lifetime=3.0)
        if resolve_error(cds) or resolve_error(cdnskey):
            return
        if not cds and not cdnskey:
            result["domain"]["cds"] = "missing"
            return
        # Algorithm is the 2nd field of CDS ("0 0 0 00") and the 3rd of
        # CDNSKEY ("0 3 0 AA==").
        algs = [p[1] for p in (r.split() for r in cds) if len(p) > 1] + \
               [p[2] for p in (r.split() for r in cdnskey) if len(p) > 2]
        result["domain"]["cds"] = "delete" if algs and all(a == "0" for a in algs) else "published"

    def _check_nsec3():
        # 3.5.35 (RFC 9276): a zone signed with NSEC3 publishes NSEC3PARAM
        # at its apex ("hash-algorithm flags iterations salt"); one signed
        # with NSEC doesn't. nsec3 None: NSEC. Absent: not determined.
        records = resolve(zone, "NSEC3PARAM", lifetime=3.0)
        if resolve_error(records):
            return
        if not records:
            result["domain"]["nsec3"] = None
            return
        parts = records[0].split()
        if len(parts) >= 4 and parts[2].isdigit():
            result["domain"]["nsec3"] = {"iterations": int(parts[2]),
                                         "salt": "" if parts[3] == "-" else parts[3].lower()}

    with ThreadPoolExecutor(max_workers=6) as ex:
        tld_fut    = ex.submit(_check_tld)
        dnskey_fut = ex.submit(_check_domain_dnskey)
        ad_fut     = ex.submit(_check_domain_ad)
        ex.submit(_check_domain_ds)
        ex.submit(_check_nsec3)
        ex.submit(_check_cds)

    tld_res = tld_fut.result()
    if tld_res.get("error"):
        result["tld"]["error"] = tld_res["error"]
    else:
        result["tld"]["signed"] = tld_res.get("signed", False)

    dnskey_res = dnskey_fut.result()
    if dnskey_res.get("error"):
        result["domain"]["error"] = dnskey_res["error"]
    else:
        result["domain"]["dnskey"] = dnskey_res.get("dnskey", False)

    if not result["domain"]["error"]:
        ad_res = ad_fut.result()
        if ad_res.get("ad_error"):
            result["domain"]["error"] = ad_res["ad_error"]
        else:
            result["domain"]["ad_flag"] = ad_res.get("ad_flag", False)

    return result


# ── TLS ───────────────────────────────────────────────────────────────────────

def _cert_matches_domain(domain, cert):
    """Return (match: bool, names: list[str]) where names are all SANs + CN found.

    Browsers read only the SANs (RFC 9525 §2: the common name is not used), so
    4.1.19 matches only those; the CN is in `names` so the report shows it.
    A name matches exactly, whatever its case, or as a wildcard for one label
    (RFC 9525 §6.3).
    """
    names = []

    for typ, val in cert.get("subjectAltName", ()):
        if typ.lower() == "dns":
            names.append(val.lower())
    sans = list(names)

    subject_dict = dict(x[0] for x in cert.get("subject", []))
    cn = subject_dict.get("commonName", "").lower()
    if cn and cn not in names:
        names.append(cn)

    domain_lower = domain.lower()

    def _matches_one(name):
        if name == domain_lower:
            return True
        if name.startswith("*."):
            suffix = name[2:]
            parts  = domain_lower.split(".", 1)
            if len(parts) == 2 and parts[1] == suffix:
                return True
        return False

    matched = any(_matches_one(n) for n in sans)
    return matched, names


def _tls_host(results):
    """The host check_tls connected to: the audited host after redirects."""
    r = results.get("redirect") or {}
    return results.get("_audit_domain") or (r.get("final") if r.get("redirected") else r.get("original")) or ""


def cert_covers_other_form(domain, names):
    """3.5.25: True when a certificate that doesn't cover `domain` covers
    its other form: www.<domain> for a bare name, the bare name for www.<…>.
    Chrome and Firefox then switch to that name instead of warning."""
    d = (domain or "").lower().rstrip(".")
    if not d:
        return False
    other = d[4:] if d.startswith("www.") else "www." + d
    if "." not in other:
        return False
    for n in names or []:
        n = n.lower()
        if n == other:
            return True
        if n.startswith("*.") and other.split(".", 1)[1] == n[2:]:
            return True
    return False


def check_http_version(domain, _cached_response=None):
    """Detect the highest HTTP version the server will negotiate using httpx.

    httpx natively advertises h2 in ALPN and speaks HTTP/2, giving an accurate
    result through CDNs. HTTP/3 is detected separately via Alt-Svc.

    3.5.32: the homepage response the audit fetched first, when it came over
    https, already shows the version (the same client settings negotiated
    it), so no request of its own. On a slow site this HEAD took 5.5 s.
    """
    result = {"version": None, "error": None}
    cached = _cached_response
    if cached is not None and getattr(cached, "url", None) is not None \
            and cached.url.scheme == "https" and getattr(cached, "http_version", None):
        # 4.1.51: read over HTTP/1.1 because the site refused the audit over
        # HTTP/2, which it answered in and offers visitors.
        result["version"] = "HTTP/2" if needs_http1(cached.url.host) else cached.http_version
        return result
    try:
        with httpx.Client(
            http2=True,
            verify=_unverified_context(),
            follow_redirects=True,
            headers={"User-Agent": USER_AGENT},
            timeout=_http_timeout,
        ) as client:
            resp = client.head(f"https://{domain}")
            result["version"] = resp.http_version
    except Exception as e:
        result["error"] = str(e)
    return result


# ── Certificate key and signature (3.4) ──────────────────────────────────────
# getpeercert() leaves out the public key and the signature algorithm, so the
# leaf certificate's DER is read directly. Only the few fields needed are
# parsed: the signatureAlgorithm OID and the subjectPublicKeyInfo.

_OID_NAMES = {
    "1.2.840.113549.1.1.1": "rsaEncryption", "1.2.840.10045.2.1": "ecPublicKey",
    "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption", "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS", "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption", "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1", "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384", "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
}
_EC_CURVE_BITS = {"1.2.840.10045.3.1.7": 256, "1.3.132.0.34": 384, "1.3.132.0.35": 521,
                  "1.3.132.0.10": 256, "1.2.840.10045.3.1.1": 192, "1.3.132.0.33": 224}
# 3.5.65: the curve's name, for the P-256 findings.
_EC_CURVE_NAMES = {"1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521",
                   "1.3.132.0.10": "secp256k1", "1.2.840.10045.3.1.1": "P-192", "1.3.132.0.33": "P-224"}


def _der(buf, i):
    """(tag, content start, content end) of the DER element at buf[i]."""
    tag, n = buf[i], buf[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[i:i + k], "big")
        i += k
    return tag, i, i + n


def _der_children(buf, start, end):
    out, i = [], start
    while i < end:
        tag, cs, ce = _der(buf, i)
        out.append((tag, cs, ce))
        i = ce
    return out


def _oid(buf, start, end):
    b = buf[start:end]
    parts = [b[0] // 40, b[0] % 40]
    v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


def _cert_key_info(der):
    """{"cert_key_type", "cert_key_bits", "cert_sig_alg"} from a DER certificate."""
    _t, cs, ce = _der(der, 0)
    tbs, sig_alg = _der_children(der, cs, ce)[:2]
    alg_oid = _der_children(der, sig_alg[1], sig_alg[2])[0]
    sig = _oid(der, alg_oid[1], alg_oid[2])
    fields = _der_children(der, tbs[1], tbs[2])
    if fields and fields[0][0] == 0xA0:                 # [0] version
        fields = fields[1:]
    spki = fields[5]                                    # serial, sig, issuer, validity, subject, spki
    alg, key = _der_children(der, spki[1], spki[2])[:2]
    alg_parts = _der_children(der, alg[1], alg[2])
    key_oid = _oid(der, alg_parts[0][1], alg_parts[0][2])
    kind = _OID_NAMES.get(key_oid, key_oid)
    bits = curve = None
    if kind == "rsaEncryption":
        kind = "RSA"
        _t, ms, me = _der_children(der, key[1] + 1, key[2])[0]      # skip unused-bits byte
        modulus = _der_children(der, ms, me)[0]
        bits = int.from_bytes(der[modulus[1]:modulus[2]], "big").bit_length()
    elif kind == "ecPublicKey":
        kind = "EC"
        if len(alg_parts) > 1 and alg_parts[1][0] == 0x06:
            curve_oid = _oid(der, alg_parts[1][1], alg_parts[1][2])
            bits = _EC_CURVE_BITS.get(curve_oid)
            curve = _EC_CURVE_NAMES.get(curve_oid)
    elif kind == "Ed25519":
        bits = 256
    elif kind == "Ed448":
        bits = 456
    # 4.1.21: what identifies this certificate, to compare with a browser's.
    import hashlib
    serial = _der_children(der, tbs[1], tbs[2])
    serial = serial[1] if serial and serial[0][0] == 0xA0 else serial[0]
    return {"cert_key_type": kind, "cert_key_bits": bits, "cert_key_curve": curve,
            "cert_sig_alg": _OID_NAMES.get(sig, sig),
            "cert_serial": der[serial[1]:serial[2]].hex().upper(),
            "cert_sha256": hashlib.sha256(der).hexdigest().upper()}


def _cert_key_fault(der):
    """4.1.60: {"cert_key_fault": what's wrong with the certificate's RSA key,
    or "none"}; {} for another kind of key, which isn't tested."""
    n = broken_keys.cert_modulus(der)
    return {"cert_key_fault": broken_keys.fault(n) or "none"} if n else {}


def _chain_names(ders, names=None):
    """4.1.21: "subject, issued by issuer" for each certificate of a chain.
    names (4.1.50): the names the site's own certificate covers. Certificate
    authorities have begun to leave the subject empty, so the first of these
    stands for it."""
    out = []
    for i, der in enumerate(ders):
        try:
            d = _cert_details(der)
            own = names[0] if i == 0 and names else "(no name)"
            out.append(f'{d["subject_cn"] or own}, issued by {d["issuer_cn"] or "(no name)"}')
        except Exception:               # noqa: BLE001 — an odd certificate is still counted
            out.append("(could not be read)")
    return out


def _cert_subject_name(der):
    """3.5.65: the subject's commonName (or organizationName) of a DER
    certificate, for naming CA certificates in the evidence. None when
    it has neither."""
    _t, cs, ce = _der(der, 0)
    tbs = _der_children(der, cs, ce)[0]
    fields = _der_children(der, tbs[1], tbs[2])
    if fields and fields[0][0] == 0xA0:
        fields = fields[1:]
    found = {}
    for _s, ss, se in _der_children(der, fields[4][1], fields[4][2]):     # RDNSequence
        for _a, as_, ae in _der_children(der, ss, se):                    # AttributeTypeAndValue
            parts = _der_children(der, as_, ae)
            if len(parts) == 2 and parts[0][0] == 0x06:
                oid = _oid(der, parts[0][1], parts[0][2])
                found.setdefault(oid, der[parts[1][1]:parts[1][2]].decode("utf-8", "replace"))
    return found.get("2.5.4.3") or found.get("2.5.4.10")


def _chain_ders(ssock, verified=True):
    """3.5.65: the certificate chain as DER bytes, leaf first; [] when it
    can't be read."""
    try:
        return list((ssock.get_verified_chain() if verified else ssock.get_unverified_chain()) or [])
    except Exception:                   # noqa: BLE001 — no chain is "not read", not a TLS failure
        return []


def _ca_keys(ders):
    """3.5.65: [{"name", "key", "curve"}] for each CA certificate in a
    chain (every certificate after the leaf, the root included)."""
    out = []
    for der in ders[1:]:
        try:
            info = _cert_key_info(der)
            name = _cert_subject_name(der)
        except Exception:               # noqa: BLE001 — an odd certificate is skipped
            continue
        kind, bits, curve = info["cert_key_type"], info["cert_key_bits"], info["cert_key_curve"]
        key = f"EC {curve}" if curve else (f"{kind} {bits}-bit" if bits else str(kind))
        out.append({"name": name or "(no name)", "key": key, "curve": curve})
    return out


# 4.1.32: the UTC day browsers start blocking chains with a P-256 CA key. If
# browsers move the date, change it here and in the texts (checks/tls.py,
# checks/dns.py, maturity.py, README.md).
P256_CA_BLOCKED = "2027-03-15"


def ca_key_outcome(tls, today=None):
    """3.5.65: "ok" when no CA certificate in the chain has a P-256 key, None
    when the chain wasn't read. With one (4.1.45): "p256" (Low) when the
    site's certificate expires before the day browsers block it, since it is
    replaced by then anyway, "p256_outlives" (High) when it doesn't, and
    "p256_blocked" (Critical) from the day itself. Judged on the day the chain
    was read, so a saved scan keeps its rating."""
    keys = tls.get("ca_keys")
    if not keys:
        return None
    if not any(k.get("curve") == "P-256" for k in keys):
        return "ok"
    read = tls.get("ca_keys_read") or today or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    if read >= P256_CA_BLOCKED:
        return "p256_blocked"
    return "p256_outlives" if (tls.get("cert_expires") or "") >= P256_CA_BLOCKED else "p256"


# ── Chrome Root Store (3.5.90) ───────────────────────────────────────────────
# chrome_roots.json is built from the Chrome Root Store by
# tools/update_chrome_roots.py: every root Chrome trusts, by SHA-256
# fingerprint, with its Subject Key Identifier and, for a root Chrome is
# phasing out or has distrusted, the date after which a certificate's
# earliest SCT must not fall. A CA Chrome distrusts completely is removed.
_CHROME_ROOTS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "chrome_roots.json")
with open(_CHROME_ROOTS_PATH, encoding="utf-8") as _f:
    CHROME_ROOTS = json.load(_f)
_CHROME_BY_SKI = {v["ski"]: k for k, v in CHROME_ROOTS["roots"].items() if v.get("ski")}

_OID_SKI = "2.5.29.14"
_OID_SCT_LIST = "1.3.6.1.4.1.11129.2.4.2"


def _cert_extension(der, oid):
    """The content of a DER certificate's extension `oid` (inside its
    extnValue OCTET STRING), or None."""
    _t, cs, ce = _der(der, 0)
    tbs = _der_children(der, cs, ce)[0]
    for tag, fs, fe in _der_children(der, tbs[1], tbs[2]):
        if tag != 0xA3:                                 # [3] extensions
            continue
        exts = _der_children(der, fs, fe)[0]
        for _et, xs, xe in _der_children(der, exts[1], exts[2]):
            parts = _der_children(der, xs, xe)
            if parts and parts[0][0] == 0x06 and _oid(der, parts[0][1], parts[0][2]) == oid:
                _vt, vs, ve = parts[-1]
                return der[vs:ve]
    return None


def _cert_ski(der):
    """3.5.90: the Subject Key Identifier as upper-case hex, or None."""
    v = _cert_extension(der, _OID_SKI)
    if not v:
        return None
    _t, s, e = _der(v, 0)
    return v[s:e].hex().upper()


def _cert_scts(der):
    """The certificate's embedded Signed Certificate Timestamps (RFC 6962
    §3.3): [(log ID in hex, milliseconds since 1970)]."""
    v = _cert_extension(der, _OID_SCT_LIST)
    if not v:
        return []
    _t, s, e = _der(v, 0)                               # OCTET STRING
    data = v[s:e]
    i, end, stamps = 2, 2 + int.from_bytes(data[:2], "big"), []
    while i + 2 <= min(end, len(data)):
        n = int.from_bytes(data[i:i + 2], "big")
        sct = data[i + 2:i + 2 + n]
        if len(sct) >= 41:                              # version, log id (32), timestamp (8)
            stamps.append((sct[1:33].hex(), int.from_bytes(sct[33:41], "big")))
        i += 2 + n
    return stamps


def _cert_earliest_sct(der):
    """3.5.90: the earliest embedded Signed Certificate Timestamp as
    "YYYY-MM-DDTHH:MM:SSZ", or None when the certificate embeds none."""
    stamps = [ms for _log, ms in _cert_scts(der)]
    if not stamps:
        return None
    return datetime.fromtimestamp(min(stamps) / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _chrome_root_info(ders, sent):
    """3.5.90: what check_tls records for the Chrome Root Store check: the
    root of the verified chain (SHA-256 and name), every key identifier
    in either chain (a CA certificate that a Chrome root issued, or a
    cross-signed copy of one, gives Chrome another path), and the leaf's
    earliest SCT."""
    import hashlib
    out = {}
    if len(ders) < 2:
        return out
    out["chain_root_sha256"] = hashlib.sha256(ders[-1]).hexdigest()
    out["chain_root_name"] = _cert_subject_name(ders[-1])
    ids = set()
    for d in list(ders) + list(sent or []):
        for fn in (_cert_ski, _cert_aki):
            try:
                k = fn(d)
            except Exception:           # noqa: BLE001 — an odd certificate is skipped
                k = None
            if k:
                ids.add(k)
    out["chain_key_ids"] = sorted(ids)
    try:
        out["cert_earliest_sct"] = _cert_earliest_sct(ders[0])
        out["cert_sct_logs"] = len({log for log, _ms in _cert_scts(ders[0])})     # 4.1.13
    except Exception:                   # noqa: BLE001
        out["cert_earliest_sct"] = None
    return out


def chrome_trust(tls):
    """3.5.90: (outcome, root name, cut-off date) for the Chrome Root Store
    check. "trusted" when the chain ends at a Chrome root, or one of its CA
    certificates was issued by one, that trusts this certificate;
    "distrusted" when every such root stopped trusting certificates whose
    earliest SCT is after a date this one's is past; "not_in_chrome" when
    no Chrome root is in reach. None when the chain wasn't read, or a
    dated root applies and the certificate embeds no SCT."""
    root = tls.get("chain_root_sha256")
    if not root:
        return None, None, None
    roots = CHROME_ROOTS["roots"]
    cands = ([root] if root in roots else []) + [_CHROME_BY_SKI[k] for k in tls.get("chain_key_ids") or []
                                                  if k in _CHROME_BY_SKI]
    cands = list(dict.fromkeys(cands))
    if not cands:
        return "not_in_chrome", tls.get("chain_root_name"), None
    sct = tls.get("cert_earliest_sct")
    undetermined = False
    for c in cands:
        cut = roots[c].get("sct_not_after")
        if not cut or (sct and sct <= cut):
            return "trusted", roots[c]["name"], None
        if not sct:
            undetermined = True
    if undetermined:
        return None, None, None
    last = max(cands, key=lambda c: roots[c]["sct_not_after"])
    return "distrusted", roots[last]["name"], roots[last]["sct_not_after"]


def ct_logs_needed(tls):
    """4.1.13: how many different Certificate Transparency logs a
    certificate's embedded timestamps must come from (Chrome Certificate
    Transparency Policy: two up to 180 days of lifetime, three above)."""
    return 3 if (tls.get("cert_lifetime_days") or 0) > 180 else 2


def ct_outcome(tls):
    """4.1.13: "logged" when the certificate embeds timestamps from enough
    different logs, "too_few" when it doesn't, None when it wasn't read.
    Whose logs they are isn't judged."""
    n = (tls or {}).get("cert_sct_logs")
    if n is None:
        return None
    return "logged" if n >= ct_logs_needed(tls) else "too_few"


def wildcard_cert_outcome(tls):
    """3.5.90: "wildcard" when the certificate names a *. wildcard,
    "names" when it lists its hosts, None when the names weren't read."""
    names = tls.get("cert_san_names") or []
    if not names:
        return None
    return "wildcard" if any(str(n).startswith("*.") for n in names) else "names"


def _cert_aki(der):
    """3.5.25: the Authority Key Identifier (RFC 5280 §4.2.1.1) of a DER
    certificate, as upper-case hex: the Subject Key Identifier of the CA
    certificate that issued it. None when it has none."""
    _t, cs, ce = _der(der, 0)
    tbs = _der_children(der, cs, ce)[0]
    for tag, fs, fe in _der_children(der, tbs[1], tbs[2]):
        if tag != 0xA3:                                 # [3] extensions
            continue
        exts = _der_children(der, fs, fe)[0]
        for _et, xs, xe in _der_children(der, exts[1], exts[2]):
            parts = _der_children(der, xs, xe)
            if parts and parts[0][0] == 0x06 and _oid(der, parts[0][1], parts[0][2]) == "2.5.29.35":
                _vt, vs, ve = parts[-1]                 # extnValue OCTET STRING
                _st, ss, se = _der(der, vs)
                for kt, ks, ke in _der_children(der, ss, se):
                    if kt == 0x80:                      # [0] keyIdentifier
                        return der[ks:ke].hex().upper()
    return None


def _der_time(der, tag, start, end):
    """UTCTime / GeneralizedTime → ISO 8601 'YYYY-MM-DDTHH:MM:SSZ'."""
    t = der[start:end].decode("ascii", "replace").rstrip("Z")
    if tag == 0x17:                                   # UTCTime: YYMMDDHHMMSS
        yy = int(t[:2])
        t = ("19" if yy >= 50 else "20") + t
    return f"{t[0:4]}-{t[4:6]}-{t[6:8]}T{t[8:10]}:{t[10:12]}:{t[12:14] or '00'}Z"


def _der_cn(der, start, end):
    """The commonName (2.5.4.3) in an X.509 Name, or None."""
    for _set_tag, ss, se in _der_children(der, start, end):
        for _seq_tag, qs, qe in _der_children(der, ss, se):
            parts = _der_children(der, qs, qe)
            if len(parts) == 2 and parts[0][0] == 0x06 and _oid(der, parts[0][1], parts[0][2]) == "2.5.4.3":
                return der[parts[1][1]:parts[1][2]].decode("utf-8", "replace")
    return None


# 4.1.52: how the CA checked who asked for the certificate: the CA/Browser
# Forum's reserved policy identifiers (Baseline Requirements §7.1.6.1).
_CERT_CHECKED = {"2.23.140.1.2.1": "DV", "2.23.140.1.2.2": "OV", "2.23.140.1.2.3": "IV", "2.23.140.1.1": "EV"}
_CERT_USES = {"1.3.6.1.5.5.7.3.1": "server", "1.3.6.1.5.5.7.3.2": "client"}


def _der_find(buf, start, end, wanted, depth=0):
    """The contents of every element tagged `wanted`, however deep."""
    out = []
    for tag, s, e in _der_children(buf, start, end):
        if tag == wanted:
            out.append(buf[s:e])
        elif tag & 0x20 and depth < 8:
            out += _der_find(buf, s, e, wanted, depth + 1)
    return out


def _cert_about(der):
    """4.1.52: what a certificate says besides its names, dates and key: the
    organization in its subject, how the CA checked it (DV, OV, IV or EV), what
    it may be used for, and where its revocation is published."""
    _t, cs, ce = _der(der, 0)
    tbs = _der_children(der, cs, ce)[0]
    fields = _der_children(der, tbs[1], tbs[2])
    if fields and fields[0][0] == 0xA0:
        fields = fields[1:]
    said = {}
    for _s, ss, se in _der_children(der, fields[4][1], fields[4][2]):
        for _q, qs, qe in _der_children(der, ss, se):
            parts = _der_children(der, qs, qe)
            if len(parts) == 2 and parts[0][0] == 0x06:
                said.setdefault(_oid(der, parts[0][1], parts[0][2]), der[parts[1][1]:parts[1][2]].decode("utf-8", "replace"))

    def oids(name):
        v = _cert_extension(der, name)
        return [_oid(x, 0, len(x)) for x in _der_find(v, 0, len(v), 0x06)] if v else []

    def hosts(name, method=None):
        v, urls = _cert_extension(der, name), []
        if v:
            for tag, s, e in _der_children(v, *_der(v, 0)[1:]):
                part = v[s:e]
                if tag == 0x30 and (method is None or method in [_oid(x, 0, len(x)) for x in _der_find(part, 0, len(part), 0x06)]):
                    urls += [u.decode("ascii", "replace") for u in _der_find(part, 0, len(part), 0x86)]
        return sorted({urlparse(u).hostname or u[:100] for u in urls}) or None
    where = ", ".join(said[k] for k in ("2.5.4.7", "2.5.4.8", "2.5.4.6") if said.get(k))
    org = said.get("2.5.4.10")
    return {"cert_org": f"{org} ({where})" if org and where else org,
            "cert_checked": next((_CERT_CHECKED[x] for x in oids("2.5.29.32") if x in _CERT_CHECKED), None),
            "cert_uses": [_CERT_USES.get(x, x) for x in oids("2.5.29.37")] or None,
            "cert_crl": hosts("2.5.29.31"), "cert_ocsp": hosts("1.3.6.1.5.5.7.1.1", "1.3.6.1.5.5.7.48.1")}


def _cert_details(der):
    """{"not_before", "not_after", "issuer_cn", "subject_cn"} from a DER certificate."""
    _t, cs, ce = _der(der, 0)
    tbs = _der_children(der, cs, ce)[0]
    fields = _der_children(der, tbs[1], tbs[2])
    if fields and fields[0][0] == 0xA0:
        fields = fields[1:]
    issuer, validity, subject = fields[2], fields[3], fields[4]
    nb, na = _der_children(der, validity[1], validity[2])[:2]
    return {"not_before": _der_time(der, *nb), "not_after": _der_time(der, *na),
            "issuer_cn": _der_cn(der, issuer[1], issuer[2]),
            "subject_cn": _der_cn(der, subject[1], subject[2])}


# OpenSSL X509_V_ERR codes → why verification failed.
_CERT_VERIFY_REASONS = {
    10: "expired", 9: "not_yet_valid",
    18: "self_signed",
    # 4.1.23: 19 is a chain that ends at a root we don't trust, sent by the
    # server: a private CA's certificate, not one the server signed itself.
    19: "untrusted", 20: "untrusted", 21: "untrusted", 2: "untrusted",  # issuer missing or unknown
}


def _missing_intermediate(sent):
    """4.1.24: True when the only thing wrong with a chain that didn't verify
    is that the server left out the certificate that issued its own, and a
    public CA issued it. Browsers get the missing one themselves.

    sent: the certificates the server sent, as DER, its own first. A public CA
    is known by the Certificate Transparency timestamps in the certificate:
    the logs take certificates from public CAs only."""
    if not sent or not _cert_scts(sent[0]):
        return False
    aki, issuer = _cert_aki(sent[0]), _cert_details(sent[0])["issuer_cn"]
    for der in sent[1:]:
        if (aki and _cert_ski(der) == aki) or (issuer and _cert_subject_name(der) == issuer):
            return False
    return True


def _leaf_trusting_context(der):
    """4.1.24: a context that accepts exactly this certificate, for reading
    everything else about a server whose chain is missing its intermediate."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_flags = (ctx.verify_flags | ssl.VERIFY_X509_PARTIAL_CHAIN) & ~ssl.VERIFY_X509_STRICT
    ctx.load_verify_locations(cadata=der)
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    return _talks_to_old_servers(ctx)


def _cert_failure(domain, port, err):
    """Why certificate verification failed, and what the certificate says.

    The reason comes from OpenSSL's verify code. The certificate itself is
    then read over a second connection that does not verify it, so the
    report can say when it expired or who issued it. Nothing read this way
    is trusted; it is only shown."""
    out = {"cert_error_reason": _CERT_VERIFY_REASONS.get(getattr(err, "verify_code", None), "other"),
           "cert_failed_details": None}
    try:
        ctx = _talks_to_old_servers(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((domain, port), timeout=3) as sock:
            sock.settimeout(3)
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                der = ssock.getpeercert(binary_form=True)
                sent = _chain_ders(ssock, verified=False)
        if der:
            details = _cert_details(der)
            details.update(_cert_key_info(der))
            details.update(_cert_key_fault(der))
            out["cert_failed_details"] = details
            # 4.1.23: the expired certificate is one above the site's own.
            if out["cert_error_reason"] == "expired" and \
                    details["not_after"] > datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"):
                out["cert_error_reason"] = "chain_expired"
            # 4.1.24: the site's own certificate is fine; the one that issued it wasn't sent.
            if out["cert_error_reason"] == "untrusted" and _missing_intermediate(sent):
                out["cert_error_reason"], out["_leaf"] = "missing_intermediate", der
    except Exception:                   # noqa: BLE001 — details are a bonus
        pass
    return out


# ── Legacy protocols and weak key exchange (3.4) ─────────────────────────────
# A server can negotiate TLS 1.3 with modern clients and still accept TLS 1.0
# from anyone who asks; check_tls only sees the best version. These probes
# offer one thing at a time and see whether the server accepts it:
#   TLS 1.0 only, TLS 1.1 only (RFC 8996 deprecates both),
#   TLS 1.2 with only static-RSA key exchange (no forward secrecy),
#   TLS 1.2 with only NULL ciphers (no encryption).
# OpenSSL 3 can no longer offer RC4 or 3DES at all; since 3.5.25 those are
# asked with hand-built ClientHellos (tls_hello.py), as are CBC cipher suites
# in TLS 1.2 and post-quantum key exchange. Each probe is one connection with a 1.5-second cap,
# run in parallel; a server that drops the handshake silently costs at most
# that, and is reported as "not determined", not as a pass.

_LEGACY_PROBE_TIMEOUT = 1.5


def _probe_context(min_v, max_v, ciphers):
    """A client context offering only min_v..max_v with `ciphers`, or None
    when this OpenSSL can't offer them. Built before any probe thread starts:
    warnings.catch_warnings() is not thread-safe, and setting TLS 1.0/1.1
    raises a DeprecationWarning."""
    import warnings
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = min_v
            ctx.maximum_version = max_v
            ctx.set_ciphers(ciphers)
        return _talks_to_old_servers(ctx)
    except (ValueError, ssl.SSLError):
        return None


# 4.1.21: what each probe offers the server, for the transcript.
TLS_OFFERS = {
    "tls1_0": "TLS 1.0 only", "tls1_1": "TLS 1.1 only", "static_rsa": "TLS 1.2 with only static RSA key exchange",
    "null_cipher": "TLS 1.2 with only NULL ciphers", "rc4": "only RC4 cipher suites", "des3": "only 3DES cipher suites",
    "cbc": "TLS 1.2 with only CBC cipher suites", "pq": "TLS 1.3 with only post-quantum key exchange",
    "classic": "TLS 1.3 with P-384, X25519 and P-256 key exchange", "reneg": "TLS 1.2 with only AEAD cipher suites",
    "dhe": "TLS 1.2 with only DHE key exchange", "static_ecdh": "TLS 1.2 with only static ECDH key exchange", "sha1_sig": "TLS 1.2 with only SHA-1 and MD5 signatures",
}


# 4.1.24: errors this side raises after the server has agreed to what was
# offered: its key or signature is too weak for OpenSSL 3 to go on. The probe
# has its answer. Before, a server old enough for these passed the checks.
_STOPPED_HERE = re.compile(r"KEY_TOO_SMALL|MD_TOO_WEAK|WRONG_SIGNATURE_TYPE|UNSUPPORTED_ELLIPTIC_CURVE|"
                           r"UNSAFE_LEGACY_RENEGOTIATION", re.I)


def _tls_refusal(e):
    """4.1.21: "alert protocol version" from a refused handshake's exception."""
    if isinstance(e, ssl.SSLError):
        reason = (e.reason or str(e) or "").replace("_", " ").lower()
        return re.sub(r"^(?:ssl|tls)v\d(?:\d)? ", "", reason) or "handshake refused"
    return "connection closed or reset by the server"


def _tls_probe(domain, port, ctx, timeout=_LEGACY_PROBE_TIMEOUT, offered=None):
    """"accepted", "refused", "unreachable" or "unprobed" (this client
    cannot offer it) for one handshake."""
    if ctx is None:
        return "unprobed"
    log = transcript.current()

    def note(reply):
        if offered:
            transcript.note_tls(log, f"{domain}:{port}", offered, reply)
    deadline = time.monotonic() + timeout          # connect + handshake together
    try:
        sock = socket.create_connection((domain, port), timeout=timeout)
    except OSError:
        note("no connection")
        return "unreachable"
    try:
        sock.settimeout(max(0.1, deadline - time.monotonic()))
        with ctx.wrap_socket(sock, server_hostname=domain) as tls:
            note(f"handshake completed: {tls.version()}, {(tls.cipher() or ('?',))[0]}")
            return "accepted"
    except ssl.SSLError as e:
        if "NO_PROTOCOLS_AVAILABLE" in str(e).upper() or "NO_CIPHERS_AVAILABLE" in str(e).upper():
            return "unprobed"
        if _STOPPED_HERE.search((e.reason or str(e)).replace(" ", "_")):
            note(f"the server accepted it; Vendor Audit ended the handshake ({_tls_refusal(e)})")
            return "accepted"
        note(_tls_refusal(e))
        return "refused"
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, EOFError) as e:
        note(_tls_refusal(e))
        return "refused"            # closed on the old ClientHello
    except OSError:
        note("no answer in time")
        return "unreachable"         # timed out mid-handshake: not determined
    finally:
        try:
            sock.close()
        except Exception:            # noqa: BLE001
            pass


def check_tls_legacy(domain, port=443):
    """Which deprecated protocols, weak ciphers and key exchanges the server accepts.

    Returns {"tls1_0", "tls1_1", "static_rsa", "null_cipher"}, each one of
    "accepted", "refused", "unreachable", "unprobed"; {"rc4", "des3", "cbc", "static_ecdh"},
    each "accepted", "refused" or "unreachable", with "<key>_suite" naming
    the suite the server chose; and "pq": "offered", "not_offered" or
    "unreachable", with "pq_group" naming the group (3.5.25); and
    "classic": the group the server picks from P-384, X25519 and P-256
    when offered in that order, named in "classic_group" (3.5.65); and
    "reneg": "secure" | "insecure" | "refused" | "unreachable", whether a
    TLS 1.2 ServerHello confirms secure renegotiation (RFC 5746) (3.5.67),
    with "ems": "yes" | "no", whether the same ServerHello confirms the
    extended master secret (RFC 7627) (4.1.13); and "sha1_sig":
    "accepted" | "refused" | "unreachable", whether the server signs a TLS
    1.2 handshake with SHA-1 or MD5, with "sha1_sig_alg" (4.1.13)."""
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        V = ssl.TLSVersion
        contexts = {
            "tls1_0":      _probe_context(V.TLSv1, V.TLSv1, "DEFAULT:@SECLEVEL=0"),
            "tls1_1":      _probe_context(V.TLSv1_1, V.TLSv1_1, "DEFAULT:@SECLEVEL=0"),
            "static_rsa":  _probe_context(V.TLSv1_2, V.TLSv1_2, "kRSA:@SECLEVEL=0"),
            "null_cipher": _probe_context(V.TLSv1_2, V.TLSv1_2, "eNULL:@SECLEVEL=0"),
        }
    # 3.5.25: hand-built ClientHellos (tls_hello.py) for what OpenSSL 3 and
    # Python's ssl can't offer: RC4, 3DES, and the key-exchange group. One
    # connection each, alongside the four above.
    raw = {
        "rc4":  (tls_hello.cipher_probe, (domain, tls_hello.RC4_SUITES, port, _LEGACY_PROBE_TIMEOUT)),
        "des3": (tls_hello.cipher_probe, (domain, tls_hello.DES3_SUITES, port, _LEGACY_PROBE_TIMEOUT)),
        "cbc":  (tls_hello.cipher_probe, (domain, tls_hello.CBC_SUITES, port, _LEGACY_PROBE_TIMEOUT)),
        "pq":   (tls_hello.pq_probe, (domain, port, _LEGACY_PROBE_TIMEOUT)),
        "classic": (tls_hello.classic_probe, (domain, port, _LEGACY_PROBE_TIMEOUT)),   # 3.5.65
        "reneg": (tls_hello.reneg_probe, (domain, port, _LEGACY_PROBE_TIMEOUT)),       # 3.5.67
        "dhe":   (tls_hello.dhe_probe, (domain, port, _LEGACY_PROBE_TIMEOUT)),         # 3.5.90
        "sha1_sig": (tls_hello.sha1_sig_probe, (domain, port, _LEGACY_PROBE_TIMEOUT)),   # 4.1.13
        "static_ecdh": (tls_hello.cipher_probe,                                          # 4.1.30
                        (domain, tls_hello.STATIC_ECDH_SUITES, port, _LEGACY_PROBE_TIMEOUT)),
    }
    with ThreadPoolExecutor(max_workers=len(contexts) + len(raw)) as ex:
        log = transcript.current()
        futs = {k: ex.submit(_tls_probe, domain, port, ctx, offered=TLS_OFFERS[k]) for k, ctx in contexts.items()}
        raw_futs = {k: ex.submit(fn, *args) for k, (fn, args) in raw.items()}
    out = {k: f.result() for k, f in futs.items()}
    for k, f in raw_futs.items():
        try:
            r = f.result()
        except Exception:                # noqa: BLE001 — a probe bug is "not determined"
            r = {"result": "unreachable"}
        out[k] = r.get("result")
        if r.get("reply"):
            transcript.note_tls(log, f"{domain}:{port}", TLS_OFFERS[k], r["reply"])         # 4.1.21
        if r.get("suite"):
            out[f"{k}_suite"] = r["suite"]
        if r.get("group"):
            out[f"{k}_group"] = r["group"]
        if r.get("bits"):
            out[f"{k}_bits"] = r["bits"]          # 3.5.90: the DHE group's size
        if r.get("ems"):
            out["ems"] = r["ems"]                 # 4.1.13: from the renegotiation probe's ServerHello
        if r.get("alg"):
            out[f"{k}_alg"] = r["alg"]            # 4.1.13: what the server signed with
    return out


def ems_outcome(legacy):
    """4.1.13: "supported" or "missing" (RFC 7627), from the TLS 1.2
    ServerHello; None when the server gave none."""
    return {"yes": "supported", "no": "missing"}.get((legacy or {}).get("ems"))


def sha1_sig_outcome(legacy):
    """4.1.13: "refused" when the server won't sign a TLS 1.2 handshake with
    SHA-1 or MD5 (RFC 9155 §4), "accepted" when it did, None when not
    determined."""
    r = (legacy or {}).get("sha1_sig")
    return r if r in ("refused", "accepted") else None


def dhe_outcome(legacy):
    """3.5.90: "none" when the server refuses DHE key exchange, "strong"
    with a group of 2048 bits or more, "weak" under 2048 (RFC 9325 §4.5),
    "very_weak" at 1024 or less (Logjam); None when not determined."""
    r = (legacy or {}).get("dhe")
    if r == "refused":
        return "none"
    if r != "accepted":
        return None
    bits = legacy.get("dhe_bits")
    if not bits:
        return None
    if bits <= 1024:
        return "very_weak"
    return "weak" if bits < 2048 else "strong"


# 3.5.63: connection failures worth one more try. Measured from the server
# on badssl.com: four of six HTTPS connections worked and two were reset;
# a browser retries quietly, so the site looks slow there rather than down.
_TRANSIENT_WORDS = ("reset", "timed out", "timeout", "eof occurred", "connection aborted", "unexpected eof")
RETRY_PAUSE_S = 1.0


def _transient(err):
    return bool(err) and any(w in str(err).lower() for w in _TRANSIENT_WORDS)


def check_tls(domain, port=443):
    """_check_tls_once, tried again after a pause when the connection was
    reset or timed out (3.5.63). retried: True when the second try's
    result is the one returned."""
    label = f"TLS connection to {domain}"
    r = _check_tls_once(domain, port)
    _note_tls(domain, label, r)
    if r.get("error") and not r.get("tls_cert_error") and _transient(r["error"]):
        time.sleep(RETRY_PAUSE_S)
        r = {**_check_tls_once(domain, port), "retried": True}
        _note_tls(domain, label, r)
    return r


def _note_tls(domain, label, r):
    """3.5.73: a TLS connection that finished, or failed on its certificate,
    was answered; one reset or timed out was dropped."""
    if not r.get("error") or r.get("tls_cert_error"):
        _note_request(domain, label, None)
    elif _transient(r["error"]):
        _note_request(domain, label, _dropped_why(Exception(r["error"])) or "no answer")


def _check_tls_once(domain, port=443, ctx=None):
    """Negotiate TLS, report version, and inspect the certificate.

    ctx: the context to verify with, when not the usual one: the second pass
    over a server that left out its intermediate certificate (4.1.24).

    Uses CERT_REQUIRED with the system CA bundle so getpeercert() returns
    structured fields. check_hostname is disabled to tolerate www/apex
    mismatches; we report mismatches via cert_names_match instead.

    Chain completeness (added 3.0.0):
      A correctly-configured TLS server sends its leaf cert AND any needed
      intermediates in the handshake. Servers that send leaf-only rely on
      clients fetching intermediates via the AIA extension — fragile (some
      clients don't AIA-fetch, captive portals break it, latency suffers).
      We compare the SERVER-SENT chain (get_unverified_chain) against the
      VERIFIED chain (get_verified_chain) that OpenSSL constructed using
      its trust store. If verified > unverified, the server skipped
      intermediates and AIA filled them in; that's the misconfiguration.

      chain_status is "unsupported" when either chain can't be read
      (rubric scores 0/0).
    """
    result = {
        "version":            None,
        "alpn_protocol":      None,
        "error":              None,
        "tls_cert_error":     False,   # always present; flips True on cert verify error
        "cert_issued":        None,
        "cert_expires":       None,
        "cert_lifetime_days": None,
        "cert_remaining_seconds": None,  # time left until notAfter, at audit time
        "cert_remaining_pct":     None,  # share of total lifetime still left (0-100)
        "cert_issuer":        None,
        "cert_names_match":   None,
        "cert_san_names":     [],
        # Chain inspection ('unsupported' when a chain can't be read)
        "chain_status":       None,    # 'complete' | 'incomplete' | 'unsupported' | None
        "chain_sent_count":   None,    # certs the server actually sent
        "chain_verified_count": None,  # certs OpenSSL needed to reach a trust anchor
        # Public key and signature of the leaf certificate (3.4)
        "cert_key_type":      None,    # 'RSA' | 'EC' | 'Ed25519' | 'Ed448' | other
        "cert_key_bits":      None,
        "cert_key_curve":     None,    # 'P-256' | 'P-384' | … for EC keys (3.5.65)
        "cert_sig_alg":       None,    # e.g. 'sha256WithRSAEncryption'
        "ca_keys":            None,    # [{"name", "key", "curve"}] for the CA certificates (3.5.65)
        "host":               f"{domain}:{port}",   # 3.5.68: what was connected to, for the evidence
        "address":            None,               # 3.5.68: the IP address reached
        "port":               None,               # 4.1.67: "accepted", "refused", "ignored" (port_state)
        "cipher":             None,               # 4.1.21: the cipher suite agreed on
        "chain_sent":         None,               # 4.1.21: each chain's certificates, by name
        "chain_verified":     None,
        "chain_missing":      None,               # 4.1.24: the CA certificate the server left out
    }

    try:
        sock_holder = [None]

        def _connect():
            try:
                sock_holder[0] = socket.create_connection((domain, port), timeout=_http_timeout)
            except TimeoutError:
                result["port"] = "ignored"
                raise
            except OSError as e:
                result["port"] = port_state(e)
                raise
            result["port"] = "accepted"
            try:
                result["address"] = sock_holder[0].getpeername()[0]     # 3.5.68
            except OSError:
                pass
            return sock_holder[0]

        def _close_sock():
            if sock_holder[0]:
                try:
                    sock_holder[0].close()
                except Exception:
                    pass

        try:
            sock = _run_with_hard_timeout(_connect, timeout=_http_timeout, on_timeout=_close_sock)
        except TimeoutError:
            result["port"] = "ignored"
            raise socket.timeout(f"TLS connect timeout after {_http_timeout}s") from None

        sock.settimeout(_http_timeout)
        with sock:
            with (ctx or _TLS_CTX).wrap_socket(sock, server_hostname=domain) as ssock:
                result["version"] = ssock.version()
                result["cipher"] = (ssock.cipher() or (None,))[0]       # 4.1.21
                result["alpn_protocol"] = ssock.selected_alpn_protocol()
                cert = ssock.getpeercert()
                try:
                    der = ssock.getpeercert(binary_form=True)
                    result.update(_cert_key_info(der))
                    result.update(_cert_key_fault(der))     # 4.1.60
                    result["cert_aki"] = _cert_aki(der)     # 3.5.25: which CA certificate issued it
                    result.update(_cert_about(der))         # 4.1.52
                except Exception:       # noqa: BLE001 — an odd certificate, not a TLS failure
                    pass
                if cert:
                    try:
                        issued_ts  = ssl.cert_time_to_seconds(cert["notBefore"])
                        expires_ts = ssl.cert_time_to_seconds(cert["notAfter"])
                        issued  = datetime.fromtimestamp(issued_ts,  tz=timezone.utc)
                        expires = datetime.fromtimestamp(expires_ts, tz=timezone.utc)
                        result["cert_lifetime_days"] = cert_days(issued, expires)
                        result["cert_issued"]  = issued.strftime("%Y-%m-%d")
                        result["cert_expires"] = expires.strftime("%Y-%m-%d")
                        # Renewal headroom. Worked in seconds, not days, so
                        # it holds for short-lived certificates: a ~160-hour
                        # (6-day) certificate has only 16 hours in its last
                        # 10%, which whole-day arithmetic cannot express.
                        lifetime_s  = expires_ts - issued_ts
                        remaining_s = expires_ts - time.time()
                        if lifetime_s > 0:
                            result["cert_remaining_seconds"] = int(remaining_s)
                            result["cert_remaining_pct"] = round(
                                100.0 * remaining_s / lifetime_s, 1)
                    except Exception:
                        pass  # cert exists but date fields are unparseable; lifetime stays None
                    issuer_dict = dict(x[0] for x in cert.get("issuer", []))
                    result["cert_issuer"] = (
                        issuer_dict.get("commonName") or
                        issuer_dict.get("organizationName") or ""
                    )
                    matched, names = _cert_matches_domain(domain, cert)
                    result["cert_names_match"] = matched
                    result["cert_san_names"]   = names

                # 3.5.65: the keys of the CA certificates. Browsers block a
                # chain with any P-256 CA key from March 15, 2027. The
                # chain OpenSSL verified is the one a browser would most
                # likely build; the chain the server sent stands in when
                # it can't be read.
                ders = _chain_ders(ssock, verified=True) or _chain_ders(ssock, verified=False)
                if len(ders) > 1:
                    result["ca_keys"] = _ca_keys(ders)
                    result["ca_keys_read"] = datetime.now(timezone.utc).strftime("%Y-%m-%d")       # 4.1.32
                # 3.5.90: the root, for the Chrome Root Store check; only
                # from the chain OpenSSL verified, which ends at a root.
                try:
                    result.update(_chrome_root_info(_chain_ders(ssock, verified=True),
                                                     _chain_ders(ssock, verified=False)))
                except Exception:       # noqa: BLE001 — not read is "not determined"
                    pass

                # ── Chain completeness inspection ────────────────────────
                try:
                    sent     = ssock.get_unverified_chain() or []
                    verified = ssock.get_verified_chain() or []
                    result["chain_sent_count"]     = len(sent)
                    result["chain_verified_count"] = len(verified)
                    result["chain_sent"] = _chain_names(_chain_ders(ssock, verified=False), result.get("cert_san_names"))
                    result["chain_verified"] = _chain_names(_chain_ders(ssock, verified=True), result.get("cert_san_names"))
                    # Comparison logic:
                    #
                    # OpenSSL's verified chain INCLUDES the trust anchor
                    # (root). A correctly-configured server does NOT send
                    # the root — sending it is unnecessary and wasteful.
                    # So the typical correct case is:
                    #   sent     = [leaf, intermediate]              (2)
                    #   verified = [leaf, intermediate, root]        (3)
                    # Difference of 1 = server omitted the root only =
                    # complete. Difference of ≥2 = server skipped at
                    # least one intermediate and OpenSSL had to AIA-fetch
                    # or pull from its trust store = incomplete.
                    #
                    # Edge cases:
                    #   - Server sends the root too (rare, harmless):
                    #     sent == verified, both include root → complete.
                    #   - Server sends MORE than verified needed
                    #     (cross-signed cert, OpenSSL trusts an
                    #     intermediate directly): sent > verified →
                    #     complete (slightly inefficient but not a
                    #     finding).
                    #   - Empty chains (shouldn't happen post-handshake):
                    #     treat as unsupported rather than misclassify.
                    if not sent or not verified:
                        result["chain_status"] = "unsupported"
                    elif len(verified) - len(sent) <= 1:
                        result["chain_status"] = "complete"
                    else:
                        result["chain_status"] = "incomplete"
                except (AttributeError, ssl.SSLError):
                    # Method exists but failed (e.g., handshake state).
                    # Don't penalise; mark unsupported.
                    result["chain_status"] = "unsupported"
    except ssl.SSLCertVerificationError as e:
        # Port 443 is open, TLS negotiated, but cert failed CA verification
        # (self-signed, expired, or untrusted issuer). Tagged separately so
        # scoring can penalise "no cert at all" more heavily than "bad cert".
        result["error"]          = str(e)
        result["tls_cert_error"] = True
        result.update(_cert_failure(domain, port, e))
        # 4.1.24: browsers connect to this site, so read the rest as usual
        # and rate the chain, not the connection.
        leaf = result.pop("_leaf", None)
        if leaf:
            again = _check_tls_once(domain, port, _leaf_trusting_context(leaf))
            if again.get("error"):
                return {**result, **again} if again.get("tls_cert_error") else result
            sent = again.get("chain_sent") or []
            again.update(chain_status="incomplete", chain_verified_count=None, chain_verified=None,
                         chain_missing=(result.get("cert_failed_details") or {}).get("issuer_cn"),
                         chain_sent_count=len(sent) or 1, cert_sct_logs=len({log for log, _ms in _cert_scts(leaf)}))
            return again
    except Exception as e:
        # Hard failure: no port 443, timeout, connection refused, etc.
        result["error"]          = str(e)
        result["tls_cert_error"] = False

    return result


# ── HSTS ──────────────────────────────────────────────────────────────────────

def hsts_ignored(hsts):
    """4.1.22: True for an HSTS header sent without a valid max-age."""
    return bool((hsts or {}).get("present")) and hsts.get("max_age") is None


def hsts_directives(header):
    """4.1.19: {"max_age", "includes_subdomains", "preload_directive"} from one
    Strict-Transport-Security header. RFC 6797 §6.1: names in any case,
    values with or without quotes, spaces allowed around both; a server that
    joined two headers with a comma is read as the first."""
    found = {}
    for part in header.split(",", 1)[0].split(";"):
        name, _, value = part.partition("=")
        found.setdefault(name.strip().lower(), value.strip().strip('"').strip())
    age = found.get("max-age", "")
    return {"max_age": int(age) if age.isascii() and age.isdigit() else None,
            "includes_subdomains": "includesubdomains" in found, "preload_directive": "preload" in found}


# 4.1.62: Chromium's preload list, as fingerprints (tools/update_hsts_preload.py).
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "hsts_preload.json"), encoding="utf-8") as _f:
    HSTS_PRELOAD = json.load(_f)


def _on_preload_list(name, which):
    """Is `name`'s fingerprint among HSTS_PRELOAD[which]'s, 8 characters each and sorted?"""
    want = base64.b64encode(hashlib.sha256(name.encode("ascii", "replace")).digest()[:6]).decode("ascii")
    text = HSTS_PRELOAD[which]
    lo, hi = 0, len(text) // 8
    while lo < hi:
        mid = (lo + hi) // 2
        if text[mid * 8:mid * 8 + 8] < want:
            lo = mid + 1
        else:
            hi = mid
    return text[lo * 8:lo * 8 + 8] == want


def preload_entry(domain):
    """4.1.62: the preload list's entry that covers `domain`: itself, or a
    parent or whole TLD listed with its subdomains. None when none does."""
    labels = (domain or "").lower().rstrip(".").split(".")
    if _on_preload_list(".".join(labels), "exact"):
        return ".".join(labels)
    return next((name for i in range(len(labels)) if _on_preload_list(name := ".".join(labels[i:]), "with_subdomains")), None)


def check_hsts(domain, _cached_response=None):
    """Fetch HTTPS response and inspect Strict-Transport-Security header.
    Also looks the domain up in our copy of the HSTS preload list. 4.1.62:
    hstspreload.org is asked only about a domain that isn't on the copy and
    whose header asks to be: it may have been accepted, or added since.

    If _cached_response is supplied (an httpx.Response from check_redirect)
    the HTTPS header fetch is skipped — STS is read from the cached response.
    """
    result = {"present": False, "max_age": None, "includes_subdomains": False,
              "preload_directive": False,
              "preloaded": None, "preloaded_via": None,
              "preload_status": None,  # raw API status: 'preloaded', 'pending', 'unknown', etc.
              "preload_error": None, "preload_list_date": None}

    def _parse_hsts_header(resp):
        out = {}
        try:
            # 4.1.19: of several headers, browsers read the first (RFC 6797
            # §8.1). Before, they ran together, and two copies of one
            # max-age read as none.
            sent = resp.headers.get_list("Strict-Transport-Security")
            if sent and sent[0]:
                out["present"] = True
                out["header"] = "\n".join(sent)     # 3.9.0: as sent, for the report and evidence
                out.update(hsts_directives(sent[0]))
        except Exception as e:
            out["error"] = str(e)
        return out

    def _fetch_header():
        try:
            # We only need response headers, not the body. Use stream so
            # we don't download a huge homepage just to read HSTS.
            with _http_stream(
                f"https://{domain}",
                follow_redirects=True,
            ) as resp:
                return _parse_hsts_header(resp)
        except Exception as e:
            return {"error": str(e)}

    def _fetch_preload():
        # 3.5.80: the preload status changes over weeks, so it's kept
        # SHARED_CACHE_MAX; a re-audit asks hstspreload.org again.
        key = f"hstspreload|{domain.lower()}"
        hit = None if _ripe_fresh else shared_get(key)
        if hit is not None:
            _note_cache_use("hstspreload", hit[1])
            return {**hit[0], "preload_cached_at": hit[1]}
        out = _fetch_preload_live()
        if "preload_error" not in out:
            shared_put(key, out, SHARED_CACHE_MAX)
        return out

    def _fetch_preload_live():
        out = {}
        try:
            pr = _http_get(
                f"https://hstspreload.org/api/v2/status?domain={domain}",
                max_bytes=_API_MAX_BYTES,
            )
            data = pr.json()
            status = data.get("status", "") or ""
            out["preload_status"] = status  # raw value for renderers
            out["preloaded"]      = (status == "preloaded")
            # 3.5.68: the list entry that covers the domain: itself, a parent
            # with includeSubDomains, or a whole TLD ("dev").
            out["preloaded_via"]  = (data.get("preloadedDomain") or domain) if out["preloaded"] else None
        except Exception as e:
            out["preload_error"] = str(e)
        return out

    if _cached_response is not None:
        try:
            result.update(_parse_hsts_header(_cached_response))
        except Exception:               # noqa: BLE001 — no header to read
            pass
    else:
        result.update(_fetch_header())
    via = preload_entry(domain)
    if not via and result["preload_directive"]:
        result.update(_fetch_preload())
    if via or result["preload_status"] in (None, "unknown"):
        result.update(preloaded=bool(via), preloaded_via=via, preload_status="preloaded" if via else "unknown",
                      preload_list_date=HSTS_PRELOAD["_generated_on"])
    return result


# ── Redirect / HTTP ───────────────────────────────────────────────────────────

from urllib.parse import urlparse  # used by check_redirect / check_http_redirect


def check_redirect(domain, body_cap=None):
    """_check_redirect_once, tried again after a pause when the site
    couldn't be reached (3.5.63): a reset or timed-out first request would
    otherwise leave every check without the home page."""
    r = _check_redirect_once(domain, body_cap)
    if r.get("error") and stream_reset(r.get("_why")):
        hosts = {h for x in (domain, r.get("_why_host")) if x for h in (x.lower(), other_form(x))}
        _use_http1(hosts)
        again = _check_redirect_once(domain, body_cap)
        if again.get("_response") is None:
            _forget_http1(hosts)
            return r
        r = {**again, "http2_refused": "stream reset"}
    elif r.get("error") == "unreachable" and (r.get("_https_timed_out") or _transient(r.get("_why"))):
        time.sleep(RETRY_PAUSE_S)
        # 3.5.73: the second try waits as long to connect as the TLS check does.
        r = {**_check_redirect_once(domain, body_cap, connect_timeout=_http_timeout), "retried": True}
    resp = r.get("_response")
    if resp is None:
        return r
    # 4.1.51: a plain 403 over HTTP/2 is asked again over HTTP/1.1, once. Not
    # after a bot check or 429, which say what they want.
    if resp.status_code == 403 and resp.http_version == "HTTP/2" and not _bot_defence_kind(resp, _sniffed(resp)):
        hosts = {x.url.host for x in (*resp.history, resp)}
        hosts |= {other_form(h) for h in hosts}
        _use_http1(hosts)
        again = _check_redirect_once(domain, body_cap)
        got = again.get("_response")
        if got is None or got.status_code >= 400 or _bot_defence_kind(got, _sniffed(got)) or refusal_title(got, _sniffed(got)):
            _forget_http1(hosts)
            return r
        r, resp = again, got
    if needs_http1(resp.url.host) and not r.get("http2_refused"):
        r["http2_refused"] = 403
    return r


def _sniffed(resp):
    """The start of a home page response's body, as text."""
    return (getattr(resp, "_body_chunk", None) or b"")[:CHALLENGE_SNIFF_BYTES].decode("utf-8", "replace")


def _check_redirect_once(domain, body_cap=None, connect_timeout=None):
    """Follow HTTP redirects; return final domain plus a cached response.

    The cached httpx.Response is returned under '_response' so callers can
    reuse the already-fetched page (header + body chunk) without a second
    round-trip. Caller must pop '_response' before serializing the result.

    Also captures:
      - elapsed_ms: total wall time for the GET incl. redirects (used as a
        free ping estimate)
      - first_hop_url: from
        resp.history[0]; lets callers score Mozilla-style "first redirect
        goes to HTTPS on same host" without a second fetch
      - body_truncated: True if the body was larger than body_cap and got
        capped (callers can warn that page-level analysis may be incomplete
        on long pages)
      - body_cap_used: the cap that was applied (caller may have requested
        a larger cap via --deep)
      - body_looks_like_html: True if the captured body has a recognisable
        HTML start (e.g. <!DOCTYPE html>, <html, <head>, <body>). False
        means the page parser will produce noise — useful to surface to the
        user when the body is a JSON API response, a PDF, an image, etc.
        2.5.x added this check to expose bot-mitigation challenge pages and
        non-HTML responses that previously parsed silently as zero counts.

    body_cap (bytes) controls how much body is read. Default is
    _BODY_SNIFF_BYTES (256KB); --deep callers may pass a larger value
    (typically _DEEP_BODY_SNIFF_BYTES = 5MB).
    """
    if body_cap is None:
        body_cap = _BODY_SNIFF_BYTES

    why = why_host = None
    for scheme in ("https", "http"):
        try:
            t0 = time.monotonic()
            # Don't force Accept-Encoding: identity. Many commercial CDNs
            # (Akamai, AWS Cloudfront, Cloudflare's enterprise tier) ignore
            # the identity request and serve gzip/br anyway. Reading raw
            # bytes then returns *compressed* bytes that look like garbage
            # to the HTML parser, producing nonsense findings (1 <img>, 3
            # <script>, etc.) when grep happens to match a substring inside
            # the gzip stream. iter_bytes() does the right thing: httpx
            # transparently decompresses and we only consume up to body_cap
            # of decoded bytes, so we don't download a full 50MB page just
            # to fill our sniff window.
            with _http_stream(
                f"{scheme}://{domain}",
                follow_redirects=True,
                timeout=httpx.Timeout(_http_timeout, connect=connect_timeout or _http_connect_timeout),
            ) as resp:
                # 3.5.7: the shared reader, which also stops a server that
                # drips its page a byte at a time.
                body, truncated = _read_capped(resp, body_cap)
                # Stash custom attributes for downstream consumers
                # (check_hsts, check_server_header) that inspect the
                # cached response. headers/status/url/history all remain
                # valid after the stream context exits; only the body
                # stream itself is closed.
                resp._body_chunk = body
                resp._body_truncated = truncated
            elapsed_ms = (time.monotonic() - t0) * 1000.0

            # Sanity-check: does the body look like HTML? A JSON API, PDF,
            # gzipped-bytes-from-a-misbehaving-server, or bot-mitigation
            # challenge page can all return 2xx but parse to noise. We test
            # for an HTML signature in the first 4KB only; that's enough to
            # catch the common cases without scanning the whole body.
            body_head = resp._body_chunk[:4096]
            try:
                head_text = body_head.decode("utf-8", errors="replace").lower()
            except Exception:
                head_text = ""
            body_looks_like_html = (
                "<!doctype html" in head_text
                or "<html" in head_text
                or "<head" in head_text
                or "<body" in head_text
            )

            history             = list(resp.history)
            first_hop_url       = (history[0].headers.get("Location") or str(history[0].url)) if history else None

            final = urlparse(str(resp.url)).netloc.lower().rstrip(".")
            final = final.split(":")[0]
            if final.startswith("www."):
                final = final[4:]
            # Strip www. from the input side too. Without this, auditing the
            # www form of a domain (because the apex has no A/AAAA — see the
            # www-fallback path in audit.py) would look like a phantom
            # redirect: domain="www.X", final="X" after strip, redirected=True
            # even though nothing actually redirected. Symmetric stripping
            # makes www and apex equivalent for the "did we end up somewhere
            # else?" question, which is what this flag is for.
            domain_compare = domain.lower().rstrip(".")
            if domain_compare.startswith("www."):
                domain_compare = domain_compare[4:]
            redirected = final != domain_compare
            return {
                "redirected":             redirected,
                "original":               domain,
                "final":                  final if redirected else domain,
                "elapsed_ms":             round(elapsed_ms, 1),
                "first_hop_url":          first_hop_url,
                # 3.5.36: the scheme it started on and the address it ended at.
                "start_url":              f"{scheme}://{domain}",
                "final_url":              str(resp.url),
                "body_truncated":         bool(getattr(resp, "_body_truncated", False)),
                "body_cap_used":          body_cap,
                "body_looks_like_html":   body_looks_like_html,
                "_response":              resp,
            }
        except httpx.TimeoutException:
            if scheme == "https":
                return {"redirected": False, "original": domain, "final": domain,
                        "error": "unreachable", "_https_timed_out": True}
            break
        except Exception as e:
            if not why:                                 # 3.5.63: for the retry decision
                why = str(e) or type(e).__name__
                why_host = _host_asked(e)               # 4.1.65
            continue
    return {"redirected": False, "original": domain, "final": domain, "error": "unreachable", "_why": why,
            "_why_host": why_host}


def _host_asked(exc):
    """The host an httpx error is about: after a redirect, not the first one."""
    try:
        return exc.request.url.host
    except (AttributeError, RuntimeError):
        return None


def first_hop_ok(hr, audit_domain=None):
    """3.5.36: True when the first redirect from http://<host> goes to
    https://<the same host>."""
    first = urlparse(hr.get("first_hop_url") or "")
    asked = (hr.get("start_host") or audit_domain or "").lower().rstrip(".")
    return first.scheme == "https" and (first.hostname or "").lower().rstrip(".") == asked


def note_https_downgrade(results):
    """3.5.36: http:// leads to https:// on the site, but the audit's first
    request, which followed https://<site> to its end, ended on plain
    http://: visitors are sent back to an unencrypted page. Reuses that
    request, so it costs nothing; a downgrade on some other host isn't
    seen."""
    hr, rd = results.get("http_redirect") or {}, results.get("redirect") or {}
    start, final = rd.get("start_url") or "", rd.get("final_url") or ""
    if hr.get("status") != "https_only" or not start.startswith("https://") or not final.startswith("http://"):
        return

    def bare(u):
        h = (urlparse(u).hostname or "").lower()
        return h[4:] if h.startswith("www.") else h
    if bare(hr.get("final_url") or "") != bare(start):
        return
    hr.update(status="https_downgrade", downgrade_url=final,
              detail=f"http:// redirects to HTTPS, which redirects back to plain HTTP ({final})")


HTTP_REDIRECT_MAX_HOPS = 20       # httpx's and the Fetch standard's limit (3.5.36; 8 in 3.5.32)


# 4.1.21: a script that sends the visitor to an https:// address, on one line
# of the page. Neither part can run over the next (see page_tags).
_SCRIPT_MOVE = re.compile(r"""\blocation(?:\.(?:href|protocol))?\s{0,9}=(?!=)|\blocation\.(?:replace|assign)\s{0,9}\(""")


def page_moves_to_https(html):
    """4.1.21: how a page served over http:// itself sends visitors on to
    https://: {"how": "meta" | "script", "text": the tag or the script's
    line}, or None. The server has answered over plain HTTP by then, so it
    isn't a redirect; it is why a browser ends up on https:// all the same."""
    for a in page_tags.tags(html, "meta"):
        if a.get("http-equiv", "").strip().lower() == "refresh" and "https:" in a.get("content", "").lower():
            return {"how": "meta", "text": f'<meta http-equiv="refresh" content="{a["content"][:200]}">'}
    for m in _SCRIPT_MOVE.finditer(html or ""):
        after = html[m.start():m.start() + 200].split("\n", 1)[0]
        if "https:" in after.lower():
            return {"how": "script", "text": after.split(";", 1)[0].strip()[:200]}
    return None


def check_http_redirect(domain):
    """Check whether http:// leads to HTTPS.

    3.5.32: follows the redirects one hop at a time and stops at the first
    https:// address, without fetching it: that is all this check needs to
    know. It used to follow the whole chain, so on a slow site it loaded the
    https page again, timed out, and reported port 80 as "not reachable".

    status: "https_only" (a hop leads to https://), "http_available" (a page
    is served over http://), "http_error" (http:// answers 4xx/5xx without
    redirecting), "challenge" (3.5.94: a bot check answered instead of the
    site; Info), "unreachable" (no connection to port 80), "no_answer"
    (connected, but no answer in time). The last two are not rated.
    """
    result = {
        "status":      None,
        "final_url":   None,
        "status_code": None,
        "detail":      None,
        "page_moves":  None,
    }
    url = f"http://{domain}"
    result["start_host"] = (httpx.URL(url).host or domain).lower()
    try:
        for hop in range(HTTP_REDIRECT_MAX_HOPS):
            # Streamed, so the body isn't downloaded just to read the status.
            with _http_stream(url, follow_redirects=False) as resp:
                code = resp.status_code
                location = resp.headers.get("location")
                challenge = title = None
                if not (300 <= code < 400 and location):
                    # 4.1.65: an error page too: Cloudflare's check is a 403.
                    # 3.5.94: a page, not a redirect: is it the site, or a
                    # bot check standing in front of it?
                    body, _ = _read_capped(resp, CHALLENGE_SNIFF_BYTES, budget_s=3.0)
                    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else (body or "")
                    challenge, title = challenge_provider(resp, text), page_title(text)
                    result["page_moves"] = page_moves_to_https(text)           # 4.1.21
            if 300 <= code < 400 and location:
                result.setdefault("redirect_codes", []).append(code)    # 3.5.62
                nxt = str(httpx.URL(url).join(location))
                result.setdefault("redirect_hops", []).append(f"{code}: {url} → {nxt}")   # 3.5.68
                if hop == 0:
                    # 3.5.36: the first redirect from http://, for first-hop
                    # hygiene (RFC 6797 §7.2: to https:// on the same host).
                    result["first_hop_url"] = nxt
                if urlparse(nxt).scheme == "https":
                    result.update(status="https_only", final_url=nxt, status_code=code,
                                  detail=f"http:// redirects to HTTPS ({nxt})")
                    return result
                url = nxt
                continue
            result["final_url"], result["status_code"] = url, code
            if challenge:
                # 3.5.94: what a visitor gets after passing it can't be
                # seen without passing it, so this isn't rated.
                result.update(status="challenge", challenge=challenge, page_title=title,
                              detail=f"http:// (port 80) answered with a bot check ({challenge}), not the site")
            elif code >= 400:
                result["status"] = "http_error"
                result["detail"] = (f"http:// (port 80) answered {code}, with no redirect to HTTPS "
                                    f"(final: {url})")
            else:
                result.update(status="http_available", page_title=title)
                result["detail"] = f"Page is accessible over plain HTTP (final: {url})"
            return result
        result["status"] = "unreachable"
        result["detail"] = f"More than {HTTP_REDIRECT_MAX_HOPS} redirects over http:// without reaching HTTPS"
    except (httpx.ConnectError, httpx.ConnectTimeout, httpx.NetworkError) as e:
        result["status"] = "unreachable"
        result["port"] = port_state(e)
        result["detail"] = _PORT80_WORDS.get(result["port"], "http:// (port 80) couldn't be reached")
    except httpx.TimeoutException:
        result["status"] = "no_answer"
        result["port"] = "accepted"
        result["detail"] = f"{url} accepted the connection but did not answer in time"
    except Exception as e:
        result["status"] = "unreachable"
        result["port"] = port_state(e)
        result["detail"] = f"http:// (port 80) error: {e}"
    return result


_PORT80_WORDS = {"refused": "http:// (port 80) refused the connection", "ignored": "http:// (port 80) didn't respond",
                 "accepted": "http:// (port 80) accepted the connection, then closed it without a page"}


# ── www / apex unification ────────────────────────────────────────────────────

def _has_a_or_aaaa(host, *, lifetime=2.0):
    """True if `host` has at least one A or AAAA record.

    Treats DNS errors (timeout, SERVFAIL) as "unknown" by returning None.
    NXDOMAIN / NoAnswer return False. The caller distinguishes True (resolves),
    False (definitely no record), and None (couldn't tell).
    """
    a    = resolve(host, "A",    lifetime=lifetime)
    aaaa = resolve(host, "AAAA", lifetime=lifetime)
    a_err    = resolve_error(a)
    aaaa_err = resolve_error(aaaa)
    if a_err and aaaa_err:
        return None
    return bool(a or aaaa) and not (a_err and aaaa_err)


def _page_key(url):
    """What makes two addresses the same request: https://example.com and
    https://example.com/ are one."""
    u = httpx.URL(str(url))
    return u.scheme, u.host.lower().rstrip("."), u.port, u.raw_path


def _hop_in(url, fetched):
    """4.1.31: the response the home page fetch already has for `url`: one of
    its redirects or the page itself. None without one."""
    if fetched is None or not getattr(fetched, "url", None):
        return None
    want = _page_key(url)
    return next((r for r in [*(getattr(fetched, "history", None) or []), fetched] if _page_key(r.url) == want), None)


def _canonical_host(url, *, timeout=2.0, fetched=None):
    """The host a page names in <link rel="canonical" href=...>, after
    redirects; None when it names none or can't be read. Reads at most
    _BODY_SNIFF_BYTES: the link belongs in <head>. `fetched` (4.1.31): the
    home page response, read instead when it answers for `url`."""
    if _hop_in(url, fetched) is not None and getattr(fetched, "_body_chunk", None) is not None:
        body, base = fetched._body_chunk[:_BODY_SNIFF_BYTES], str(fetched.url)
    else:
        try:
            with _http_stream(url, follow_redirects=True,
                              timeout=httpx.Timeout(timeout, connect=_http_connect_timeout)) as resp:
                body, _ = _read_capped(resp, _BODY_SNIFF_BYTES, budget_s=4.0)
                base = str(resp.url)
        except Exception:                    # noqa: BLE001 — no answer, no canonical
            return None
    text = body.decode("utf-8", "replace")
    for link in page_tags.tags(text, "link"):
        href = link.get("href", "").strip()
        if href and "canonical" in link.get("rel", "").lower().split():
            host = urlparse(urllib.parse.urljoin(base, href)).hostname
            return (host or "").lower().rstrip(".") or None
    return None


def _final_of(resp, first):
    """_probe_final_host's answer for the page `resp`, reached through `first`."""
    last = urlparse(str(resp.url))
    host = last.netloc.lower().rstrip(".").split(":")[0]
    hsts = (getattr(first, "headers", None) or {}).get("strict-transport-security") or ""
    return host, None, last.scheme == "https", hsts


def _probe_beside(url, fetched, timeout):
    """4.1.31: _probe_final_host when the home page is already fetched. The
    redirects are followed one at a time, and stop at an address that fetch
    went through, since where it leads is known: the page isn't loaded again."""
    first = None
    for _hop in range(21):                    # as many as httpx follows
        seen = _hop_in(url, fetched)
        if seen is not None:
            return _final_of(fetched, first or seen)
        with _http_stream(url, follow_redirects=False,
                          timeout=httpx.Timeout(timeout, connect=_http_connect_timeout)) as resp:
            first = first or resp
            if resp.next_request is None:
                return _final_of(resp, first)
            url = str(resp.next_request.url)
    return None, "Exceeded maximum allowed redirects.", None, None


def _probe_final_host(url, *, timeout=2.0, fetched=None):
    """Send one HTTPS GET and return the final hostname after redirects.

    Returns (final_host: str | None, error: str | None, https: bool | None,
    first_hsts: str | None): https is whether the last page came over
    https:// (3.5.85: a redirect can lead back to plain http); first_hsts
    (3.5.86) is the Strict-Transport-Security header of the first response,
    the one from this host itself, "" when it had none. Uses streaming so
    the body isn't downloaded — we only need the final URL. Tight per-call
    timeout because this runs once per variant and we don't want the
    www/apex unification check to dominate the audit budget.

    Only HTTPS is probed. If a server is HTTPS-broken (cert expired, port
    443 closed) on one variant but the other works, that's still useful
    signal: it tells us the two forms aren't unified at the HTTPS layer
    that users actually visit. Falling back to http:// would muddy that.

    `fetched` (4.1.31): the audit's home page response, used where it already
    has the answer.
    """
    try:
        if fetched is not None:
            return _probe_beside(url, fetched, timeout)
        # Apply both a connect and read timeout. The 2s read budget is
        # enough for any legitimate host (we're only reading headers via
        # streaming) and aborts quickly on slow-response servers.
        with _http_stream(
            url,
            follow_redirects=True,
            timeout=httpx.Timeout(timeout, connect=_http_connect_timeout),
        ) as resp:
            return _final_of(resp, (getattr(resp, "history", None) or [resp])[0])
    except Exception as e:
        return None, str(e) or e.__class__.__name__, None, None


def other_form(host):
    """3.5.87: the other form of a name: www.example.com for example.com,
    and example.com for www.example.com."""
    h = (host or "").lower().rstrip(".")
    return h[4:] if h.startswith("www.") else f"www.{h}"


def check_http_redirect_other(domain):
    """3.5.87: check_http_redirect for the other form of the audited name
    (with or without www), when it has an address; else status None."""
    other = other_form(domain)
    if not _has_a_or_aaaa(other):
        return {"status": None, "host": other, "resolves": False}
    out = check_http_redirect(other)
    out.update(host=other, resolves=True)
    return out


def check_www_apex_unification(domain, _cached_response=None):
    """Check whether the apex and www forms resolve to one canonical entry.

    MDN ("Choosing between www and non-www URLs") says a domain should
    pick one canonical hostname (apex OR www): either redirect the other
    form to it with a 301, or serve both and name the canonical one with
    <link rel="canonical"> on the pages. This check doesn't care which
    form is canonical — both are fine — only that the OTHER form isn't a
    dead end or a split-brain second site.

    Outcomes:
      - "unified":      both forms resolve and the final hosts (after
                        redirect-following) agree, OR one form has no A/AAAA
                        and the other redirects there from a higher-level
                        unification we can't see (rare).
      - "canonical":    (3.5.8) both forms serve content and stay at
                        themselves, and both pages name the same one of the
                        two as canonical with <link rel="canonical"> — MDN's
                        second accepted way. Carries `canonical_host`.
      - "split":        both forms resolve and serve content, but each
                        stays at itself — two separate sites.
      - "half_missing": only one form has A/AAAA records. A user who types
                        the missing form gets a DNS error. Carries
                        `missing_side` ('apex' or 'www') for finding text.
      - "not_scored":   couldn't determine (both unreachable, DNS errors).

    Both probes run sequentially inside this function but the function
    itself is invoked from audit.py's parallel check pool, so it runs
    concurrently with all the other checks. Wall-clock cost is bounded by
    two 3-second HTTPS probes plus four DNS queries.

    _cached_response (4.1.31): the home page response, so the page isn't
    loaded once more for each form that leads to it.
    """
    # Normalize: figure out the apex form and the www form.
    d = (domain or "").lower().rstrip(".")
    if d.startswith("www."):
        apex_host = d[4:]
        www_host  = d
    else:
        apex_host = d
        www_host  = "www." + d

    result = {
        "apex_host":     apex_host,
        "www_host":      www_host,
        "apex_resolves": None,
        "www_resolves":  None,
        "apex_final":    None,
        "www_final":     None,
        "apex_final_https": None,       # 3.5.85: the last page came over https://
        "www_final_https":  None,
        "apex_first_hsts":  None,       # 3.5.86: HSTS on the host's own first response
        "www_first_hsts":   None,
        "apex_error":    None,
        "www_error":     None,
        "missing_side":  None,
        "canonical_host": None,
        "outcome":       None,
    }

    apex_resolves = _has_a_or_aaaa(apex_host)
    www_resolves  = _has_a_or_aaaa(www_host)
    result["apex_resolves"] = apex_resolves
    result["www_resolves"]  = www_resolves

    # Two probes in parallel. Bounded ~3s wall-clock total (the slower of
    # the two), versus ~6s sequential. Each variant is only probed if its
    # DNS at least *might* resolve (True or None).
    probes: dict = {}

    slow = site_is_slow(apex_host) or site_is_slow(www_host)
    probe_timeout, join_timeout = (float(_http_timeout), 12.0) if slow else (2.0, 4.0)

    def _do_probe(key, host):
        probes[key] = _probe_final_host(f"https://{host}", timeout=probe_timeout, fetched=_cached_response)

    threads = []
    if apex_resolves is not False:
        t = threading.Thread(target=_do_probe, args=("apex", apex_host), daemon=True)
        t.start()
        threads.append(t)
    if www_resolves is not False:
        t = threading.Thread(target=_do_probe, args=("www", www_host), daemon=True)
        t.start()
        threads.append(t)
    deadline = time.monotonic() + join_timeout
    for t in threads:
        t.join(timeout=max(0.0, deadline - time.monotonic()))  # belt-and-braces

    apex_final, apex_err, apex_https, apex_hsts = probes.get("apex", (None, None, None, None))
    www_final,  www_err,  www_https,  www_hsts  = probes.get("www",  (None, None, None, None))
    result["apex_first_hsts"] = apex_hsts
    result["www_first_hsts"] = www_hsts
    result["apex_final"] = apex_final
    result["www_final"]  = www_final
    result["apex_final_https"] = apex_https
    result["www_final_https"]  = www_https
    result["apex_error"] = apex_err
    result["www_error"]  = www_err

    # Decide the outcome. Order matters: most-specific cases first.
    #
    # The final hosts are compared exactly. "example.com" and
    # "www.example.com" are two different places: a visitor who typed one
    # stays there and never reaches the other. (Before 3.1 the comparison
    # dropped "www." first, which reported two separate sites as unified.)

    # Both DNS sides definitively resolve.
    if apex_resolves is True and www_resolves is True:
        if apex_final and www_final:
            result["outcome"] = "unified" if apex_final == www_final else "split"
            if result["outcome"] == "split":
                # 3.5.8: MDN also accepts serving both forms with
                # rel=canonical naming one. Read both pages, but only here,
                # so audits of redirecting sites pay nothing extra.
                canon = {}

                def _do_canon(key, host):
                    canon[key] = _canonical_host(f"https://{host}", fetched=_cached_response)
                ts = [threading.Thread(target=_do_canon, args=(k, h), daemon=True)
                      for k, h in (("apex", apex_host), ("www", www_host))]
                for t in ts:
                    t.start()
                for t in ts:
                    t.join(timeout=4.0)
                c_apex, c_www = canon.get("apex"), canon.get("www")
                result["apex_canonical"], result["www_canonical"] = c_apex, c_www
                if c_apex and c_apex == c_www and c_apex in (apex_host, www_host):
                    result["outcome"] = "canonical"
                    result["canonical_host"] = c_apex
        elif apex_final or www_final:
            # One form answered HTTPS and the other didn't. If the one that
            # answered ends up at the other's hostname, that's unification
            # (the other's failure is then likely transient). Otherwise the
            # silent form may only speak plain HTTP, which this probe
            # doesn't try, so there isn't enough to rate it.
            answered, other = (apex_final, www_host) if apex_final else (www_final, apex_host)
            result["outcome"] = "unified" if answered == other else "not_scored"
        else:
            # Both have A/AAAA but neither responded to HTTPS at all.
            # Not enough signal to decide.
            result["outcome"] = "not_scored"

    # Exactly one side has A/AAAA: a bare name that can't be pointed at the
    # CDN (apex_resolves False, www_resolves True), or the inverse.
    elif apex_resolves is True and www_resolves is False:
        result["outcome"] = "half_missing"
        result["missing_side"] = "www"
    elif www_resolves is True and apex_resolves is False:
        result["outcome"] = "half_missing"
        result["missing_side"] = "apex"

    # Mixed True/None — one resolves, the other had a DNS error. Treat the
    # DNS-error side as unknown; don't penalise on uncertain data.
    elif apex_resolves is True and www_resolves is None:
        result["outcome"] = "not_scored"
    elif www_resolves is True and apex_resolves is None:
        result["outcome"] = "not_scored"

    # Neither side resolves (False/False, False/None, None/False, None/None).
    else:
        result["outcome"] = "not_scored"

    return result


# ── security.txt ──────────────────────────────────────────────────────────────

def check_private_addresses(domain):
    """3.5.62: A and AAAA records for the domain and its www form that point
    at addresses not reachable on the internet: RFC 6890's Special-Purpose
    Address Registry marks private-use (RFC 1918, fc00::/7), loopback and
    link-local blocks "Global: False". Returns {"names": {name: [addresses]},
    "private": [[name, address]], "error"}."""
    import ipaddress
    d = domain.rstrip(".").lower()
    names = [d] if d.startswith("www.") else [d, f"www.{d}"]
    jobs = [(n, t) for n in names for t in ("A", "AAAA")]
    with ThreadPoolExecutor(max_workers=len(jobs)) as ex:
        got = list(ex.map(lambda nt: resolve(nt[0], nt[1], lifetime=3.0), jobs))
    out = {"names": {}, "private": [], "error": None}
    for (name, _t), recs in zip(jobs, got):
        if resolve_error(recs):
            out["error"] = resolve_error(recs)
            continue
        for addr in recs:
            try:
                ip = ipaddress.ip_address(addr)
            except ValueError:
                continue
            out["names"].setdefault(name, []).append(addr)
            if not ip.is_global and not ip.is_multicast:
                out["private"].append([name, addr])
    return out


_REDIRECT_CODES = (301, 302, 303, 307, 308)


_SAME_PATH_HOPS = 3


def _same_path_hop(url, target):
    """4.0.1: whether a redirect from `url` to `target` only changes the scheme
    or host, or adds a trailing slash: the site moving every address (to
    www, say), which says nothing about the address itself."""
    a, b = urlparse(url), urlparse(target)
    return (a.path.rstrip("/") == b.path.rstrip("/") and not b.query
            and (a.scheme, a.netloc.lower()) != (b.scheme, b.netloc.lower()) or
            (a.netloc.lower() == b.netloc.lower() and b.path == a.path + "/" and not b.query))


def check_change_password(domain):
    """3.5.60: /.well-known/change-password (W3C, "A Well-Known URL for
    Changing Passwords"): the server "should redirect" it to the page where
    users change their password, so password managers can send them there.

    Two requests, at once: the URL itself, and a /.well-known/ path that
    can't exist. Each follows redirects that only move the same address to
    another host (the bare domain to www, http to https), up to
    _SAME_PATH_HOPS, as a password manager would (4.0.1: before, the www
    redirect itself rated as present). Then:

      present        the URL redirects to another page, or answers 2xx while
                     the made-up path doesn't
      missing        the URL answers 404 or 410, or redirects to the home
                     page (4.1.3)
      None           anything else, and whenever the made-up path answers
                     the same way (every path redirects to one page, or
                     answers 200 with a "not found" page, or redirects to a
                     page that names the path, such as /404?from=...)

    Returns {"outcome", "status", "location", "url", "control_status",
    "control_location", "error"}: status and location are the last answer,
    from `url`.
    """
    import secrets
    wait = float(_http_timeout) if site_is_slow(domain) else 2.0
    timeout = httpx.Timeout(wait, connect=_http_connect_timeout)

    def get(path):
        """(status, absolute location or None, url answered, error)."""
        url = f"https://{domain}{path}"
        try:
            for hop in range(_SAME_PATH_HOPS + 1):
                r = _http_get(url, follow_redirects=False, timeout=timeout)
                loc = r.headers.get("location")
                target = urllib.parse.urljoin(url, loc) if loc else None
                if r.status_code in _REDIRECT_CODES and target and _same_path_hop(url, target):
                    if hop == _SAME_PATH_HOPS:
                        return None, None, url, "too many redirects"
                    url = target
                    continue
                return r.status_code, target, url, None
        except Exception as e:                  # noqa: BLE001 — any failure: no outcome
            return None, None, url, str(e) or type(e).__name__

    token = f"vendor-audit-no-such-resource-{secrets.token_hex(4)}"
    with ThreadPoolExecutor(max_workers=2) as ex:
        f1 = ex.submit(get, "/.well-known/change-password")
        f2 = ex.submit(get, f"/.well-known/{token}")
    (status, location, url, err), (c_status, c_location, _c_url, _c_err) = f1.result(), f2.result()
    out = {"outcome": None, "status": status, "location": location, "url": url,
           "control_status": c_status, "control_location": c_location, "error": err}
    if status is None:
        return out
    if status in _REDIRECT_CODES and location:
        # 4.1.3: a redirect to the home page isn't a change-password page:
        # password managers would land users on the front page.
        if urlparse(location).path in ("", "/") and not urlparse(location).query:
            out["outcome"] = "missing"
            return out
        # 4.1.3: with no answer for the made-up path there's nothing to compare.
        if c_status is None:
            return out
        # The made-up path redirecting somewhere that names it (/404?from=...,
        # a sign-in page with a return address) means every path does.
        echoes = token in urllib.parse.unquote(c_location or "")
        same = c_status in _REDIRECT_CODES and c_location == location
        if not (echoes or same):
            out["outcome"] = "present"
    elif 200 <= status < 300:
        if c_status is not None and not 200 <= c_status < 300:
            out["outcome"] = "present"
    elif status in (404, 410):
        out["outcome"] = "missing"
    return out


def check_gpc(domain):
    """3.5.67: the GPC support resource, /.well-known/gpc.json (Global
    Privacy Control §4): a site MAY publish {"gpc": true} there to state
    that it honors GPC opt-out signals. One request, following redirects.

    Returns {"outcome": "present"|"missing"|None, "status", "gpc", "error"}:
    "present" for a JSON object with gpc true, "missing" for any other
    answer, None when the request failed."""
    wait = float(_http_timeout) if site_is_slow(domain) else 2.0
    timeout = httpx.Timeout(wait, connect=_http_connect_timeout)
    out = {"outcome": None, "status": None, "gpc": None, "error": None}
    try:
        r = _http_get(f"https://{domain}/.well-known/gpc.json", follow_redirects=True, timeout=timeout)
    except Exception as e:                      # noqa: BLE001 — any failure: no outcome
        out["error"] = str(e) or type(e).__name__
        return out
    out["status"] = r.status_code
    value = None
    if r.status_code == 200:
        try:
            data = json.loads(r.text[:4096])
            value = data.get("gpc") if isinstance(data, dict) else None
        except ValueError:
            value = None
    out["gpc"] = value if isinstance(value, bool) else None
    out["outcome"] = "present" if value is True else "missing"
    return out


_CONTACT_IN_TEXT = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+|https?://\S", re.I)


def _written_security_txt(text):
    """4.1.33: is this answer a page of plain text about reporting security
    problems, with none of RFC 9116's fields? Not HTML, not JSON, and it
    names a contact. Some sites publish that as their security.txt."""
    text = (text or "")[:20000]
    if re.search(r"<(!doctype|html|head|body|script|div|p)\b", text, re.I):
        return False
    try:
        json.loads(text)
        return False
    except ValueError:
        pass
    return bool(re.search(r"vulnerabilit|security (issue|report|contact|problem)|responsible disclosure", text, re.I)
                and _CONTACT_IN_TEXT.search(text))


def check_security_txt(domain):
    """Fetch security.txt and extract Contact / Policy / Expires.

    Tries the canonical RFC 9116 location (/.well-known/security.txt), then
    the legacy root path (/security.txt). RFC 9116 §3 SHOULDs HTTPS, but real
    deployments still serve over plain HTTP on hosts without TLS, so we
    fall back to http:// only when the https attempts failed with a
    connection-level error (refused, reset, DNS, port unreachable) — not
    when TLS handshake failed or the server returned a 4xx, in which case
    falling back changes nothing and only burns wall-clock.

    Per-URL timeout is tight (httpx client's connect=1.5s, read=2.0s here
    rather than the default 3.0s — this resource is small and 2s is plenty
    for any legitimate host). Total check budget is capped at 4 seconds so
    a host that times out on every probe can't dominate the audit budget.
    """
    result = {"present": False, "contact": [], "policy": None,
              "expires": None, "expired": None, "found_at": None, "error": None,
              "canonical": [], "final_url": None}

    def _parse_body(body):
        contacts = []
        policy = None
        expires_raw = None
        canonical = []
        for line in body.splitlines():
            line = line.strip()
            ll = line.lower()
            if ll.startswith("contact:"):
                contact = line[len("contact:"):].strip()
                if contact:
                    contacts.append(contact)
            elif ll.startswith("policy:"):
                policy = line[len("policy:"):].strip() or None
            elif ll.startswith("expires:"):
                expires_raw = line[len("expires:"):].strip() or None
            elif ll.startswith("canonical:"):
                value = line[len("canonical:"):].strip()
                if value:
                    canonical.append(value)
        result["canonical"] = canonical
        has_security_fields = contacts or any(
            line.strip().lower().startswith(("expires:", "policy:", "preferred-languages:"))
            for line in body.splitlines()
        )
        return (contacts, policy, expires_raw) if has_security_fields else None

    SECURITY_TXT_READ_TIMEOUT = 2.0
    SECURITY_TXT_TOTAL_BUDGET = 4.0
    if site_is_slow(domain):
        # 3.5.32: requests to a slow site wait for a slot (set_slow_site),
        # and the site itself answers slowly.
        SECURITY_TXT_READ_TIMEOUT = float(_http_timeout)
        SECURITY_TXT_TOTAL_BUDGET = 12.0
    t_start = time.monotonic()

    def _budget_remaining():
        return SECURITY_TXT_TOTAL_BUDGET - (time.monotonic() - t_start)

    def _try_url(url):
        # Per-URL: shorter read timeout than the default (2s vs 3s). The
        # security.txt resource is small and any well-behaved host
        # answers near-instantly.
        # 3.5.63: never wait past the check's budget, and over http:// don't
        # follow a redirect: it leads back to the https:// that failed.
        left = max(0.1, _budget_remaining())
        try:
            plain = url.startswith("http://")
            resp = _http_get(url, follow_redirects=not plain,
                             timeout=httpx.Timeout(min(SECURITY_TXT_READ_TIMEOUT, left),
                                                   connect=min(_http_connect_timeout, left)))
            if plain and resp.is_redirect and (resp.headers.get("location") or "").lower().startswith("https://"):
                return None, ("to_https", "http:// redirects to the https:// address that failed")
            return resp, None
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.NetworkError) as e:
            # Connection-level error. http:// fallback may help.
            return None, ("connect", str(e))
        except httpx.TimeoutException as e:
            # 3.5.32: connected but no answer in time. The server is there,
            # just slow; http:// can't help (it was tried, measured on the
            # server, and timed out too).
            return None, ("timeout", str(e) or "timed out")
        except Exception as e:
            # TLS error / unexpected. http:// fallback won't help for TLS
            # errors and we're not in a hurry to try plaintext on hosts
            # whose HTTPS is broken in some other way.
            return None, ("other", str(e))

    https_candidates = [
        f"https://{domain}/.well-known/security.txt",
        f"https://{domain}/security.txt",
    ]
    http_candidates = [
        f"http://{domain}/.well-known/security.txt",
        f"http://{domain}/security.txt",
    ]

    last_err = None
    https_all_connect_failed = True   # if all HTTPS errors are connect-level, try http://
    refused = None                    # 4.1.3: first status that refused a request

    def _refused_or(res):
        """4.1.3: not found anywhere, but a path was refused: not determined."""
        if refused and not res["present"]:
            res["error"] = f"the site refused the request (HTTP {refused})"
        return res

    def _process(url, fetched=None):
        # Helper that returns:
        #   ("found", result_filled) on success
        #   ("notfound", None)       on 2xx-not-real or non-success status
        #   ("err", err_tuple)       on exception
        # fetched: (resp, err) already fetched for this url (3.5.25).
        nonlocal last_err, refused
        resp, err = fetched if fetched is not None else _try_url(url)
        if err is not None:
            last_err = err[1]
            return ("err", err)
        if not resp.is_success:
            # 4.1.3: only 404 and 410 say the file isn't there. A 401, 403,
            # 429 or 5xx is the site refusing the request, so it may be there.
            if resp.status_code not in (404, 410):
                refused = refused or resp.status_code
            return ("notfound", None)
        parsed = _parse_body(resp.text)
        if parsed is None and _written_security_txt(resp.text):
            result.update(unformatted_at=url, final_url=str(resp.url), excerpt=resp.text.strip()[:300])       # 4.1.33
            return ("notfound", "written")
        if parsed is None:
            result["other_answer"] = url                                     # 4.1.33: 200, but another page
            # 2xx body but not a real security.txt (e.g. a generic 200
            # OK landing page that swallows /.well-known/*). Don't try
            # further candidates — same site is unlikely to serve a
            # real one at the next path.
            return ("notfound", "html_landing")
        contacts, policy, expires_raw = parsed
        result["present"] = True
        result["found_at"] = url
        result["final_url"] = str(resp.url)
        result["contact"] = contacts
        result["policy"]  = policy
        result["expires"] = expires_raw
        if expires_raw:
            try:
                exp_str = expires_raw.replace("Z", "+00:00").replace("z", "+00:00")
                exp_dt  = datetime.fromisoformat(exp_str)
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                result["expired"] = exp_dt < datetime.now(timezone.utc)
                result["expires_far"] = security_txt_expires_far(result)      # 3.5.87
            except Exception:
                result["expired"] = None
        return ("found", None)

    # Phase 1: HTTPS candidates. 3.5.25: both fetched at the same time and
    # judged in order, /.well-known/ first, as before. Measured on the
    # server, each is 0.4-0.8 s behind a redirect, so one after the other
    # was most of this check's time.
    from concurrent.futures import wait as _wait
    fx = ThreadPoolExecutor(max_workers=len(https_candidates))
    try:
        futs = {url: fx.submit(_try_url, url) for url in https_candidates}
        _wait(list(futs.values()), timeout=max(0.0, _budget_remaining()))
    finally:
        fx.shutdown(wait=False, cancel_futures=True)
    fetched = {url: (f.result() if f.done() else (None, ("connect", "no answer within the check's time")))
               for url, f in futs.items()}
    for url in https_candidates:
        outcome, info = _process(url, fetched[url])
        if outcome == "found" or info == "written":
            return result
        if outcome == "notfound" and info == "html_landing":
            # Same-site short-circuit: no point checking the next path
            # OR the http:// fallbacks. Return empty (4.1.3: or not
            # determined, when the other path was refused).
            return _refused_or(result)
        if outcome == "err":
            kind, _msg = info
            if kind != "connect":
                # TLS error or similar — http:// fallback wouldn't help.
                https_all_connect_failed = False
        else:
            # 3.5.26: the server answered over https (a 404, a 500): https
            # works, so http:// can't add anything. Before, only a TLS error
            # cleared the flag, so every site without a security.txt also
            # got two plain-http requests, one after the other: about 1.1 s
            # on one state government site, measured on the server.
            https_all_connect_failed = False

    # Phase 2: http:// fallback. Only run if all HTTPS errors were
    # connection-level (so the server's HTTPS endpoint is reachable
    # via a different stack might mean http:// works). Also requires
    # we have budget remaining.
    if https_all_connect_failed and _budget_remaining() > 0 and not result["present"]:
        for url in http_candidates:
            if _budget_remaining() <= 0:
                break
            outcome, info = _process(url)
            if outcome == "found" or info == "written":
                return result
            if outcome == "notfound" and info == "html_landing":
                return _refused_or(result)
            if outcome == "err" and info[0] == "to_https":
                break                   # 3.5.63: the other path redirects there too

    if last_err and not result["present"]:
        result["error"] = _plain_error(last_err)
    return _refused_or(result)


# ── Default error page disclosure ─────────────────────────────────────────────
# Probe a deliberately-nonexistent path to elicit a 404 response, then match
# the body against fingerprints in error_page_fingerprints.json. Operators who
# care about disclosure customise or strip the default Apache/nginx/IIS/Tomcat
# error pages — sites that haven't are leaving the default page in place,
# which often discloses the server software (and sometimes the version).
#
# Design notes:
#  - Single GET to a UUID path. Eliciting a 404 is benign (no state mutation,
#    no side effects). We don't probe paths likely to 500 — that verges on
#    active scanning and many sites alarm on it.
#  - allow_redirects=False so we observe the *origin* server's 404, not a
#    generic CDN 404 from a redirect target.
#  - Body cap kept small (16 KB). Default error pages are universally tiny;
#    a 16 KB cap protects against a misconfigured server streaming a huge
#    body and blowing the per-check latency budget.
#  - If the path returns 200 (SPA shell that catches all routes), we report
#    'spa_or_2xx' and the rubric leaves it 0/0 — we have no signal either way.
#  - HTTPS first, HTTP fallback. The original implementation was HTTPS-only
#    on the rationale that "HTTP-only is already a louder finding upstream."
#    That misses exactly the population we most want to flag: an old Apache
#    2.2 / IIS 6 / nginx 0.x stack leaking its version on port 80, where
#    HTTPS may not be configured at all, may have a broken cert, or may
#    proxy to a different vhost than HTTP. We now probe HTTPS first
#    (canonical production view); if HTTPS gives no usable signal (errored,
#    2xx SPA shell, 3xx redirect), we fall back to HTTP. The probe_url
#    field in the result records which scheme actually produced the
#    finding so the report is transparent about where the disclosure was
#    observed.

# Server banner as printed in a default error page footer. Apache prints its
# full ServerTokens string before " Server at <host> Port <n>"; nginx prints
# "nginx/1.18.0 (Ubuntu)"; Tomcat prints "Apache Tomcat/9.0.50"; IIS detailed
# errors print "Microsoft-IIS/8.5". The match stops at the first tag or at
# Apache's " Server at".
_ERROR_BANNER_RE = re.compile(
    r"(?:Apache Tomcat/\d[\w.\-]*"
    r"|Apache/\d[^<\n]{0,160}?(?=\s+Server at\b|<|\n|$)"
    r"|nginx/\d[\w.]*(?:\s+\([^)<]{1,40}\))?"
    r"|Microsoft-IIS/\d+(?:\.\d+)?)",
    re.IGNORECASE,
)


def check_error_page(domain):
    """Probe for default error page disclosure.

    Probes a deliberately-non-existent path and inspects the body for
    fingerprints of default error pages. The probe is HTTPS-first; if
    the HTTPS attempt doesn't yield a 4xx/5xx body to inspect (HTTPS
    isn't running, redirects to a different page, returns 200 from a
    SPA shell), we fall back to an HTTP probe. Older servers that
    leak their version most distinctively (Apache 2.x, nginx 1.0-1.4,
    IIS 6/7) are also the population most likely to be HTTP-only or
    to have broken HTTPS — skipping those is exactly the wrong call.
    The final probe_url field reports which protocol's response we
    inspected.

    Returns:
      outcome:    'custom_404' | 'default_no_version' | 'default_with_version'
                  | 'spa_or_2xx' | 'error'
      detected:   product name (e.g. 'nginx') if outcome is default_*, else None
      version:    version string if outcome is default_with_version, else None
      banner:     full server banner from the page footer when a version was
                  found (e.g. 'Apache/2.2.22 (Ubuntu)'), else None
      status:     HTTP status code observed, or None
      probe_url:  the URL fetched (for transparency in the report)
      error:      error string if outcome == 'error', else None
    """
    # Fixed-but-distinctive prefix + UUID. The prefix is illustrative in logs
    # ("vendor-audit-probe-…") so operators reading their access log can tell
    # what hit them. UUID guarantees the path doesn't accidentally exist.
    probe_path = f"/vendor-audit-probe-{uuid.uuid4().hex}"

    def _attempt(scheme):
        """Run one probe at the given scheme. Returns a partial result dict.
        outcome is one of 'default_with_version' | 'default_no_version' |
        'custom_404' | 'spa_or_2xx' | 'error'.
        """
        url = f"{scheme}://{domain}{probe_path}"
        out = {
            "outcome":   "error",
            "detected":  None,
            "version":   None,
            "banner":    None,
            "status":    None,
            "probe_url": url,
            "error":     None,
        }
        body = ""
        status = None
        try:
            # 4.0.2: follow redirects that only move the same address to
            # another host (the bare domain to www, http to https), as a
            # browser would; before, that redirect alone ended the probe.
            for hop in range(_SAME_PATH_HOPS + 1):
                with _http_stream(url, follow_redirects=False) as resp:
                    status = resp.status_code
                    loc = resp.headers.get("location")
                    target = urllib.parse.urljoin(url, loc) if loc else None
                    if (300 <= status < 400 and target and hop < _SAME_PATH_HOPS
                            and _same_path_hop(url, target)):
                        url = target
                        continue
                    CAP = 16 * 1024
                    raw, _truncated = _read_capped(resp, CAP)
                    body = raw.decode("utf-8", errors="replace")
                    break
        except Exception as e:
            out["error"] = _plain_error(e)
            out["probe_url"] = url
            return out

        out["status"] = status
        out["probe_url"] = url

        # 2xx on a UUID path → SPA shell catching everything, or a wildcard
        # route. No 404 to inspect, no signal.
        if status is not None and 200 <= status < 300:
            out["outcome"] = "spa_or_2xx"
            return out

        # 3xx to another page (or still moving after _SAME_PATH_HOPS) — no
        # body to inspect. No signal. (A real 404 from Apache/nginx/IIS
        # doesn't redirect.)
        if status is not None and 300 <= status < 400:
            out["outcome"] = "spa_or_2xx"
            return out

        # 4xx/5xx (or any other status with a body) — match against
        # fingerprints.
        for fp in _ERROR_FINGERPRINTS:
            for pat in fp["body_patterns"]:
                if pat.search(body):
                    out["detected"] = fp["name"]
                    ver_re = fp["version_pattern"]
                    if ver_re is not None:
                        m = ver_re.search(body)
                        if m:
                            out["version"] = m.group("version")
                    if out["version"]:
                        out["outcome"] = "default_with_version"
                        # Keep the footer's full server banner — it often
                        # names the distro and bundled modules ("Apache/2.2.22
                        # (Ubuntu) mod_ssl/... OpenSSL/..."), which the EOL
                        # checks read the same way they read a Server header.
                        bm = _ERROR_BANNER_RE.search(body)
                        if bm:
                            out["banner"] = " ".join(bm.group(0).split())[:200]
                    else:
                        out["outcome"] = "default_no_version"
                    return out

        # 4.1.3: only a not-found answer shows the site's own error page. A 401,
        # 403 or 429 is a block, sign-in or rate-limit page, which says nothing
        # about it (a default page with a version is still caught above).
        if status not in (404, 410):
            out["outcome"] = "blocked"
            return out

        # 404 or 410 with a body, no fingerprint matched → operator has a
        # custom error page.
        out["outcome"] = "custom_404"
        return out

    # ── HTTPS first ──────────────────────────────────────────────────────────
    https_result = _attempt("https")

    # If HTTPS gave us a definitive answer (default error page detected, or a
    # custom 404 we could read), return that. The HTTPS view is the canonical
    # production view when both work.
    if https_result["outcome"] in ("default_with_version", "default_no_version", "custom_404"):
        return https_result

    # ── Fallback: HTTP ───────────────────────────────────────────────────────
    # Reached when HTTPS errored (no listener, cert failure, timeout) or
    # returned 2xx/3xx (SPA shell or redirect, no body to inspect). We now
    # probe port 80. This is where Apache 2.2 / IIS 6 / nginx 0.x default
    # pages typically still live — exactly the population we most want to
    # flag.
    http_result = _attempt("http")

    # If the HTTP probe found something definitive, return it. The probe_url
    # field already reflects http:// so the report is transparent about
    # where the disclosure was actually found.
    if http_result["outcome"] in ("default_with_version", "default_no_version", "custom_404"):
        return http_result

    # Neither probe yielded a definitive answer. Prefer the HTTPS result
    # because it preserves the original behaviour for SPA / no-HTTPS sites
    # (spa_or_2xx / error), and the HTTPS-side error message is usually
    # more informative (cert problems, connection refused, etc.) than the
    # HTTP-side equivalent.
    return https_result


# ── CORS configuration ────────────────────────────────────────────────────────
# Detect *broken* CORS configurations (the failure modes; absence of CORS is
# the secure default and not a finding). Three failure modes:
#
#   1. ACAO=* combined with ACAC=true. Browsers actually refuse to honour this
#      pairing at runtime (the spec disallows it), but the server emitting it
#      reveals an operator who believes credentials flow cross-origin from any
#      origin — which is a real misconfiguration regardless of browser refusal.
#
#   2. ACAO=null. Trusting the literal string 'null' is dangerous because
#      sandboxed iframes and certain other contexts send Origin: null, so
#      'allow null' effectively means 'allow attackers running in a sandbox.'
#
#   3. Reflective ACAO. The server echoes whatever Origin: value the client
#      sent. Any origin is trusted. The most common form of this misconfig in
#      the wild — typically caused by middleware that sets ACAO to req.origin
#      without validation. Detected by sending a deliberately-attacker-shaped
#      Origin and observing it come back.
#
# Latency budget: we make at most one extra request beyond what the server
# already saw (the reflection probe). The first probe shares headers with the
# normal page fetch, so we use _http_get rather than reusing cached_resp —
# CORS headers are only emitted in response to an Origin request header, and
# the audit's normal fetches don't send one.

def cors_outcome(cors):
    """4.1.22: the result check_cors found, with a trusted null or any echoed
    Origin told apart by whether credentials are allowed too: only then do
    browsers send cookies and let the other site read the answer. The value
    counts only as exactly "true" (Fetch §4.10, the CORS check)."""
    outcome, details = (cors or {}).get("outcome"), (cors or {}).get("details") or {}
    probe = {"weak_null_origin": ("acac_same_origin_probe", "null_no_credentials"),
             "weak_reflective": ("acac_attacker_probe", "reflective_no_credentials")}.get(outcome)
    if probe and probe[0] in details and (details[probe[0]] or "").strip() != "true":
        return probe[1]
    return outcome


def check_cors(domain):
    """Probe for broken CORS configurations.

    Returns:
      outcome:    'no_cors' | 'public_wildcard' | 'allow_listed'
                  | 'weak_wildcard_with_credentials'
                  | 'weak_null_origin' | 'weak_reflective' | 'error'
      details:    dict with raw header values observed for the report
      error:      error string if outcome == 'error', else None
    """
    result = {"outcome": "no_cors", "details": {}, "error": None}

    url = f"https://{domain}/"

    # First probe: send a benign Origin to see what ACAO/ACAC the server sets.
    # Many servers only emit CORS headers when Origin is present; not sending
    # Origin would silently miss configurations that respond per-origin.
    try:
        resp1 = _http_get(url, headers={"Origin": f"https://{domain}"},
                          follow_redirects=True)
    except Exception as e:
        result["outcome"] = "error"
        result["error"] = _plain_error(e)
        return result

    acao1 = resp1.headers.get("Access-Control-Allow-Origin")
    acac1 = resp1.headers.get("Access-Control-Allow-Credentials")
    result["details"]["acao_same_origin_probe"] = acao1
    result["details"]["acac_same_origin_probe"] = acac1

    if acao1 is None:
        # No CORS at all → secure default. Don't even bother with the
        # reflection probe; nothing to find.
        result["outcome"] = "no_cors"
        return result

    # Wildcard + credentials: the spec-forbidden pairing.
    if acao1.strip() == "*" and acac1 and acac1.strip().lower() == "true":
        result["outcome"] = "weak_wildcard_with_credentials"
        return result

    # ACAO=null: trusting sandboxed/null origin.
    if acao1.strip().lower() == "null":
        result["outcome"] = "weak_null_origin"
        return result

    # ACAO=* without credentials: any site may read the responses, but the
    # browser sends no cookies or auth with those reads, so only what an
    # anonymous visitor could fetch anyway is exposed. Normal for public
    # content, APIs and CDNs.
    if acao1.strip() == "*":
        result["outcome"] = "public_wildcard"
        return result

    # Second probe: reflection check. Send an Origin the server has no
    # legitimate reason to trust. If it comes back in ACAO, the server is
    # reflecting and trusts arbitrary origins.
    attacker_origin = "https://vendor-audit-cors-probe.example"
    try:
        resp2 = _http_get(url, headers={"Origin": attacker_origin},
                          follow_redirects=True)
    except Exception as e:
        # 4.1.19: whether the server echoes any origin isn't known. Before,
        # this passed as "no CORS headers".
        result["outcome"] = "error"
        result["error"] = _plain_error(e)
        return result

    acao2 = resp2.headers.get("Access-Control-Allow-Origin")
    acac2 = resp2.headers.get("Access-Control-Allow-Credentials")
    result["details"]["acao_attacker_probe"] = acao2
    result["details"]["acac_attacker_probe"] = acac2

    if acao2 and acao2.strip() == attacker_origin:
        result["outcome"] = "weak_reflective"
        return result

    # ACAO is set but to a static legitimate value (probably the site's own
    # origin or a partner). That's the correct way to use CORS — not a finding.
    result["outcome"] = "allow_listed"
    return result


# ── Cookies ───────────────────────────────────────────────────────────────────

def _cookie_expired(max_age, expires):
    """4.1.23: whether a Set-Cookie header deletes its cookie: Max-Age of 0 or
    less, or, without Max-Age, an Expires date in the past (RFC 10025 §5.7)."""
    if max_age is not None:
        return max_age <= 0
    if not expires:
        return False
    try:
        from email.utils import parsedate_to_datetime
        when = parsedate_to_datetime(expires)
    except (TypeError, ValueError, IndexError, OverflowError):
        return False
    return (when if when.tzinfo else when.replace(tzinfo=timezone.utc)) <= datetime.now(timezone.utc)


COOKIE_MAX_BYTES = 4096             # name and value together (RFC 10025 §5.7 step 4)
_COOKIE_ATTRIBUTES = {x.lower(): x for x in ("Expires", "Max-Age", "Domain", "Path", "Secure", "HttpOnly", "SameSite", "Partitioned", "Priority")}


def cookie_prefix(name):
    """"__Host-", "__Secure-" or None. 4.1.84: in any case, as browsers match
    them (RFC 10025 §5.4)."""
    low = (name or "").lower()
    return "__Host-" if low.startswith("__host-") else "__Secure-" if low.startswith("__secure-") else None


def _cookie_domain_refused(domain, host):
    """4.1.84: whether a browser turns down a cookie from `host` for its Domain
    attribute: another site's name, a name under the host's own, or a whole
    public suffix such as co.uk (RFC 10025 §5.7 steps 9 and 10)."""
    domain, host = (domain or "").lower(), (host or "").lower().rstrip(".")
    if not domain or not host or domain == host or not domain.isascii():
        return False
    return not host.endswith("." + domain) or _org_domain(domain) is None


def cookies_kept(cookies):
    """4.1.84: the site's own cookies that browsers store. Not the CDN's or the
    firewall's, nor one that is too large or for another domain: what its
    attributes would have done doesn't matter."""
    return [ck for ck in cookies or [] if not ck.get("infra") and not {"size", "domain"} & set(ck.get("rejected") or ())]


def _parse_set_cookies(resp):
    """Extract every Set-Cookie header from an httpx.Response.

    Uses headers.get_list("Set-Cookie") to preserve individual headers.
    The naive resp.headers.get("Set-Cookie") flattens multi-value headers
    with ", " which is ambiguous for Set-Cookie because the Expires
    attribute contains a comma.
    """
    cookies = []
    raw_headers = []
    try:
        host = resp.url.host
    except (AttributeError, RuntimeError):      # a response without its request
        host = None
    try:
        # httpx: headers.get_list returns a list of separate values for
        # repeated headers. Falls back to a comma-joined single string
        # via plain .get if get_list isn't available (defensive).
        if hasattr(resp.headers, "get_list"):
            raw_headers = resp.headers.get_list("Set-Cookie")
        if not raw_headers:
            joined = resp.headers.get("Set-Cookie", "")
            if joined:
                raw_headers = [joined]
    except Exception:
        return cookies

    for header in raw_headers:
        if not header:
            continue
        parts = [p.strip() for p in header.split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name, value = (x.strip() for x in parts[0].split("=", 1))
        if not name:
            continue
        # Only measured: the value is never kept.
        size = len((name + value).encode(getattr(resp.headers, "encoding", None) or "utf-8", "replace"))

        secure   = False
        httponly = False
        samesite = None
        path     = "/"   # default per RFC 10025 §5.1.4
        path_set = False
        domain_attr = max_age = expires = None
        seen = []
        for attr in parts[1:]:
            # 4.1.23: browsers go by the attribute's name, whatever follows it
            # ("Secure=true") and with spaces around the "=".
            low, _eq, val = attr.partition("=")
            low, val = low.strip().lower(), val.strip()
            if low:
                seen.append(low)
            if low == "secure":
                secure = True
            elif low == "httponly":
                httponly = True
            elif low == "max-age":
                max_age = int(val) if re.fullmatch(r"-?\d{1,18}", val) else max_age
            elif low == "expires":
                expires = val
            elif low == "samesite":
                v_low = val.lower()
                if v_low == "strict":
                    samesite = "Strict"
                elif v_low == "lax":
                    samesite = "Lax"
                elif v_low == "none":
                    samesite = "None"
                else:
                    samesite = val
            elif low == "path":
                path, path_set = (val if val.startswith("/") else "/"), val.startswith("/")
            elif low == "domain":
                domain_attr = val.lstrip(".") or None

        # 4.1.23: one name, domain and path is one cookie, and the last header
        # decides (RFC 10025 §5.7). One that has already expired deletes it, as
        # sites do with an old session: the browser stores nothing to protect.
        cookies = [ck for ck in cookies if (ck["name"], ck["domain"], ck["path"]) != (name, domain_attr, path)]
        if _cookie_expired(max_age, expires):
            continue

        infra = any(name.startswith(p) for p in _INFRA_COOKIE_PREFIXES)

        issues = []
        if not secure:
            issues.append("missing_secure")
        if not httponly and not csrf_cookie_software(name):
            issues.append("missing_httponly")
        if samesite is None:
            issues.append("missing_samesite")
        elif samesite == "None" and not secure:
            issues.append("samesite_none_without_secure")

        # ── 2.1.0: Cookie name prefix validation (RFC 10025 §4.1.3) ──────────
        # __Secure- requires Secure
        # __Host-   requires Secure + Path=/ + no Domain
        prefix = cookie_prefix(name)
        if prefix == "__Secure-" and not secure:
            issues.append("invalid_secure_prefix")
        if prefix == "__Host-":
            # 4.1.23: Path=/ has to be written out; the default isn't enough.
            if not secure or path != "/" or not path_set or domain_attr:
                issues.append("invalid_host_prefix")

        # 4.1.84: other reasons a browser stores nothing (RFC 10025 §5.7). A
        # prefix that isn't met is the prefix check's finding.
        rejected = []
        if size > COOKIE_MAX_BYTES:
            rejected.append("size")
        if _cookie_domain_refused(domain_attr, host):
            rejected.append("domain")
        if samesite == "None" and not secure and not prefix:
            rejected.append("samesite_none")

        cookies.append({
            "name":     name,
            "secure":   secure,
            "httponly": httponly,
            "samesite": samesite,
            "path":     path,
            "domain":   domain_attr,
            "infra":    infra,
            "issues":   issues,
            "rejected": rejected,
            "size":     size if size > COOKIE_MAX_BYTES else None,
            "repeated": [_COOKIE_ATTRIBUTES.get(a, a[:40]) for a in dict.fromkeys(seen) if seen.count(a) > 1],
        })

    return cookies


# ── Permissions-Policy ────────────────────────────────────────────────────────

# 4.1.34: the header is a structured-field dictionary (RFC 9651 §3.2, parsed as
# in §4.2), and browsers drop all of it when any part doesn't parse.
_SF_KEY    = r"[a-z*][a-z0-9_\-.*]*"
_SF_STRING = r'"(?:[\x20\x21\x23-\x5b\x5d-\x7e]|\\["\\])*"'
_SF_TOKEN  = r"[A-Za-z*][A-Za-z0-9!#$%&'*+\-.^_`|~:/]*"
_SF_BARE   = rf"(?:{_SF_STRING}|{_SF_TOKEN}|-?\d{{1,15}}(?:\.\d{{1,3}})?|\?[01]|:[A-Za-z0-9+/=]*:|@-?\d{{1,15}})"
_SF_PARAMS = rf"(?:; *{_SF_KEY}(?:={_SF_BARE})?)*"
_SF_KEY_RE    = re.compile(_SF_KEY)
_SF_ITEM_RE   = re.compile(rf"({_SF_BARE}){_SF_PARAMS}")
_SF_PARAMS_RE = re.compile(_SF_PARAMS)
_SF_COMMA_RE  = re.compile(r"[ \t]*,[ \t]*")

# Names no browser knows any more: interest-cohort was for FLoC, which Chrome
# dropped. Browsers skip names they don't know (Permissions Policy §9.2).
_PP_DROPPED = {"interest-cohort"}


def parse_permissions_policy(value):
    """{feature: allowlist} from a Permissions-Policy header, or None when it
    isn't a valid structured-field dictionary. An allowlist is a list of items
    as written ("self", '"https://a.example"', "*"), or None for a value that
    isn't one, which browsers skip (Permissions Policy §5.2)."""
    text, pos, out = (value or "").strip(" "), 0, {}
    while pos < len(text):
        m = _SF_KEY_RE.match(text, pos)
        if not m:
            return None
        name, pos, items = m[0], m.end(), None
        if text[pos:pos + 2] == "=(":
            pos, items = pos + 2, []
            while True:
                gap = len(text[pos:]) - len(text[pos:].lstrip(" "))
                pos += gap
                if text[pos:pos + 1] == ")":
                    pos += 1
                    break
                m = _SF_ITEM_RE.match(text, pos)
                if not m or (items and not gap):
                    return None
                items.append(m[1])
                pos = m.end()
        elif text[pos:pos + 1] == "=":
            m = _SF_ITEM_RE.match(text, pos + 1)
            if not m:
                return None
            pos = m.end()
            if m[1] in ("*", "self") or m[1].startswith('"'):
                items = [m[1]]
        pos = _SF_PARAMS_RE.match(text, pos).end()
        out[name] = items
        if pos == len(text):
            break
        m = _SF_COMMA_RE.match(text, pos)
        if not m or m.end() == len(text):          # no comma, or nothing after it
            return None
        pos = m.end()
    return out


def permissions_policy_limits(policy):
    """The features a parsed policy limits: those not open to every site."""
    return [f for f, allow in (policy or {}).items()
            if allow is not None and "*" not in allow and f not in _PP_DROPPED]


def permissions_policy_outcome(value):
    """"missing", "invalid" (browsers ignore all of it), "limits_nothing" or "set"."""
    if not (value or "").strip():
        return "missing"
    policy = parse_permissions_policy(value)
    if policy is None:
        return "invalid"
    return "set" if permissions_policy_limits(policy) else "limits_nothing"


# ── Server header / browser security headers ──────────────────────────────────

# Cloudflare's own pages: the challenge ("Just a moment...") and the block
# page a firewall rule returns ("Sorry, you have been blocked", error 1020).
# Both come from Cloudflare, not the site, so nothing on them describes the
# site's own headers or page.
_CF_BLOCK_MARKERS = (
    'id="cf-error-details"', "Attention Required! | Cloudflare",
    "Sorry, you have been blocked", "used Cloudflare to restrict access",
)
_CF_CHALLENGE_MARKERS = ("/cdn-cgi/challenge-platform/", "<title>Just a moment...</title>")


def _named_bot_check(resp, body):
    """4.1.65: "Imperva" or "Sucuri" when the answer is that provider's page
    that tests for a browser with JavaScript, else None. Imperva marks it HTTP
    200; Sucuri marks it 307, with no address to go to."""
    m = _TITLE_RE.search((body or "")[:CHALLENGE_SNIFF_BYTES])
    title = " ".join(m[1].split()).lower() if m else ""
    if title == "pardon our interruption" or "Request unsuccessful. Incapsula incident ID" in (body or "")[:4096]:
        return "Imperva"
    h = resp.headers
    if title == "you are being redirected..." and (h.get("x-sucuri-id") or "sucuri" in (h.get("Server") or "").lower()):
        return "Sucuri"
    return None


def _bot_defence_kind(resp, body):
    """'challenge', 'block' or None: whether the response is a bot check
    (Cloudflare's, Google reCAPTCHA's, Imperva's or Sucuri's) or Cloudflare's block page instead
    of the site.

    A Cloudflare challenge is marked by the "cf-mitigated: challenge"
    header. A block page carries no such header, so it is recognised by its
    status (403 or 429), Cloudflare's Server header and the block page's own
    markup. 4.1.6: Google's reCAPTCHA challenge page by its markup, whatever
    the status (one large site answers with it and HTTP 200).
    """
    h = resp.headers
    if (h.get("cf-mitigated") or "").strip().lower() == "challenge":
        return "challenge"
    if _is_recaptcha_challenge(body) or _named_bot_check(resp, body):
        return "challenge"
    if "cloudflare" not in (h.get("Server") or "").lower():
        return None
    status = getattr(resp, "status_code", None)
    text = body or ""
    if status in (403, 429, 503) and any(m in text for m in _CF_CHALLENGE_MARKERS):
        return "challenge"
    if status in (403, 429) and any(m in text for m in _CF_BLOCK_MARKERS):
        return "block"
    return None


# 4.1.50: answers that turn the request away: 403 Forbidden and 406 Not
# Acceptable (RFC 9110 §15.5.4, §15.5.7), 429 Too Many Requests (RFC 6585 §4)
# and 451 Unavailable For Legal Reasons (RFC 7725). What comes with one isn't
# the site's home page. Not 401: a sign-in is what every visitor gets.
_REFUSED = (403, 406, 429, 451)


# 4.1.51: the titles of refusal pages that some firewalls send as if they were
# the site's, with HTTP 200. One large site (2026-12-23) sent "Access Denied",
# 179 bytes, 30 times out of 48; F5's firewall sends "Request Rejected".
_REFUSAL_TITLES = {"access denied", "request rejected", "forbidden", "403 forbidden"}
_REFUSAL_PAGE_MAX = 4096            # bytes: these pages hold a sentence or two
_TITLE_RE = re.compile(r"<title[^>]{0,200}>([^<]{0,200})</title>", re.I)


def refusal_title(resp, body):
    """4.1.51: the title of a refusal page sent with HTTP 200, else None."""
    if getattr(resp, "status_code", None) != 200 or len(body or "") > _REFUSAL_PAGE_MAX:
        return None
    m = _TITLE_RE.search(body or "")
    title = " ".join(m[1].split()) if m else ""
    return title if title.lower() in _REFUSAL_TITLES else None


def home_page_refused(results):
    """4.1.50: how the site turned away the audit's request for its home page
    ("HTTP 403", or '"Access Denied" page' when it was marked 200), when it
    isn't a bot check Vendor Audit recognizes; else None."""
    s = results.get("server_header") or {}
    if s.get("bot_challenge"):
        return None
    if s.get("status_code") in _REFUSED:
        return f'HTTP {s["status_code"]}'
    return f'"{s["refusal_title"]}" page' if s.get("refusal_title") else None


# 3.5.94: bot checks a provider answers with instead of the site. Google's
# reCAPTCHA challenge page answered port 80 for one large site (2026-12-12):
# status 200, "Checking your browser - reCAPTCHA", no redirect.
_RECAPTCHA_CHALLENGE_MARKERS = ("/recaptcha/challengepage/", "<title>Checking your browser - reCAPTCHA</title>")
CHALLENGE_SNIFF_BYTES = 65536


def _is_recaptcha_challenge(text):
    """4.1.6: whether `text` is Google's reCAPTCHA challenge page."""
    return any(m in (text or "") for m in _RECAPTCHA_CHALLENGE_MARKERS)


def challenge_provider(resp, text):
    """3.5.94: the name of the provider whose bot check answered instead
    of the site ("Cloudflare", "Google reCAPTCHA", "Imperva", "Sucuri"), or None."""
    if _is_recaptcha_challenge(text):
        return "Google reCAPTCHA"
    if _named_bot_check(resp, text):
        return _named_bot_check(resp, text)
    if _bot_defence_kind(resp, text) == "challenge":
        return "Cloudflare"
    return None


def page_title(text):
    """3.5.94: a page's <title>, whitespace collapsed, at most 120 characters."""
    title = page_tags.element_text(text, "title")
    return " ".join(title[:4096].split())[:120] or None if title else None


# 3.5.62: headers debugging tools add. Symfony's profiler (X-Debug-Token,
# X-Debug-Token-Link: "Never enable the profiler in production
# environments"), Laravel Debugbar (phpdebugbar-id), and ASP.NET debug
# builds (X-SourceFiles, the encoded path of the file on the server).
_DEBUG_HEADERS = ("X-Debug-Token", "X-Debug-Token-Link", "phpdebugbar-id", "X-SourceFiles")
# 4.1.5: pre-standard CSP header names (OWASP CSP Cheat Sheet: don't use them).
_OBSOLETE_CSP_HEADERS = ("X-Content-Security-Policy", "X-WebKit-CSP")

# 4.1.5: framework default session cookie names (OWASP Session Management
# Cheat Sheet). Matched without regard to case; Drupal's is SESS or SSESS
# and 32 hex digits, classic ASP's ASPSESSIONID and 8 letters.
_SESSION_COOKIE_NAMES = {
    "phpsessid": "PHP", "jsessionid": "Java", "asp.net_sessionid": "ASP.NET",
    ".aspnetcore.session": "ASP.NET Core", "connect.sid": "Express (Node.js)",
    "laravel_session": "Laravel", "ci_session": "CodeIgniter", "cfid": "ColdFusion",
    "cftoken": "ColdFusion", "rack.session": "Rack (Ruby)",
}
_SESSION_COOKIE_PATTERNS = (
    (re.compile(r"^s?sess[0-9a-f]{32}$", re.I), "Drupal"),
    (re.compile(r"^aspsessionid[a-z]{8}$", re.I), "Classic ASP"),
)


def integrity_policy_blocks(header):
    """4.1.13: the kinds of file ("script", "style") an Integrity-Policy
    header blocks when they carry no integrity hash (Subresource Integrity
    Level 2: blocked-destinations=(script style))."""
    m = re.search(r"blocked-destinations\s*=\s*\(([^)]*)\)", header or "", re.I)
    return [w for w in (m.group(1).lower().split() if m else []) if w in ("script", "style")]


def integrity_policy_outcome(srv):
    """4.1.13: "enforced", "report_only" or "missing"; None when the
    response wasn't captured with the field."""
    if "integrity_policy" not in (srv or {}):
        return None
    if integrity_policy_blocks(srv.get("integrity_policy")):
        return "enforced"
    return "report_only" if integrity_policy_blocks(srv.get("integrity_policy_report_only")) else "missing"


_REFERRER_POLICIES = frozenset((
    "no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin", "same-origin",
    "strict-origin", "strict-origin-when-cross-origin", "unsafe-url"))


def referrer_policy_in_use(header):
    """4.1.19: the value of a Referrer-Policy header browsers go by: the last
    one they know (Referrer Policy §8.1), so a newer value can follow an older
    one as a fallback. The header itself when none is known."""
    values = [v.strip().lower() for v in (header or "").split(",") if v.strip()]
    return next((v for v in reversed(values) if v in _REFERRER_POLICIES), values[0] if values else "")


# 4.1.22: CSRF cookies that work only when the page's own scripts can read
# them and send the value back in a request header. By default name: Angular
# reads XSRF-TOKEN and Laravel sets it; Django's documentation has scripts
# read csrftoken.
_SCRIPT_CSRF_COOKIES = {"xsrf-token": "Angular and Laravel", "csrftoken": "Django"}


def csrf_cookie_software(name):
    """4.1.22: whose default name for a script-readable CSRF cookie `name`
    is, or None. A __Host- or __Secure- prefix is allowed."""
    return _SCRIPT_CSRF_COOKIES.get(re.sub(r"(?i)^__(?:host|secure)-", "", (name or "").strip()).lower())


def session_cookie_software(name):
    """4.1.5: the software whose default session cookie name `name` is, or
    None."""
    name = (name or "").strip()
    hit = _SESSION_COOKIE_NAMES.get(name.lower())
    if hit:
        return hit
    for pattern, software in _SESSION_COOKIE_PATTERNS:
        if pattern.match(name):
            return software
    return None
_META_CHARSET = re.compile(rb"""<meta[^>]+charset\s*=\s*["']?\s*([A-Za-z0-9_\-:.]+)""", re.I)


def _charset_info(content_type, body_bytes):
    """3.5.62: {"charset", "charset_source"} for the page: the Content-Type
    charset, a byte order mark, or a <meta> declaration within the first
    1024 bytes (WHATWG HTML §4.2.5.4: it "must be serialized completely
    within the first 1024 bytes")."""
    m = re.search(r"charset\s*=\s*\"?([A-Za-z0-9_\-:.]+)", content_type or "", re.I)
    if m:
        return {"charset": m.group(1).lower(), "charset_source": "Content-Type header"}
    b = body_bytes or b""
    if isinstance(b, str):
        b = b.encode("utf-8", "replace")
    if b.startswith(b"\xef\xbb\xbf"):
        return {"charset": "utf-8", "charset_source": "byte order mark"}
    if b.startswith((b"\xff\xfe", b"\xfe\xff")):
        return {"charset": "utf-16", "charset_source": "byte order mark"}
    m = _META_CHARSET.search(b[:1024])
    if m:
        return {"charset": m.group(1).decode("ascii", "replace").lower(), "charset_source": "<meta> tag"}
    return {"charset": None, "charset_source": None}


def check_server_header(domain, _cached_response=None):
    """Return Server, X-Powered-By, browser security headers, and tech stack.

    If _cached_response is supplied (from check_redirect) the function uses it
    directly and skips the HTTP fetch.
    """
    def _parse_response(resp):
        h = resp.headers
        if hasattr(resp, '_body_chunk'):
            body = resp._body_chunk.decode("utf-8", errors="replace")
        else:
            body = resp.text

        csp_raw = h.get("Content-Security-Policy")
        if csp_raw:
            csp_raw_low = csp_raw.lower()
            csp_quality = "present"
            for directive in csp_raw_low.split(";"):
                tokens = directive.strip().split()
                if not tokens:
                    continue
                name, values = tokens[0], tokens[1:]
                if name == "default-src" and "*" in values:
                    csp_quality = "permissive"
                    break
            csp_frame_ancestors = "frame-ancestors" in csp_raw_low
        else:
            csp_quality = None
            csp_frame_ancestors = False

        stack = []
        for hdr, label in [
            ("X-AspNet-Version",     "ASP.NET {v}"),
            ("X-AspNetMvc-Version",  "ASP.NET MVC {v}"),
            ("X-Generator",          "{v}"),
            ("X-Powered-CMS",        "{v}"),
            ("X-Drupal-Cache",       "Drupal"),
            ("X-Drupal-Dynamic-Cache", "Drupal"),
            ("X-Joomla-Token",       "Joomla"),
        ]:
            val = h.get(hdr)
            if val is not None:
                stack.append(label.replace("{v}", val) if "{v}" in label else label)

        # 4.1.54: every one. Plugins and themes add their own.
        for generator in itertools.islice(page_tags.meta(body, "generator"), 12):
            label = f"Generator: {' '.join(generator.split())[:200]}"
            if label not in stack:
                stack.append(label)

        for name, pattern in _COMMENT_VERSIONS:                 # 4.1.69
            if m := pattern.search(body):
                stack.append(f"Comment: {name} {m[1]}")

        seen = set(stack)
        for pattern, label in _BODY_SIGNALS:
            if label not in seen and pattern.search(body):
                stack.append(label)
                seen.add(label)

        alt_svc = h.get("Alt-Svc", "")
        cookies = _parse_set_cookies(resp)

        # ── 2.1.0 additions: COOP/COEP/CORP, X-XSS-Protection, Date, ─────────
        # Cache-Control, Content-Length, CSP-Report-Only ───────────────────────
        csp_report_only = h.get("Content-Security-Policy-Report-Only")
        cl_hdr  = h.get("Content-Length")
        cl_actual = None
        if hasattr(resp, "_body_chunk"):
            # Only meaningful as a sanity check when body wasn't truncated
            if not getattr(resp, "_body_truncated", False):
                cl_actual = len(resp._body_chunk)

        return {
            "server":              h.get("Server"),
            "cdn":                 _cdn_from_headers(h),          # 3.5.66
            "x_powered_by":        h.get("X-Powered-By"),
            "x_aspnet_version":    h.get("X-AspNet-Version"),
            "x_aspnetmvc_version": h.get("X-AspNetMvc-Version"),
            "sharepoint_version":  h.get("MicrosoftSharePointTeamServices"),
            # 3.5.2: Exchange's build, from the X-OWA-Version header or the
            # Outlook Web App sign-in page, whose files sit under
            # /owa/<build>/ (2007, 2010) or /owa/auth/<build>/ (2013 on).
            **_exchange_build(h, body),
            # 3.5.4: Jenkins names its version in every response's
            # X-Jenkins header; Confluence and Jira in their page markup.
            "jenkins_version":     (h.get("X-Jenkins") or "").strip() or None,
            **_atlassian_version(body),
            # 3.5.9: proxies name themselves in Via ("1.1 varnish
            # (Varnish/6.0)", "1.1 proxy (squid/4.10)"); Kibana sends its
            # version on every response; Grafana and Roundcube put theirs in
            # the page's startup data.
            "via":                 h.get("Via"),
            "kibana_version":      (h.get("kbn-version") or "").strip() or None,
            "grafana_version":     _grafana_version(body),
            "roundcube_version":   _roundcube_version(body),
            "final_url":           str(resp.url),
            # HTTP status of the page the header checks read, and whether
            # a bot defence answered instead of the site (see
            # _bot_defence_kind). assess_results makes the Website findings
            # Informational when it did.
            "status_code":         getattr(resp, "status_code", None),
            "bot_challenge":       _bot_defence_kind(resp, body) is not None,
            "bot_challenge_kind":  _bot_defence_kind(resp, body),
            "refusal_title":       refusal_title(resp, body),           # 4.1.51
            "stack":               stack,
            "http3_advertised":    "h3" in alt_svc,
            "alt_svc":             alt_svc or None,
            "csp":                 csp_raw,
            "csp_report_only":     csp_report_only,
            "csp_quality":         csp_quality,
            "csp_frame_ancestors": csp_frame_ancestors,
            "x_frame_options":     h.get("X-Frame-Options"),
            "x_content_type":      h.get("X-Content-Type-Options"),
            "referrer_policy":     h.get("Referrer-Policy"),
            "permissions_policy":  h.get("Permissions-Policy"),
            "cookies":             cookies,
            "coop":                h.get("Cross-Origin-Opener-Policy"),
            "coep":                h.get("Cross-Origin-Embedder-Policy"),
            "corp":                h.get("Cross-Origin-Resource-Policy"),
            "origin_agent_cluster":h.get("Origin-Agent-Cluster"),
            "x_xss_protection":    h.get("X-XSS-Protection"),
            # 3.4: deprecated security headers that should be removed.
            "public_key_pins":     h.get("Public-Key-Pins") or h.get("Public-Key-Pins-Report-Only"),
            "expect_ct":           h.get("Expect-CT"),
            "date":                h.get("Date"),
            "age":                 h.get("Age"),                    # 4.1.23
            # 3.5.62: debugging headers, and the declared character encoding.
            "debug_headers":       {n: h.get(n) for n in _DEBUG_HEADERS if h.get(n) is not None},
            # 4.1.5
            "obsolete_csp_headers": {n: h.get(n) for n in _OBSOLETE_CSP_HEADERS if h.get(n) is not None},
            # 4.1.13
            "integrity_policy":    h.get("Integrity-Policy"),
            "integrity_policy_report_only": h.get("Integrity-Policy-Report-Only"),
            **_charset_info(h.get("Content-Type"), getattr(resp, "_body_chunk", None)),
            # 3.5.60: compression (RFC 9110 §8.4).
            "content_encoding":    h.get("Content-Encoding"),
            "content_type":        h.get("Content-Type"),
            "body_bytes":          len(resp._body_chunk) if hasattr(resp, "_body_chunk") else len(body),
            "cache_control":       h.get("Cache-Control"),
            "expires":             h.get("Expires"),
            "content_length_hdr":  cl_hdr,
            "content_length_actual": cl_actual,
            # ── Reporting endpoints (combined check) ────────────────────
            # Three related headers, all opt-in operator telemetry. Any
            # presence is a positive signal — operator collects violation
            # reports. Absence is not a finding (most sites don't bother).
            #   Report-To:           legacy, deprecated but still widely
            #                        deployed (Chrome shipped both, kept
            #                        Report-To for compatibility).
            #   Reporting-Endpoints: modern replacement (W3C Reporting API
            #                        Level 1).
            #   NEL:                 Network Error Logging — uses one of
            #                        the above as its delivery channel.
            "report_to":            h.get("Report-To"),
            "reporting_endpoints":  h.get("Reporting-Endpoints"),
            "nel":                  h.get("NEL"),
        }

    _EMPTY = {
        "server": None, "cdn": None, "x_powered_by": None, "final_url": None, "stack": [],
        "status_code": None, "bot_challenge": False, "bot_challenge_kind": None,
        "http3_advertised": None, "alt_svc": None,
        "csp": None, "csp_report_only": None, "csp_quality": None, "csp_frame_ancestors": False,
        "x_frame_options": None, "x_content_type": None,
        "referrer_policy": None, "permissions_policy": None,
        "cookies": [],
        "coop": None, "coep": None, "corp": None, "origin_agent_cluster": None,
        "x_xss_protection": None, "date": None, "cache_control": None, "expires": None,
        "content_length_hdr": None, "content_length_actual": None,
        "report_to": None, "reporting_endpoints": None, "nel": None,
    }

    if _cached_response is not None:
        try:
            return _parse_response(_cached_response)
        except Exception:
            pass  # fall through to a fresh fetch

    last_err = None
    for scheme in ("https", "http"):
        try:
            # Same streaming pattern as check_redirect: don't force
            # Accept-Encoding: identity (CDNs ignore it), and read decoded
            # bytes via iter_bytes() so we get usable HTML even when the
            # server insists on gzip. Cap at _BODY_SNIFF_BYTES; this fetch
            # is only for tech fingerprinting, so 256KB is plenty.
            # 3.5.63: over http://, a redirect to https:// leads back to the
            # address that just failed, so it isn't followed.
            with _http_stream(
                f"{scheme}://{domain}",
                follow_redirects=scheme == "https",
            ) as resp:
                if scheme == "http" and resp.is_redirect and \
                        (resp.headers.get("location") or "").lower().startswith("https://"):
                    last_err = last_err or Exception("http:// redirects to HTTPS, which couldn't be reached")
                    break
                resp._body_chunk, _truncated = _read_capped(resp, _BODY_SNIFF_BYTES)
            return _parse_response(resp)
        except httpx.TimeoutException:
            last_err = Exception(f"Timeout exceeded for {scheme}://{domain}")
            if scheme == "https":
                break
            continue
        except Exception as e:
            last_err = e
            continue
    return {**_EMPTY, "error": str(last_err) if last_err else "unreachable"}


# ── Plain-language errors (3.4.5) ─────────────────────────────────────────────
# Exception text such as "[Errno 104] Connection reset by peer" reaches the
# reports when a probe fails. These say the same thing in plain words.

_PLAIN_ERRORS = (
    (re.compile(r"reset by peer|errno 104|connectionreset", re.I), "the server reset the connection"),
    (re.compile(r"connection refused|errno 111", re.I), "the server refused the connection"),
    (re.compile(r"timed out|timeout", re.I), "timed out"),
    (re.compile(r"network is unreachable|errno 101", re.I), "the network is unreachable"),
    (re.compile(r"no route to host|errno 113", re.I), "no route to the host"),
    (re.compile(r"name or service not known|nodename nor servname|getaddrinfo|errno -[235]\b|"
                r"temporary failure in name resolution", re.I), "the name did not resolve"),
    (re.compile(r"certificate_verify_failed|certificate verify failed", re.I),
     "the certificate could not be verified"),
    (re.compile(r"\[ssl|sslerror|tlsv1 alert|handshake", re.I), "the TLS handshake failed"),
    (re.compile(r"remote ?protocol ?error|server disconnected|connection closed|eof occurred", re.I),
     "the server closed the connection"),
)


def _plain_error(err):
    """A probe error as plain words: "the server reset the connection"
    instead of "[Errno 104] Connection reset by peer". Unknown errors keep
    their text, minus any "[Errno N]" prefix."""
    if err is None:
        return None
    text = str(err).strip()
    for pattern, words in _PLAIN_ERRORS:
        if pattern.search(text):
            return words
    return re.sub(r"^\[Errno -?\d+\]\s*", "", text) or "unknown error"


# ── Server classification ─────────────────────────────────────────────────────

# 3.4.5: proxies people run themselves. A version number in their Server
# header ("nginx/1.10.3") is a disclosure like any origin server's. Managed
# CDNs and load balancers (cloudflare, awselb/2.0, ...) are not affected:
# their version, if any, says nothing about software the site runs.
# 3.5.66: F5 BIG-IP and Tengine are run by the site too.
_SELF_RUN_PROXIES = ("nginx", "varnish", "squid", "envoy", "bigip", "tengine")


def classify_server(value, cdn=None):
    """Returns: 'absent', 'good_proxy', 'origin_no_version', 'origin_with_version', 'unknown'

    3.5.66: cdn names a CDN the response's other headers identify
    (_cdn_from_headers). A Server value this list doesn't recognize, with
    no version in it ("Server", as one large retailer sends), is then the CDN's own,
    so it reads as a proxy. Origin software a CDN passes through
    ("Apache/2.4.62") is still a disclosure."""
    if not value:
        return "absent"
    low = value.lower()
    has_version = any(ch.isdigit() for ch in value)
    if any(p in low for p in GOOD_PROXIES) or low.strip() in GOOD_PROXIES_EXACT:
        managed = (any(p in low for p in GOOD_PROXIES if p not in _SELF_RUN_PROXIES)
                   or low.strip() in GOOD_PROXIES_EXACT)
        if has_version and not managed:
            return "origin_with_version"
        return "good_proxy"
    if any(o in low for o in ORIGIN_SERVERS):
        return "origin_with_version" if has_version else "origin_no_version"
    if has_version:
        return "origin_with_version"
    return "good_proxy" if cdn else "unknown"


# 4.1.46: cookies a load balancer, proxy or web application firewall sets,
# beyond _INFRA_COOKIE_PREFIXES, each with the product it names.
_FRONT_COOKIES = (
    ("BIGipServer", "F5 BIG-IP"), ("NSC_", "NetScaler"), ("citrix_ns_id", "NetScaler"), ("BNI_", "Barracuda"),
    ("barra_counter_session", "Barracuda"), ("cookiesession1", "FortiWeb"),
    ("ApplicationGatewayAffinity", "Azure Application Gateway"), ("ASLBSA", "Azure Front Door"),
    ("ARRAffinity", "Azure App Service"),
)
_F5_ASM_COOKIE_RE = re.compile(r"TS[0-9a-f]{6,10}$", re.I)


def iis_front(srv):
    """4.1.46: for a site whose Server header names IIS, ("seen", how) when
    something in front of it shows itself, ("not_seen", None) when nothing
    does. None for any other server."""
    if "microsoft-iis" not in (srv.get("server") or "").lower():
        return None
    if srv.get("cdn"):
        return "seen", srv["cdn"]
    if (srv.get("via") or "").strip():
        return "seen", f'the Via header: {srv["via"].strip()}'
    for c in srv.get("cookies") or []:
        name = str(c.get("name") or "")
        product = next((p for prefix, p in _FRONT_COOKIES if name.startswith(prefix)), None)
        if not product and _F5_ASM_COOKIE_RE.match(name):
            product = "F5 BIG-IP"
        if product or name.startswith(_INFRA_COOKIE_PREFIXES):
            return "seen", f"the {name} cookie" + (f" ({product})" if product else "")
    return "not_seen", None


# 3.5.66: response headers that only a CDN or edge network sets, each with
# the service it names. A request ID like these is a positive identification
# where a Server header can say anything (or nothing).
_CDN_HEADERS = (
    ("CF-Ray", "Cloudflare"),
    ("X-Amz-Cf-Id", "Amazon CloudFront"), ("X-Amz-Cf-Pop", "Amazon CloudFront"),
    ("Akamai-GRN", "Akamai"), ("X-Akamai-Request-ID", "Akamai"), ("X-Akamai-Transformed", "Akamai"),
    ("X-Azure-Ref", "Azure Front Door"),
    ("X-Vercel-Id", "Vercel"),
    ("X-NF-Request-Id", "Netlify"),
    ("X-Sucuri-ID", "Sucuri"),
    ("X-Iinfo", "Imperva"),
    ("Fly-Request-Id", "Fly.io"),
)


def _cdn_from_headers(h):
    """The CDN the response headers identify, or None."""
    for name, cdn in _CDN_HEADERS:
        if h.get(name):
            return cdn
    if (h.get("X-Served-By") or "").lower().startswith("cache-"):
        return "Fastly"
    via = (h.get("Via") or "").lower()
    if "cloudfront" in via:
        return "Amazon CloudFront"
    if via.split(",")[-1].strip() in ("1.1 google", "2 google", "2.0 google"):
        return "Google Cloud"
    x_cdn = (h.get("X-CDN") or "").strip()
    if x_cdn:
        return "Imperva" if x_cdn.lower() in ("imperva", "incapsula") else x_cdn
    return None


# ── CSP analyzer (Google Evaluator-style) ────────────────────────────────────
# Pure string parsing on a header we already have. Categorises script-src
# safety, checks for missing defensive directives, detects nonce/hash usage,
# and surfaces the bypasses Google's csp-evaluator considers high-severity.

_CSP_DIRECTIVES_CAUSING_XSS = {"script-src", "script-src-elem", "script-src-attr",
                               "object-src", "default-src", "base-uri", "trusted-types"}
_CSP_DANGEROUS_SCHEMES = {"http:", "https:", "data:", "filesystem:", "blob:"}


def _parse_csp_header(header):
    """Parse a CSP header string into {directive: [values...]}."""
    out = {}
    if not header:
        return out
    for directive in header.split(";"):
        tokens = directive.strip().split()
        if not tokens:
            continue
        # 4.1.19: a repeated directive is ignored (CSP Level 3 §2.2.1), so the
        # first one counts. Before, the last did.
        out.setdefault(tokens[0].lower(), tokens[1:])
    return out


def _csp_any_site(values):
    """4.1.19: the sources that let in any site, or anything at all: * and
    whole schemes, also as https://*."""
    return [v for v in (x.lower() for x in values or [])
            if v == "*" or v in _CSP_DANGEROUS_SCHEMES or v in ("https://*", "http://*")]


# 3.5.93: how well a policy's outcome protects, best first, for a header
# that holds several policies.
_SCRIPT_SRC_RANK = {"strict": 0, "none": 0, "nonce_or_hash": 1, "nonce_under_128": 2, "unsafe_eval": 2,
                    "host_allowlist": 2, "short_nonce": 3,
                    "unsafe_inline": 3, "wildcard_or_scheme": 3, "missing": 4}
_OBJECT_SRC_RANK = {"none_or_self": 0, "missing": 1, "unrestricted": 2}
_FINDING_TOPICS = (("script", ("script-src", "nonce", "IP source")), ("object", ("object-src",)),
                   ("base", ("base-uri",)), ("frame", ("frame-ancestors",)))


def _finding_topic(message):
    return next((t for t, words in _FINDING_TOPICS if any(w in message for w in words)), "other")


def csp_nonces_in(values):
    """4.1.13: the nonces in a directive's values, as sent."""
    return [v[len("'nonce-"):-1] for v in values or [] if v.lower().startswith("'nonce-") and v.endswith("'")]


def csp_nonces(csp_header):
    """4.1.13: the nonces a Content-Security-Policy header lists for scripts,
    over all its policies (script-src, else default-src)."""
    out = []
    for policy in (csp_header or "").split(","):
        d = _parse_csp_header(policy)
        for n in csp_nonces_in(d.get("script-src") or d.get("default-src")):
            if n and n not in out:
                out.append(n)
    return out


def csp_nonce_bytes(nonce):
    """4.1.13: how many bytes a nonce holds before its base64 encoding: three
    for every four characters (CSP Level 3 §7.1 asks for "at least 128 bits
    long (before encoding)")."""
    return len(nonce.rstrip("=")) * 3 // 4


def trusted_types_required(policy_header):
    """3.5.93: True when a policy has require-trusted-types-for 'script'."""
    for policy in (policy_header or "").split(","):
        values = _parse_csp_header(policy).get("require-trusted-types-for") or []
        if "'script'" in [v.lower() for v in values]:
            return True
    return False


def analyze_csp(csp_header, csp_report_only=False):
    """Analyze a Content-Security-Policy header, which can hold several
    policies (3.5.93).

    A site that sends the header more than once gets one value with the
    policies joined by commas (RFC 9110 §5.3); the browser enforces each of
    them, so what one policy restricts stays restricted (CSP Level 3,
    "Enforcing multiple policies"). Each policy is judged on its own, and a
    directive counts as restricted when any policy restricts it. Before
    3.5.93 the policies ran together: a second policy's script-src became
    part of the first's report-uri, and the CSP read as having none.

    Also sets trusted_types_outcome: "set" when a policy has
    require-trusted-types-for 'script', else "missing".
    """
    policies = [p.strip() for p in (csp_header or "").split(",") if p.strip()]
    if len(policies) <= 1:
        result = _analyze_csp_policy(csp_header, csp_report_only)
    else:
        each = [_analyze_csp_policy(p, csp_report_only) for p in policies]
        result = dict(each[0])
        result["policies"] = len(policies)
        best = min(each, key=lambda r: _SCRIPT_SRC_RANK.get(r["script_src_outcome"], 4))
        result["script_src_outcome"] = best["script_src_outcome"]
        result["object_src_outcome"] = min((r["object_src_outcome"] for r in each),
                                           key=lambda o: _OBJECT_SRC_RANK.get(o, 1))
        for key in ("base_uri_outcome", "form_action_outcome", "frame_ancestors_outcome"):
            result[key] = "set" if any(r.get(key) == "set" for r in each) else "missing"
        merged = {}
        for r in each:
            for name, values in r["directives"].items():
                merged.setdefault(name, []).extend(values)
        result["directives"] = merged
        # The notes that still hold: script notes from the policy that
        # protects scripts best, and the others only where no policy
        # covers what they say is missing.
        notes = [f for f in best["findings"] if _finding_topic(f[1]) == "script"]
        covered = {"object": result["object_src_outcome"] == "none_or_self",
                   "base": result["base_uri_outcome"] == "set",
                   "frame": result["frame_ancestors_outcome"] == "set"}
        for r in each:
            for f in r["findings"]:
                topic = _finding_topic(f[1])
                if topic != "script" and not covered.get(topic) and f not in notes:
                    notes.append(f)
        result["findings"] = notes
    if csp_header:
        result["trusted_types_outcome"] = "set" if trusted_types_required(csp_header) else "missing"
    return result


def _analyze_csp_policy(csp_header, csp_report_only=False):
    """Return a dict with per-directive findings and outcome keys for scoring.

    Outcome keys returned (for use by assess_results):
      script_src_outcome    — strict / nonce_or_hash / nonce_under_128 / unsafe_eval / host_allowlist /
                              short_nonce / unsafe_inline / wildcard_or_scheme / missing
      object_src_outcome    — none_or_self / unrestricted / missing
      base_uri_outcome      — set / missing
      frame_ancestors_outcome — set / missing
      enforcement_outcome   — enforced / report_only

    Findings are surfaced as a list of (severity, message) tuples for render.
    """
    result = {
        "present":              bool(csp_header),
        "directives":           {},
        "findings":             [],
        "script_src_outcome":   "missing",
        "object_src_outcome":   "missing",
        "base_uri_outcome":     "missing",
        "frame_ancestors_outcome": "missing",
        # Report-Only without an enforced CSP = no real protection.
        # Report-Only alongside an enforced CSP = mature practice (running
        # both for telemetry vs enforcement). Only the first case is a
        # finding; the second classifies as enforced.
        "enforcement_outcome":  "report_only" if (csp_report_only and not csp_header) else "enforced",
    }
    if not csp_header:
        return result

    directives = _parse_csp_header(csp_header)
    result["directives"] = directives

    # ── script-src analysis ───────────────────────────────────────────────────
    # Order of preference (highest to lowest):
    #   strict           = strict-dynamic + nonce/hash
    #     (host sources, schemes, 'unsafe-inline' are all ignored by CSP3
    #     browsers when 'strict-dynamic' is present — kept only for CSP1/2
    #     fallback)
    #   nonce_or_hash    = nonce-* or sha256/384/512 present (no strict-dynamic
    #     to ignore allowlist)
    #   host_allowlist   = host sources only, no wildcards/dangerous schemes
    #   unsafe_inline    = 'unsafe-inline' present and effective
    #   short_nonce, unsafe_eval, nonce_under_128 (4.1.13) = strict or
    #     nonce_or_hash, let down by a short nonce or 'unsafe-eval'
    #   wildcard_or_scheme = * or http:/https:/data: in script-src AND no
    #     nonce/hash to gate inline scripts
    # 4.1.19: an empty script-src is 'none' (CSP Level 3 §6.7.2.7), not absent.
    script_dir = directives.get("script-src", directives.get("default-src"))
    if script_dir == []:
        script_dir = ["'none'"]
    if script_dir is None:
        result["findings"].append(("high",
            "No script-src or default-src — XSS protection ineffective"))
        result["script_src_outcome"] = "missing"
    else:
        sd_low = [v.lower() for v in script_dir]
        has_nonce        = any(v.startswith("'nonce-") for v in sd_low)
        has_hash         = any(v.startswith(("'sha256-", "'sha384-", "'sha512-")) for v in sd_low)
        has_strict_dyn   = "'strict-dynamic'" in sd_low
        has_unsafe_inl   = "'unsafe-inline'" in sd_low
        has_unsafe_eval  = "'unsafe-eval'" in sd_low
        any_site         = _csp_any_site(sd_low)
        has_wildcard     = any(v == "*" or v.endswith("://*") for v in any_site)
        # Dangerous schemes check — exact scheme strings (with the colon)
        has_dangerous_scheme = any(v in _CSP_DANGEROUS_SCHEMES for v in sd_low)
        host_only        = all(
            (v.startswith(("http://", "https://")) or v == "'self'" or v == "'none'")
            for v in sd_low
        )

        if has_unsafe_eval:
            result["findings"].append(("medium",
                "CSP script-src includes 'unsafe-eval' — eval() and Function() are allowed"))

        # ── Decision tree ────────────────────────────────────────────────────
        # When 'strict-dynamic' is present alongside nonce/hash, CSP3
        # browsers IGNORE all allowlist sources, host sources, schemes, and
        # 'unsafe-inline'. The policy is therefore "strict" regardless of
        # whether https: or 'unsafe-inline' also appear (those are CSP1/2
        # fallback). This matches Google CSP Evaluator's "Sample safe policy"
        # which deliberately includes https: and 'unsafe-inline' so older
        # browsers still load nonced scripts.
        if has_strict_dyn and (has_nonce or has_hash):
            result["script_src_outcome"] = "strict"
            # Surface the legacy fallback explicitly so the user knows what's
            # happening on CSP1/2 browsers — but it's not a finding.
        elif has_wildcard:
            # 4.1.19: with a nonce or hash too. They stop inline scripts; an
            # injected <script src> still loads from any site the list lets
            # in, unless 'strict-dynamic' makes browsers ignore the list.
            result["findings"].append(("high",
                "CSP script-src includes '*' — any origin can run scripts"))
            result["script_src_outcome"] = "wildcard_or_scheme"
        elif has_dangerous_scheme:
            bad = [v for v in sd_low if v in _CSP_DANGEROUS_SCHEMES]
            result["findings"].append(("high",
                f"CSP script-src includes dangerous schemes ({', '.join(bad)}) — bypasses the policy"))
            result["script_src_outcome"] = "wildcard_or_scheme"
        elif has_unsafe_inl and not (has_nonce or has_hash):
            # In CSP3, 'unsafe-inline' is ignored if a nonce or hash is present.
            # Without either, 'unsafe-inline' actually applies and is a major hole.
            result["findings"].append(("high",
                "CSP script-src includes 'unsafe-inline' without a nonce/hash — inline scripts run"))
            result["script_src_outcome"] = "unsafe_inline"
        elif has_nonce or has_hash:
            result["script_src_outcome"] = "nonce_or_hash"
        elif host_only:
            # 'none' is strictly stronger than any allowlist — nothing can
            # run, no nonce required, no inline allowed. Score it as the
            # top tier alongside strict-dynamic + nonce policies.
            if sd_low == ["'none'"]:
                result["script_src_outcome"] = "none"
            else:
                result["script_src_outcome"] = "host_allowlist"
                # Mention IP-source weakness (rare but Google flags it)
                for v in sd_low:
                    if v.startswith(("http://", "https://")) and re.match(r"https?://\d+\.\d+\.\d+\.\d+", v):
                        result["findings"].append(("medium",
                            f"CSP script-src uses an IP source ({v}) — IPs cannot serve TLS hostnames securely"))
        else:
            # Mixed/unknown — be conservative
            result["script_src_outcome"] = "host_allowlist"

        # 4.1.13: a policy that relies on nonces or hashes is only as good
        # as its nonces, and 'unsafe-eval' still lets text run as script.
        # Before, both were noted and neither changed the rating. A script
        # needs any one nonce the policy lists, so the shortest counts.
        if result["script_src_outcome"] in ("strict", "none", "nonce_or_hash"):
            sizes = [csp_nonce_bytes(n) for n in csp_nonces_in(script_dir)]
            shortest = min(sizes) if sizes else None
            low, full = _THRESH.get("csp_nonce_min_bytes", 8), _THRESH.get("csp_nonce_full_bytes", 16)
            if shortest is not None and shortest < low:
                result["findings"].append(("medium",
                    f"CSP nonce too short (< {low} bytes after decode) — guessable"))
                result["script_src_outcome"] = "short_nonce"
            elif has_unsafe_eval:
                result["script_src_outcome"] = "unsafe_eval"
            elif shortest is not None and shortest < full:
                result["script_src_outcome"] = "nonce_under_128"

    # ── object-src ────────────────────────────────────────────────────────────
    # Plugin content (Flash, Java applets) used to be a major XSS vector.
    # 'none' or 'self' is good; missing is bad because plugins inject scripts.
    object_dir = directives.get("object-src")
    if object_dir is None:
        # Falls back to default-src (CSP Level 3). 4.1.50: judged as an
        # object-src with the same sites in it is; before, any site named
        # beside 'self' made it count as no limit at all.
        if "default-src" in directives and not _csp_any_site(directives["default-src"]):
            result["object_src_outcome"] = "none_or_self"
        else:
            result["findings"].append(("medium",
                "CSP missing object-src — plugins (Flash, Java) can be injected"))
            result["object_src_outcome"] = "missing"
    else:
        ov = [v.lower() for v in object_dir]
        if "'none'" in ov or (ov == ["'self'"]):
            result["object_src_outcome"] = "none_or_self"
        elif "*" in ov or any(v in _CSP_DANGEROUS_SCHEMES for v in ov):
            result["findings"].append(("high",
                "CSP object-src is unrestricted — plugin XSS likely"))
            result["object_src_outcome"] = "unrestricted"
        else:
            result["object_src_outcome"] = "none_or_self"

    # ── base-uri ──────────────────────────────────────────────────────────────
    # base-uri defaults to *. Without restriction, an attacker who can inject
    # a single <base href> tag can redirect every relative URL on the page.
    base_dir = directives.get("base-uri")
    if base_dir is None:
        result["findings"].append(("medium",
            "CSP missing base-uri — <base> tag injection can hijack relative URLs"))
        result["base_uri_outcome"] = "missing"
    else:
        bv = [v.lower() for v in base_dir]
        if _csp_any_site(bv):                    # 4.1.19: https: as well as *
            result["findings"].append(("medium",
                f"CSP base-uri allows {_csp_any_site(bv)[0]} — equivalent to no protection"))
            result["base_uri_outcome"] = "missing"
        else:
            result["base_uri_outcome"] = "set"

    # ── form-action (3.5.90) ──────────────────────────────────────────────────
    # form-action doesn't fall back to default-src (CSP Level 3), so
    # without it an injected <form> can send what's typed anywhere.
    fa = directives.get("form-action")
    result["form_action_outcome"] = "set" if fa is not None and not _csp_any_site(fa) else "missing"

    # ── frame-ancestors ───────────────────────────────────────────────────────
    # Modern clickjacking defence; supersedes X-Frame-Options.
    fa_dir = directives.get("frame-ancestors")
    if fa_dir is None:
        # Note: frame-ancestors does NOT fall back to default-src, per spec.
        result["frame_ancestors_outcome"] = "missing"
    else:
        fv = [v.lower() for v in fa_dir]
        if _csp_any_site(fv):                    # 4.1.19: https: as well as *
            result["findings"].append(("medium",
                f"CSP frame-ancestors {_csp_any_site(fv)[0]} — site can be framed by anyone (clickjacking)"))
            result["frame_ancestors_outcome"] = "missing"
        else:
            result["frame_ancestors_outcome"] = "set"

    # Report-Only is a problem only when it's the ONLY CSP. Sites running
    # an enforced CSP alongside a Report-Only one are doing legitimate
    # incremental tightening — the enforced policy provides real protection
    # while the Report-Only one collects telemetry for the next iteration.
    # Flagging that pattern as a fail penalises good practice.
    #
    # Cloudflare also occasionally injects a Report-Only CSP on its own
    # interstitial pages (Always Online cached responses, JS challenges,
    # error pages). When those overlay an otherwise-fine origin response,
    # the operator hasn't done anything wrong and shouldn't see a finding.
    if csp_report_only and not csp_header:
        result["findings"].append(("medium",
            "CSP is in Report-Only mode — violations are logged but not blocked"))

    return result


def check_csp_nonce(server_header):
    """4.1.13: whether the site makes a new CSP nonce for every response
    (CSP Level 3 §7.1: "the server MUST generate a unique value each time it
    transmits a policy"). Asks for the home page once more, as reloading it
    would, reads only the headers, and compares the nonces.

    {"outcome": "fresh" | "reused" | None, "url", "first": [...],
     "second": [...], "repeated": [...], "error"}; outcome None when the
    second response couldn't be compared."""
    srv = server_header or {}
    url = srv.get("final_url") or ""
    out = {"outcome": None, "url": url, "first": csp_nonces(srv.get("csp")), "second": [], "repeated": [],
           "error": None}
    if not url.startswith("https://") or not out["first"]:
        return out
    try:
        with _http_stream(url, timeout=httpx.Timeout(float(_http_timeout), connect=_http_connect_timeout)) as resp:
            if resp.status_code != srv.get("status_code", resp.status_code):
                out["error"] = f"the second request was answered with HTTP {resp.status_code}"
                return out
            out["second"] = csp_nonces(resp.headers.get("Content-Security-Policy"))
    except Exception as e:                               # noqa: BLE001
        out["error"] = _plain_error(e)
        return out
    if not out["second"]:
        out["error"] = "the second response's policy had no nonce"
        return out
    out["repeated"] = [n for n in out["first"] if n in out["second"]]
    out["outcome"] = "reused" if out["repeated"] else "fresh"
    return out


# ── Server clock accuracy ─────────────────────────────────────────────────────

def check_clock_skew(server_date_header, age_header=None):
    """Compare the HTTP Date header to local UTC and report the skew.

    age_header (4.1.23): a copy from a CDN's cache keeps the Date it was made
    with, and its Age says how many seconds ago that was (RFC 9111 §4.2.3, §5.1).
    Without it, a home page cached for ten minutes read as a clock ten minutes
    slow. 4.1.50: some caches send Age with a Date of their own, made now, and
    adding Age to that read as a clock running ahead. Whichever reading is
    nearer the time now is the one used.

    server_date_header: the raw 'Date:' header string from a response.
    Returns dict with skew_seconds, outcome (in_sync / minor_skew / bad_skew / no_date).

    Uses email.utils.parsedate_to_datetime which understands the RFC 7231
    IMF-fixdate format ("Sun, 06 Nov 1994 08:49:37 GMT").
    """
    if not server_date_header:
        return {"skew_seconds": None, "server_time": None, "outcome": "no_date"}
    try:
        from email.utils import parsedate_to_datetime
        server_dt = parsedate_to_datetime(server_date_header)
        if server_dt.tzinfo is None:
            server_dt = server_dt.replace(tzinfo=timezone.utc)
        age = str(age_header or "").split(",")[0].strip()
        now = datetime.now(timezone.utc)
        aged = server_dt + timedelta(seconds=int(age) if re.fullmatch(r"\d{1,9}", age) else 0)
        server_dt = min(server_dt, aged, key=lambda t: abs(now - t))
        skew = (now - server_dt).total_seconds()                # above zero: the server is behind
    except Exception:
        return {"skew_seconds": None, "server_time": None, "outcome": "no_date"}

    abs_skew = abs(skew)
    warn = _THRESH.get("clock_skew_warn_seconds", 30)
    bad  = _THRESH.get("clock_skew_bad_seconds", 300)
    if abs_skew <= warn:
        outcome = "in_sync"
    elif abs_skew <= bad:
        outcome = "minor_skew"
    else:
        outcome = "bad_skew"
    return {
        "skew_seconds": round(skew, 1),
        "server_time": server_dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "outcome": outcome,
    }


# ── Cert SAN coverage of the variant we redirected to/from ───────────────────

def _presented_certificate(host):
    """4.1.24: the certificate a host presents, read as a browser reads it.

    {"host", "status", "names", "not_after", "issuer", "sha256", "error"}; status is
    "ok" (verified, whatever names it carries), "expired", "untrusted",
    "missing_intermediate", "no_https" (nothing on port 443, or it refuses
    TLS), or None when that couldn't be told (no address, a timeout)."""
    out = {"host": host, "status": None, "names": [], "not_after": None, "issuer": None, "error": None,
           "tls_version": None, "sha256": None}
    if not _has_a_or_aaaa(host):
        out["error"] = "no address"
        return out
    log = transcript.current()
    offered = "TLS 1.2 and 1.3, as a browser does"
    try:
        with socket.create_connection((host, 443), timeout=_http_timeout) as sock:
            sock.settimeout(_http_timeout)
            with _TLS_CTX.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                _covered, out["names"] = _cert_matches_domain(host, cert)
                out["status"] = "ok"
                try:                                            # 4.1.59: for Full details; before, only a failure said these
                    by = dict(x[0] for x in cert.get("issuer", []))
                    out["issuer"] = by.get("commonName") or by.get("organizationName")
                    out["not_after"] = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]),
                                                              tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    out["sha256"] = _cert_key_info(tls.getpeercert(binary_form=True))["cert_sha256"]
                except Exception:                               # noqa: BLE001 — a detail, never the check's problem
                    pass
                out["tls_version"] = tls.version()                                              # 4.1.50
                note = f"{tls.version()}, a certificate for {', '.join(out['names'][:10])}"
    except ssl.SSLCertVerificationError as e:
        failed = _cert_failure(host, 443, e)
        reason, c = failed["cert_error_reason"], failed.get("cert_failed_details") or {}
        out.update(status={"expired": "expired", "chain_expired": "expired",
                           "missing_intermediate": "missing_intermediate"}.get(reason, "untrusted"),
                   not_after=c.get("not_after"), issuer=c.get("issuer_cn"), error=_plain_error(e))
        note = f"failed: {e}"
    except (ConnectionRefusedError, ssl.SSLError) as e:
        out.update(status="no_https", error=_plain_error(e))
        note = f"failed: {e}"
    except Exception as e:                              # noqa: BLE001 — no answer: not determined
        out["error"] = _plain_error(e)
        note = f"failed: {e}"
    transcript.note_tls(log, f"{host}:443", offered, note)
    return out


def _covers(host, names):
    return _cert_matches_domain(host, {"subjectAltName": [("DNS", n) for n in names]})[0]


def check_cert_covers_variant(domain):
    """The certificate the other form of the audited name (with or without
    www) presents, and whether it covers that form. One TLS connection to it,
    as a browser opens when someone types it.

    outcome: "covers", "missing_variant", "expired" or "untrusted" (4.1.24),
    or None when the other form has no address or no working HTTPS.

    Until 4.1.23 this compared the audited site's certificate with the name
    typed, and only when that name redirected to a different domain: a server
    of its own, with a certificate of its own. The www and bare forms, which
    the check is about, were never compared."""
    other = other_form(domain)
    got = _presented_certificate(other)
    status, covered = got.pop("status"), _covers(other, got["names"])
    outcome = ("covers" if covered else "missing_variant") if status == "ok" else \
        status if status in ("expired", "untrusted") else None
    return {**got, "outcome": outcome, "missing": [other] if outcome == "missing_variant" else []}


def check_redirecting_cert(domain):
    """4.1.24: the certificate of the audited domain when it redirects to
    another one. The rest of the audit reads the domain it lands on, so a
    broken certificate on the one people type went unseen.

    outcome: "valid", "expired", "untrusted", "no_match", "no_https", or
    None when it couldn't be told."""
    got = _presented_certificate(domain)
    status, covered = got.pop("status"), _covers(domain, got["names"])
    outcome = ("valid" if covered else "no_match") if status == "ok" else \
        status if status in ("expired", "untrusted", "no_https") else None
    return {**got, "outcome": outcome}


# ── Versioned library detection (default mode) ────────────────────────────────
# Pulls (library, version) pairs from the captured HTML body. Runs by default:
# the body is already in hand from check_redirect, the regexes match in the
# first few KB so the 256KB cap doesn't bite, and the matches are version-
# string-anchored (not generic substring matches), so a bot-challenge page
# can't false-positive — it doesn't contain "/jquery-3.6.0.min.js" in its
# body unless the real page also serves jQuery.
#
# Detection layers, in priority order (first match wins per library):
#   1. Inline comment banners — most reliable: /*! jQuery v3.6.0 */ comes
#      verbatim from the library's own header. Operators almost never strip
#      these.
#   2. Asset URL filenames — script src and link href: jquery-3.6.0.min.js,
#      bootstrap.4.6.2.min.css, font-awesome/4.7.0/css/. Highly reliable but
#      can be evaded by renaming bundled assets.
#   3. Framework-specific markers — ng-version="17.0.5" attribute (modern
#      Angular), <meta name=generator content="WordPress 6.4.2"> (CMSes).
#   4. Query-string version stamps — ?ver=6.4.2 on /wp-includes/ paths.
#      WordPress-specific.
#
# Each match is run through _annotate_library_eol() which consults
# LIBRARY_EOL (loaded from library_eol.json at import time) to attach an
# eol_status and human-readable message when applicable. Libraries not in
# the EOL table are reported with version only, no annotation.

# Library detection regexes. Each pattern captures (version) in group 1.
# Some libraries appear twice (URL pattern + comment-banner pattern); the
# detector dedupes, keeping whichever match has the more specific version
# string (longer = usually more specific, e.g. "3.6.0" > "3.6").
#
# 2.9.0 expansion: ~70 additional libraries beyond the original 11. New
# patterns favour the modern CDN @-version syntax (lib@1.2.3/) since
# unpkg/jsdelivr/cdnjs have largely standardized on it, plus traditional
# filename forms (lib-1.2.3.min.js) and inline banners. Each detected
# library that has a corresponding entry in library_eol.json gets EOL
# annotation; the rest report version-only. We deliberately did NOT add
# patterns for libraries that:
#   - have no version exposed in static HTML (Webpack/Parcel/Rollup runtimes,
#     Babel polyfill when bundled, Bower-managed deps, ASP.NET .axd handlers,
#     SharePoint init.js / sp.js, Bing Maps, Google Charts loader, PayPal
#     SDK, reCAPTCHA, Turnstile, jsbn, HeadJS),
#   - are compiled away (Svelte, SvelteKit, Marko, Pug, Jade),
#   - are framework-emitted plugin bundles redundant with a parent CMS
#     detection (Drupal behaviors / jQuery Once, WordPress wp-emoji /
#     wp-util, Magento Knockout/Prototype/RequireJS variants),
#   - are Node-only (jsonwebtoken),
#   - or are already covered transitively (jQuery UI Datepicker,
#     SharePoint .axd handlers, Sencha Ext JS = Ext JS, MUI = Material UI 5+).
# 4.1.69: WordPress plugins that write their own version in a comment. (?ver= on
# a plugin's files is often WordPress's version, so it isn't read as one.)
_COMMENT_VERSIONS = [
    ("Yoast SEO", re.compile(r"<!-- This site is optimized with the Yoast SEO (?:Premium )?plugin v(\d{1,3}(?:\.\d{1,3}){1,3})\b", re.IGNORECASE)),
    ("All in One SEO", re.compile(r"<!-- All in One SEO (?:Pro )?(\d{1,3}(?:\.\d{1,3}){1,4})\b", re.IGNORECASE)),
    ("MonsterInsights", re.compile(r"<!-- [^>]{0,60}MonsterInsights (?:Pro )?plugin v(\d{1,3}(?:\.\d{1,3}){1,3})\b", re.IGNORECASE)),
]

# 4.1.17: what a CMS writes in <meta name="generator" content="...">, matched
# from the start of the content. TYPO3 printed its version there through the
# 7.x line ("TYPO3 6.2 CMS"); later releases print "TYPO3 CMS" with none.
_GENERATOR_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("wordpress", re.compile(r"WordPress\s+(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("drupal",    re.compile(r"Drupal\s+(\d+)", re.IGNORECASE)),
    ("joomla",    re.compile(r"Joomla!?\s+(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("typo3",     re.compile(r"TYPO3\s+(\d+\.\d+(?:\.\d+)?)\s+CMS", re.IGNORECASE)),
    ("mediawiki", re.compile(r"MediaWiki\s+(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("discourse", re.compile(r"Discourse\s+(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("concrete-cms", re.compile(r"concrete(?:5|\s?CMS)\s*-?\s*(\d+\.\d+(?:\.\d+)*)", re.IGNORECASE)),       # 4.1.69
]

# 4.1.69: Drupal 8 and later put the exact release in the address of each of
# their own scripts ("/core/misc/drupal.js?v=10.6.9"), where the generator tag
# gives only "Drupal 10". Under core/assets/vendor, the number is the
# library's own.
_DRUPAL_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("drupal", re.compile(r"/core/(?:misc|modules|themes)/[\w./-]{1,200}\.js\?v=(\d{1,2}\.\d{1,2}\.\d{1,3})(?=[\"'&\s])", re.IGNORECASE)),
    ("jquery", re.compile(r"/core/assets/vendor/jquery/jquery(?:\.min)?\.js\?v=(\d\.\d{1,2}\.\d{1,2})(?=[\"'&\s])", re.IGNORECASE)),
]

# 4.1.49: the copies WordPress itself ships, whose version is in ?ver=. Only
# from its own folder, and only numbers the library has used: a site can put
# its own number there. "1.12.4-wp" is WordPress's build of 1.12.4.
_WP_VER = r"\.js\?(?:[^\"'\s<>]*?&(?:amp;|#0?38;)?)?ver="
_WORDPRESS_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("jquery",     re.compile(r"/wp-includes/js/jquery/jquery(?:\.min)?" + _WP_VER
                              + r"(1\.\d{1,2}\.\d|[23]\.\d\.\d|4\.[0-2]\.\d)(?:-wp)?(?=[\"'&\s])", re.IGNORECASE)),
    ("underscore", re.compile(r"/wp-includes/js/underscore(?:\.min)?" + _WP_VER
                              + r"(1\.\d{1,2}\.\d{1,2})(?=[\"'&\s])", re.IGNORECASE)),
]

_LIB_PATTERNS: list[tuple[str, re.Pattern]] = [
    # ── Original 11 (unchanged from 2.8.0) ──
    # Asset URL filenames
    ("jquery",       re.compile(r'/jquery[-./](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                re.IGNORECASE)),
    ("jquery",       re.compile(r'/jquery@(\d+\.\d+(?:\.\d+)?)/',                                 re.IGNORECASE)),  # 2.9.0: jsdelivr @-form
    ("jquery",       re.compile(r'/(?:libs/)?jquery/(\d+\.\d+(?:\.\d+)?)/jquery',                 re.IGNORECASE)),  # 2.9.0: cdnjs / Google CDN form
    # 4.1.23: the version is read whole (?+), and may be followed by a word:
    # "/bootstrap-4.3.1-dist/", the folder Bootstrap downloads as, read as 4.3.
    ("jquery-ui",    re.compile(r'/jquery[-.]ui[-./](\d+\.\d+(?:\.\d+)?+)[-_/.]',                 re.IGNORECASE)),
    ("jquery-ui",    re.compile(r'/jqueryui/(\d+\.\d+(?:\.\d+)?)/',                               re.IGNORECASE)),  # Google CDN style
    ("jquery-ui",    re.compile(r'/jquery-ui@(\d+\.\d+(?:\.\d+)?)/',                              re.IGNORECASE)),  # 2.9.0: jsdelivr @-form
    ("bootstrap",    re.compile(r'/bootstrap[-./](\d+\.\d+(?:\.\d+)?+)[-_/.]',                    re.IGNORECASE)),
    ("bootstrap",    re.compile(r'/bootstrap@(\d+\.\d+(?:\.\d+)?)/',                              re.IGNORECASE)),  # 2.9.0: jsdelivr @-form
    ("font-awesome", re.compile(r'/font[-]?awesome[-./](\d+\.\d+(?:\.\d+)?+)[-_/.]',              re.IGNORECASE)),
    ("font-awesome", re.compile(r'/fontawesome/(\d+\.\d+(?:\.\d+)?)/',                            re.IGNORECASE)),
    ("font-awesome", re.compile(r'/font-?awesome@(\d+\.\d+(?:\.\d+)?)/',                          re.IGNORECASE)),  # 2.9.0: jsdelivr @-form
    ("modernizr",    re.compile(r'/modernizr[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',              re.IGNORECASE)),
    ("moment",       re.compile(r'/moment[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                 re.IGNORECASE)),

    # Inline banners
    ("jquery",       re.compile(r'/\*!?\s*jQuery\s+(?:JavaScript Library\s+)?v?(\d+\.\d+(?:\.\d+)?)', re.IGNORECASE)),
    ("jquery-ui",    re.compile(r'/\*!?\s*jQuery UI\s+(?:-\s+)?v?(\d+\.\d+(?:\.\d+)?)',           re.IGNORECASE)),
    ("bootstrap",    re.compile(r'/\*!?\s*Bootstrap\s+v?(\d+\.\d+(?:\.\d+)?)',                    re.IGNORECASE)),
    ("font-awesome", re.compile(r'/\*!?\s*Font Awesome\s+(?:Free\s+|Pro\s+)?(\d+\.\d+(?:\.\d+)?)', re.IGNORECASE)),
    ("modernizr",    re.compile(r'/\*!?\s*Modernizr\s+(\d+\.\d+(?:\.\d+)?)',                      re.IGNORECASE)),
    ("moment",       re.compile(r'/\*!?\s*Moment\.js\s*(?:-\s+)?(\d+\.\d+(?:\.\d+)?)',            re.IGNORECASE)),

    # Framework-specific markers
    ("angular",      re.compile(r'\bng-version=["\'](\d+\.\d+(?:\.\d+)?)',                        re.IGNORECASE)),

    # AngularJS — distinct project from modern Angular. Filename-based since
    # the ng-version attribute is modern-Angular-only.
    ("angularjs",    re.compile(r'/angular[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                re.IGNORECASE)),

    # ── 2.9.0 additions ──

    # ── Frameworks & meta-frameworks (modern) ──
    # Vue 2 detection note: Vue 2 ships with no ng-version-equivalent attribute,
    # so we rely on filenames and CDN paths. A vue.runtime.global.2.7.16.js
    # filename or /vue@2.7.16/ CDN path is the typical tell.
    ("vue",          re.compile(r'/vue@(\d+\.\d+(?:\.\d+)?)/',                                    re.IGNORECASE)),
    ("vue",          re.compile(r'/vue[-.](?:global\.|runtime\.|esm\.)*(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js', re.IGNORECASE)),
    ("vue",          re.compile(r'/\*!?\s*Vue\.js\s+v(\d+\.\d+(?:\.\d+)?)',                       re.IGNORECASE)),
    ("vuetify",      re.compile(r'/vuetify@(\d+\.\d+(?:\.\d+)?)/',                                re.IGNORECASE)),
    ("vuetify",      re.compile(r'/vuetify[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.(?:js|css)',        re.IGNORECASE)),
    ("vuetify",      re.compile(r'/\*!?\s*Vuetify\s+v(\d+\.\d+(?:\.\d+)?)',                       re.IGNORECASE)),
    ("react",        re.compile(r'/react@(\d+\.\d+(?:\.\d+)?)/',                                  re.IGNORECASE)),
    ("react",        re.compile(r'/react(?:-dom)?[-.](?:production\.min\.|development\.)?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js', re.IGNORECASE)),
    ("preact",       re.compile(r'/preact@(\d+\.\d+(?:\.\d+)?)/',                                 re.IGNORECASE)),
    ("ember",        re.compile(r'/ember[-.](\d+\.\d+(?:\.\d+)?)(?:\.(?:debug|prod))?(?:\.min)?\.js', re.IGNORECASE)),
    ("ember",        re.compile(r'/\*!?\s*Ember\s*-\s*(\d+\.\d+(?:\.\d+)?)',                      re.IGNORECASE)),
    ("backbone",     re.compile(r'/backbone[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',               re.IGNORECASE)),
    ("backbone",     re.compile(r'/\*!?\s*Backbone\.js\s+(\d+\.\d+(?:\.\d+)?)',                   re.IGNORECASE)),
    ("underscore",   re.compile(r'/underscore[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',             re.IGNORECASE)),
    ("knockout",     re.compile(r'/knockout[-.](\d+\.\d+(?:\.\d+)?)(?:\.(?:debug|min))?\.js',     re.IGNORECASE)),
    ("polymer",      re.compile(r'/polymer@(\d+\.\d+(?:\.\d+)?)/',                                re.IGNORECASE)),
    ("polymer",      re.compile(r'/polymer[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.(?:js|html)',       re.IGNORECASE)),
    ("lit",          re.compile(r'/lit@(\d+\.\d+(?:\.\d+)?)/',                                    re.IGNORECASE)),
    ("alpinejs",     re.compile(r'/alpinejs@(\d+\.\d+(?:\.\d+)?)/',                               re.IGNORECASE)),
    ("alpinejs",     re.compile(r'/alpine[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                 re.IGNORECASE)),
    ("alpinejs",     re.compile(r'/alpine(?:\.?js)?/v?(\d+\.\d+\.\d+)/',                          re.IGNORECASE)),  # 4.1.49: a folder, as on cdnjs
    ("htmx",         re.compile(r'/htmx\.org@(\d+\.\d+(?:\.\d+)?)/',                              re.IGNORECASE)),
    ("htmx",         re.compile(r'/\*!?\s*htmx\s+v(\d+\.\d+(?:\.\d+)?)',                          re.IGNORECASE)),
    ("mithril",      re.compile(r'/mithril@(\d+\.\d+(?:\.\d+)?)/',                                re.IGNORECASE)),
    ("aurelia",      re.compile(r'/aurelia[-.](?:bootstrapper[-.])?(\d+\.\d+(?:\.\d+)?)/',        re.IGNORECASE)),
    ("marionette",   re.compile(r'/backbone\.marionette[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',   re.IGNORECASE)),
    ("marionette",   re.compile(r'/\*!?\s*Marionette\.JS\s+v(\d+\.\d+(?:\.\d+)?)',                re.IGNORECASE)),
    ("canjs",        re.compile(r'/canjs@(\d+\.\d+(?:\.\d+)?)/',                                  re.IGNORECASE)),

    # ── AngularJS-era / pre-jQuery-era libraries (mostly EOL) ──
    ("mootools",     re.compile(r'/mootools(?:-(?:core|more))?[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js', re.IGNORECASE)),
    ("mootools",     re.compile(r'/\*!?\s*MooTools(?:\.(?:Core|More))?\s+(?:[\d.]+\s+)?(\d+\.\d+(?:\.\d+)?)', re.IGNORECASE)),
    ("prototype",    re.compile(r'/prototype[-.](\d+\.\d+(?:\.\d+)?(?:\.\d+)?)(?:\.min)?\.js',    re.IGNORECASE)),
    ("prototype",    re.compile(r'Prototype JavaScript framework,?\s*version\s+(\d+\.\d+(?:\.\d+)?(?:\.\d+)?)', re.IGNORECASE)),
    ("scriptaculous",re.compile(r'/scriptaculous[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',          re.IGNORECASE)),
    ("yui",          re.compile(r'/yui/(\d+\.\d+(?:\.\d+)?)/build/',                              re.IGNORECASE)),
    ("yui",          re.compile(r'/\*!?\s*YUI\s+(\d+\.\d+(?:\.\d+)?)',                            re.IGNORECASE)),
    ("zepto",        re.compile(r'/zepto[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                  re.IGNORECASE)),
    ("cash",         re.compile(r'/cash[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                   re.IGNORECASE)),
    ("dojo",         re.compile(r'/dojo/(\d+\.\d+(?:\.\d+)?)/dojo\.js',                           re.IGNORECASE)),
    ("ext",          re.compile(r'/ext(?:js)?[-.](\d+\.\d+(?:\.\d+)?)(?:[/.])',                   re.IGNORECASE)),
    ("ext",          re.compile(r'/ext(?:js)?/(\d+\.\d+(?:\.\d+)?)/',                             re.IGNORECASE)),

    # ── jQuery family (plugins worth detecting separately) ──
    ("jquery-mobile",re.compile(r'/jquery\.mobile[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.(?:js|css)', re.IGNORECASE)),
    ("jquery-migrate",re.compile(r'/jquery[-.]migrate[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',     re.IGNORECASE)),
    ("jquery-migrate",re.compile(r'/\*!?\s*jQuery Migrate\s+(?:-\s+)?v?(\d+\.\d+(?:\.\d+)?)',     re.IGNORECASE)),

    # ── Adobe Flash era (dead) ──
    ("swfobject",    re.compile(r'/swfobject[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',              re.IGNORECASE)),

    # ── UI component libraries ──
    ("bulma",        re.compile(r'/bulma@(\d+\.\d+(?:\.\d+)?)/',                                  re.IGNORECASE)),
    ("foundation",   re.compile(r'/foundation[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.(?:js|css)',     re.IGNORECASE)),
    ("materialize",  re.compile(r'/materialize[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.(?:js|css)',    re.IGNORECASE)),
    ("uikit",        re.compile(r'/uikit[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.(?:js|css)',          re.IGNORECASE)),
    ("uikit",        re.compile(r'/\*!?\s*UIkit\s+(\d+\.\d+(?:\.\d+)?)',                          re.IGNORECASE)),
    ("semantic-ui",  re.compile(r'/semantic-ui[-.@](\d+\.\d+(?:\.\d+)?)/',                        re.IGNORECASE)),
    ("fomantic-ui",  re.compile(r'/fomantic-ui@(\d+\.\d+(?:\.\d+)?)/',                            re.IGNORECASE)),
    ("skeleton",     re.compile(r'/skeleton[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.css',              re.IGNORECASE)),
    ("pure",         re.compile(r'/pure@(\d+\.\d+(?:\.\d+)?)/',                                   re.IGNORECASE)),
    ("milligram",    re.compile(r'/milligram@(\d+\.\d+(?:\.\d+)?)/',                              re.IGNORECASE)),
    ("tailwindcss",  re.compile(r'/tailwindcss@(\d+\.\d+(?:\.\d+)?)/',                            re.IGNORECASE)),
    ("ant-design",   re.compile(r'/antd@(\d+\.\d+(?:\.\d+)?)/',                                   re.IGNORECASE)),
    ("element-ui",   re.compile(r'/element-ui@(\d+\.\d+(?:\.\d+)?)/',                             re.IGNORECASE)),
    ("element-ui",   re.compile(r'/element-ui/lib/index\.js\?ver=(\d+\.\d+(?:\.\d+)?)',           re.IGNORECASE)),
    ("element-plus", re.compile(r'/element-plus@(\d+\.\d+(?:\.\d+)?)/',                           re.IGNORECASE)),
    ("material-ui",  re.compile(r'/@material-ui/core@(\d+\.\d+(?:\.\d+)?)/',                      re.IGNORECASE)),
    ("material-ui",  re.compile(r'/material-ui@(\d+\.\d+(?:\.\d+)?)/',                            re.IGNORECASE)),
    ("mui",          re.compile(r'/@mui/material@(\d+\.\d+(?:\.\d+)?)/',                          re.IGNORECASE)),
    ("material-components-web", re.compile(r'/material-components-web@(\d+\.\d+(?:\.\d+)?)/',     re.IGNORECASE)),
    ("primeng",      re.compile(r'/primeng@(\d+\.\d+(?:\.\d+)?)/',                                re.IGNORECASE)),
    ("primereact",   re.compile(r'/primereact@(\d+\.\d+(?:\.\d+)?)/',                             re.IGNORECASE)),
    ("primevue",     re.compile(r'/primevue@(\d+\.\d+(?:\.\d+)?)/',                               re.IGNORECASE)),
    ("primeui",      re.compile(r'/primeui@(\d+\.\d+(?:\.\d+)?)/',                                re.IGNORECASE)),
    ("onsenui",      re.compile(r'/onsenui@(\d+\.\d+(?:\.\d+)?)/',                                re.IGNORECASE)),
    ("framework7",   re.compile(r'/framework7@(\d+\.\d+(?:\.\d+)?)/',                             re.IGNORECASE)),
    ("ionic",        re.compile(r'/@ionic/core@(\d+\.\d+(?:\.\d+)?)/',                            re.IGNORECASE)),
    ("ionic",        re.compile(r'/ionic[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.(?:js|css)',          re.IGNORECASE)),
    ("quasar",       re.compile(r'/quasar@(\d+\.\d+(?:\.\d+)?)/',                                 re.IGNORECASE)),
    ("kendo-ui",     re.compile(r'/kendo-ui[-.](?:ver)?(\d+\.\d+(?:\.\d+)?)/',                    re.IGNORECASE)),
    ("devextreme",   re.compile(r'/devextreme[-.](\d+\.\d+(?:\.\d+)?)/',                          re.IGNORECASE)),
    ("jqwidgets",    re.compile(r'/jqwidgets[-.]ver(\d+\.\d+(?:\.\d+)?)/',                        re.IGNORECASE)),
    ("wijmo",        re.compile(r'/wijmo[-.](\d+\.\d+(?:\.\d+)?)/',                               re.IGNORECASE)),
    ("syncfusion",   re.compile(r'/ej2/(\d+\.\d+(?:\.\d+)?)/',                                    re.IGNORECASE)),

    # ── Charting / visualization ──
    ("chart.js",     re.compile(r'/chart\.js@(\d+\.\d+(?:\.\d+)?)/',                              re.IGNORECASE)),
    ("chart.js",     re.compile(r'/Chart[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                  re.IGNORECASE)),
    ("d3",           re.compile(r'/d3@(\d+\.\d+(?:\.\d+)?)/',                                     re.IGNORECASE)),
    ("d3",           re.compile(r'/d3[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                     re.IGNORECASE)),
    ("highcharts",   re.compile(r'/highcharts/(\d+\.\d+(?:\.\d+)?)/',                             re.IGNORECASE)),
    ("highstock",    re.compile(r'/highstock/(\d+\.\d+(?:\.\d+)?)/',                              re.IGNORECASE)),
    ("highmaps",     re.compile(r'/highmaps/(\d+\.\d+(?:\.\d+)?)/',                               re.IGNORECASE)),
    ("plotly.js",    re.compile(r'/plotly\.js@(\d+\.\d+(?:\.\d+)?)/',                             re.IGNORECASE)),
    ("plotly.js",    re.compile(r'/plotly[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                 re.IGNORECASE)),
    ("echarts",      re.compile(r'/echarts@(\d+\.\d+(?:\.\d+)?)/',                                re.IGNORECASE)),
    ("c3",           re.compile(r'/c3[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                     re.IGNORECASE)),
    ("nvd3",         re.compile(r'/nv\.d3[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                 re.IGNORECASE)),
    ("chartist",     re.compile(r'/chartist[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.(?:js|css)',       re.IGNORECASE)),
    ("vega",         re.compile(r'/vega@(\d+\.\d+(?:\.\d+)?)/',                                   re.IGNORECASE)),
    ("vega-lite",    re.compile(r'/vega-lite@(\d+\.\d+(?:\.\d+)?)/',                              re.IGNORECASE)),
    ("morris",       re.compile(r'/morris[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                 re.IGNORECASE)),
    ("dygraphs",     re.compile(r'/dygraph[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                re.IGNORECASE)),
    ("amcharts",     re.compile(r'/amcharts/(\d+\.\d+(?:\.\d+)?)/',                               re.IGNORECASE)),
    ("amcharts",     re.compile(r'/@amcharts/amcharts(?:\d+)?@(\d+\.\d+(?:\.\d+)?)/',             re.IGNORECASE)),
    ("flot",         re.compile(r'/flot[-.](\d+\.\d+(?:\.\d+)?)/',                                re.IGNORECASE)),
    ("jqplot",       re.compile(r'/jqplot[-.](\d+\.\d+(?:\.\d+)?)/',                              re.IGNORECASE)),
    ("raphael",      re.compile(r'/raphael[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                re.IGNORECASE)),

    # ── Editors ──
    ("ckeditor",     re.compile(r'/ckeditor/(\d+\.\d+(?:\.\d+)?)/ckeditor\.js',                   re.IGNORECASE)),
    ("ckeditor",     re.compile(r'/ckeditor5/(\d+\.\d+(?:\.\d+)?)/',                              re.IGNORECASE)),
    ("tinymce",      re.compile(r'/tinymce/(\d+\.\d+(?:\.\d+)?)/',                                re.IGNORECASE)),
    ("tinymce",      re.compile(r'/\*!?\s*TinyMCE\s+version\s+(\d+\.\d+(?:\.\d+)?)',              re.IGNORECASE)),
    ("quill",        re.compile(r'/quill@(\d+\.\d+(?:\.\d+)?)/',                                  re.IGNORECASE)),
    ("monaco-editor",re.compile(r'/monaco-editor@(\d+\.\d+(?:\.\d+)?)/',                          re.IGNORECASE)),
    ("ace",          re.compile(r'/ace-builds@(\d+\.\d+(?:\.\d+)?)/',                             re.IGNORECASE)),
    ("ace",          re.compile(r'/ace[-.](\d+\.\d+(?:\.\d+)?)/',                                 re.IGNORECASE)),
    ("codemirror",   re.compile(r'/codemirror@(\d+\.\d+(?:\.\d+)?)/',                             re.IGNORECASE)),
    ("codemirror",   re.compile(r'/codemirror[-.](\d+\.\d+(?:\.\d+)?)/',                          re.IGNORECASE)),
    ("summernote",   re.compile(r'/summernote[-.](\d+\.\d+(?:\.\d+)?)/',                          re.IGNORECASE)),
    ("froala",       re.compile(r'/froala_editor@(\d+\.\d+(?:\.\d+)?)/',                          re.IGNORECASE)),
    ("froala",       re.compile(r'/froala-editor[-.](\d+\.\d+(?:\.\d+)?)/',                       re.IGNORECASE)),

    # ── Sliders / carousels / lightboxes ──
    ("slick",        re.compile(r'/slick[-.](\d+\.\d+(?:\.\d+)?)/',                               re.IGNORECASE)),
    ("slick",        re.compile(r'/\*!?\s*Slick\s+(\d+\.\d+(?:\.\d+)?)',                          re.IGNORECASE)),
    ("swiper",       re.compile(r'/swiper@(\d+\.\d+(?:\.\d+)?)/',                                 re.IGNORECASE)),
    ("swiper",       re.compile(r'/\*!?\s*Swiper\s+(\d+\.\d+(?:\.\d+)?)',                         re.IGNORECASE)),
    ("owl-carousel", re.compile(r'/OwlCarousel\d?[-.](\d+\.\d+(?:\.\d+)?)/',                      re.IGNORECASE)),
    ("bxslider",     re.compile(r'/jquery\.bxslider[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',       re.IGNORECASE)),
    ("flexslider",   re.compile(r'/flexslider[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',             re.IGNORECASE)),
    ("lightbox2",    re.compile(r'/lightbox2[-.](\d+\.\d+(?:\.\d+)?)/',                           re.IGNORECASE)),
    ("magnific-popup", re.compile(r'/magnific-popup[-.](\d+\.\d+(?:\.\d+)?)/',                    re.IGNORECASE)),
    ("photoswipe",   re.compile(r'/photoswipe@(\d+\.\d+(?:\.\d+)?)/',                             re.IGNORECASE)),
    ("fancybox",     re.compile(r'/fancybox/(\d+\.\d+(?:\.\d+)?)/',                               re.IGNORECASE)),
    ("fancybox",     re.compile(r'/fancybox@(\d+\.\d+(?:\.\d+)?)/',                               re.IGNORECASE)),
    ("colorbox",     re.compile(r'/jquery\.colorbox[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',       re.IGNORECASE)),

    # ── Form / picker / validation ──
    ("select2",      re.compile(r'/select2[-.](\d+\.\d+(?:\.\d+)?)/',                             re.IGNORECASE)),
    ("select2",      re.compile(r'/\*!?\s*Select2\s+(\d+\.\d+(?:\.\d+)?)',                        re.IGNORECASE)),
    ("chosen",       re.compile(r'/chosen[-.](\d+\.\d+(?:\.\d+)?)/',                              re.IGNORECASE)),
    ("flatpickr",    re.compile(r'/flatpickr@(\d+\.\d+(?:\.\d+)?)/',                              re.IGNORECASE)),
    ("bootstrap-datepicker", re.compile(r'/bootstrap-datepicker[-.](\d+\.\d+(?:\.\d+)?)/',        re.IGNORECASE)),
    ("pikaday",      re.compile(r'/pikaday@(\d+\.\d+(?:\.\d+)?)/',                                re.IGNORECASE)),
    ("daterangepicker", re.compile(r'/daterangepicker@(\d+\.\d+(?:\.\d+)?)/',                     re.IGNORECASE)),
    ("nouislider",   re.compile(r'/nouislider@(\d+\.\d+(?:\.\d+)?)/',                             re.IGNORECASE)),
    ("nouislider",   re.compile(r'/\*!?\s*noUiSlider\s*-\s*(\d+\.\d+(?:\.\d+)?)',                 re.IGNORECASE)),
    ("ion-rangeslider", re.compile(r'/ion\.rangeSlider[-.](\d+\.\d+(?:\.\d+)?)/',                 re.IGNORECASE)),
    ("inputmask",    re.compile(r'/inputmask@(\d+\.\d+(?:\.\d+)?)/',                              re.IGNORECASE)),
    ("inputmask",    re.compile(r'/\*!?\s*Inputmask\s+(\d+\.\d+(?:\.\d+)?)',                      re.IGNORECASE)),
    ("cleave.js",    re.compile(r'/cleave\.js@(\d+\.\d+(?:\.\d+)?)/',                             re.IGNORECASE)),
    ("parsley",      re.compile(r'/parsley@(\d+\.\d+(?:\.\d+)?)/',                                re.IGNORECASE)),
    ("jquery-validate", re.compile(r'/\*!?\s*jQuery Validation Plugin\s+v(\d+\.\d+(?:\.\d+)?)',   re.IGNORECASE)),
    ("typeahead",    re.compile(r'/typeahead\.js@(\d+\.\d+(?:\.\d+)?)/',                          re.IGNORECASE)),
    ("typeahead",    re.compile(r'/\*!?\s*typeahead\.js\s+(\d+\.\d+(?:\.\d+)?)',                  re.IGNORECASE)),

    # ── Animation / utility / data ──
    ("gsap",         re.compile(r'/gsap@(\d+\.\d+(?:\.\d+)?)/',                                   re.IGNORECASE)),
    ("gsap",         re.compile(r'/\*!?\s*GSAP\s+(\d+\.\d+(?:\.\d+)?)',                           re.IGNORECASE)),
    ("velocity",     re.compile(r'/velocity@(\d+\.\d+(?:\.\d+)?)/',                               re.IGNORECASE)),
    ("velocity",     re.compile(r'VelocityJS\.org\s*\((\d+\.\d+(?:\.\d+)?)\)',                    re.IGNORECASE)),
    ("anime.js",     re.compile(r'/animejs@(\d+\.\d+(?:\.\d+)?)/',                                re.IGNORECASE)),
    ("anime.js",     re.compile(r'/\*!?\s*anime\.js\s+v(\d+\.\d+(?:\.\d+)?)',                     re.IGNORECASE)),
    ("wow",          re.compile(r'/wow[-.](\d+\.\d+(?:\.\d+)?)/',                                 re.IGNORECASE)),
    ("wow",          re.compile(r'/\*!?\s*WOW\s*-\s*v(\d+\.\d+(?:\.\d+)?)',                       re.IGNORECASE)),
    ("aos",          re.compile(r'/aos@(\d+\.\d+(?:\.\d+)?)/',                                    re.IGNORECASE)),
    ("aos",          re.compile(r'/\*!?\s*AOS\s*-\s*(\d+\.\d+(?:\.\d+)?)',                        re.IGNORECASE)),
    # Three.js uses an 'r' prefix (r161) so we also accept that form.
    ("three.js",     re.compile(r'/three\.js@(\d+\.\d+(?:\.\d+)?)/',                              re.IGNORECASE)),
    ("three.js",     re.compile(r'/\*!?\s*three\.js\s+r(\d+)',                                    re.IGNORECASE)),
    ("lodash",       re.compile(r'/lodash@(\d+\.\d+(?:\.\d+)?)/',                                 re.IGNORECASE)),
    ("lodash",       re.compile(r'/lodash[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                 re.IGNORECASE)),
    ("ramda",        re.compile(r'/ramda@(\d+\.\d+(?:\.\d+)?)/',                                  re.IGNORECASE)),
    ("ramda",        re.compile(r'/\*!?\s*Ramda\s+v(\d+\.\d+(?:\.\d+)?)',                         re.IGNORECASE)),
    ("date-fns",     re.compile(r'/date-fns@(\d+\.\d+(?:\.\d+)?)/',                               re.IGNORECASE)),
    ("dayjs",        re.compile(r'/dayjs@(\d+\.\d+(?:\.\d+)?)/',                                  re.IGNORECASE)),
    ("luxon",        re.compile(r'/luxon@(\d+\.\d+(?:\.\d+)?)/',                                  re.IGNORECASE)),
    ("moment-timezone", re.compile(r'/moment-timezone(?:-with-data)?[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js', re.IGNORECASE)),
    ("crypto-js",    re.compile(r'/crypto-js@(\d+\.\d+(?:\.\d+)?)/',                              re.IGNORECASE)),
    ("lazyload",     re.compile(r'/vanilla-lazyload@(\d+\.\d+(?:\.\d+)?)/',                       re.IGNORECASE)),
    ("imagesloaded", re.compile(r'/imagesloaded@(\d+\.\d+(?:\.\d+)?)/',                           re.IGNORECASE)),
    ("masonry",      re.compile(r'/masonry@(\d+\.\d+(?:\.\d+)?)/',                                re.IGNORECASE)),
    ("masonry",      re.compile(r'/\*!?\s*Masonry\s+v(\d+\.\d+(?:\.\d+)?)',                       re.IGNORECASE)),
    ("isotope",      re.compile(r'/isotope[-.](\d+\.\d+(?:\.\d+)?)/',                             re.IGNORECASE)),

    # ── File upload ──
    ("dropzone",     re.compile(r'/dropzone@(\d+\.\d+(?:\.\d+)?)/',                               re.IGNORECASE)),
    ("dropzone",     re.compile(r'/\*!?\s*Dropzone\s+(?:Version\s+)?(\d+\.\d+(?:\.\d+)?)',        re.IGNORECASE)),
    ("plupload",     re.compile(r'/plupload[-.](\d+\.\d+(?:\.\d+)?)/',                            re.IGNORECASE)),
    ("fine-uploader",re.compile(r'/fine-uploader[-.](\d+\.\d+(?:\.\d+)?)/',                       re.IGNORECASE)),
    ("filepond",     re.compile(r'/filepond@(\d+\.\d+(?:\.\d+)?)/',                               re.IGNORECASE)),
    ("uppy",         re.compile(r'/uppy@(\d+\.\d+(?:\.\d+)?)/',                                   re.IGNORECASE)),
    ("uppy",         re.compile(r'/uppy[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                   re.IGNORECASE)),
    ("blueimp-fileupload", re.compile(r'/jquery\.fileupload[-.](\d+\.\d+(?:\.\d+)?)/',            re.IGNORECASE)),

    # ── Templating ──
    ("mustache",     re.compile(r'/mustache\.js@(\d+\.\d+(?:\.\d+)?)/',                           re.IGNORECASE)),
    ("mustache",     re.compile(r'/\*!?\s*mustache\.js\s*-\s*(\d+\.\d+(?:\.\d+)?)',               re.IGNORECASE)),
    ("handlebars",   re.compile(r'/handlebars[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',             re.IGNORECASE)),
    ("handlebars",   re.compile(r'/\*!?\s*Handlebars\.js\s+(\d+\.\d+(?:\.\d+)?)',                 re.IGNORECASE)),
    ("hogan",        re.compile(r'/hogan[-.](\d+\.\d+(?:\.\d+)?)/',                               re.IGNORECASE)),
    ("ejs",          re.compile(r'/ejs@(\d+\.\d+(?:\.\d+)?)/',                                    re.IGNORECASE)),
    ("nunjucks",     re.compile(r'/nunjucks@(\d+\.\d+(?:\.\d+)?)/',                               re.IGNORECASE)),
    ("dot",          re.compile(r'/dot[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                    re.IGNORECASE)),
    ("dustjs",       re.compile(r'/dust(?:-full)?[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',         re.IGNORECASE)),
    ("jsrender",     re.compile(r'/jsrender@(\d+\.\d+(?:\.\d+)?)/',                               re.IGNORECASE)),
    ("jsrender",     re.compile(r'/\*!?\s*JsRender\s+v(\d+\.\d+(?:\.\d+)?)',                      re.IGNORECASE)),
    ("i18next",      re.compile(r'/i18next@(\d+\.\d+(?:\.\d+)?)/',                                re.IGNORECASE)),
    ("globalize",    re.compile(r'/globalize@(\d+\.\d+(?:\.\d+)?)/',                              re.IGNORECASE)),

    # ── Maps ──
    ("leaflet",      re.compile(r'/leaflet@(\d+\.\d+(?:\.\d+)?)/',                                re.IGNORECASE)),
    ("leaflet",      re.compile(r'/\*!?\s*Leaflet\s+(\d+\.\d+(?:\.\d+)?)',                        re.IGNORECASE)),
    ("openlayers",   re.compile(r'/openlayers@(\d+\.\d+(?:\.\d+)?)/',                             re.IGNORECASE)),
    ("openlayers",   re.compile(r'/\*!?\s*OpenLayers\s+(\d+\.\d+(?:\.\d+)?)',                     re.IGNORECASE)),
    ("mapbox-gl",    re.compile(r'/mapbox-gl@(\d+\.\d+(?:\.\d+)?)/',                              re.IGNORECASE)),
    ("cesium",       re.compile(r'/cesium@(\d+\.\d+(?:\.\d+)?)/',                                 re.IGNORECASE)),
    ("arcgis",       re.compile(r'/arcgis/(\d+\.\d+(?:\.\d+)?)/init\.js',                         re.IGNORECASE)),
    ("google-maps",  re.compile(r'maps/api/js\?[^"\'?]*\bv=(\d+(?:\.\d+)?)',                      re.IGNORECASE)),

    # ── Auth / SDK ──
    ("firebase",     re.compile(r'/firebasejs/(\d+\.\d+(?:\.\d+)?)/',                             re.IGNORECASE)),
    ("firebase",     re.compile(r'/firebase@(\d+\.\d+(?:\.\d+)?)/',                               re.IGNORECASE)),
    ("stripe",       re.compile(r'js\.stripe\.com/v(\d+)/',                                       re.IGNORECASE)),
    ("auth0.js",     re.compile(r'/auth0[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                  re.IGNORECASE)),
    ("auth0.js",     re.compile(r'/auth0@(\d+\.\d+(?:\.\d+)?)/',                                  re.IGNORECASE)),
    ("msal",         re.compile(r'/msal/(\d+\.\d+(?:\.\d+)?)/',                                   re.IGNORECASE)),
    ("msal",         re.compile(r'/@azure/msal-browser@(\d+\.\d+(?:\.\d+)?)/',                    re.IGNORECASE)),
    ("oidc-client",  re.compile(r'/oidc-client@(\d+\.\d+(?:\.\d+)?)/',                            re.IGNORECASE)),
    ("oidc-client-ts", re.compile(r'/oidc-client-ts@(\d+\.\d+(?:\.\d+)?)/',                       re.IGNORECASE)),
    ("keycloak",     re.compile(r'/keycloak\.js\?[^"\'?]*version=(\d+\.\d+(?:\.\d+)?)',            re.IGNORECASE)),
    ("jose",         re.compile(r'/jose@(\d+\.\d+(?:\.\d+)?)/',                                   re.IGNORECASE)),
    ("jsrsasign",    re.compile(r'/jsrsasign@(\d+\.\d+(?:\.\d+)?)/',                              re.IGNORECASE)),
    ("jsrsasign",    re.compile(r'/\*!?\s*jsrsasign\s+(\d+\.\d+(?:\.\d+)?)',                      re.IGNORECASE)),
    ("sjcl",         re.compile(r'/sjcl[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                   re.IGNORECASE)),
    ("node-forge",   re.compile(r'/node-forge@(\d+\.\d+(?:\.\d+)?)/',                             re.IGNORECASE)),
    ("signalr",      re.compile(r'/signalr@(\d+\.\d+(?:\.\d+)?)/',                                re.IGNORECASE)),
    ("signalr",      re.compile(r'/signalr[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                re.IGNORECASE)),

    # ── Networking / async ──
    ("axios",        re.compile(r'/axios@(\d+\.\d+(?:\.\d+)?)/',                                  re.IGNORECASE)),
    ("axios",        re.compile(r'/\*!?\s*Axios\s+v(\d+\.\d+(?:\.\d+)?)',                         re.IGNORECASE)),
    ("socket.io",    re.compile(r'/socket\.io@(\d+\.\d+(?:\.\d+)?)/',                             re.IGNORECASE)),
    ("sockjs",       re.compile(r'/sockjs@(\d+\.\d+(?:\.\d+)?)/',                                 re.IGNORECASE)),
    ("qs",           re.compile(r'/qs@(\d+\.\d+(?:\.\d+)?)/',                                     re.IGNORECASE)),
    ("uri.js",       re.compile(r'/URI[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                    re.IGNORECASE)),
    ("umbrella",     re.compile(r'/umbrella[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',               re.IGNORECASE)),

    # ── Module loaders / build runtimes (only the ones that actually expose
    # a version in static HTML; webpack/parcel/rollup runtimes do not) ──
    ("requirejs",    re.compile(r'/require[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                re.IGNORECASE)),
    ("requirejs",    re.compile(r'/\*!?\s*RequireJS\s+(\d+\.\d+(?:\.\d+)?)',                      re.IGNORECASE)),
    ("systemjs",     re.compile(r'/systemjs@(\d+\.\d+(?:\.\d+)?)/',                               re.IGNORECASE)),
    ("seajs",        re.compile(r'/sea[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                    re.IGNORECASE)),
    ("labjs",        re.compile(r'/LAB[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                    re.IGNORECASE)),
    ("yepnope",      re.compile(r'/yepnope[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                re.IGNORECASE)),

    # ── Polyfills (CDN-loaded only) ──
    ("core-js",      re.compile(r'/core-js(?:-bundle)?@(\d+\.\d+(?:\.\d+)?)/',                    re.IGNORECASE)),
    ("regenerator-runtime", re.compile(r'/regenerator-runtime@(\d+\.\d+(?:\.\d+)?)/',             re.IGNORECASE)),
    ("babel-polyfill", re.compile(r'/babel-polyfill[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',       re.IGNORECASE)),
    ("whatwg-fetch", re.compile(r'/whatwg-fetch@(\d+\.\d+(?:\.\d+)?)/',                           re.IGNORECASE)),
    ("whatwg-fetch", re.compile(r'/fetch[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                  re.IGNORECASE)),
    ("intl",         re.compile(r'/Intl[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js',                   re.IGNORECASE)),
    ("js-joda",      re.compile(r'/@js-joda/core@(\d+\.\d+(?:\.\d+)?)/',                          re.IGNORECASE)),

    # ── WordPress plugin ?ver= detection (not WP core, but valuable) ──
    # WooCommerce ships its own ?ver= on plugin assets; we capture it as a
    # WooCommerce version even though it's the plugin version, not core.
    ("woocommerce",  re.compile(r'/wp-content/plugins/woocommerce/[^"\'?]{0,300}\?ver=(\d+\.\d+(?:\.\d+)?)', re.IGNORECASE)),
]


# ── Date-driven EOL judgement (schema v2) ─────────────────────────────────────
# One judge for all three data files (library_eol.json, tech_eol.json,
# os_eol.json). Each entry carries a 'releases' map of release cycle →
# {"eol": "YYYY-MM-DD" | true | null}. The verdict comes from comparing that
# date with TODAY, so a release goes end-of-life on its own when its date
# passes — nobody has to remember to bump a floor. The files are refreshed
# from endoflife.date by tools/update_eol_data.py; nothing is fetched at
# audit time.

_NUM_VERSION_RE = re.compile(r"\d+(?:\.\d+)*")


def _eol_today() -> str:
    """Today's date (UTC) as an ISO string. ISO dates compare correctly as
    plain strings, which keeps the judge free of date parsing."""
    return datetime.now(timezone.utc).date().isoformat()


def _vnum(version) -> str:
    """Leading dotted-numeric part of a version string.
    '1.0.2k-fips' → '1.0.2', '8.1.2-1ubuntu2.14' → '8.1.2', 'v5.16.3' → '5.16.3'."""
    m = _NUM_VERSION_RE.search(str(version or ""))
    return m.group(0) if m else ""


def _vtuple(version) -> tuple:
    num = _vnum(version)
    return tuple(int(p) for p in num.split(".")) if num else ()


def _row_is_eol(row, today: str) -> bool:
    eol = (row or {}).get("eol")
    return eol is True or (isinstance(eol, str) and eol <= today)


def _eol_judge(entry, version, today=None, ignore_gate=False) -> dict:
    """Judge one detected version against one data-file entry.

    Returns {"status": "eol" | "ok" | "unknown", "reason": ..., ...}. On
    "eol" the dict may also carry: cycle, date (ISO), latest, last_release,
    last_version, extended (paid-support end date), ref_cycle.

    Order of evidence:
      1. 'retired'          — whole project discontinued; every version is EOL.
      2. no version known   — EOL only if EVERY tracked release is EOL.
      3. 'never_flag'       — cycles that must not be judged (IIS 10.0 spans
                              four Windows Server releases).
      4. 'only_flag_below'  — distro-backported products; cycles at or above
                              the gate are not judged (see tech_eol.json).
      5. exact cycle        — longest dotted prefix of the version that is a
                              key in 'releases'; its date decides.
      6. 'min_supported'    — static floor on hand-curated entries.
      7. older than tracked — the nearest tracked cycle above this version is
                              itself EOL, so this older one is too.
    Anything else is 'ok' (newer than everything tracked, or past the floor)
    or 'unknown' (cannot place it).
    """
    if not isinstance(entry, dict):
        return {"status": "unknown", "reason": "no_data"}
    today = today or _eol_today()
    releases = entry.get("releases") or {}

    retired = entry.get("retired")
    if retired is True or (isinstance(retired, str) and retired <= today):
        out = {"status": "eol", "reason": "retired"}
        if isinstance(retired, str):
            out["date"] = retired
        return out

    num = _vnum(version)
    if not num:
        rows = [r for r in releases.values() if isinstance(r, dict)]
        if rows and all(_row_is_eol(r, today) for r in rows):
            dates = [r["eol"] for r in rows if isinstance(r.get("eol"), str)]
            out = {"status": "eol", "reason": "all_releases"}
            if dates:
                out["date"] = max(dates)
            return out
        return {"status": "unknown", "reason": "no_version"}

    vt = _vtuple(num)
    parts = num.split(".")

    cycle = None
    for n in range(len(parts), 0, -1):
        key = ".".join(parts[:n])
        if key in releases:
            cycle = key
            break

    if cycle is not None and cycle in (entry.get("never_flag") or []):
        return {"status": "ok", "reason": "never_flag", "cycle": cycle}

    gate = _vtuple(entry.get("only_flag_below"))
    if gate and not ignore_gate and vt[:len(gate)] >= gate:
        return {"status": "unknown", "reason": "vendor_maintained", "cycle": cycle}

    if cycle is not None:
        row = releases[cycle] or {}
        if _row_is_eol(row, today):
            out = {"status": "eol", "reason": "cycle", "cycle": cycle}
            if isinstance(row.get("eol"), str):
                out["date"] = row["eol"]
            for k in ("latest", "last_release", "last_version", "extended"):
                if row.get(k):
                    out[k] = row[k]
            return out
        return {"status": "ok", "reason": "supported", "cycle": cycle,
                "date": row.get("eol") if isinstance(row.get("eol"), str) else None}

    floor = _vtuple(entry.get("min_supported"))
    if floor and vt[:len(floor)] < floor:
        return {"status": "eol", "reason": "below_floor",
                "floor": str(entry.get("min_supported"))}

    tracked = sorted((_vtuple(k), k) for k in releases
                     if _NUM_VERSION_RE.fullmatch(str(k)))
    above = [(ct, k) for ct, k in tracked if vt[:len(ct)] < ct]
    if above:
        ct, k = above[0]
        row = releases[k] or {}
        if _row_is_eol(row, today):
            out = {"status": "eol", "reason": "older_than", "ref_cycle": k}
            if isinstance(row.get("eol"), str):
                out["date"] = row["eol"]
            return out
        return {"status": "unknown", "reason": "untracked"}
    if tracked or floor:
        return {"status": "ok", "reason": "newer_than_tracked"}
    return {"status": "unknown", "reason": "untracked"}


def _eol_phrase(j: dict, version: str = "") -> str:
    """Short human phrase for an 'eol' judgement, without the product name
    (callers put the name in front). Used as eol_message."""
    reason = j.get("reason")
    date = j.get("date")
    if reason == "retired":
        return (f"project end of life since {date}" if date
                else "project discontinued by its maintainers")
    if reason == "all_releases":
        return (f"every release is end of life (the last on {date})" if date
                else "every release is end of life")
    if reason == "below_floor":
        return f"below the oldest supported release ({j.get('floor')})"
    if reason == "older_than":
        ref = j.get("ref_cycle")
        return (f"older than {ref}, which reached end of life {date}" if date
                else f"older than {ref}, which is end of life")
    cycle = j.get("cycle") or ""
    label = f"{cycle}.x" if cycle and "." not in cycle else cycle
    if date:
        return f"{label} end of life since {date}".strip()
    bits = []
    if j.get("last_version"):
        bits.append(f"last release {j['last_version']}")
    if j.get("last_release"):
        bits.append(j["last_release"] if bits else f"last release {j['last_release']}")
    tail = f"; {', '.join(bits)}" if bits else ""
    return f"{label} end of life{tail}".strip()


def _eol_data_age_days(data: dict):
    """Days since a data file was generated, or None if it carries no date."""
    stamp = (data or {}).get("_generated_on") or (data or {}).get("_verified_on")
    try:
        then = datetime.strptime(stamp, "%Y-%m-%d").date()
    except (TypeError, ValueError):
        return None
    return (datetime.now(timezone.utc).date() - then).days


# Releases already in the data files expire on schedule without any refresh,
# but releases published AFTER the last refresh are unknown and are reported
# as supported. Say so in the log once the data is old enough to matter.
EOL_DATA_STALE_DAYS = 180
for _name, _data in (("library_eol.json", LIBRARY_EOL), ("tech_eol.json", TECH_EOL),
                     ("os_eol.json", OS_EOL)):
    _age = _eol_data_age_days(_data)
    if _age is not None and _age > EOL_DATA_STALE_DAYS:
        logging.getLogger(__name__).warning(
            "%s was generated %d days ago; run tools/update_eol_data.py to "
            "pick up new releases", _name, _age)


def _annotate_library_eol(library: str, version: str, today=None) -> dict:
    """Look up EOL status for a detected library + version.

    Returns a dict with at least {library, version, eol_status}. eol_status
    is 'unknown' when the library is not in library_eol.json (version is
    reported with no judgement), 'eol', or 'ok'. On 'eol' it also carries
    eol_message, and eol_last_release / eol_last_version when known.
    """
    out = {"library": library, "version": version}
    entry = LIBRARY_EOL.get(library)
    if not isinstance(entry, dict):
        out["eol_status"] = "unknown"
        return out
    if entry.get("name"):
        out["name"] = entry["name"]

    j = _eol_judge(entry, version, today)
    if j["status"] == "eol":
        out["eol_status"] = "eol"
        out["eol_message"] = _eol_phrase(j, version)
        if j.get("date"):
            out["eol_last_release"] = j["date"]
        elif j.get("last_release"):
            out["eol_last_release"] = j["last_release"]
        last_version = j.get("last_version") or j.get("latest")
        if last_version:
            out["eol_last_version"] = last_version
        if entry.get("retired_reason") and j.get("reason") == "retired":
            out["eol_reason"] = entry["retired_reason"]
        if entry.get("source"):
            out["eol_source"] = entry["source"]
    elif j["status"] == "ok":
        out["eol_status"] = "ok"
    else:
        # In the file but this version cannot be placed. Report it as in
        # support rather than "not in EOL database", which would be untrue.
        out["eol_status"] = "ok"
    return out


_MAX_COPIES = 5                     # versions of one library listed from a page


def check_versioned_libraries(html: str, generator_header: str = "", files=None) -> dict:
    """Detect versioned client-side libraries in static HTML, and the site
    software its generator tag names. generator_header: the X-Generator header,
    which says the same on sites that leave the tag out (4.1.69).
    files: check_site_files' "libraries", read inside the site's own files (4.1.70).

    Returns:
      {
        "libraries": [
          {"library": "jquery", "version": "1.12.4", "eol_status": "eol",
           "eol_message": "jquery 1.x — last release 1.12.4 2016-05-20",
           "eol_last_release": "2016-05-20", "eol_last_version": "1.12.4"},
          {"library": "wordpress", "version": "6.4.2", "eol_status": "ok"},
          ...
        ],
        "any_eol": True/False,
      }

    Pure CPU on the supplied html string — no network I/O. Safe to call from
    multiple worker threads. Returns {"libraries": [], "any_eol": False} when
    html is empty or no patterns match.
    """
    if not html and not files:
        return {"libraries": [], "any_eol": False}
    html = html or ""

    # Run every pattern, collect (library, version) pairs. Several patterns
    # can match one library: "3.6" beside "3.6.4" is the same copy, less
    # exactly named, and is dropped. 4.1.23: two different versions are two
    # copies, and each is listed. Before, only the one with the longest
    # version text was, so an old copy beside a new one could go unseen.
    raw_hits: dict[str, list[str]] = {}

    def _hit(library, version):
        kept = raw_hits.setdefault(library, [])
        if not any(v == version or v.startswith(version + ".") for v in kept) and len(kept) < _MAX_COPIES:
            kept[:] = [v for v in kept if not version.startswith(v + ".")] + [version]

    for library, pattern in _LIB_PATTERNS:
        for match in pattern.finditer(html):
            _hit(library, match.group(1))
    for content in [*page_tags.meta(html, "generator"), str(generator_header or "")[:300]]:
        for library, pattern in _GENERATOR_PATTERNS:
            if match := pattern.match(content.lstrip()):
                _hit(library, match.group(1))
    # WordPress fixes flaws in the jQuery 1.x it ships and keeps the number:
    # the 1.12.4 in WordPress 4.9.26 has the CVE-2019-11358 fix, and the one in
    # 4.9.8 doesn't. So that copy is end of life, but its flaws aren't known.
    elsewhere = {("jquery", v) for v in raw_hits.get("jquery", ())}
    patched = set()
    for library, pattern in _WORDPRESS_PATTERNS:
        for match in pattern.finditer(html):
            _hit(library, match.group(1))
            if library == "jquery" and match.group(1).startswith("1."):
                patched.add((library, match.group(1)))
    # 4.1.70: Drupal does the same: SA-CORE-2020-002 fixed the jQuery 3.5.0
    # flaws in the older jQuery that Drupal 7, 8.7 and 8.8 ship.
    for library, pattern in _DRUPAL_PATTERNS:
        for match in pattern.finditer(html):
            _hit(library, match.group(1))
            if library == "jquery":
                patched.add((library, match.group(1)))
    # 4.1.70: and versions read inside the site's own files. A style sheet has a
    # library's version but not its flaws, which are in the script.
    where, parts = {}, []
    on_page = {(lib, ver) for lib, versions in raw_hits.items() for ver in versions}
    for x in files or ():
        library, version = _OUR_NAMES.get(x["library"], x["library"]), x["version"]
        if library in _LIBRARY_PARTS:
            if not x.get("eol_only"):
                parts.append((library, version))
                where.setdefault((library, version), x["file"])
            continue
        _hit(library, version)
        where.setdefault((library, version), x["file"])
        if x.get("eol_only"):
            patched.add((library, version))
        else:
            elsewhere.add((library, version))

    copies = [(lib, ver) for lib in sorted(raw_hits) for ver in sorted(raw_hits[lib], key=_version_parts)]
    libraries = [_annotate_library_eol(lib, ver) for lib, ver in copies]
    for item in libraries:
        copy = (item["library"], item["version"])
        if copy in where and copy not in on_page:
            item["file"] = where[copy]
    any_eol = any(item.get("eol_status") == "eol" for item in libraries)
    vulnerable = check_vulnerable_libraries(html, [c for c in copies if c not in patched - elsewhere] + parts)
    named = {(_retire_name(*c), c[1]): f for c, f in where.items() if c not in on_page}
    for item in vulnerable["libraries"]:
        if (item["library"], item["version"]) in named:
            item["file"] = named[(item["library"], item["version"])]
    return {"libraries": libraries, "any_eol": any_eol, "vulnerable": vulnerable}


# ── Known-vulnerable libraries (3.5.25) ──────────────────────────────────────
# library_vulns.json is built from retire.js by tools/update_vuln_data.py.
# Versions come from two places, both already in hand: the libraries the
# patterns above found, and retire.js's own patterns matched against each
# <script src> address. 4.1.70: a deep audit adds a third, the inside of the
# site's own scripts and style sheets (check_site_files).

# 3.5.70: CISA's Known Exploited Vulnerabilities, with the affected version
# ranges of the server software whose version we read (tools/update_kev_data.py).
_KEV_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "kev.json")
with open(_KEV_PATH, encoding="utf-8") as _f:
    KEV = json.load(_f)

# 4.1.60: FIRST's Exploit Prediction Scoring System: how likely each library
# vulnerability is to be exploited in the next 30 days (tools/update_epss_data.py).
_EPSS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "epss.json")
with open(_EPSS_PATH, encoding="utf-8") as _f:
    EPSS = json.load(_f)


def exploit_chance(cves):
    """4.1.60: "about 36%", "under 3%" or "over 96%" for the likeliest of `cves` to be
    exploited in the next 30 days, or None when EPSS scores none of them."""
    known = [EPSS["scores"][c] for c in cves or [] if c in EPSS["scores"]]
    # A stored score is within 2 points of the day's (see the tool).
    top = max(known, default=None)
    return None if top is None else "under 3%" if top < 2 else "over 96%" if top > 97 else f"about {top}%"


_LIBRARY_VULNS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "library_vulns.json")
with open(_LIBRARY_VULNS_PATH, encoding="utf-8") as _f:
    LIBRARY_VULNS = json.load(_f)["libraries"]
_RETIRE_VERSION = r"[0-9][0-9.a-z_\-]+"
_VULN_EXTRACTORS = [
    (name, kind, re.compile(p.replace("§§version§§", _RETIRE_VERSION), re.I))
    for name, lib in LIBRARY_VULNS.items() for kind in ("uri", "filename") for p in lib.get(kind) or []
]
# Our detector's names that retire.js spells differently.
_RETIRE_NAMES = {
    "angular": "@angular/core", "backbone": "backbone.js", "blueimp-fileupload": "blueimp-file-upload",
    "ext": "ExtJS", "jquery-validate": "jquery-validation", "moment": "moment.js",
    "mustache": "mustache.js", "prototype": "prototypejs", "three.js": "threejs", "tinymce": "tinyMCE",
    "underscore": "underscore.js", "yui": "YUI",
}
_OUR_NAMES = {theirs: ours for ours, theirs in _RETIRE_NAMES.items()}
_LIBRARY_PARTS = {"jquery-ui-autocomplete", "jquery-ui-dialog", "jquery-ui-tooltip"}    # with their own flaws, in jQuery UI
# 4.1.70: (library, text to look for, pattern) for the inside of a file.
_CONTENT_PATTERNS = [(name, text, re.compile(p.replace("§§version§§", _RETIRE_VERSION)))
                     for name, lib in LIBRARY_VULNS.items() for text, p in lib.get("content") or []]
# lodash.min.js up to 4.17.15 fits none of retire.js's patterns.
_CONTENT_PATTERNS.append(("lodash", "bind bindKey curry curryRight partial partialRight", re.compile(
    r'\.VERSION="(\d+\.\d+\.\d+)",\w{1,3}\("bind bindKey curry')))
_ICONS = ("font-awesome", "Font Awesome", re.compile(                    # 4.1.71: the style sheet or the script
    r"/\*!\s*(?:\*\s*)?Font Awesome (?:Free |Pro )?(\d+\.\d+\.\d+)(?: by @(?:davegandy|fontawesome)|\s+\*\s+the iconic font)"))
_CONTENT_PATTERNS.append(_ICONS)
_STYLE_PATTERNS = [("bootstrap", "getbootstrap.com", re.compile(r"Bootstrap\s+v(\d+\.\d+\.\d+)\s+\(https?://getbootstrap\.com")), _ICONS]
# jQuery UI's flaws are in its date picker, positioning and checkbox parts, so
# a file with only its small widget base, which many plugins include, has none.
_JQUERY_UI_FLAWED_RE = re.compile(r"(?<!fn)\.datepicker\s*=\s*new\b|ui\.checkboxradio")
_CONTENT_AROUND = 9000                  # how far from the text its version can be; the longest pattern spans 8,000
_CONTENT_TIMES = 3                      # places tried for one pattern in one file


def libraries_in_file(text, style=False):
    """4.1.70: the (library, version) pairs a script or style sheet contains, by
    retire.js's names. A pattern is tried only near its own fixed text, so a
    large file costs little and no pattern runs over all of it."""
    out = {}
    for name, literal, rx in _STYLE_PATTERNS if style else _CONTENT_PATTERNS:
        at = text.find(literal)
        for _ in range(_CONTENT_TIMES):
            if at < 0:
                break
            end = at + _CONTENT_AROUND
            for m in rx.finditer(text, max(0, at - _CONTENT_AROUND), end):
                version = _clean_version(m.group(1))
                if re.match(r"\d+\.\d", version):
                    out[(name, version)] = True
            at = text.find(literal, end)
    return list(out)


# 4.1.17: enough for any real page. Each script address is matched against
# every pattern, so a page listing a million of them mustn't decide the cost.
_MAX_SCRIPTS = 1000
_MAX_SCRIPT_ADDRESS = 2048


def _script_addresses(html):
    """The distinct addresses in the page's <script src=...> tags (or
    data-src, for scripts loaded later), in page order."""
    out = {}
    for a in page_tags.tags(html, "script"):
        src = ((a.get("src") or a.get("data-src") or "").split() or [""])[0]
        if src:
            out[src[:_MAX_SCRIPT_ADDRESS]] = None
            if len(out) >= _MAX_SCRIPTS:
                break
    return list(out)


_VULN_SEVERITY = {"critical": "high", "high": "high", "medium": "medium", "low": "low"}
_SEV_ORDER = {"low": 1, "medium": 2, "high": 3}


_PRERELEASE = re.compile(r"(?:alpha|beta|rc|pre|preview|dev|next|canary|nightly|snapshot|milestone|[abm])(?:\d|$)")


def _version_parts(v):
    out = []
    for part in re.split(r"[.\-+]", str(v).lower()):
        m = re.match(r"(\d*)(.*)", part)
        num, rest = m.group(1), m.group(2)
        # 4.1.23: only a pre-release word makes a version older than its
        # number. "3.5.0-custom", "4.7.8.runtime" and "2.29.4-with-locales"
        # name a build of that release.
        if rest and not _PRERELEASE.match(rest):
            if not num:
                break
            rest = ""
        out.append((int(num) if num else 0, 0 if rest else 1, rest))
    return out


def _version_cmp(a, b):
    """-1, 0 or 1. Numbers compare as numbers, missing parts count as 0
    (3.5 == 3.5.0), and a pre-release ("1.9.0b1", "2.0.0-rc1") sorts
    before its release."""
    pa, pb = _version_parts(a), _version_parts(b)
    n = max(len(pa), len(pb))
    pa += [(0, 1, "")] * (n - len(pa))
    pb += [(0, 1, "")] * (n - len(pb))
    return (pa > pb) - (pa < pb)


def _vuln_applies(version, vuln):
    if vuln.get("atOrAbove") and _version_cmp(version, vuln["atOrAbove"]) < 0:
        return False
    return _version_cmp(version, vuln["below"]) < 0


def _clean_version(v):
    """A version read from a file name, without build words: jquery-3.4.1.min.js
    and jquery-3.4.1.slim.min.js are 3.4.1."""
    v = re.sub(r"(?:[.\-_](?:min|slim|prod|production|dev|bundle|umd|esm|js))+$", "", str(v), flags=re.I)
    return v.rstrip(".-_")


def _retire_name(library, version):
    if library == "ckeditor":                 # CKEditor 5 restarted its numbering at 35
        try:
            return "ckeditor5" if int(str(version).split(".")[0]) >= 35 else "ckeditor"
        except ValueError:
            return "ckeditor"
    return _RETIRE_NAMES.get(library, library)


def check_vulnerable_libraries(html, detected=None):
    """Library versions on the page with known vulnerabilities.

    `detected` is [(library, version)] from check_versioned_libraries.
    Returns {"libraries": [{"library", "version", "worst", "vulnerabilities":
    [{"severity", "id", "cve", "summary", "url"}]}], "worst": severity or None,
    "clean": [{"library", "version"}] with no known vulnerability (4.1.69)}."""
    found = {}
    for lib, ver in detected or ():
        name = _retire_name(lib, ver)
        if name in LIBRARY_VULNS:
            found[(name, ver)] = True
    for src in _script_addresses(html):
        path = src.split("?", 1)[0].split("#", 1)[0]
        base = path.rsplit("/", 1)[-1]
        for name, kind, rx in _VULN_EXTRACTORS:
            m = rx.search(src if kind == "uri" else base)
            if m and m.groups() and m.group(1):
                ver = _clean_version(m.group(1))
                if re.match(r"\d", ver):
                    found[(name, ver)] = True
    out, clean = [], []
    for name, ver in sorted(found):
        hits = []
        for v in LIBRARY_VULNS[name]["vulnerabilities"]:
            try:
                applies = _vuln_applies(ver, v)
            except (TypeError, ValueError):
                applies = False
            if applies:
                hits.append({"severity": _VULN_SEVERITY.get(v.get("severity"), "medium"),
                             "id": v.get("id"), "cve": v.get("cve") or [],
                             "summary": v.get("summary"), "url": v.get("url")})
        if hits:
            hits.sort(key=lambda h: -_SEV_ORDER[h["severity"]])
            out.append({"library": name, "version": ver, "worst": hits[0]["severity"],
                        "vulnerabilities": hits})
        else:
            clean.append({"library": name, "version": ver})
    worst = max((x["worst"] for x in out), key=_SEV_ORDER.get, default=None)
    return {"libraries": out, "worst": worst, "clean": clean}


# ── Server-side software EOL detection ────────────────────────────────────────
# Reads software versions the server volunteers and judges them against
# tech_eol.json. No extra network I/O: every input was already captured by
# check_server_header and check_error_page.
#
#   Server: Apache/2.2.22 (Win32) mod_ssl/2.2.22 OpenSSL/1.0.1e PHP/5.4.16
#       → apache 2.2.22, openssl 1.0.1e, php 5.4.16 — all end of life
#   X-Powered-By: PHP/8.1.34            → php 8.1 (EOL 2025-12-31)
#   X-AspNet-Version: 2.0.50727         → asp.net 2.0
#   X-AspNetMvc-Version: 3.0            → asp.net-mvc 3
#   MicrosoftSharePointTeamServices: 15.0.0.4569 → SharePoint Server 2013
#   default 404 page footer "Apache Tomcat/7.0.76" → tomcat 7
#
# Distro packages are the hard part. Debian, Ubuntu and RHEL keep patching
# the nginx / OpenSSL / Python / PHP version they shipped for years after
# upstream drops it, and a "your nginx is end of life" finding on a fully
# patched Debian 12 box is wrong. Two guards keep that from happening:
#
#   * 'only_flag_below' in tech_eol.json — for products distros backport,
#     only cycles so old that every distro that shipped them is itself out
#     of support are judged. Lifted only on Windows builds ((Win32),
#     (Win64)), where no distro is backporting anything. A (Unix) source
#     build of Apache may still link the distro's patched OpenSSL, so the
#     gate stays on there.
#   * A PHP version carrying an Ubuntu/Debian package suffix
#     ("8.1.2-1ubuntu2.14") is judged by that distro release, not by
#     php.net. If the release is still supported the PHP is too.
#   * PHP behind a Server header naming RHEL or a rebuild (Rocky, Alma,
#     Oracle, CentOS Stream) is judged by Red Hat's Application Stream
#     retirement dates (tech_eol.json php.rhel_appstreams). "PHP/7.4.33"
#     on RHEL 8 is supported until 2029 even though php.net ended 7.4
#     in 2022.

# (tech key, pattern). Group 1 is the version as disclosed.
_TECH_VERSION_PATTERNS = [
    ("php",     re.compile(r"\bPHP/(\d+\.\d+(?:\.\d+)?[^\s,;()]*)", re.IGNORECASE)),
    ("apache",  re.compile(r"\bApache/(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("nginx",   re.compile(r"\bnginx/(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("openssl", re.compile(r"\bOpenSSL/(\d+\.\d+\.\d+[a-z]*)", re.IGNORECASE)),
    ("tomcat",  re.compile(r"\bApache[ -]Tomcat/(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("jetty",   re.compile(r"\bJetty\(v?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("python",  re.compile(r"\bC?Python/(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("ruby",    re.compile(r"\bRuby/(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("perl",    re.compile(r"\bPerl/v?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    # 3.5.9: in the Server or Via header.
    ("varnish", re.compile(r"\bVarnish/(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("squid",   re.compile(r"\bsquid/(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
]
_ASPNET_VERSION_RE = re.compile(r"^\s*(\d+\.\d+(?:\.\d+)*)")

# Banner annotations that rule out distro backporting — upstream's own
# lifecycle applies in full. Windows only; see the note above on (Unix).
_UPSTREAM_BUILD_RE = re.compile(r"\((?:Win32|Win64)\)", re.IGNORECASE)

# Techs whose 'only_flag_below' gate is lifted on an upstream build.
_GATED_TECHS = {"openssl", "python", "ruby", "perl"}

_PHP_UBUNTU_RELEASE_RE = re.compile(r"ubuntu\d*\.(\d\d\.\d\d)\b", re.IGNORECASE)
_PHP_DEBIAN_RELEASE_RE = re.compile(r"deb(\d+)u\d+", re.IGNORECASE)


def _php_distro_release(php_version: str):
    """Distro release implied by a packaged PHP version string, or None.

    'PHP/7.2.24-0ubuntu0.18.04.17' → ('ubuntu', '18.04')   release is literal
    'PHP/8.1.2-1ubuntu2.14'        → ('ubuntu', '22.04')   PHP 8.1 = 22.04's PHP
    'PHP/7.3.31-1~deb10u5'         → ('debian', '10')
    'PHP/8.1.34'                   → None                   not a distro string
    """
    v = php_version or ""
    low = v.lower()
    if "ubuntu" in low:
        m = _PHP_UBUNTU_RELEASE_RE.search(v)
        if m:
            return ("ubuntu", m.group(1))
        hints = ((OS_EOL.get("_package_hints") or {}).get("ubuntu") or {}).get("php") or {}
        mm = ".".join(_vnum(v).split(".")[:2])
        rel = hints.get(mm)
        return ("ubuntu", rel) if isinstance(rel, str) else None
    m = _PHP_DEBIAN_RELEASE_RE.search(v)
    if m:
        return ("debian", m.group(1))
    return None


# EL distros whose PHP follows Red Hat's Application Streams. CentOS Linux
# is left out: it is itself end of life, and the OS check says so.
_RHEL_PHP_OSES = {"rhel", "rocky-linux", "almalinux", "oracle-linux", "centos-stream"}


def _rhel_php_judgement(php_mm: str, banner: str, today=None):
    """Red Hat's verdict on a PHP major.minor, or None when it doesn't apply.

    Applies when `banner` (the Server header) names an EL distro and the PHP
    version is one Red Hat ships as an Application Stream. Returns
    ("ok", None, major) or ("eol", date, major); major may be None when the
    banner doesn't pin the RHEL release, in which case the PHP is treated
    as supported if any still-maintained RHEL major ships that stream —
    a wrong "end of life" is the costlier mistake.
    """
    os_key = None
    for paren in _DISTRO_PARENS_RE.finditer(banner or ""):
        inner = paren.group(1).lower()
        for tok, key, _fam in _DISTRO_TOKENS:
            if tok in inner:
                os_key = key
                break
        if os_key:
            break
    if os_key not in _RHEL_PHP_OSES:
        return None
    streams = (TECH_EOL.get("php") or {}).get("rhel_appstreams") or {}
    cands, _note = _infer_release_from_packages("el", banner)
    today = today or _eol_today()
    if len(cands) == 1 and isinstance(streams.get(cands[0]), dict):
        major = cands[0]
        date = streams[major].get(php_mm)
        if not date:
            return None                     # not a Red Hat stream: php.net decides
        os_j = _os_release_judgement("rhel", major, today)
        if os_j["status"] == "eol":
            return None                     # the RHEL major itself is over
        return ("ok", None, major) if date >= today else ("eol", date, major)
    dates = [v.get(php_mm) for k, v in streams.items() if not k.startswith("_") and isinstance(v, dict)]
    dates = [d for d in dates if d]
    if not dates:
        return None
    best = max(dates)
    return ("ok", None, None) if best >= today else ("eol", best, None)


def _os_release_judgement(os_key: str, release: str, today=None) -> dict:
    return _eol_judge(OS_EOL.get(os_key), release, today)


_OWA_BUILD_RE = re.compile(r"/owa/(?:auth/)?(\d{1,2}\.\d+\.\d+(?:\.\d+)?)/", re.IGNORECASE)


def _exchange_build(headers, body):
    """{"exchange_version", "exchange_version_source"} for one response.

    The X-OWA-Version header wins; otherwise the first build in an OWA
    resource path on the page. Both None when neither is there."""
    hdr = (headers.get("X-OWA-Version") or "").strip()
    if re.match(r"^\d{1,2}\.\d+\.\d+", hdr):
        return {"exchange_version": hdr, "exchange_version_source": "owa_header"}
    m = _OWA_BUILD_RE.search(body or "")
    if m:
        return {"exchange_version": m.group(1), "exchange_version_source": "owa_page"}
    return {"exchange_version": None, "exchange_version_source": None}


# Confluence and Jira (Server / Data Center) put their version in a meta
# tag on every page, the sign-in page included:
#   <meta name="ajs-version-number" content="7.19.16">
# Jira 7 and 8 also have <meta name="application-name" content="JIRA"
# data-name="jira" data-version="8.20.10"> and a footer "(v8.20.10#...".
# Atlassian Cloud pages carry build numbers like 1000.0.0, which are newer
# than every tracked release and so never judged.
_DOTTED_VERSION_RE = re.compile(r"\d+(?:\.\d+)+")
_JIRA_FOOTER_RE = re.compile(r"Atlassian Jira[^<(]{0,80}\(v(\d+(?:\.\d+)+)#", re.IGNORECASE)
_CONFLUENCE_MARKERS = re.compile(
    r"confluence-request-time|ajs-is-confluence-admin|com-atlassian-confluence|"
    r"confluence-base-url|Atlassian Confluence", re.IGNORECASE)
_JIRA_MARKERS = re.compile(
    r"""data-name=["']jira["']|content=["']JIRA["']|Atlassian Jira|jira\.webresources|ajs-jira-""",
    re.IGNORECASE)


def _atlassian_version(body):
    """{"atlassian_product", "atlassian_version"} for one page: "confluence"
    or "jira" and its version, or both None. Which product it is comes
    from markers only that product's pages carry; a version with neither
    (Bitbucket, Bamboo, a page that only links to Jira) is not reported."""
    none = {"atlassian_product": None, "atlassian_version": None}
    body = body or ""
    low = body.lower()
    if "ajs-" not in low and "jira" not in low and "confluence" not in low:
        return none
    conf = len(_CONFLUENCE_MARKERS.findall(body))
    jira = len(_JIRA_MARKERS.findall(body))
    if not conf and not jira:
        return none
    product = "confluence" if conf > jira else "jira"
    version = next((c for c in page_tags.meta(body, "ajs-version-number") if _DOTTED_VERSION_RE.fullmatch(c)), None)
    if version is None and product == "jira":
        named = (t.get("data-version", "") for t in page_tags.tags(body, "meta")
                 if t.get("data-name", "").lower() == "jira")
        m = next(filter(None, map(_DOTTED_VERSION_RE.match, named)), None)
        footer = None if m else _JIRA_FOOTER_RE.search(body)
        version = m.group(0) if m else footer.group(1) if footer else None
    if version is None:
        return none
    return {"atlassian_product": product, "atlassian_version": version}


# Grafana's sign-in page carries its startup data, with the version unless
# the admin set hide_version: window.grafanaBootData = {... "buildInfo":
# {"hideVersion":false, ... "version":"10.4.1", ...}}.
_GRAFANA_BUILD_RE = re.compile(r'"buildInfo"\s*:\s*\{[^{}]*?"version"\s*:\s*"(\d+\.\d+\.\d+)', re.IGNORECASE)
# Roundcube's page sets rcmail's environment, with the version as one
# number: "rcversion":10604 is 1.6.4 (major*10000 + minor*100 + patch).
_ROUNDCUBE_RE = re.compile(r'"rcversion"\s*:\s*(\d{5,6})\b')


def _grafana_version(body):
    body = body or ""
    if "grafanaBootData" not in body:
        return None
    m = _GRAFANA_BUILD_RE.search(body)
    return m.group(1) if m else None


def _roundcube_version(body):
    m = _ROUNDCUBE_RE.search(body or "")
    if not m:
        return None
    n = int(m.group(1))
    return f"{n // 10000}.{n // 100 % 100}.{n % 100}"


# BIND answers a CHAOS-class TXT query for version.bind with its version
# unless the operator set "version" to something else ("9.18.28-0ubuntu0.
# 22.04.1-Ubuntu", "9.11.4-P2-RedHat-9.11.4-26.P2.el7"). Anything else
# (a custom string, other DNS software, a refusal) is not reported.
_BIND_VERSION_RE = re.compile(r"^(9\.\d+\.\d+)(?:[-.+~_ ]|$)")


def _is_public_ip(addr):
    """Whether a nameserver address is public (the web service's rule,
    from netguard); the version.bind query is sent only to public ones."""
    from .netguard import is_public_address
    return is_public_address(addr)


def _nameserver_techs(ns_health, today=None):
    """End-of-life judgements for BIND versions the domain's nameservers
    gave for version.bind (3.5.9). One entry per version, naming the
    nameservers that gave it."""
    hosts_by_version = {}
    for host, raw in sorted(((ns_health or {}).get("versions") or {}).items()):
        m = _BIND_VERSION_RE.match((raw or "").strip())
        if m:
            hosts_by_version.setdefault(m.group(1), []).append(host)
    techs = []
    for version, hosts in sorted(hosts_by_version.items()):
        t = _annotate_tech_eol("bind", version, today)
        t["source"] = "version_bind"
        t["detail"] = ", ".join(hosts)
        techs.append(t)
    return techs


# Exim names its version in the SMTP greeting by default
# ("220 mx.example.com ESMTP Exim 4.96 Thu, 26 Nov 2026 ...").
_EXIM_BANNER_RE = re.compile(r"\bExim\s+(\d+\.\d+(?:\.\d+)*)\b")


def _mail_server_techs(starttls_mx, today=None):
    """End-of-life judgements for mail server software named in the
    greetings the deep STARTTLS probe received (3.5.4: Exim). One entry per
    version, naming the mail servers that sent it."""
    hosts_by_version = {}
    for host, res in ((starttls_mx or {}).get("results") or {}).items():
        m = _EXIM_BANNER_RE.search((res or {}).get("banner") or "")
        if m:
            hosts_by_version.setdefault(m.group(1), []).append(host)
    techs = []
    for version, hosts in sorted(hosts_by_version.items()):
        t = _annotate_tech_eol("exim", version, today)
        t["source"] = "smtp_banner"
        t["detail"] = ", ".join(hosts)
        techs.append(t)
    return techs


def _exchange_release(build: str):
    """Map an Exchange build to its release (Microsoft's build numbers).

    Major 8 = 2007, 14 = 2010, 15.0 = 2013, 15.1 = 2016. 15.2 is shared:
    Subscription Edition starts at build 15.2.2562, and every 2019 build
    is below it. Anything else returns None (not judged)."""
    m = re.match(r"^\s*(\d+)\.(\d+)\.(\d+)", build or "")
    if not m:
        return None
    major, minor, b = (int(x) for x in m.groups())
    if major == 8:
        return "2007"
    if major == 14:
        return "2010"
    if major == 15:
        if minor == 0:
            return "2013"
        if minor == 1:
            return "2016"
        if minor == 2:
            return "subscription" if b >= 2562 else "2019"
    return None


def _product_release_judgement(key, release, source, detail, today=None):
    """One judged entry for a product identified by its release year
    (SharePoint, Exchange), or None when tech_eol.json has no such row."""
    entry = TECH_EOL.get(key) or {}
    row = (entry.get("releases") or {}).get(release)
    if row is None:
        return None
    shown = {"subscription": "Subscription Edition"}.get(release, release)
    t = {"tech": key, "version": shown, "name": entry.get("name") or key,
         "source": source, "detail": detail}
    if _row_is_eol(row, today or _eol_today()):
        t["eol_status"] = "eol"
        date = row["eol"] if isinstance(row.get("eol"), str) else None
        t["eol_message"] = (f"end of life since {date}" if date else "end of life")
        if date:
            t["eol_last_release"] = date
        if entry.get("source"):
            t["eol_source"] = entry["source"]
    else:
        t["eol_status"] = "ok"
    return t


def _sharepoint_release(header_value: str):
    """Map a MicrosoftSharePointTeamServices value to a product year.

    The header is '<major>.0.0.<build>'. Majors 12/14/15 are one product each.
    Major 16 is shared by 2016, 2019, Subscription Edition and SharePoint
    Online; only the 2016 and 2019 build ranges are unambiguous, so any other
    major-16 build returns None (not judged).
    """
    m = re.match(r"^\s*(\d+)\.\d+\.\d+\.(\d+)", header_value or "")
    if not m:
        return None
    major, build = int(m.group(1)), int(m.group(2))
    if major == 12:
        return "2007"
    if major == 14:
        return "2010"
    if major == 15:
        return "2013"
    if major == 16:
        if 4000 <= build <= 9999:
            return "2016"
        if 10000 <= build <= 13999:
            return "2019"
    return None


def _annotate_tech_eol(tech: str, version: str, today=None, ignore_gate=False) -> dict:
    """Annotate one piece of disclosed server software against TECH_EOL.

    Returns {tech, version, eol_status} plus name, and on 'eol' also
    eol_message, eol_last_release (the EOL date) and eol_last_version.
    eol_status 'unknown' means "not judged" and is dropped by the caller.
    """
    out = {"tech": tech, "version": version}
    entry = TECH_EOL.get(tech)
    if not isinstance(entry, dict):
        out["eol_status"] = "unknown"
        return out
    out["name"] = entry.get("name") or tech

    j = _eol_judge(entry, version, today, ignore_gate=ignore_gate)
    out["eol_status"] = j["status"]
    if j["status"] == "eol":
        out["eol_message"] = _eol_phrase(j, version)
        if j.get("date"):
            out["eol_last_release"] = j["date"]
        elif j.get("last_release"):
            out["eol_last_release"] = j["last_release"]
        last_version = j.get("last_version") or j.get("latest")
        if last_version:
            out["eol_last_version"] = last_version
        if entry.get("source"):
            out["eol_source"] = entry["source"]
    return out


def _kev_ver(text):
    """A dotted version as ints, or None ("7.19.16" → (7, 19, 16))."""
    m = re.match(r"^\s*(\d+(?:\.\d+)*)", str(text or ""))
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def _cmp(a, b):
    """-1 / 0 / 1 comparing versions, or None when `a` is a shorter version
    equal to the start of `b` ("15.1.2507" against 15.1.2507.39): the
    missing part decides, so the answer isn't known."""
    for x, y in zip(a, b):
        if x != y:
            return -1 if x < y else 1
    if len(a) == len(b):
        return 0
    return None if len(a) < len(b) else (1 if any(a[len(b):]) else 0)


def _in_range(v, r):
    """True, False, or None (can't tell) for one range from kev.json."""
    to = lambda x: tuple(int(p) for p in x.split(".")) if isinstance(x, str) else x
    if "exact" in r:
        c = _cmp(v, to(r["exact"]))
        return None if c is None else c == 0
    if r.get("from") is not None:
        c = _cmp(v, to(r["from"]))
        if c is None or c < 0:
            return False if c is not None else None
    if r.get("below") is not None:
        c = _cmp(v, to(r["below"]))
        return None if c is None else c < 0
    if r.get("at_most") is not None:
        c = _cmp(v, to(r["at_most"]))
        return None if c is None else c <= 0
    return True


def _patched_line(key, version, fixed):
    """4.1.65: whether `version` is from an older release line than the
    `fixed` one and came out on the same day or later. Its maker had the fix
    by then: WordPress gives every line back to 4.7 its own release with it,
    while the CVE record names only the newest line's."""
    if key != "wordpress" or _vtuple(version)[:2] == _vtuple(fixed)[:2]:
        return False
    days = {_numbers(v): day for line in ((LATEST_RELEASES.get(key) or {}).get("releases") or {}).values() for v, day in line}
    out, fix = days.get(_numbers(version)), days.get(_numbers(fixed))
    return bool(out and fix and out >= fix)


def _kev_affected(key, version, affected, edition=None, cve=None):
    """Is `version` of product `key` inside a CVE record's affected ranges?

    Rules that keep patched versions out:
      - Exchange: each cumulative update has its own range, and a patched
        server on one update is still "below" the fix of a later one, so a
        build counts only against the range of its own update (the same
        first three numbers as the fixed build), and only with all four.
      - SharePoint: each edition has its own range; the build counts only
        against its edition's (the release year read from the version).
      - Several upper bounds with no lower bound (Atlassian's style): each
        applies only to its own release line (the same first two numbers).
      - Unknown (a shorter version that equals the fixed one's start): not
        counted."""
    v = _kev_ver(version)
    if not v:
        return False
    if key == "wordpress" and v[:2] < (4, 7) and cve == "CVE-2026-87902":
        return False                            # WordPress: 4.7.0 and later (the CVE record has no lower end)
    if key == "sharepoint" and len(v) == 4 and v[2] == 0:
        v = (v[0], v[1], v[3])                  # header 16.0.0.5508 → 16.0.5508
    for blk in affected:
        if key == "sharepoint" and blk.get("edition") != edition:
            continue
        ranges = blk.get("ranges") or []
        hit_ranges = [r for r in ranges if r.get("status") == "affected"]
        safe = [r for r in ranges if r.get("status") == "unaffected"]
        open_low = [r for r in hit_ranges if r.get("from") is None and ("below" in r or "at_most" in r)]
        trains = len(open_low) > 1
        for r in hit_ranges:
            bound = r.get("below") or r.get("at_most") or r.get("exact")
            b = tuple(int(x) for x in bound.split(".")) if isinstance(bound, str) else None
            if key == "exchange":
                if len(v) < 4 or not b or v[:3] != b[:3]:
                    continue
            elif key == "sharepoint":
                if b and len(b) >= 3 and _cmp(v[:3], b[:3]) == 0:
                    continue                    # same build as the fix: the revision decides
            elif trains and r in open_low and b and v[:2] != b[:2]:
                continue
            if _in_range(v, r) and not (r.get("below") and b and _patched_line(key, version, r["below"])):
                return True
        if blk.get("default") == "affected" and safe and not hit_ranges:
            results = [_in_range(v, r) for r in safe]
            if None not in results and not any(results):
                return True
    return False


_SHAREPOINT_EDITION = {"2010": "2010", "2013": "2013", "2016": "2016", "2019": "2019",
                       "Subscription Edition": "se"}


def kev_matches(results):
    """3.5.70: the versions we read that are inside the range of a
    vulnerability on CISA's Known Exploited Vulnerabilities list.

    {"hits": [{"kind": "server" | "library", "product", "version", "cve",
    "name", "added", "ransomware"}], "checked": [product names]}, or None
    when no version we can check was read. Server software comes from
    tech_eol (vendor-built products only, kev.json's "products") and the
    CMSes in versioned_libs; JavaScript libraries from the CVE numbers in
    their retire.js vulnerability data."""
    products = KEV.get("products") or {}
    cves = KEV.get("cves") or {}
    hits, checked = [], []
    for t in (results.get("tech_eol") or {}).get("techs") or []:
        key = t.get("tech")
        if key not in products:
            continue
        version = t.get("detail") if key in ("exchange", "sharepoint") else t.get("version")
        edition = _SHAREPOINT_EDITION.get(t.get("version")) if key == "sharepoint" else None
        label = f'{t.get("name") or key} {t.get("version")}' + (f" (build {t['detail']})" if key in ("exchange", "sharepoint") and t.get("detail") else "")
        checked.append(label)
        for e in products[key]:
            if _kev_affected(key, version, e.get("affected") or [], edition, cve=e.get("cve")):
                hits.append({"kind": "server", "product": label, "cve": e["cve"], "name": e.get("name"),
                             "added": e.get("added"), "ransomware": e.get("ransomware")})
    vl = results.get("versioned_libs") or {}
    for lib in vl.get("libraries") or []:
        key = lib.get("library")
        label = f'{lib.get("name") or key} {lib.get("version")}'
        if key in products:
            checked.append(label)
            for e in products[key]:
                if _kev_affected(key, lib.get("version"), e.get("affected") or [], cve=e.get("cve")):
                    hits.append({"kind": "server", "product": label, "cve": e["cve"], "name": e.get("name"),
                                 "added": e.get("added"), "ransomware": e.get("ransomware")})
        elif lib.get("version"):
            checked.append(label)
    for lib in (vl.get("vulnerable") or {}).get("libraries") or []:
        label = f'{lib.get("library")} {lib.get("version")}'
        for x in lib.get("vulnerabilities") or []:
            for cve in x.get("cve") or []:
                if cve in cves and not any(h["cve"] == cve and h["product"] == label for h in hits):
                    added, ransomware = cves[cve]
                    hits.append({"kind": "library", "product": label, "cve": cve, "name": x.get("summary"),
                                 "added": added, "ransomware": ransomware})
    if not checked and not hits:
        return None
    return {"hits": hits, "checked": checked}


def kev_outcome(results):
    """"server" (Critical), "library" (High), "none", or None."""
    m = kev_matches(results)
    if m is None:
        return None
    kinds = {h["kind"] for h in m["hits"]}
    return "server" if "server" in kinds else "library" if "library" in kinds else "none"


def check_tech_eol(server_header_result: dict, error_page_result: dict | None = None,
                   today=None, starttls_mx: dict | None = None, ns_health: dict | None = None,
                   mail_web: dict | None = None) -> dict:
    """Detect end-of-life server software from already-captured responses.

    Inputs are the dicts returned by check_server_header and (optionally)
    check_error_page. Pure CPU on strings already in hand.

    Returns:
      {
        "techs": [
          {"tech": "php", "name": "PHP", "version": "8.1.34",
           "eol_status": "eol", "eol_message": "8.1 end of life since 2025-12-31",
           "eol_last_release": "2025-12-31", "source": "x_powered_by"},
          ...
        ],
        "any_eol": True/False,
      }

    Only software that could be judged ('eol' or 'ok') is returned.

    starttls_mx (deep scans) adds the mail server software named in the
    SMTP greetings, which needs no web presence.
    """
    sh = server_header_result or {}
    ep = error_page_result or {}
    mail = [t for t in _mail_server_techs(starttls_mx, today) + _exchange_techs(mail_web, today) + _nameserver_techs(ns_health, today)
            if t.get("eol_status") in ("eol", "ok", "undetermined")]
    if sh.get("error") and not ep.get("banner"):
        return {"techs": mail, "any_eol": any(t.get("eol_status") == "eol" for t in mail)}

    srv    = sh.get("server") or ""
    xpb    = sh.get("x_powered_by") or ""
    banner = ep.get("banner") or ""
    # Priority order: the live response headers first, the error-page footer
    # last. First source to disclose a given product wins.
    sources = [("server_header", srv), ("x_powered_by", xpb), ("error_page", banner),
               ("via_header", sh.get("via") or "")]

    found: dict[str, tuple[str, str, str]] = {}   # tech → (version, source, text)
    for tech, pattern in _TECH_VERSION_PATTERNS:
        for source, text in sources:
            m = pattern.search(text) if text else None
            if m:
                found[tech] = (m.group(1), source, text)
                break

    techs = []
    for tech, (version, source, text) in sorted(found.items()):
        upstream_build = bool(_UPSTREAM_BUILD_RE.search(text))
        ignore_gate = tech in _GATED_TECHS and upstream_build

        if tech == "php":
            distro = _php_distro_release(version)
            if distro:
                # Distro-packaged PHP: the distro release decides. Still
                # supported → the PHP is patched, nothing to flag. Out of
                # support (or unknown release) → fall through to php.net's
                # dates, which are then the right yardstick.
                dj = _os_release_judgement(distro[0], distro[1], today)
                if dj["status"] == "ok":
                    continue
            else:
                rh = _rhel_php_judgement(".".join(_vnum(version).split(".")[:2]), srv, today)
                if rh and rh[0] == "ok":
                    continue
                if rh:
                    # Retired by Red Hat too: report Red Hat's date.
                    _st, date, major = rh
                    where = f"RHEL {major}" if major else "RHEL"
                    shown = _vnum(version) or version
                    t = {"tech": "php", "name": "PHP", "version": shown, "source": source,
                         "eol_status": "eol", "eol_last_release": date,
                         "eol_message": f"{'.'.join(shown.split('.')[:2])} retired on {where} since {date} "
                                        f"(Red Hat Application Stream)",
                         "eol_source": (TECH_EOL["php"]["rhel_appstreams"].get("_source"))}
                    if shown != version:
                        t["detail"] = version
                    techs.append(t)
                    continue

        # PHP package strings are long ("7.2.24-0ubuntu0.18.04.17"); report
        # the plain version and keep the raw string as detail.
        shown = (_vnum(version) or version) if tech == "php" else version
        t = _annotate_tech_eol(tech, shown, today, ignore_gate=ignore_gate)
        t["source"] = source
        if shown != version:
            t["detail"] = version
        techs.append(t)

    aspnet = sh.get("x_aspnet_version") or ""
    m = _ASPNET_VERSION_RE.match(aspnet)
    if m and m.group(1).startswith("2.0.50727"):
        # 2.0.50727 is the CLR version, sent by .NET Framework 2.0 and 3.0
        # (end of life) and also by 3.5 SP1, which Microsoft supports as a
        # Windows component until 2029-01-09. The header can't tell which.
        techs.append({"tech": "asp.net", "name": "ASP.NET", "version": m.group(1),
                      "source": "x_aspnet_version", "eol_status": "undetermined",
                      "eol_message": "sent by .NET Framework 2.0 and 3.0 (end of life since 2011-07-12) "
                                     "and by 3.5 SP1 (supported until 2029-01-09); the header can't "
                                     "tell them apart",
                      "eol_source": (TECH_EOL.get("asp.net") or {}).get("source")})
    elif m and m.group(1).startswith("4.0.30319"):
        # 4.1.49: 4.0.30319 is a CLR version too, sent by every .NET Framework
        # from 4.0 to 4.8.1. Before, it was shown as still supported.
        techs.append({"tech": "asp.net", "name": "ASP.NET", "version": m.group(1),
                      "source": "x_aspnet_version", "eol_status": "undetermined",
                      "eol_message": "every .NET Framework from 4.0 to 4.8.1 sends this number, and support for 4.6.1 and "
                                     "older had ended by April 26, 2022",
                      "eol_source": "https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-framework"})
    elif m:
        t = _annotate_tech_eol("asp.net", m.group(1), today)
        t["source"] = "x_aspnet_version"
        techs.append(t)

    mvc = sh.get("x_aspnetmvc_version") or ""
    m = _ASPNET_VERSION_RE.match(mvc)
    if m:
        t = _annotate_tech_eol("asp.net-mvc", m.group(1), today)
        t["source"] = "x_aspnetmvc_version"
        techs.append(t)

    sp_raw = sh.get("sharepoint_version") or ""
    sp_rel = _sharepoint_release(sp_raw)
    if sp_rel:
        t = _product_release_judgement("sharepoint", sp_rel, "sharepoint_header", sp_raw.strip(), today)
        if t:
            techs.append(t)

    # 3.5.2: Exchange, from Outlook Web App (see _exchange_build).
    ex_raw = sh.get("exchange_version") or ""
    ex_rel = _exchange_release(ex_raw)
    if ex_rel:
        t = _product_release_judgement("exchange", ex_rel, sh.get("exchange_version_source") or "owa_page",
                                       ex_raw.strip(), today)
        if t:
            techs.append(t)

    # 3.5.4: Jenkins (X-Jenkins header), Confluence and Jira (page markup).
    if sh.get("jenkins_version"):
        t = _annotate_tech_eol("jenkins", sh["jenkins_version"], today)
        t["source"] = "jenkins_header"
        techs.append(t)
    if sh.get("atlassian_product") and sh.get("atlassian_version"):
        t = _annotate_tech_eol(sh["atlassian_product"], sh["atlassian_version"], today)
        t["source"] = "atlassian_page"
        techs.append(t)
    # 3.5.9: Kibana (kbn-version header), Grafana and Roundcube (page data).
    for tech, key, source in (("kibana", "kibana_version", "kibana_header"),
                              ("grafana", "grafana_version", "grafana_page"),
                              ("roundcube", "roundcube_version", "roundcube_page")):
        if sh.get(key):
            t = _annotate_tech_eol(tech, sh[key], today)
            t["source"] = source
            techs.append(t)

    seen = {(t.get("tech"), t.get("version")) for t in techs}
    techs += [t for t in mail if t.get("source") != "mail_web" or (t["tech"], t["version"]) not in seen]

    # Only surface software we could judge, or could name as undecidable.
    techs = [t for t in techs if t.get("eol_status") in ("eol", "ok", "undetermined")]
    any_eol = any(t.get("eol_status") == "eol" for t in techs)
    return {"techs": techs, "any_eol": any_eol}


# ── Software updates (4.1.62) ─────────────────────────────────────────────────
# Whether the versions a site shows have the updates of their own release
# line (tools/update_latest_releases.py). Judged only for products whose own
# makers ship every update. A Linux distribution's PHP, Apache or nginx keeps
# its number when it's patched, so those are listed and never judged. A
# release line that is no longer supported has its own finding.

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "latest_releases.json"), encoding="utf-8") as _f:
    LATEST_RELEASES = json.load(_f)["products"]
UPDATE_WITHIN_DAYS = 30


def _numbers(version):
    """(7, 1, 0) for "7.1": the parts, so that 7.1 and 7.1.0 are one version."""
    parts = _vtuple(version)
    return parts + (0,) * (3 - len(parts))


def _missed_releases(key, version):
    """(newest [version, day] of its release line, the ones after `version`),
    or None when the line isn't known or the version isn't given in full."""
    lines = (LATEST_RELEASES.get(key) or {}).get("releases") or {}
    parts = _vtuple(version)
    if len(parts) < 3 and not (key == "wordpress" and len(parts) == 2):
        return None
    line = next((".".join(map(str, parts[:n])) for n in range(len(parts), 0, -1) if ".".join(map(str, parts[:n])) in lines), None)
    if not line or not lines[line]:
        return None
    return lines[line][0], [x for x in lines[line] if _numbers(x[0]) > _numbers(version)]


def check_software_updates(tech_eol, versioned_libs, today=None):
    """{"items": [{"key", "name", "version", "newest", "newest_on", "missed",
    "since", "status"}]}. status: "current", "recent" (only updates from the
    last UPDATE_WITHIN_DAYS are missing), "behind", or "shown" for a product
    that isn't judged. since: the day of the first update it's missing that
    we know of, so the real wait can only be longer."""
    today = date_of(today or _eol_today())
    named = [(t.get("tech"), t) for t in (tech_eol or {}).get("techs") or []]
    named += [(x.get("library"), x) for x in (versioned_libs or {}).get("libraries") or []]
    items = []
    for key, x in named:
        known = LATEST_RELEASES.get(key)
        got = _missed_releases(key, x.get("version")) if known and x.get("eol_status") == "ok" else None
        if not got:
            continue
        (newest, day), missed = got
        since = min((d for _v, d in missed), default=None)
        if not known["judged"]:
            status = "shown"
        elif not missed:
            status = "current"
        else:
            status = "behind" if (today - date_of(since)).days > UPDATE_WITHIN_DAYS else "recent"
        items.append({"key": key, "name": x.get("name") or key, "version": x.get("version"), "newest": newest, "newest_on": day,
                      "missed": len(missed), "since": since, "status": status})
    return {"items": items}


def date_of(day):
    return datetime.strptime(day, "%Y-%m-%d").date()


def software_updates_outcome(updates):
    said = {x.get("status") for x in (updates or {}).get("items") or []}
    return "behind" if "behind" in said else "current" if said & {"current", "recent"} else None


# ── OS EOL detection ──────────────────────────────────────────────────────────
# Infers the server operating system from what the web server volunteers and
# judges it against os_eol.json. Four strategies, most direct first:
#
#   1. IIS version. "Server: Microsoft-IIS/7.5" maps to exactly one Windows
#      Server release (2008 R2) for IIS 8.5 and older. IIS 10.0 ships on
#      Server 2016, 2019, 2022 and 2025, so it is never flagged.
#
#   2. Distro named WITH a version in the Server header parens annotation.
#      Rare, but unambiguous when present.
#
#   3. Distro named WITHOUT a version, resolved from the package version.
#      "Apache/2.4.29 (Ubuntu)" does not say which Ubuntu, but distributions
#      freeze the upstream version for the life of a release, and 2.4.29 is
#      the Apache that shipped in 18.04 and nowhere else. The mapping lives
#      in os_eol.json under _package_hints and only lists versions that
#      identify a release unambiguously. A version shared by two releases
#      (nginx 1.18.0 = Ubuntu 20.04 and 22.04) is flagged only when every
#      candidate is end of life.
#
#   4. Distro package suffix in the PHP version. "PHP/7.2.24-0ubuntu0.18.04.17"
#      and "PHP/7.3.31-1~deb10u5" name the release outright.
#
# A distro named with no way to resolve its version is flagged only when
# every release of that distro is end of life (CentOS Linux, Scientific
# Linux). CentOS Stream is a separate, still-supported product and is
# matched before the bare "CentOS" token.
#
# The same strategies run over the default error page footer when the probe
# captured one ("Apache/2.2.22 (Ubuntu) Server at example.com Port 80").
#
# TLS 1.0 / 1.1 / SSLv3 still being negotiated is recorded as corroborating
# evidence (tls_old_stack) but never identifies an OS on its own.
#
# Detection stays conservative on purpose: a wrong "your OS is end of life"
# is painful for the operator who receives the report.
#
# Output shape:
#   {
#     "os_findings": [
#       {"os": "ubuntu", "name": "Ubuntu", "version": "18.04",
#        "eol_status": "eol", "eol_last_release": "2023-05-31",
#        "eol_message": "...", "source": "server_header",
#        "notes": ["Release inferred from the Apache 2.4.29 package version", ...]},
#       ...
#     ],
#     "tls_old_stack": True/False,
#     "tls_signals": ["TLSv1.0 negotiated", ...],
#     "any_eol": True/False,
#   }

# Server-header IIS version regex: "Microsoft-IIS/7.5" → captures "7.5".
_IIS_VERSION_RE = re.compile(r'\bMicrosoft-IIS/(\d+(?:\.\d+)?)', re.IGNORECASE)

# Server-header parens annotation: "Apache/2.4.6 (CentOS)".
_DISTRO_PARENS_RE = re.compile(r'\(([^)]+)\)')

# (token to look for inside the parens, OS_EOL key, package-hint family).
# ORDER MATTERS: "centos stream" must be tried before "centos", "raspbian"
# before "debian". Keys with no OS_EOL entry (suse, fedora) are recognised so
# the report can name the OS, but are never judged.
_DISTRO_TOKENS = [
    ("centos stream",            "centos-stream",    "el"),
    ("centos",                   "centos",           "el"),
    ("red hat enterprise linux", "rhel",             "el"),
    ("red hat",                  "rhel",             "el"),
    ("rhel",                     "rhel",             "el"),
    ("almalinux",                "almalinux",        "el"),
    ("rocky",                    "rocky-linux",      "el"),
    ("oracle linux",             "oracle-linux",     "el"),
    ("scientific",               "scientific-linux", "el"),
    ("ubuntu",                   "ubuntu",           "ubuntu"),
    ("raspbian",                 "debian",           "debian"),
    ("debian",                   "debian",           "debian"),
    ("amazon",                   "amazon-linux",     None),
    ("freebsd",                  "freebsd",          None),
    ("suse",                     "suse",             None),
    ("fedora",                   "fedora",           None),
]

_OS_FALLBACK_NAMES = {"suse": "SUSE Linux", "fedora": "Fedora Linux"}

# Version that may appear after the distro name within the parens.
_DISTRO_VERSION_RE = re.compile(r'(\d+(?:\.\d+)?(?:\.\d+)?)')

# Web-server package versions used for release inference.
_PKG_VERSION_RES = [
    ("apache", "Apache", re.compile(r"\bApache/(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("nginx",  "nginx",  re.compile(r"\bnginx/(\d+\.\d+\.\d+)", re.IGNORECASE)),
]

# Per-IIS-minor underlying-Windows-Server table. The rendering layer wants
# "Server 2008" and "Server 2008 R2" told apart.
_IIS_MINOR_REFINEMENTS = {
    "5.0": "Windows 2000 Server",
    "5.1": "Windows XP",
    "6.0": "Windows Server 2003",
    "7.0": "Windows Server 2008",
    "7.5": "Windows Server 2008 R2",
    "8.0": "Windows Server 2012 (not R2)",
    "8.5": "Windows Server 2012 R2",
    # 10.0 deliberately omitted — narrowed by TLS context inside _refine_iis_finding
}


def _refine_iis_finding(finding: dict, tls_result: dict | None) -> dict:
    """Refine an IIS finding with the precise underlying Windows Server
    release and, for IIS 10.0, a TLS-capability narrative.

    Microsoft's position is that TLS 1.3 in Schannel is supported only on
    Windows Server 2022 and later. So:
      - IIS 10.0 + TLS 1.3 → likely Server 2022 or 2025
      - IIS 10.0 + non-TLS-1.3 → likely Server 2016 or 2019
      - IIS 10.0 + unknown TLS → can't narrow

    Returns the same dict back, mutated in place.
    """
    iis_ver = finding.get("version", "")
    refined = _IIS_MINOR_REFINEMENTS.get(iis_ver)
    if refined:
        finding["underlying_os"] = refined

    if iis_ver.startswith("10."):
        ws = (OS_EOL.get("windows-server") or {}).get("releases") or {}
        d2016 = (ws.get("2016") or {}).get("eol") or "2027-01-12"
        d2019 = (ws.get("2019") or {}).get("eol") or "2029-01-09"
        tls_ver = ""
        if tls_result and not tls_result.get("error"):
            tls_ver = (tls_result.get("version") or "")
        if tls_ver == "TLSv1.3":
            finding["underlying_os"] = "Windows Server 2022 or 2025 (TLS 1.3 negotiated)"
            finding["tls_capability_note"] = (
                "IIS 10.0 + TLS 1.3 → likely Server 2022 or 2025 "
                "(Schannel TLS 1.3 is officially supported on Server 2022 "
                "and later only)"
            )
        elif tls_ver in ("TLSv1.2", "TLSv1.1", "TLSv1", "TLSv1.0"):
            finding["underlying_os"] = (
                "Windows Server 2016 or 2019 (no TLS 1.3 negotiated)"
            )
            finding["tls_capability_note"] = (
                f"IIS 10.0 + {tls_ver} → likely Server 2016 or 2019; "
                "to support TLS 1.3 you would need to upgrade to Server "
                f"2022 or later (Server 2016 ends extended support "
                f"{d2016}; Server 2019 ends {d2019})"
            )
        else:
            finding["underlying_os"] = "Windows Server 2016, 2019, 2022, or 2025"

    return finding


# 3.5.87: releases whose paid extension has ended with no way to buy more.
# Windows Server 2012 and 2012 R2 (IIS 8.0 and 8.5): ESU ended 2026-10-13
# everywhere, Azure included. Not Server 2008 (Azure ran a year longer) or
# Ubuntu (Canonical's Legacy add-on runs to 15 years).
_ESU_ENDED = {("windows-server", "2012"), ("windows-server", "2012-r2"), ("iis", "8.0"), ("iis", "8.5")}


def _annotate_os_eol(os_key: str, version: str, source: str, today=None) -> dict:
    """Look up EOL status for a detected OS + version.

    Returns {os, name, version, source, eol_status}. On 'eol' also
    eol_message, eol_last_release (the EOL date) and a 'notes' list. An empty
    version is judged 'eol' only when every release of that OS is end of life.
    """
    today = today or _eol_today()
    entry = OS_EOL.get(os_key)
    row = _WINDOWS_ROWS.get(version) if os_key == "windows-server" else None
    if row and isinstance(entry, dict):                 # 4.1.69: "2012 R2" isn't a dotted number
        entry = {**entry, "releases": {"1": (entry.get("releases") or {}).get(row)}}
    name = ((entry or {}).get("name") if isinstance(entry, dict) else None) \
        or _OS_FALLBACK_NAMES.get(os_key) or os_key
    out = {"os": os_key, "name": name, "version": version, "source": source}
    if not isinstance(entry, dict):
        out["eol_status"] = "unknown"
        return out

    j = _eol_judge(entry, "" if version in ("", "?") else "1" if row else version, today)
    # 4.1.70: IIS 10.0 comes with four Windows Server releases, so its number
    # says nothing about support: "varies", not "ok".
    out["eol_status"] = "varies" if j.get("reason") == "never_flag" else j["status"]
    if j["status"] == "eol":
        out["eol_message"] = f"{name} {version}".strip() + " — " + _eol_phrase(j, version)
        if j.get("date"):
            out["eol_last_release"] = j["date"]
        notes = []
        ext = j.get("extended")
        if isinstance(ext, str) and ext > today:
            notes.append(f"Paid extended support is sold until {ext}; "
                         "the audit cannot see whether this server has it")
        elif isinstance(ext, str) and ext and (os_key, row or version) in _ESU_ENDED:
            # 3.5.87: Windows Server 2012 and 2012 R2, whose paid Extended
            # Security Updates ended for good (no Azure or other extension).
            notes.append(f"Microsoft's paid Extended Security Updates ended on {ext}. They were the only way "
                         f"to get fixes after {j.get('date') or 'free support ended'}, including for "
                         "vulnerabilities CISA lists as exploited; vulnerabilities found since will never "
                         "be fixed")
        if j.get("reason") == "retired" and entry.get("retired_reason"):
            notes.append(entry["retired_reason"])
        if notes:
            out["notes"] = notes
        if entry.get("source"):
            out["eol_source"] = entry["source"]
    return out


# ── 4.1.69: what mail servers and nameservers say about their system ──────────
# Two Microsoft services give the Windows build they came with: the SMTP
# service of IIS in its greeting ("Microsoft ESMTP MAIL Service, Version:
# 8.5.9600.16384"), and Windows DNS in its answer to version.bind ("Microsoft
# DNS 6.1.7601 (1DB15D39)"). A Linux maker's BIND names the release it was
# built for ("9.18.28-0ubuntu0.22.04.1-Ubuntu", "9.11.4-26.P2.el7").

# Build -> release. 14393, 17763 and 20348 are the long-term releases' builds.
_WINDOWS_BUILDS = {"2195": "2000", "3790": "2003", "6001": "2008", "6002": "2008", "6003": "2008", "7600": "2008 R2",
                   "7601": "2008 R2", "9200": "2012", "9600": "2012 R2", "14393": "2016", "17763": "2019", "20348": "2022",
                   "26100": "2025"}
# Release -> its row in os_eol.json, with the newest service pack: the most generous reading.
_WINDOWS_ROWS = {"2000": "2000", "2003": "2003-sp2", "2008": "2008-sp2", "2008 R2": "2008-r2-sp1", "2012": "2012", "2012 R2": "2012-r2",
                 "2016": "2016", "2019": "2019", "2022": "2022", "2025": "2025"}
_IIS_SMTP_RE = re.compile(r"Microsoft ESMTP MAIL Service, Version:\s*\d+\.\d+\.(\d+)", re.IGNORECASE)
_WINDOWS_DNS_RE = re.compile(r"^\s*Microsoft DNS \d+\.\d+\.(\d+)", re.IGNORECASE)
_BIND_EL_RE = re.compile(r"\.el(\d{1,2})(?:[._]|\b)")
# Red Hat and the systems built from its packages: a package name doesn't say which.
_EL_FAMILY = ("rhel", "centos", "centos-stream", "almalinux", "rocky-linux", "oracle-linux", "scientific-linux")


def _el_release(release, source, today):
    """The finding for "el7" in a package version: judged only when every
    system it can be is supported, or none is."""
    judged = [j for j in (_annotate_os_eol(k, release, source, today) for k in _EL_FAMILY
                          if release in ((OS_EOL.get(k) or {}).get("releases") or {}))]
    f = _annotate_os_eol("rhel", release, source, today)
    states = {j["eol_status"] for j in judged}
    note = "The package name doesn't say whether this is Red Hat's own release or one built from it, such as CentOS or Oracle Linux"
    if states == {"eol"}:
        last = max(judged, key=lambda j: j.get("eol_last_release") or "")
        f = {**f, "eol_last_release": last.get("eol_last_release"),
             "eol_message": f"{f['name']} {release} and the systems built from it — end of life since {last.get('eol_last_release')}"}
        note += ". Free support for all of them has ended"
    elif states != {"ok"}:
        f["eol_status"] = "unknown"
        note += ", and only some of them are still supported"
    f["notes"] = [note, *(f.get("notes") or [])]
    return f


def _server_os_findings(starttls_mx, ns_health, today):
    """One finding per system named, with the servers that named it. Its key
    starts with "mail-" or "dns-", so it stays apart from the web server's."""
    said: dict = {}
    for host, r in sorted(((starttls_mx or {}).get("results") or {}).items()):
        m = _IIS_SMTP_RE.search((r or {}).get("banner") or "")
        if m and m[1] in _WINDOWS_BUILDS:
            said.setdefault(("mail", "windows-server", _WINDOWS_BUILDS[m[1]]), []).append(host)
    for host, raw in sorted(((ns_health or {}).get("versions") or {}).items()):
        raw = str(raw or "")
        m = _WINDOWS_DNS_RE.match(raw)
        if m and m[1] in _WINDOWS_BUILDS:
            said.setdefault(("dns", "windows-server", _WINDOWS_BUILDS[m[1]]), []).append(host)
        elif _BIND_VERSION_RE.match(raw.strip()):
            distro = _php_distro_release(raw) or (("el", m[1]) if (m := _BIND_EL_RE.search(raw)) else None)
            if distro:
                said.setdefault(("dns", *distro), []).append(host)
    out = []
    for (where, os_key, release), hosts in said.items():
        source = {"mail": "smtp_banner", "dns": "version_bind"}[where]
        f = _el_release(release, source, today) if os_key == "el" else _annotate_os_eol(os_key, release, source, today)
        out.append({**f, "os": f"{where}-{f['os']}", "detail": ", ".join(hosts)})
    return out


def _infer_release_from_packages(family: str, text: str):
    """(candidate releases, note) from an exact web-server package version in
    `text`, using os_eol.json _package_hints. ([], None) when nothing maps."""
    hints = (OS_EOL.get("_package_hints") or {}).get(family or "") or {}
    for pkg_key, pkg_name, pattern in _PKG_VERSION_RES:
        m = pattern.search(text or "")
        if not m:
            continue
        rel = (hints.get(pkg_key) or {}).get(m.group(1))
        if rel:
            cands = [rel] if isinstance(rel, str) else list(rel)
            return cands, f"Release inferred from the {pkg_name} {m.group(1)} package version"
    return [], None


def _os_findings_from_banner(text: str, source: str, seen: set, today) -> list:
    """Strategies 2 and 3 over one banner string (a Server header value or an
    error-page footer)."""
    findings = []
    for paren_match in _DISTRO_PARENS_RE.finditer(text or ""):
        inner = paren_match.group(1).lower().strip()
        for token, os_key, family in _DISTRO_TOKENS:
            if token not in inner:
                continue
            if os_key in seen:
                break
            seen.add(os_key)

            ver_match = _DISTRO_VERSION_RE.search(inner)
            if ver_match:
                findings.append(_annotate_os_eol(os_key, ver_match.group(1), source, today))
                break

            cands, note = _infer_release_from_packages(family, text)
            if len(cands) == 1:
                f = _annotate_os_eol(os_key, cands[0], source, today)
                f["notes"] = [note] + (f.get("notes") or [])
                findings.append(f)
            elif len(cands) > 1:
                judged = [_annotate_os_eol(os_key, c, source, today) for c in cands]
                if all(x.get("eol_status") == "eol" for x in judged):
                    f = judged[-1]   # newest candidate — the most generous reading
                    f["notes"] = [f"{note}, shipped in {' and '.join(cands)}; "
                                  "both are end of life"] + (f.get("notes") or [])
                    findings.append(f)
                else:
                    f = _annotate_os_eol(os_key, "", source, today)
                    f["eol_status"] = "unknown"
                    f["candidates"] = cands
                    findings.append(f)
            else:
                # No version anywhere. Flagged only if every release of this
                # OS is end of life; otherwise reported without a verdict.
                findings.append(_annotate_os_eol(os_key, "", source, today))
            break   # one distro per parens group
    return findings


def tls_is_the_web_servers(results):
    """4.1.50: whether the TLS checks spoke to the server that sent the home
    page: the same host, with no CDN or proxy answering for it. Otherwise
    their TLS version says nothing about that server's Windows release."""
    s = results.get("server_header") or {}
    host = ((results.get("tls") or {}).get("host") or "").rsplit(":", 1)[0].lower()
    return not s.get("cdn") and home_page_host(results) in ("", host)


def check_os_eol(server_header: str, tls_result: dict | None = None,
                 x_powered_by: str = "", error_banner: str = "", today=None, own_tls: bool = True,
                 starttls_mx: dict | None = None, ns_health: dict | None = None) -> dict:
    """Detect end-of-life operating systems from response headers.

    Args:
        server_header: raw Server header value ("Apache/2.4.6 (CentOS)",
                       "Microsoft-IIS/7.5"). Empty string is fine.
        tls_result:    check_tls() result; TLS 1.0/1.1/SSLv3 negotiated is
                       recorded as corroboration. Optional.
        x_powered_by:  raw X-Powered-By value; a distro-packaged PHP version
                       names the distro release. Optional.
        error_banner:  server banner captured from a default error page.
                       Optional.
        own_tls:       tls_is_the_web_servers(): whether tls_result is this
                       server's, so that it can narrow the Windows release.
        starttls_mx, ns_health: the mail servers' greetings (deep) and the
                       nameservers' version.bind answers (4.1.69).

    See the block comment above for strategies and output shape.
    """
    today = today or _eol_today()
    findings: list[dict] = []
    tls_signals: list[str] = []
    seen_os_keys: set[str] = set()

    # ── Strategy 1: IIS version ──
    for text, source in ((server_header, "server_header_iis"), (error_banner, "server_header_iis")):
        m = _IIS_VERSION_RE.search(text or "")
        if m and "iis" not in seen_os_keys:
            seen_os_keys.add("iis")
            iis_finding = _annotate_os_eol("iis", m.group(1), source, today)
            findings.append(_refine_iis_finding(iis_finding, tls_result if own_tls else None))

    # ── Strategies 2 + 3: distro in parens, version explicit or inferred ──
    findings += _os_findings_from_banner(server_header, "server_header", seen_os_keys, today)
    findings += _os_findings_from_banner(error_banner, "error_page", seen_os_keys, today)

    # ── Strategy 4: distro package suffix in the PHP version ──
    for text in (x_powered_by, server_header, error_banner):
        m = _TECH_VERSION_PATTERNS[0][1].search(text or "")
        if not m:
            continue
        distro = _php_distro_release(m.group(1))
        if not distro:
            continue
        os_key, release = distro
        prior = next((f for f in findings if f.get("os") == os_key), None)
        if prior is None or not prior.get("version"):
            f = _annotate_os_eol(os_key, release, "php_package", today)
            f["notes"] = [f"Release inferred from the PHP package version "
                          f"({m.group(1)})"] + (f.get("notes") or [])
            if prior is not None:
                findings.remove(prior)
            findings.append(f)
            seen_os_keys.add(os_key)
        break

    findings += _server_os_findings(starttls_mx, ns_health, today)

    # ── TLS fingerprint corroboration ──
    # TLS 1.0 / 1.1 / SSLv3 is a strong "old stack" signal, but the operator
    # may have enabled legacy compat deliberately, so it never names an OS.
    tls_old_stack = False
    if tls_result and not tls_result.get("error"):
        ver = (tls_result.get("version") or "").upper()
        if ver in ("TLSV1", "TLSV1.0", "SSLV3", "SSLV2", "TLSV1.1"):
            tls_old_stack = True
            tls_signals.append(f"{ver} negotiated")

    any_eol = any(f.get("eol_status") == "eol" for f in findings)
    return {
        "os_findings":   findings,
        "tls_old_stack": tls_old_stack,
        "tls_signals":   tls_signals,
        "any_eol":       any_eol,
    }


# ── Page-level analyses (--deep only as of 2.7.0) ─────────────────────────────
# These operate on the body chunk that check_redirect already fetched. The
# parser itself does no extra network I/O — it's pure local CPU on a body
# we have in hand. Trip through the lifecycle:
#   2.1.x  --deep only
#   2.2.0  promoted to default (cheap because it reuses the captured body)
#   2.7.0  re-gated to --deep — the body we got was often a bot-mitigation
#          challenge page (Akamai/AWS WAF/Cloudflare) producing unreliable
#          findings, and capturing 1MB per domain × 200 domains was 200MB
#          of bandwidth for findings that the operator may not need.
# Under --deep, body_cap rises to _DEEP_BODY_SNIFF_BYTES (5MB) so this
# parser sees the full HTML of large server-rendered CMS pages.
#
# Note: check_versioned_libraries() (2.8.0) also operates on the body chunk
# but runs in default mode. It's robust against bot-mitigation pages — those
# pages don't contain version strings to falsely match against — and the
# detection regexes all match in the first few KB so the smaller default
# cap is fine for it.

# 4.1.79: how a page asks for each retired plugin: by type, by file name, or by
# the class id that Internet Explorer used.
_PLUGIN_TYPES = (("flash", re.compile(r"(?i)application/(x-shockwave-flash|futuresplash)")),
                 ("silverlight", re.compile(r"(?i)application/x-silverlight")),
                 ("java", re.compile(r"(?i)application/x-java-(applet|bean|vm)")))
_PLUGIN_CLASSES = {"clsid:d27cdb6e-ae6d-11cf-96b8-444553540000": "flash", "clsid:dfeaf541-f3e1-4c24-acac-99c30715084a": "silverlight",
                   "clsid:8ad9c840-044e-11d1-b3e9-00805f499d93": "java"}
_GET_PLUGIN_RE = re.compile(r"(?i)flash|silverlight|java\b|plug-?in|macromedia")


def _plugin_kind(tag, a):
    """"flash", "silverlight" or "java" for a tag that needs that plugin, or None."""
    if tag == "applet":
        return "java"
    if tag == "param":
        return "flash" if a.get("name", "").lower() in ("movie", "src") and _is_swf(a.get("value", "")) else None
    if tag not in ("object", "embed"):
        return None
    for kind, pattern in _PLUGIN_TYPES:
        if pattern.match(a.get("type", "")) or pattern.search(a.get("data", "")[:100]):
            return kind
    return _PLUGIN_CLASSES.get(a.get("classid", "").lower()) or ("flash" if _is_swf(a.get("src") or a.get("data") or "") else None)


def _is_swf(url):
    return re.split(r"[?#]", url)[0].lower().endswith(".swf")


# The attributes that hold an address, and what each is to a reader.
_ADDRESS_ATTRS = {
    "a": (("href", "link"),), "area": (("href", "link"),), "link": (("href", "file"),), "base": (("href", "base address"),),
    "img": (("src", "image"),), "script": (("src", "script"),), "iframe": (("src", "frame"),), "frame": (("src", "frame"),),
    "source": (("src", "media"),), "video": (("src", "media"), ("poster", "image")), "audio": (("src", "media"),),
    "embed": (("src", "embedded file"),), "object": (("data", "embedded file"),), "form": (("action", "form"),),
    "button": (("formaction", "form"),), "input": (("src", "image"), ("formaction", "form")),
}
# RFC 1918, RFC 4193, loopback (RFC 6890) and link-local addresses.
_PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                                                        "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128"))


def private_address(url):
    """4.1.79: whether a web address leads to localhost or a private address."""
    m = re.match(r"(?i)(?:(?:https?|wss?|ftp):)?//", url)
    if not m:
        return False
    try:
        host = (urlparse(url if ":" in m[0] else "http:" + url).hostname or "").rstrip(".").lower()
    except ValueError:
        return False
    if host == "localhost" or host.endswith(".localhost"):          # RFC 6761 §6.3
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(ip in net for net in _PRIVATE_NETS if net.version == ip.version)


# 4.1.79: the lists web servers make: Apache, nginx, lighttpd ("Index of /"),
# Python, Tomcat ("Directory Listing For [/]"), Jetty ("Directory: /"), and
# IIS ("www.example.com - /"). The title and the heading say the same.
_LISTING_RE = re.compile(r"(?i)(index of|directory listing for|directory:)\s*\[?/[^<]*|[\w.:-]+ - /[^<]*")


def file_listing(html):
    """The title of a web server's own list of files, or None for any other page."""
    head = html[:20_000]
    title, h1 = (re.search(rf"(?is)<{t}[^>]*>\s*([^<]{{1,300}}?)\s*(?:<|$)", head) for t in ("title", "h1"))
    if not title or not _LISTING_RE.fullmatch(title[1].strip()):
        return None
    name = " ".join(title[1].split())
    same = h1 and " ".join(h1[1].split()).lower() == name.lower()
    return name[:200] if same or re.search(r'(?i)href="\?C=[NMSD]', html[:200_000]) else None


class _DeepHTMLParser(HTMLParser):
    """Cheap HTML parser for deep checks. Records src/href URLs, integrity
    attributes, alt presence, label associations, etc.

    Deliberately lenient — we never raise on malformed HTML because real-world
    pages are full of broken markup and we'd rather report partial findings
    than nothing.
    """
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.scripts        = []   # list of dicts: src, integrity, crossorigin, inline
        self.stylesheets    = []   # list of dicts: href, integrity, crossorigin
        self.iframes        = []   # list of src
        self.images_no_alt  = 0
        self.images_total   = 0
        self.empty_buttons  = 0
        self.empty_links    = 0
        self.inputs_total   = 0
        self.inputs_unlabeled = 0
        self.html_lang      = None
        self.has_meta_csp   = False
        self.meta_csp_value = None
        self._in_script     = False
        self._in_style      = False
        self.text_chars     = 0      # 4.1.51: text a visitor sees without scripts
        # 4.1.52: for page_seen.py, which sorts it.
        self.anchors        = []     # every link's address
        self.metas          = {}     # <meta> name or property -> content, the first of each
        self.languages      = set()  # <link rel="alternate" hreflang>
        self.feeds          = 0      # RSS and Atom feeds
        self.hints          = []     # 4.1.59: <link rel="preconnect"> and "dns-prefetch" addresses
        self.images         = []     # 4.1.59: the addresses of images every visitor loads
        self.base_href      = None
        self.inline_code    = []     # the text of inline scripts
        self.structured_data = []    # <script type="application/ld+json">
        self.copyright_years = []
        self._script_text   = None   # which of the two the open script's text goes to
        self._in_button     = False
        self._in_anchor     = False
        self._button_text   = []
        self._anchor_text   = []
        self._anchor_href   = ""
        self.privacy_link   = None   # 3.5.60: first link whose text or address says "privacy"
        self._labels        = set()  # all `for=` attribute values
        self._inputs_with_id = []     # input ids that need a matching label
        self._label_depth   = 0      # 3.5.25: inside <label>…</label> (implicit label)
        # 3.5.35
        self.forms_total    = 0
        self.form_actions   = []     # each form's action, "" when it has none
        self.viewport       = None   # <meta name="viewport"> content
        self.title_text     = None   # the document's <title>, outside <svg>
        self._in_title      = False
        self._title_parts   = []
        self._svg_depth     = 0
        # 3.5.67
        self.links_total    = 0      # <a href> elements
        self.buttons_total  = 0
        self.iframes_shown  = 0      # iframes a visitor can reach (see _iframe_hidden)
        self.iframes_untitled = 0
        self.h1_count       = 0
        self.forms          = []     # {"id", "method", "action", "password", "post_button"}
        # 3.5.68: up to _EXAMPLES of each problem, so the evidence can say which.
        self.examples       = {"images_no_alt": [], "inputs_unlabeled": [], "links_unnamed": [],
                               "buttons_unnamed": [], "iframes_untitled": [], "contact_fields_bare": []}
        self._input_desc    = {}     # id -> description, for fields labelled by <label for=>
        self._button_desc   = ""
        self._form_idx      = None   # index into forms while inside <form>
        self._noscript_depth = 0
        # 3.5.90: password fields anywhere on the page, and those that
        # block pasting (onpaste="return false" and the like).
        self.password_fields = 0
        self.paste_blocked  = []
        # 4.1.74
        self.refresh_after  = None   # seconds, from <meta http-equiv="refresh">
        self.aria_used      = False
        self.aria_unknown   = []     # roles and aria- attributes that don't exist
        self._labelled_by   = []     # (ids, description, field id) of what only aria-labelledby names
        self._ids           = set()
        self._template_depth = 0
        self.contact_fields = 0
        self.contact_fields_bare = 0
        self.main_shown     = False  # <main> or role="main"
        self.skip_link      = None
        self._skip_links    = []
        self.accessibility_link = None
        # 4.1.79
        self.plugins        = []     # (kind, description) of content that needs a retired browser plugin
        self._objects       = []     # the open <object> and <applet> elements: [kind, description, what's in them]
        self._player_depth  = 0      # inside <video> or <audio>, whose contents only old browsers use
        self.private_refs   = []     # "link: http://192.168.1.5/", up to _EXAMPLES
        self.private_refs_total = 0

    def handle_starttag(self, tag, attrs):
        a = dict((k.lower(), (v or "").strip()) for k, v in attrs)
        self._read_accessibility(tag, a)
        self._read_plugins(tag, a)
        self._read_private(tag, a)
        if tag == "html":
            self.html_lang = a.get("lang")
        elif tag == "script":
            self.scripts.append({
                "src": a.get("src", ""),
                "integrity": a.get("integrity", ""),
                "crossorigin": a.get("crossorigin", ""),
                "inline": not a.get("src"),
            })
            self._in_script = True
            kind = a.get("type", "").lower()
            self._script_text = None if a.get("src") else self.structured_data if kind == "application/ld+json" else \
                self.inline_code if kind in ("", "module") or "javascript" in kind else None
        elif tag == "base" and self.base_href is None:
            self.base_href = a.get("href")
        elif tag == "style":
            self._in_style = True
        elif tag == "frameset":
            self.text_chars += _SHELL_TEXT_MAX + 1          # the page is in its frames
        elif tag == "link":
            rel = a.get("rel", "").lower()
            if "alternate" in rel.split():                      # 4.1.52
                if a.get("hreflang"):
                    self.languages.add(a["hreflang"].lower()[:20])
                elif a.get("type", "").lower() in ("application/rss+xml", "application/atom+xml"):
                    self.feeds += 1
            if {"preconnect", "dns-prefetch"} & set(rel.split()) and len(self.hints) < 500:     # 4.1.59
                self.hints.append(a.get("href", ""))
            if "stylesheet" in rel:
                self.stylesheets.append({
                    "href": a.get("href", ""),
                    "integrity": a.get("integrity", ""),
                    "crossorigin": a.get("crossorigin", ""),
                })
        elif tag == "img":
            self.images_total += 1
            if a.get("src") and not self._noscript_depth and len(self.images) < 5000:           # 4.1.59
                self.images.append(a["src"][:2000])
            if "alt" not in a:
                self.images_no_alt += 1
                self._example("images_no_alt", a.get("src") or _describe("img", a))
            # 3.5.67: an image's alt text names the link or button it sits in.
            if a.get("alt"):
                if self._in_button:
                    self._button_text.append("[alt]")
                elif self._in_anchor:
                    self._anchor_text.append("[alt]")
        elif tag == "iframe":
            self.iframes.append(a.get("src", ""))
            if not (self._noscript_depth or _iframe_hidden(a)):
                self.iframes_shown += 1
                if not (a.get("title") or a.get("aria-label") or a.get("aria-labelledby")):
                    self.iframes_untitled += 1
                    self._example("iframes_untitled", a.get("src") or _describe("iframe", a))
        elif tag == "noscript":
            self._noscript_depth += 1
        elif tag == "h1":
            self.h1_count += 1
        elif tag == "button":
            self.buttons_total += 1
            self._in_button = True
            self._button_text = []
            self._button_desc = _describe("button", a)
            if a.get("formmethod", "").lower() == "post":
                self._form_post_button(a)
            if a.get("aria-label") or a.get("aria-labelledby") or a.get("title"):
                # Pre-credit: button has an accessible name even if empty body
                self._button_text = ["[aria]"]
        elif tag == "a":
            self._in_anchor = True
            self._anchor_text = []
            self._anchor_href = a.get("href", "")
            if "href" in a:
                self.links_total += 1
                if len(self.anchors) < 5000:
                    self.anchors.append(a["href"][:1000])
            if a.get("aria-label") or a.get("aria-labelledby") or a.get("title"):
                self._anchor_text = ["[aria]"]
            if self.privacy_link is None and _PRIVACY_WORDS.search(
                    " ".join((a.get("href", ""), a.get("aria-label", ""), a.get("title", "")))):
                self.privacy_link = a.get("href") or "(link)"
        elif tag in ("input", "select", "textarea"):
            kind = a.get("type", "text").lower()
            # 3.5.67: password fields, and submit buttons that post.
            if tag == "input" and kind == "password":
                f = self._form_for(a)
                if f is not None:
                    f["password"] = True
                self.password_fields += 1
                if _PASTE_BLOCK_RE.search(a.get("onpaste", "")) and len(self.paste_blocked) < _EXAMPLES:
                    self.paste_blocked.append(_describe("input", a))
            if tag == "input" and kind in ("submit", "image") and a.get("formmethod", "").lower() == "post":
                self._form_post_button(a)
            # 4.1.74: a picture button, and <input type="button">, which has no
            # name of its own as submit and reset do, are buttons too.
            if tag == "input" and kind in ("image", "button") and not self._noscript_depth:
                self.buttons_total += 1
                if not (a.get("alt" if kind == "image" else "value") or a.get("aria-label") or a.get("aria-labelledby") or a.get("title")):
                    self.empty_buttons += 1
                    self._example("buttons_unnamed", a.get("src") or _describe("input", a))
            if tag == "input" and kind in ("hidden", "submit", "button", "reset", "image"):
                return  # not a form field that needs a label
            self.inputs_total += 1
            # 3.5.25: an accessible name from aria-label / aria-labelledby /
            # title, or a <label> wrapped around the field (HTML §4.10.4),
            # counts; a placeholder does not. select and textarea count too.
            if a.get("aria-label") or a.get("aria-labelledby") or a.get("title") or self._label_depth:
                pass
            elif a.get("id"):
                self._inputs_with_id.append(a["id"])
                self._input_desc[a["id"]] = _describe(tag, a)
            else:
                self.inputs_unlabeled += 1   # no id and no aria label = unlabelable
                self._example("inputs_unlabeled", _describe(tag, a))
        elif tag == "label":
            self._label_depth += 1
            f = a.get("for")
            if f:
                self._labels.add(f)
        elif tag == "meta":
            name = (a.get("name") or a.get("property") or "").lower()
            if name and len(self.metas) < 100:
                self.metas.setdefault(name, a.get("content", "")[:1000])
            if a.get("http-equiv", "").lower() == "content-security-policy":
                self.has_meta_csp = True
                self.meta_csp_value = a.get("content", "")
            elif a.get("name", "").lower() == "viewport" and self.viewport is None:
                self.viewport = a.get("content", "")
        elif tag == "form":
            self.forms_total += 1
            self.form_actions.append(a.get("action", ""))
            # 3.5.67: no method attribute means GET (HTML §4.10.18.6).
            self.forms.append({"id": a.get("id"), "method": (a.get("method") or "").lower() or None,
                               "action": a.get("action", ""), "password": False, "post_button": False})
            self._form_idx = len(self.forms) - 1
        elif tag == "svg":
            self._svg_depth += 1
        elif tag == "title" and not self._svg_depth and self.title_text is None:
            self._in_title, self._title_parts = True, []

    def _read_accessibility(self, tag, a):
        """4.1.74: what the newer accessibility checks need from one tag."""
        if a.get("id") and len(self._ids) < 100_000:
            self._ids.add(a["id"])
        if tag == "template":
            self._template_depth += 1
        if self._template_depth or self._noscript_depth:
            return                                          # not part of the page a visitor gets
        if tag == "meta" and a.get("http-equiv", "").lower() == "refresh" and self.refresh_after is None:
            m = re.match(r"\s*(\d{1,9})", a.get("content", ""))
            self.refresh_after = int(m.group(1)) if m else None
        role = a.get("role", "").lower().split()
        if tag == "main" or "main" in role:
            self.main_shown = True
        for name in a:
            if name == "role" or name.startswith("aria-"):
                self.aria_used = True
                if name != "role" and name not in _ARIA_ATTRIBUTES and _ARIA_NAME_RE.fullmatch(name):
                    self._bad_aria(f"{name} on {_describe(tag, a)}")
        # Several roles can be listed, for older browsers; one real one is enough.
        if role and _ARIA_NAME_RE.fullmatch(role[0]) and not any(r in _ARIA_ROLES or r.startswith("doc-") for r in role):
            self._bad_aria(f'role="{a["role"][:60]}" on {_describe(tag, a)}')
        # Only what WCAG says must have a name: on a plain container, or one a
        # script fills when it opens, a label that points nowhere isn't a failure.
        by = a.get("aria-labelledby", "").split()
        if by and (tag in ("iframe", "input", "select", "textarea") or role and role[0] in _ROLES_THAT_NEED_A_NAME) and not (
                a.get("aria-label") or a.get("title") or _iframe_hidden(a) or a.get("type", "").lower() == "hidden"
                or tag in ("input", "select", "textarea") and self._label_depth):
            if len(self._labelled_by) < 5000:
                self._labelled_by.append((by, f'aria-labelledby="{a["aria-labelledby"][:80]}" on {_describe(tag, a)}', a.get("id")))
        if tag == "input":
            kind, name = a.get("type", "text").lower(), re.sub(r"[^a-z]", "", (a.get("name") or a.get("id") or "").lower())
            if (kind in ("email", "tel") or kind in ("", "text") and name in _CONTACT_NAMES) and not (
                    a.get("tabindex") == "-1" or _iframe_hidden(a) or "disabled" in a or "readonly" in a
                    or _HONEYPOT_RE.search(" ".join((a.get("name", ""), a.get("id", ""), a.get("class", ""))))):
                self.contact_fields += 1
                if not set(a.get("autocomplete", "").lower().split()) & _AUTOFILL_PURPOSES:
                    self.contact_fields_bare += 1
                    self._example("contact_fields_bare", _describe("input", a))

    def _read_plugins(self, tag, a):
        """4.1.79: Flash, Silverlight and Java content (OWASP ASVS 5.0 3.7.1)."""
        if tag in ("video", "audio"):
            self._player_depth += 1
        kind = _plugin_kind(tag, a)
        if tag in ("object", "applet"):
            if len(self._objects) < 500:
                self._objects.append([kind, _describe(tag, a), []])
        elif self._objects:
            top = self._objects[-1]
            if kind and not top[0]:
                top[0] = kind
            if tag not in ("param", "embed", "br", "div", "p", "span", "script", "noscript", "style"):
                top[2].append(" ".join((tag, a.get("href", ""), a.get("src", ""), a.get("alt", ""))))
        elif kind:
            self._found_plugin(kind, _describe(tag, a))

    def _close_object(self):
        if not self._objects:
            return
        kind, desc, inside = self._objects.pop()
        if self._objects:                               # one inside another: the outer one's alternative
            outer = self._objects[-1]
            outer[0] = outer[0] or kind
            outer[2] += inside
            return
        # What's inside is shown instead by a browser without the plugin. If that's
        # real content, and not "get the plugin", the page works without it.
        inside = " ".join(inside)
        if kind and (not inside.strip() or _GET_PLUGIN_RE.search(inside)):
            self._found_plugin(kind, desc)

    def _found_plugin(self, kind, desc):
        if not (self._template_depth or self._noscript_depth or self._player_depth) and len(self.plugins) < 500:
            self.plugins.append((kind, desc))

    def _read_private(self, tag, a):
        """4.1.79: addresses on the page that lead nowhere from the internet."""
        names = _ADDRESS_ATTRS.get(tag)
        if not names or self._template_depth or self._noscript_depth:
            return
        if tag == "link" and not set(a.get("rel", "").lower().split()) & {"stylesheet", "icon", "preload", "modulepreload", "manifest"}:
            return
        for name, what in names:
            if a.get(name) and private_address(a[name]):
                self.private_refs_total += 1
                text = f"{what}: {a[name][:200]}"
                if text not in self.private_refs and len(self.private_refs) < 10:
                    self.private_refs.append(text)

    def _bad_aria(self, text):
        self.aria_unknown.append(text) if len(self.aria_unknown) < 5000 else None

    def aria_broken(self, whole):
        """4.1.74: roles and aria- attributes that don't exist, and labels that
        point to an id the page doesn't have. whole: the page was read to its
        end, so an id that isn't there really isn't."""
        lost = [text for ids, text, own in self._labelled_by if not set(ids) & self._ids and own not in self._labels] if whole else []
        return list(dict.fromkeys(self.aria_unknown + lost))

    def _form_for(self, a):
        """3.5.67: the form a field belongs to: its form= attribute names
        one by id, otherwise the form it sits in. None for neither."""
        if a.get("form"):
            return next((f for f in self.forms if f["id"] == a["form"]), None)
        return self.forms[self._form_idx] if self._form_idx is not None else None

    def _form_post_button(self, a):
        f = self._form_for(a)
        if f is not None:
            f["post_button"] = True

    def handle_endtag(self, tag):
        if tag in ("object", "applet"):
            self._close_object()
        elif tag in ("video", "audio"):
            self._player_depth = max(0, self._player_depth - 1)
        if tag == "form":
            self._form_idx = None
        elif tag == "noscript":
            self._noscript_depth = max(0, self._noscript_depth - 1)
        elif tag == "template":
            self._template_depth = max(0, self._template_depth - 1)
        if tag == "svg":
            self._svg_depth = max(0, self._svg_depth - 1)
        elif tag == "title" and self._in_title:
            self.title_text = "".join(self._title_parts).strip()
            self._in_title = False
        if tag == "label":
            self._label_depth = max(0, self._label_depth - 1)
        if tag == "script":
            self._in_script = False
        elif tag == "style":
            self._in_style = False
        elif tag == "button":
            txt = "".join(self._button_text).strip()
            if not txt:
                self.empty_buttons += 1
                self._example("buttons_unnamed", self._button_desc)
            self._in_button = False
        elif tag == "a":
            txt = "".join(self._anchor_text).strip()
            if not txt and self._anchor_href:      # 3.5.67: only links (<a href>) need a name
                self.empty_links += 1
                self._example("links_unnamed", self._anchor_href)
            elif self.privacy_link is None and _PRIVACY_WORDS.search(txt):
                self.privacy_link = self._anchor_href or "(link)"
            self._read_link(txt)
            self._in_anchor = False

    def handle_data(self, data):
        if self._objects and not self._in_script and not self._in_style and data.strip():
            self._objects[-1][2].append(data.strip()[:200])
        if self._in_title:
            self._title_parts.append(data)
        if self._in_button:
            self._button_text.append(data)
        elif self._in_anchor:
            self._anchor_text.append(data)
        if not (self._in_title or self._in_script or self._in_style or self._noscript_depth):
            self.text_chars += len("".join(data.split()))
            year = page_seen.copyright_year(data)               # 4.1.52
            if year:
                self.copyright_years.append(year)
        elif self._in_script and self._script_text is not None:
            self._script_text.append(data)
        # we deliberately ignore script bodies; we don't analyze inline JS

    def _read_link(self, text):
        """4.1.74: a link that skips to the content, and one to a page about accessibility."""
        href = self._anchor_href
        if href.startswith("#"):
            if len(href) > 1 and _SKIP_WORDS.search(text) and len(self._skip_links) < 10:
                self._skip_links.append(href[1:])
        elif (self.accessibility_link is None and href and not re.match(r"(?i)(javascript|mailto|tel):", href)
              and (_ACCESSIBILITY_WORDS.search(text[:80]) or _ACCESSIBILITY_WORDS.search(href.split("?")[0].split("#")[0][-120:]))):
            self.accessibility_link = href[:300]

    def finalize(self):
        while self._objects:
            self._close_object()
        self.skip_link = next((i for i in self._skip_links if i in self._ids), None)
        # After parsing, count inputs whose id has no matching <label for=...>
        for input_id in self._inputs_with_id:
            if input_id not in self._labels:
                self.inputs_unlabeled += 1
                self._example("inputs_unlabeled", self._input_desc.get(input_id) or f"#{input_id}")

    def _example(self, kind, text):
        if len(self.examples[kind]) < _EXAMPLES:
            self.examples[kind].append(str(text)[:200])


# 4.1.74: the roles and attributes that exist: WAI-ARIA 1.2 and 1.3, and the
# Graphics module. Every role starting with "doc-" (the DPUB module) is taken.
_ARIA_ROLES = frozenset("""
    alert alertdialog application article banner blockquote button caption cell checkbox code columnheader combobox comment
    complementary contentinfo definition deletion dialog directory document emphasis feed figure form generic grid gridcell group
    heading image img insertion link list listbox listitem log main mark marquee math menu menubar menuitem menuitemcheckbox
    menuitemradio meter navigation none note option paragraph presentation progressbar radio radiogroup region row rowgroup
    rowheader scrollbar search searchbox sectionfooter sectionheader separator slider spinbutton status strong subscript
    suggestion superscript switch tab table tablist tabpanel term text textbox time timer toolbar tooltip tree treegrid treeitem
    graphics-document graphics-object graphics-symbol""".split())
_ARIA_ATTRIBUTES = frozenset("aria-" + x for x in """
    actions activedescendant atomic autocomplete braillelabel brailleroledescription busy checked colcount colindex colindextext
    colspan controls current describedby description details disabled dropeffect errormessage expanded flowto grabbed haspopup
    hidden invalid keyshortcuts label labelledby level live modal multiline multiselectable orientation owns placeholder
    posinset pressed readonly relevant required roledescription rowcount rowindex rowindextext rowspan selected setsize sort
    valuemax valuemin valuenow valuetext virtualcontent""".split())
_ARIA_NAME_RE = re.compile(r"[a-z][a-z-]*")           # not a template's leftover, such as {{ role }}
_ROLES_THAT_NEED_A_NAME = {"combobox", "img", "listbox", "meter", "progressbar", "searchbox", "slider", "spinbutton", "textbox"}
_CONTACT_NAMES = {"email", "emailaddress", "youremail", "firstname", "fname", "givenname", "lastname", "lname", "surname",
                  "familyname", "fullname", "yourname", "phone", "phonenumber", "telephone", "mobilephone"}
# HTML §4.10.18.7.1: what autocomplete can say a field is for.
_AUTOFILL_PURPOSES = frozenset("""
    name honorific-prefix given-name additional-name family-name honorific-suffix nickname username organization-title
    organization street-address address-line1 address-line2 address-line3 address-level4 address-level3 address-level2
    address-level1 country country-name postal-code language bday url tel tel-country-code tel-national tel-area-code tel-local
    tel-local-prefix tel-local-suffix tel-extension email impp""".split())
_HONEYPOT_RE = re.compile(r"(?i)honey|(?<![a-z])hp(?![a-z])")
_SKIP_WORDS = re.compile(r"(?i)\b(skip|jump)\b")
_ACCESSIBILITY_WORDS = re.compile(r"(?i)(?<![a-z])(accessibility|vpat)(?![a-z])")
REFRESH_MAX_S = 20 * 3600                              # WCAG 2.2.1 lets a time limit over 20 hours be
# The two-letter language codes in the IANA registry that BCP 47 uses.
_LANGUAGES = frozenset("""
    aa ab ae af ak am an ar as av ay az ba be bg bh bi bm bn bo br bs ca ce ch co cr cs cu cv cy da de dv dz ee el en eo es et eu
    fa ff fi fj fo fr fy ga gd gl gn gu gv ha he hi ho hr ht hu hy hz ia id ie ig ii ik in io is it iu iw ja ji jv jw ka kg ki kj
    kk kl km kn ko kr ks ku kv kw ky la lb lg li ln lo lt lu lv mg mh mi mk ml mn mo mr ms mt my na nb nd ne ng nl nn no nr nv ny
    oc oj om or os pa pi pl ps pt qu rm rn ro ru rw sa sc sd se sg sh si sk sl sm sn so sq sr ss st su sv sw ta te tg th ti tk tl
    tn to tr ts tt tw ty ug uk ur uz ve vi vo wa wo xh yi yo za zh zu""".split())


def language_valid(code):
    """4.1.74: whether <html lang> is a language tag (BCP 47): a registered
    two-letter code or a three-letter one, then parts joined by hyphens."""
    first, *rest = (code or "").strip().lower().split("-")
    return ((first in _LANGUAGES or bool(re.fullmatch(r"[a-z]{3}", first)))
            and all(re.fullmatch(r"[a-z0-9]{1,8}", x) for x in rest))


# 3.5.68: how many of each problem the evidence names.
_EXAMPLES = 5


def _describe(tag, a):
    """3.5.68: a short tag for an element with no address to name it by:
    <input type="email" name="user">."""
    attrs = " ".join(f'{k}="{a[k][:60]}"' for k in ("type", "name", "id", "class") if a.get(k))
    return f"<{tag}{' ' + attrs if attrs else ''}>"


def _iframe_hidden(a):
    """3.5.67: an iframe no visitor reaches (aria-hidden, hidden, display:none,
    visibility:hidden, or zero size), such as a tag manager's tracking frame.
    WCAG asks for titles on the frames people can reach."""
    style = a.get("style", "").replace(" ", "").lower()
    return (a.get("aria-hidden", "").lower() == "true" or "hidden" in a
            or "display:none" in style or "visibility:hidden" in style
            or a.get("width") in ("0", "1") or a.get("height") in ("0", "1"))


# 3.5.90: an onpaste handler that cancels the paste. NIST SP 800-63B
# §3.1.1.2 asks verifiers to allow pasting and password managers.
_PASTE_BLOCK_RE = re.compile(r"(?i)return\s+false|preventDefault|\bfalse\b")


def paste_outcome(a11y):
    """3.5.90: "blocked" when a password field cancels pasting, "allowed"
    when the page has password fields and none does, None without any."""
    a11y = a11y or {}
    if not a11y.get("password_fields"):
        return None
    return "blocked" if a11y.get("paste_blocked") else "allowed"


def csp_delivery_outcome(results):
    """3.5.90: "meta_only" when the page's CSP is only in a <meta> tag,
    where browsers ignore frame-ancestors, report-uri and sandbox (CSP
    Level 3), "header" when the header sends one; None otherwise."""
    page = (results or {}).get("page_signals") or {}
    header = ((results or {}).get("server_header") or {}).get("csp")
    if header:
        return "header"
    if page.get("parsed") and page.get("meta_csp"):
        return "meta_only"
    return None


def page_has_password(results):
    """3.5.90: True when the deep page analysis found a password field."""
    a11y = ((results or {}).get("page_signals") or {}).get("a11y") or {}
    return bool(a11y.get("password_fields") or a11y.get("password_forms"))


def password_form_outcome(a11y):
    """3.5.67: "get" when a form with a password field submits with GET
    (method="get", or no method at all, which HTML treats as GET) and no
    submit button posts it instead; "post"; or None when the page has no
    password field in a form."""
    forms = [f for f in (a11y.get("password_forms") or [])]
    if not forms:
        return None
    return "get" if any(f.get("method") in (None, "get") and not f.get("post_button") for f in forms) else "post"


# 3.5.60: "privacy" in a link's text or address, and the word in common
# languages (Datenschutz, confidentialité, privacidad, privacidade,
# privacità, privacybeleid, integritet, personvern, tietosuoja,
# prywatność, ochrana osobních údajů).
_PRIVACY_WORDS = re.compile(
    r"privacy|privac|datenschutz|confidentialit|privatsph|integritet|personvern|tietosuoja|prywatno|"
    r"ochrana-osobnich|ochrana osobn", re.I)


def parse_page(html):
    """3.8.3: the home page parsed once, for the page analysis, the script
    source domains and the source maps. A finalized _DeepHTMLParser, with
    `error` set to "parse: …" when the HTML broke the parser part way
    (what was read up to there is kept). Read it; don't change it."""
    page = _DeepHTMLParser()
    page.error = None
    try:
        page.feed(html or "")
    except Exception as e:              # noqa: BLE001 — lenient: real pages are full of broken markup
        page.error = f"parse: {e}"
    page.finalize()
    return page


_SHELL_TEXT_MAX = 60                # "Loading…", "Please enable JavaScript to view this page."


def page_is_shell(html, page):
    """4.1.51: whether the HTML is an empty page that JavaScript fills in:
    scripts, next to no text, and no links, images, fields, buttons, frames or
    headings. A page as long as the audit reads may hold them further down."""
    return bool(page.scripts and page.text_chars <= _SHELL_TEXT_MAX and len(html or "") < _BODY_SNIFF_BYTES // 2
                and not (page.links_total or page.images_total or page.inputs_total or page.buttons_total
                         or page.iframes_shown or page.h1_count))


def check_page_security_signals(html, page_url, audit_domain, page=None):
    """Parse the HTML body for SRI, mixed content, third-party origins, and
    a regex-light a11y subset. Runs under --deep only.

    page_url      — the final URL after redirects (from check_redirect)
    audit_domain  — the apex domain for first-vs-third-party classification

    Returns a dict with deeply structured results — see render layer for
    presentation. The render layer surfaces "0 found" lines explicitly so
    the reader can tell the parser succeeded but the page genuinely has
    no <img>/<input>/etc — common when the captured body is a bot-mitigation
    challenge page or a real SPA shell rendered client-side.
    """
    if not html:
        return {"parsed": False, "error": "no body"}

    # Lenient: a page that broke the parser part way returns what was read.
    parser = page or parse_page(html)

    # ── First-vs-third-party classification ──────────────────────────────────
    # Use the org domain so https://api.example.com on example.com is "first
    # party". Anything outside that boundary is third-party.
    base_org = _org_domain(audit_domain) or audit_domain

    def _origin_of(url):
        if not url:
            return None
        if url.startswith("//"):
            url = "https:" + url
        elif url.startswith("/"):
            return None  # relative URL, same origin
        elif not url.startswith(("http://", "https://")):
            return None
        try:
            host = urlparse(url).netloc.lower().split(":")[0]
            return host
        except Exception:
            return None

    def _is_third_party(host):
        if not host:
            return False
        host_org = _org_domain(host) or host
        return host_org != base_org

    third_party_origins = set()
    for s in parser.scripts:
        host = _origin_of(s["src"])
        if host and _is_third_party(host):
            third_party_origins.add(host)
    for s in parser.stylesheets:
        host = _origin_of(s["href"])
        if host and _is_third_party(host):
            third_party_origins.add(host)
    for src in parser.iframes:
        host = _origin_of(src)
        if host and _is_third_party(host):
            third_party_origins.add(host)

    # ── SRI on third-party scripts and stylesheets ──────────────────────────
    external_scripts = [s for s in parser.scripts
                        if s["src"] and _is_third_party(_origin_of(s["src"]) or "")]
    external_styles  = [s for s in parser.stylesheets
                        if s["href"] and _is_third_party(_origin_of(s["href"]) or "")]
    external_total   = len(external_scripts) + len(external_styles)
    sri_protected    = (sum(1 for s in external_scripts if s["integrity"]) +
                        sum(1 for s in external_styles  if s["integrity"]))
    # 3.5.68: the ones without, for the evidence.
    sri_missing      = ([s["src"] for s in external_scripts if not s["integrity"]]
                        + [s["href"] for s in external_styles if not s["integrity"]])[:10]

    # 4.1.35: everything the page loads from other sites, for the report's Full details.
    external = ([{"url": s["src"][:300], "kind": "script", "integrity": bool(s["integrity"])} for s in external_scripts]
                + [{"url": s["href"][:300], "kind": "style sheet", "integrity": bool(s["integrity"])}
                   for s in external_styles]
                + [{"url": src[:300], "kind": "frame", "integrity": None} for src in parser.iframes
                   if _is_third_party(_origin_of(src) or "")])[:40]

    if external_total == 0:
        sri_outcome = "no_external_scripts"
    elif sri_protected == external_total:
        sri_outcome = "all_external_have_sri"
    elif sri_protected > 0:
        sri_outcome = "some_external_have_sri"
    else:
        sri_outcome = "external_without_sri"

    # ── Mixed content (page served over HTTPS, but resources over HTTP) ─────
    is_https_page = page_url and page_url.lower().startswith("https://")
    mixed_active  = []
    mixed_passive = []
    if is_https_page:
        for s in parser.scripts:
            if s["src"].startswith("http://"):
                mixed_active.append(s["src"])
        for s in parser.stylesheets:
            if s["href"].startswith("http://"):
                mixed_active.append(s["href"])
        for src in parser.iframes:
            if src.startswith("http://"):
                mixed_active.append(src)
        # Note: we don't see <img>/<video> sources unless we extend the parser.
        # Keeping the parser narrow so we focus on the high-impact mixed content.

    if not is_https_page:
        mixed_outcome = "none"   # page itself is HTTP — mixed content doesn't apply
    elif mixed_active:
        mixed_outcome = "active"
    elif mixed_passive:
        mixed_outcome = "passive_only"
    else:
        mixed_outcome = "none"

    # ── A11y signals (regex/parser-light, NOT a real WAVE substitute) ────────
    aria_broken = parser.aria_broken(whole=bool(re.search(r"(?i)</(body|html)\s*>", html[-20_000:])))
    a11y = {
        "html_lang_set":       parser.html_lang is not None and parser.html_lang.strip() != "",
        "html_lang":           parser.html_lang,
        "images_total":        parser.images_total,
        "images_missing_alt":  parser.images_no_alt,
        "inputs_total":        parser.inputs_total,
        "inputs_unlabeled":    parser.inputs_unlabeled,
        "empty_buttons":       parser.empty_buttons,
        "empty_links":         parser.empty_links,
        # 3.5.67
        "buttons_total":       parser.buttons_total,
        "links_total":         parser.links_total,
        "iframes_shown":       parser.iframes_shown,
        "iframes_untitled":    parser.iframes_untitled,
        "h1_count":            parser.h1_count,
        "password_forms":      [{k: f[k] for k in ("method", "action", "post_button")}
                                for f in parser.forms if f["password"]][:10],
        # 3.5.90
        "password_fields":     parser.password_fields,
        "paste_blocked":       parser.paste_blocked,
        "examples":            {**parser.examples, "aria_broken": aria_broken[:_EXAMPLES]},     # 3.5.68
        # 4.1.74
        "html_lang_valid":     language_valid(parser.html_lang),
        "refresh_after":       parser.refresh_after,
        "aria_used":           parser.aria_used,
        "aria_broken":         len(aria_broken),
        "contact_fields":      parser.contact_fields,
        "contact_fields_bare": parser.contact_fields_bare,
        "main_shown":          parser.main_shown,
        "skip_link":           bool(parser.skip_link),
        "accessibility_link":  parser.accessibility_link,
        # 3.5.60
        "privacy_link":        parser.privacy_link,
        # 3.5.35
        "viewport":            parser.viewport,
        "viewport_blocks_zoom": viewport_blocks_zoom(parser.viewport),
        "title_set":           bool(parser.title_text),
        "title":               (parser.title_text or "")[:150] or None,
    }
    # 3.5.35: forms on an https page that send to an http:// address.
    forms_http = [act for act in parser.form_actions if act.lower().startswith("http://")]

    return {
        "parsed":               True,
        "body_bytes":           len(html),
        "js_shell":             page_is_shell(html, parser),       # 4.1.51
        "seen":                 page_seen.read(parser, page_url, _org_domain, html),             # 4.1.52
        "scripts_total":        len(parser.scripts),
        "stylesheets_total":    len(parser.stylesheets),
        "external_scripts":     len(external_scripts),
        "external_styles":      len(external_styles),
        "third_party_origins":  sorted(third_party_origins),
        # 3.5.25: the other sites the page runs scripts from.
        "third_party_script_origins": sorted({_origin_of(x["src"]) for x in external_scripts} - {None, ""}),
        # 3.5.35
        "forms_total":          parser.forms_total,
        "forms_https_page":     bool(is_https_page),
        "forms_http_action":    forms_http[:10],
        "sri_protected":        sri_protected,
        "sri_external_total":   external_total,
        "sri_outcome":          sri_outcome,
        "sri_missing":          sri_missing,
        # 4.1.21: what the page loads from other sites, by address.
        "external_urls":        ([s["src"][:300] for s in external_scripts]
                                 + [s["href"][:300] for s in external_styles])[:40],
        "external":             external,
        "mixed_active":         mixed_active[:20],   # cap at 20 for readability
        "mixed_active_count":   len(mixed_active),
        "mixed_outcome":        mixed_outcome,
        "iframe_count":         len(parser.iframes),
        "meta_csp":             parser.meta_csp_value,
        # 4.1.79
        "plugins":              [list(x) for x in dict.fromkeys(parser.plugins)][:10],
        "private_refs":         parser.private_refs,
        "private_refs_total":   parser.private_refs_total,
        "file_listing":         file_listing(html),
        "a11y":                 a11y,
    }


# ── STARTTLS probe of MX hosts (--deep only — heaviest single check) ─────────

# 4.1.82: 5 s to connect, then 10 s for each answer. Postfix's postscreen keeps
# an unknown client waiting 6 s for its greeting (postscreen_greet_wait), so
# those servers went untested at 5 s. The whole probe ends
# before the audit does (AUDIT_WALL_DEADLINE_S). The one for a redirect target
# starts later and ends sooner, so it keeps the old limits.
_STARTTLS_CONNECT_TIMEOUT = 5
_STARTTLS_STEP_TIMEOUT = 10
_STARTTLS_BUDGET = 12.0
_STARTTLS_LATE = (5, 6.0)           # the same two, for a follow-up
_SMTP_PORT = 25                     # 3.5.79: a constant, so tests can use a local server

# 3.5.7: smtplib reads a reply's lines with no limit on how many. A greeting
# or EHLO answer is a few lines (EHLO lists one extension per line, rarely
# more than 20); a server that keeps sending "250-" lines is cut off here.
_SMTP_MAX_REPLY_LINES = 200


class _ReplyLineLimit:
    """The SMTP connection's reply reader, raising once one reply passes
    _SMTP_MAX_REPLY_LINES (smtplib reports it as a disconnect)."""

    def __init__(self, f):
        self._f = f
        self.lines = 0

    def readline(self, size=-1):
        self.lines += 1
        if self.lines > _SMTP_MAX_REPLY_LINES:
            raise OSError(f"reply longer than {_SMTP_MAX_REPLY_LINES} lines")
        return self._f.readline(size)

    def close(self):
        self._f.close()


def _bounded_smtp(timeout, connect=None):
    """An smtplib.SMTP whose replies are capped at _SMTP_MAX_REPLY_LINES.
    `connect`: its own, shorter limit for connecting (4.1.82)."""
    class _SMTP(smtplib.SMTP):
        def _get_socket(self, host, port, step):
            sock = super()._get_socket(host, port, connect or step)
            sock.settimeout(step)
            return sock

        def getreply(self):
            if self.file is None:
                self.file = _ReplyLineLimit(self.sock.makefile("rb"))
            elif isinstance(self.file, _ReplyLineLimit):
                self.file.lines = 0
            return super().getreply()
    return _SMTP(timeout=timeout)


def _sent_chain(ssl_sock):
    """4.1.13: the DER certificates the server sent, its own first."""
    return [c if isinstance(c, bytes) else c.public_bytes(ssl._ssl.ENCODING_DER)
            for c in ssl_sock.get_unverified_chain() or []]


def _cert_dns_names(der):
    """4.1.13: the DNS names in a certificate's subjectAltName extension
    (RFC 5280 §4.2.1.6), lower case."""
    v = _cert_extension(der, "2.5.29.17")
    if not v:
        return []
    _t, s, e = _der(v, 0)
    return [v[a:b].decode("ascii", "replace").lower() for tag, a, b in _der_children(v, s, e) if tag == 0x82]


def _tlsa_digests(der):
    """4.1.13: SHA-256 and SHA-512 of a certificate ("0") and of its public
    key ("1"), as hex, keyed by TLSA selector (RFC 6698 §2.1.2)."""
    import hashlib
    _t, cs, ce = _der(der, 0)
    tbs = _der_children(der, cs, ce)[0]
    fields = _der_children(der, tbs[1], tbs[2])
    if fields and fields[0][0] == 0xA0:                  # [0] version
        fields = fields[1:]
    # The key's bytes include its own tag and length, which sit between the
    # end of the field before it and its contents.
    key = der[fields[4][2]:fields[5][2]]
    return {"0": [hashlib.sha256(der).hexdigest(), hashlib.sha512(der).hexdigest()],
            "1": [hashlib.sha256(key).hexdigest(), hashlib.sha512(key).hexdigest()]}


def tlsa_matches(record, digests):
    """4.1.13: whether a TLSA record ("usage selector matching-type data")
    matches the chain a mail server sent, or None for a record senders don't
    use. RFC 7672 §3.1: DANE-EE(3) must match the server's own certificate,
    DANE-TA(2) any certificate it sent; PKIX-TA(0) and PKIX-EE(1) "SHOULD
    NOT" be published for port 25."""
    import hashlib
    parts = record.split()
    if len(parts) < 4 or parts[0] not in ("2", "3") or parts[1] not in ("0", "1") or parts[2] not in ("0", "1", "2"):
        return None
    data = "".join(parts[3:]).lower()
    if parts[2] == "0":                                  # the full certificate or key
        try:
            data = hashlib.sha256(bytes.fromhex(data)).hexdigest()
        except ValueError:
            return None
    certs = digests[:1] if parts[0] == "3" else digests
    return any(data in (c.get(parts[1]) or []) for c in certs)


def dane_match_hosts(dane, starttls_mx):
    """4.1.13: {MX host: "match" | "mismatch" | "unsigned" | "unusable"} for
    the hosts with TLSA records whose certificate was read in this audit.
    A mismatch against a certificate kept from an earlier audit isn't
    reported: the server may have changed its certificate since."""
    dane, out = dane or {}, {}
    probed = (starttls_mx or {}).get("results") or {}
    for host in dane.get("with_tlsa") or []:
        signed = (dane.get("secure") or {}).get(host)
        if signed is False:
            out[host] = "unsigned"
            continue
        res = probed.get(host) or {}
        if signed is None or not res.get("cert_digests"):
            continue
        seen = [tlsa_matches(r, res["cert_digests"]) for r in (dane.get("records") or {}).get(host) or []]
        if True in seen:
            out[host] = "match"
        elif False not in seen:
            out[host] = "unusable"
        elif not res.get("cached_at"):
            out[host] = "mismatch"
    return out


def dane_match_outcome(dane, starttls_mx):
    """4.1.13: the worst of dane_match_hosts: "mismatch", then "not_used"
    (records senders ignore), then "match"; None when none was judged."""
    got = set(dane_match_hosts(dane, starttls_mx).values())
    if not got:
        return None
    return "mismatch" if "mismatch" in got else "match" if got == {"match"} else "not_used"


def mail_cert_name_hosts(starttls_mx):
    """4.1.13: {MX host: whether its certificate names it} for each mail
    server whose certificate's names were read (RFC 8461 §4.2: the MX host
    name must match a DNS name in the certificate, where a wildcard covers
    the leftmost label only)."""
    return {host: any(_mx_pattern_match(n, host) for n in res["cert_names"])
            for host, res in ((starttls_mx or {}).get("results") or {}).items() if res.get("cert_names") is not None}


def check_starttls_mx(mx_entries, late=False):
    """For each MX host, open TCP/25, EHLO, STARTTLS, and inspect the cert.

    This is the heaviest --deep check (typically 2-5 seconds per MX host),
    which is why it's behind the flag. Probing port 25 is also blocked from
    many residential ISPs and cloud providers — partial results are normal.

    Returns a dict mx_host -> {tls_version, cert_subject, cert_issuer,
    cert_expires, cert_lifetime_days, error}. Since 3.5.25 also
    cert_verified (the chain validated against the system CAs and the
    dates are current; the name is not checked), cert_verify_reason when it
    didn't, and cert_remaining_pct.
    """
    if not mx_entries:
        return {"mx_count": 0, "results": {}}
    mx_entries = mx_entries[:MAX_SERVERS_ASKED]

    # 3.4.4: each step and the whole probe have a limit, under the deadline of
    # the check itself (`late`: a follow-up's, 7 s). Before, one mail server
    # slow to greet (many delay their banner for unknown clients) ran this past
    # the deadline and every host's result was lost; now that host alone is
    # unprobed.
    timeout, budget = _STARTTLS_LATE if late else (_STARTTLS_STEP_TIMEOUT, _STARTTLS_BUDGET)
    results = {}

    def _probe(host):
        out = {"tls_version": None, "cert_subject": None, "cert_issuer": None,
               "cert_expires": None, "cert_lifetime_days": None, "error": None,
               "banner": None, "cert_verified": None, "cert_verify_reason": None,
               "cert_remaining_pct": None, "auth_before_tls": None, "session": None}

        def _said(text):
            """4.1.21: a server's words without the address it repeats: ours."""
            if isinstance(text, bytes):
                text = text.decode("utf-8", "replace")
            return transcript.without_addresses(transcript.clean(" ".join(str(text).split())))[:300]

        # Build TLS context. We turn OFF hostname verification because MX
        # certs frequently don't list every routing hostname (e.g. Outlook
        # uses *.protection.outlook.com but routes to per-tenant subdomains
        # like contoso-com.mail.protection.outlook.com, where the SAN may
        # cover the wildcard but not the full route name). Chain verification
        # stays ON so getpeercert() returns a parsed dict — Python returns
        # an empty {} from getpeercert() when verify_mode=CERT_NONE, which
        # is why earlier versions of this check captured no cert detail at
        # all. If chain validation fails, we retry with CERT_NONE.
        def _do_probe(verify):
            ctx = browser_like_context()
            ctx.check_hostname = False
            if not verify:
                ctx.verify_mode = ssl.CERT_NONE
            try:
                with _bounded_smtp(timeout, _STARTTLS_CONNECT_TIMEOUT) as smtp:
                    # 3.5.4: connect() separately to keep the greeting,
                    # which often names the mail server software (Exim).
                    code, greeting = smtp.connect(host, _SMTP_PORT)
                    # 3.5.79: connect() doesn't record the host the way
                    # SMTP(host) does, so starttls() sent an empty server
                    # name and Python refused it (ValueError) before any
                    # TLS. Every STARTTLS probe since 3.5.4 failed this way.
                    smtp._host = host
                    if isinstance(greeting, bytes):
                        greeting = greeting.decode("utf-8", "replace")
                    out["banner"] = _said(greeting) or None
                    # 4.1.21: the conversation, for the report.
                    session = out["session"] = [f"server: {code} {_said(greeting)}"]
                    if code != 220:
                        raise smtplib.SMTPConnectError(code, greeting)
                    code, _reply = smtp.ehlo()
                    # The first line greets us by our own name and address.
                    session += ["audit: EHLO", f"server: {code} " + " | ".join(
                        [host] + [_said(x) for x in (smtp.ehlo_resp or b"").split(b"\n")[1:30]])]
                    # 3.5.86: the login methods offered before encryption
                    # (RFC 4954 §4), from the EHLO reply already received.
                    out["auth_before_tls"] = sorted(set(
                        (smtp.esmtp_features.get("auth") or "").upper().split()))
                    if not smtp.has_extn("STARTTLS"):
                        return None, "Server does not advertise STARTTLS"
                    session.append("audit: STARTTLS")
                    smtp.starttls(context=ctx)
                    ssl_sock = smtp.sock
                    session.append(f"TLS handshake completed: {ssl_sock.version()}, {(ssl_sock.cipher() or ('?',))[0]}")
                    ver = ssl_sock.version() if hasattr(ssl_sock, "version") else None
                    cert = ssl_sock.getpeercert() if hasattr(ssl_sock, "getpeercert") else None
                    # 3.5.90: the certificate's key and signature, as for the website's.
                    try:
                        out.update(_cert_key_info(ssl_sock.getpeercert(binary_form=True)))
                        out.update(_cert_key_fault(ssl_sock.getpeercert(binary_form=True)))         # 4.1.60
                    except Exception:   # noqa: BLE001 — an odd certificate is skipped
                        pass
                    # 4.1.13: the names it covers, and digests of the chain
                    # sent, to compare with the MX host and its TLSA records.
                    try:
                        out["cert_names"] = _cert_dns_names(ssl_sock.getpeercert(binary_form=True))
                        out["cert_digests"] = [_tlsa_digests(d) for d in _sent_chain(ssl_sock)]
                    except Exception:   # noqa: BLE001
                        pass
                    if not verify and hasattr(ssl_sock, "getpeercert"):
                        # 3.5.25: unverified, getpeercert() is empty; read the
                        # dates and names from the certificate itself.
                        der = ssl_sock.getpeercert(binary_form=True)
                        cert = {"_der": _cert_details(der)} if der else None
                    return (ver, cert), None
            except ssl.SSLCertVerificationError as e:
                out["cert_verify_reason"] = _CERT_VERIFY_REASONS.get(getattr(e, "verify_code", None), "other")
                return None, str(e)
            except (socket.timeout, OSError, smtplib.SMTPException, ssl.SSLError) as e:
                if isinstance(e, smtplib.SMTPServerDisconnected) and "timed out" in str(e):     # 4.1.82: it did connect
                    return None, f"connected, but sent no {'answer' if out['session'] else 'greeting'} within {timeout} seconds"
                return None, str(e)
            except Exception as e:      # noqa: BLE001 — 3.5.79: reported, not mistaken for a timeout
                return None, f"probe failed: {type(e).__name__}: {e}"

        result, err = _do_probe(verify=True)
        verified = not err
        if err and ("certificate verify failed" in err
                    or "self-signed" in err
                    or "self signed" in err
                    or "certificate has expired" in err):
            # Chain validation rejected — retry without it so we can still
            # report what's there. The cert detail is informational only;
            # we don't separately score "invalid chain".
            result, err = _do_probe(verify=False)

        if err:
            out["error"] = transcript.without_addresses(err)     # 4.1.21: a refusal repeats our address
            return host, out

        ver, cert = result
        out["tls_version"] = ver
        out["cert_verified"] = verified
        if verified:
            out["cert_verify_reason"] = None

        # CERT_NONE makes getpeercert() return {} instead of None. Treat
        # both as "nothing parsable" — but at this point we negotiated
        # successfully, so emit the TLS version with no cert detail.
        if cert and "_der" in cert:
            d = cert["_der"]
            out["cert_subject"], out["cert_issuer"] = d.get("subject_cn"), d.get("issuer_cn")
            try:
                nb_dt = datetime.strptime(d["not_before"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                na_dt = datetime.strptime(d["not_after"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                out["cert_expires"] = na_dt.strftime("%Y-%m-%d")
                out["cert_lifetime_days"] = cert_days(nb_dt, na_dt)
            except (KeyError, ValueError):
                pass
        elif cert:
            subject = dict(x[0] for x in cert.get("subject", []))
            issuer  = dict(x[0] for x in cert.get("issuer", []))
            out["cert_subject"] = subject.get("commonName")
            out["cert_issuer"]  = issuer.get("commonName") or issuer.get("organizationName")
            try:
                nb = ssl.cert_time_to_seconds(cert["notBefore"])
                na = ssl.cert_time_to_seconds(cert["notAfter"])
                nb_dt = datetime.fromtimestamp(nb, tz=timezone.utc)
                na_dt = datetime.fromtimestamp(na, tz=timezone.utc)
                out["cert_expires"]       = na_dt.strftime("%Y-%m-%d")
                out["cert_lifetime_days"] = cert_days(nb_dt, na_dt)
                life = na - nb
                if life > 0:
                    out["cert_remaining_pct"] = round(100 * (na - time.time()) / life, 1)
            except Exception:
                pass
        return host, out

    hosts = [e["host"] for e in mx_entries]
    # 3.5.80: a mail server's result is shared by every domain that uses it,
    # so it's kept SHARED_CACHE_MAX; a re-audit probes them all live.
    cached = {}
    if not _ripe_fresh:
        for h in hosts:
            hit = shared_get(f"starttls|{h.lower().rstrip('.')}")
            if hit is not None:
                cached[h] = hit
    got = _run_bounded({h: (_probe, (h,)) for h in hosts if h not in cached}, budget, 4)
    for host in hosts:
        if host in cached:
            out, fetched_at = cached[host]
            out = {**out, "cached_at": fetched_at}
            _note_cache_use("starttls", fetched_at)
            results[host] = out
            continue
        res = got.get(host)
        if isinstance(res, tuple):
            _h, out = res
            # Kept: a finished probe, or a server that doesn't offer STARTTLS.
            if out.get("error") is None or out.get("error") == "Server does not advertise STARTTLS":
                shared_put(f"starttls|{host.lower().rstrip('.')}", out, SHARED_CACHE_MAX)
        else:
            # 3.5.79: a probe that raised says so; only one that ran out of
            # time is reported as no answer.
            out = {"tls_version": None, "cert_subject": None, "cert_issuer": None,
                   "cert_expires": None, "cert_lifetime_days": None, "banner": None,
                   "error": (f"probe failed: {type(res).__name__}: {res}" if isinstance(res, Exception)
                             else f"no answer within {budget:.0f}s (mail servers often delay "
                                  "or limit connections from unknown hosts)")}
        results[host] = out

    return {"mx_count": len(hosts), "results": results}


# ── Mail server legacy TLS (3.5.90, --deep) ──────────────────────────────────
# The website's legacy-TLS probes, over STARTTLS on each MX host: TLS 1.0 or
# 1.1 (RFC 8996), and RC4 or 3DES (RFC 7465, RFC 9325 §4.1). 4.1.61: then
# post-quantum key exchange (RFC 10024), when the server answered either of
# those. Up to three connections per host, one after the other, so a server that limits connections from
# one address isn't asked for more at once than the STARTTLS check asks.

# 4.1.82: 2.8 s to connect and 10 s for the rest, so that a server that greets
# late is tested too. It usually keeps a client waiting only the first time.
_MX_WEAK_CONNECT_TIMEOUT = 2.8
_MX_WEAK_STEP_TIMEOUT = 10
_MX_WEAK_BUDGET = 13.0
_MX_WEAK_HOSTS = 3


def _smtp_legacy_version_probe(host, timeout=_MX_WEAK_STEP_TIMEOUT):
    """"accepted" when the mail server completes a STARTTLS handshake at
    TLS 1.0 or 1.1, "refused", "unreachable", or "unprobed" when this
    system's OpenSSL can't offer them."""
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx = _probe_context(ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1, "DEFAULT:@SECLEVEL=0")
    if ctx is None:
        return "unprobed", None
    try:
        with _bounded_smtp(timeout, _MX_WEAK_CONNECT_TIMEOUT) as smtp:
            code, _greeting = smtp.connect(host, _SMTP_PORT)
            smtp._host = host
            if code != 220:
                return "unreachable", None
            smtp.ehlo()
            if not smtp.has_extn("STARTTLS"):
                return "unreachable", None
            code, _msg = smtp.docmd("STARTTLS")
            if code != 220:
                return "unreachable", None
            try:
                with ctx.wrap_socket(smtp.sock, server_hostname=host) as tls:
                    return "accepted", tls.version()
            except ssl.SSLError as e:
                if "NO_PROTOCOLS_AVAILABLE" in str(e).upper():
                    return "unprobed", None
                return "refused", None
            except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, EOFError):
                return "refused", None
    except (OSError, smtplib.SMTPException):
        return "unreachable", None


def check_mx_weak_tls(mx_entries):
    """3.5.90 (deep): for the first few MX hosts, whether STARTTLS accepts
    TLS 1.0/1.1 ("legacy", with "legacy_version") and RC4 or 3DES
    ("obsolete", with "obsolete_suite"), each "accepted", "refused",
    "unreachable" or "unprobed". 4.1.61: and "pq": "offered", "not_offered"
    or "unreachable", with "pq_group"."""
    hosts = [e["host"] for e in (mx_entries or []) if e.get("host")][:_MX_WEAK_HOSTS]

    log = transcript.current()
    results = {h: {"legacy": "unreachable", "obsolete": "unreachable"} for h in hosts}

    def _probe(host):
        legacy, version = _smtp_legacy_version_probe(host)
        transcript.note_tls(log, f"{host}:{_SMTP_PORT}", "TLS 1.0 and 1.1 only, after STARTTLS",
                            {"accepted": f"handshake completed: {version}", "refused": "handshake refused",
                             "unprobed": "not tested"}.get(legacy, "no answer to the TLS hello"))
        results[host] = {"legacy": legacy, "legacy_version": version, "obsolete": "unreachable"}        # 4.1.82: kept too
        raw = tls_hello.cipher_probe(host, tls_hello.RC4_SUITES + tls_hello.DES3_SUITES, port=_SMTP_PORT,
                                     timeout=_MX_WEAK_STEP_TIMEOUT, connect=_MX_WEAK_CONNECT_TIMEOUT,
                                     prelude=tls_hello.smtp_starttls_prelude(host))
        transcript.note_tls(log, f"{host}:{_SMTP_PORT}", "only RC4 and 3DES cipher suites, after STARTTLS",
                            raw.get("reply") or "no answer to the TLS hello")
        answered = {"legacy": legacy, "legacy_version": version,
                    "obsolete": raw.get("result"), "obsolete_suite": raw.get("suite")}
        results[host] = answered                    # kept even when the next question runs out of time
        if "refused" not in (legacy, raw.get("result")) and "accepted" not in (legacy, raw.get("result")):
            return
        pq = tls_hello.pq_probe(host, port=_SMTP_PORT, timeout=_MX_WEAK_STEP_TIMEOUT, connect=_MX_WEAK_CONNECT_TIMEOUT,
                                prelude=tls_hello.smtp_starttls_prelude(host))
        transcript.note_tls(log, f"{host}:{_SMTP_PORT}", f"{TLS_OFFERS['pq']}, after STARTTLS",
                            pq.get("reply") or "no answer to the TLS hello")
        results[host] = {**answered, "pq": pq["result"], "pq_group": pq["group"]}

    if hosts:
        _run_bounded({h: (_probe, (h,)) for h in hosts}, _MX_WEAK_BUDGET, 3)
    return {"results": dict(results)}


def mail_pq_outcome(weak):
    """4.1.61: "not_offered" when an MX host refuses post-quantum key
    exchange, "offered" when every host that answered offers it, None when
    none was asked or answered."""
    said = {r.get("pq") for r in ((weak or {}).get("results") or {}).values()}
    return "not_offered" if "not_offered" in said else "offered" if "offered" in said else None


def mail_weak_tls_outcome(weak):
    """3.5.90: "accepted" when an MX host accepts TLS 1.0/1.1 or RC4/3DES
    over STARTTLS, "refused" when every host that answered refused both,
    None when no host could be tested."""
    res = ((weak or {}).get("results") or {}).values()
    if any(r.get("legacy") == "accepted" or r.get("obsolete") == "accepted" for r in res):
        return "accepted"
    if any(r.get("legacy") == "refused" and r.get("obsolete") == "refused" for r in res):
        return "refused"
    return None


def mail_cert_key_outcome(starttls_mx):
    """3.5.90: the mail servers' certificate keys and signatures: "weak_key"
    (RSA under 2048 bits, EC under 256), "weak_signature" (SHA-1 or MD5),
    "strong", or None when no key was read."""
    res = [r for r in ((starttls_mx or {}).get("results") or {}).values() if (r or {}).get("cert_key_type")]
    if not res:
        return None
    if any(_cert_key_outcome(r) == "weak_key" for r in res):
        return "weak_key"
    if any(_cert_sig_outcome(r) == "weak_signature" for r in res):
        return "weak_signature"
    return "strong"


# 3.5.90: mail server software in the SMTP greeting. Exchange Server and
# Exchange Online both greet with "Microsoft ESMTP MAIL Service"; Exchange
# Online's hosts are under protection.outlook.com (and outlook.com).
# 4.1.69: "…MAIL Service, Version: 8.5.9600…" is the SMTP service of IIS, not
# Exchange: Exchange 2007 and later leave the version out.
_EXCHANGE_GREETING = re.compile(r"Microsoft ESMTP MAIL Service(?!, Version:)", re.I)
_EXCHANGE_ONLINE_HOSTS = (".outlook.com", ".outlook.cn", ".office365.us")
# Products that put their version in the greeting by default or by common
# configuration, with the version after the name.
_MAIL_VERSION_RE = re.compile(
    r"\b(Exim|Sendmail|Postfix|MDaemon|hMailServer|Kerio Connect|IceWarp|CommuniGate Pro|Zimbra|"
    r"OpenSMTPD|Haraka|Courier|qmail|Microsoft ESMTP MAIL Service, Version:)\s*v?(\d+\.\d+(?:[.\d]*\d)?)",
    re.I)


def mail_greeting_info(starttls_mx):
    """3.5.90: {"exchange": [on-premises Exchange hosts], "versions":
    [(host, product, version)]} from the greetings the deep STARTTLS
    probe received."""
    exchange, versions = [], []
    for host, r in sorted(((starttls_mx or {}).get("results") or {}).items()):
        banner = (r or {}).get("banner") or ""
        if _EXCHANGE_GREETING.search(banner) and not host.lower().rstrip(".").endswith(_EXCHANGE_ONLINE_HOSTS):
            exchange.append(host)
        m = _MAIL_VERSION_RE.search(banner)
        if m:
            product = m.group(1).split(",")[0]
            versions.append((host, product, m.group(2)))
    return {"exchange": exchange, "versions": versions}


def greets_as_exchange(starttls_mx):
    return bool(mail_greeting_info(starttls_mx)["exchange"])


_MAIL_WEB_BUDGET = 4.0
_MAIL_WEB_HOSTS = 2
_MAIL_WEB_STEPS = 4


def check_mail_web(starttls_mx):
    """4.1.62 (deep): the version of a mail server that greets as Exchange
    Server, which its greeting leaves out. Opens the server's own web page
    once, as a browser does, and follows it to its sign-in page as long as it
    stays on the same server. Nothing is guessed and nobody signs in.
    {"results": {host: {"exchange_version", "exchange_version_source", "url"}
    or {"error"}}}."""
    hosts = mail_greeting_info(starttls_mx)["exchange"][:_MAIL_WEB_HOSTS]

    def _look(host):
        url, deadline = f"https://{host}/", time.monotonic() + _MAIL_WEB_BUDGET
        for _step in range(_MAIL_WEB_STEPS):
            left = deadline - time.monotonic()
            if left <= 0:
                break
            try:
                r = _http_get(url, follow_redirects=False, timeout=left)
            except Exception:           # noqa: BLE001 — many mail servers have no web page, and that's fine
                return {"error": "no answer"}
            found = _exchange_build(r.headers, r.text)
            if found["exchange_version"]:
                return {**found, "url": url}
            onward = urllib.parse.urljoin(url, r.headers.get("location") or "") if r.is_redirect else None
            to = urlparse(onward or "")
            if to.scheme != "https" or (to.hostname or "").rstrip(".") != host.lower().rstrip("."):
                break
            url = onward
        return {"error": "its web page doesn't show the version"}

    got = _run_bounded({h: (_look, (h,)) for h in hosts}, _MAIL_WEB_BUDGET + 0.5, _MAIL_WEB_HOSTS)
    return {"results": {h: got[h] if isinstance(got.get(h), dict) else {"error": "no answer"} for h in hosts}}


def _exchange_techs(mail_web, today=None):
    """4.1.62: end-of-life judgements for the Exchange versions check_mail_web read."""
    techs = []
    for host, r in ((mail_web or {}).get("results") or {}).items():
        build = (r or {}).get("exchange_version") or ""
        t = _product_release_judgement("exchange", _exchange_release(build), "mail_web", build.strip(), today)
        if t and not any(x["version"] == t["version"] and x["detail"] == t["detail"] for x in techs):
            techs.append({**t, "host": host})
    return techs


def mail_software_outcome(starttls_mx, mail_web=None):
    """3.5.90: "exchange_onprem" when an MX host greets as Exchange Server
    on the domain's own servers; None otherwise (not rated). 4.1.62: with the
    version, "exchange_supported"; an unsupported one is an end-of-life
    finding instead, and isn't said twice."""
    hosts = mail_greeting_info(starttls_mx)["exchange"]
    if not hosts:
        return None
    read = ((mail_web or {}).get("results") or {})
    releases = {_exchange_release((read.get(h) or {}).get("exchange_version") or "") for h in hosts}
    if releases == {"subscription"}:
        return "exchange_supported"
    return "exchange_onprem" if None in releases else None


def mail_version_outcome(starttls_mx):
    """3.5.90: "shown" when a greeting names its software's version,
    "hidden" when greetings were read and none does, None when none was."""
    res = ((starttls_mx or {}).get("results") or {}).values()
    if not any((r or {}).get("banner") for r in res):
        return None
    return "shown" if mail_greeting_info(starttls_mx)["versions"] else "hidden"


# ── Findings ──────────────────────────────────────────────────────────────────
# There are no points. Every check resolves to one OUTCOME, and rubric.json maps
# each (check, outcome) to a severity and the sentence shown in reports:
#
#   critical  broken or unsupported today
#   high      an important protection is missing or weak
#   medium    an expected practice is missing
#   low       a refinement
#   info      optional, or could not be determined — listed, never counted
#   pass      the practice is met
#
# This module owns the BRANCHING — deciding which outcome applies for a given
# result dict. Nothing is added up, so there is no denominator for a row to
# fall out of: a check either produces a finding or it does not.

SEVERITIES = ("critical", "high", "medium", "low", "info", "pass")
ISSUE_SEVERITIES = ("critical", "high", "medium", "low")
_REDIRECT_PREFIX = "redirect target: "


def _finding_entry(label, outcome):
    """(severity, text) for a check outcome, or None when rubric.json does not
    list it (the outcome then produces no finding)."""
    base = label[len(_REDIRECT_PREFIX):] if label.startswith(_REDIRECT_PREFIX) else label
    entry = (_FINDINGS.get(base) or {}).get(outcome)
    if not entry:
        return None
    return entry[0], entry[1]


def _mx_pattern_match(pattern, host):
    """RFC 8461 §4.1: exact match, or "*." covering exactly one left label."""
    pattern, host = pattern.lower().rstrip("."), host.lower().rstrip(".")
    if pattern.startswith("*."):
        rest = pattern[2:]
        return host.endswith("." + rest) and "." not in host[: -len(rest) - 1]
    return pattern == host


def _legacy_tls_outcome(legacy):
    """Worst deprecated protocol accepted; None when the probes couldn't tell."""
    t10, t11 = legacy.get("tls1_0"), legacy.get("tls1_1")
    if t10 == "accepted":
        return "tls1_0_accepted"
    if t11 == "accepted":
        return "tls1_1_accepted"
    if t10 == "refused" and t11 == "refused":
        return "disabled"
    if "unprobed" in (t10, t11):
        return "unprobed"
    return None


def _forward_secrecy_outcome(legacy):
    nul, rsa = legacy.get("null_cipher"), legacy.get("static_rsa")
    if nul == "accepted":
        return "null_cipher"
    if rsa == "accepted":
        return "static_rsa"
    if legacy.get("static_ecdh") == "accepted":                  # 4.1.30
        return "static_ecdh"
    if rsa == "refused" and nul in ("refused", "unprobed"):
        return "required"
    if rsa == "unprobed":
        return "unprobed"
    return None


# ── CAA and the current certificate's CA (3.5.25) ────────────────────────────
# caa_identifiers.json is built from CCADB by tools/update_caa_data.py.
_CAA_IDS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "caa_identifiers.json")
with open(_CAA_IDS_PATH, encoding="utf-8") as _f:
    CAA_IDENTIFIERS = json.load(_f)


def ca_caa_names(tls):
    """(the CAA names the certificate's CA recognizes, "key" or "name"), or
    (None, None) when the CA isn't in CCADB's list. Matched by the
    certificate's Authority Key Identifier, else by the issuer's name."""
    sets = CAA_IDENTIFIERS["sets"]
    aki = (tls.get("cert_aki") or "").upper()
    if aki and aki in CAA_IDENTIFIERS["by_ski"]:
        return sets[CAA_IDENTIFIERS["by_ski"][aki]], "key"
    key = " ".join(str(tls.get("cert_issuer") or "").split()).lower()
    if key and key in CAA_IDENTIFIERS["by_name"]:
        return sets[CAA_IDENTIFIERS["by_name"][key]], "name"
    return None, None


def _caa_issuer_names(values):
    """The CA domain names in CAA issue / issuewild values (RFC 8659 §4.2):
    the part before any ';', lowercased; an empty one allows no CA."""
    return {v.split(";", 1)[0].strip().lower().rstrip(".") for v in values} - {""}


def _caa_issuer_outcome(caa, tls):
    """"allowed" / "not_allowed" for the current certificate's CA under the
    domain's CAA records, or None when there are no CAA records, no working
    certificate, or the CA isn't in CCADB's list. A wildcard certificate is
    judged by issuewild when the records have any (RFC 8659 §4.3)."""
    if caa.get("error") or not caa.get("present") or tls.get("error"):
        return None
    ca_names, _how = ca_caa_names(tls)
    if not ca_names:
        return None
    sans = tls.get("cert_san_names") or []
    wildcard = any(str(n).startswith("*.") for n in sans)
    values = caa.get("issue_wild") if wildcard and caa.get("issue_wild") else caa.get("issue")
    if values is None:
        return None
    if not values and not (wildcard and caa.get("issue_wild")):
        # Only issuewild (or iodef) records: issue is unrestricted (RFC 8659 §4.2).
        return "allowed"
    return "allowed" if _caa_issuer_names(values) & set(ca_names) else "not_allowed"


def bimi_dmarc_blocker(dmarc):
    """3.5.47: why DMARC keeps a BIMI logo from displaying, or None.
    draft-brand-indicators-for-message-identification-15 §1, §7.1: BIMI
    needs p=quarantine or p=reject, no sp=none, and with quarantine no
    pct below 100; and the DMARC record must be the one in effect."""
    d = dmarc or {}
    if not d.get("present"):
        return "you have no DMARC record"
    if dmarc_discarded(d):
        return "you publish more than one DMARC record, so none is used"
    tag, pol = dmarc_applied(d)
    if pol not in ("quarantine", "reject"):
        return f"DMARC is {tag}={pol or 'none'}"
    if (d.get("sp") or "").lower() == "none":
        return "DMARC has sp=none"
    if pol == "quarantine" and d.get("pct") not in (None, 100):
        return f"DMARC is {tag}=quarantine with pct={d.get('pct')}"
    return None


def null_mx_outcome(mx, spf, dkim):
    """3.5.47: "sends_mail" (Medium) when a null MX is published but SPF
    authorizes senders or a DKIM key is published: RFC 7505 §4.2, domains
    used to send mail "SHOULD NOT publish a null MX" and risk "having its
    mail rejected". Else "published", or with no MX at all "missing", or
    (4.1.30) "missing_subdomain" for a name that isn't a main domain, where
    a null MX is optional and few people send email."""
    if not (mx or {}).get("null_mx"):
        return "missing_subdomain" if main_domain_of((spf or {}).get("domain")) else "missing"
    record = (spf or {}).get("record")
    sends = bool(record) and (spf or {}).get("status") not in ("missing", "error") and not spf_sends_no_mail(record)
    return "sends_mail" if sends or _live_dkim_keys(dkim) else "published"


def mta_sts_mode(results):
    """4.1.13: the mode of the domain's MTA-STS policy when senders use it
    (a record is published, and the policy was read and is sound), else
    None."""
    rec = (results or {}).get("mta_sts") or {}
    pol = (results or {}).get("mta_sts_policy") or {}
    if rec.get("present") and pol.get("fetched") and not pol.get("problems"):
        return pol.get("mode")
    return None


def mta_sts_enforcing(results):
    """3.5.47: True when the domain's MTA-STS policy was read and is in
    enforce mode, so senders must refuse a certificate that doesn't
    validate (RFC 8461 §5)."""
    return mta_sts_mode(results) == "enforce"


def ns_delegation_outcome(ns_health, unreg=None):
    """3.5.90: the "Authoritative delegation" outcome: "unregistered" when
    a nameserver's domain doesn't exist, "claimable" when a lame nameserver
    is at a provider where anyone can create the zone, else "some_lame" or
    "all_authoritative" as before."""
    if ((unreg or {}).get("missing") or {}).get("ns"):
        return "unregistered"
    lame = ns_health.get("lame_ns") or []
    if any(claimable_provider(h) for h in lame):
        return "claimable"
    return "some_lame" if lame else "all_authoritative"


def dns_ttl_outcome(ns_health, dnssec):
    """4.1.77: "zero", "short_signed" (30 seconds or less in a signed zone),
    "long" (over a day), "workable", "unchecked", or None when there is
    nothing to rate (NIST SP 800-81r3 §3.7.1). 5 minutes isn't flagged, though
    NIST recommends 30: it's what Cloudflare sets for every site behind it."""
    if not ns_health.get("ttls_asked"):
        return None
    if ns_health.get("ttls") is None:
        return "unchecked"
    seconds = [x["ttl"] for x in ns_health["ttls"]]
    if not seconds:
        return None
    if 0 in seconds:
        return "zero"
    if min(seconds) <= 30 and ((dnssec or {}).get("domain") or {}).get("dnskey"):
        return "short_signed"
    return "long" if max(seconds) > 86400 else "workable"


def _score_ns_health(ns_health, dnssec, _p, unreg=None):
    """The nameserver health checks for one domain's nameservers (3.5.86:
    also a redirect target's; `_p` adds the label with its prefix)."""
    ns_health = ns_health or {}
    if not ns_health.get("error") and not ns_health.get("outside"):
        if ns_health.get("probed", 0) > 0:
            _p("Authoritative delegation", ns_delegation_outcome(ns_health, unreg))
            _p("NS not open resolver",
               "some_open" if ns_health.get("open_resolver_ns") else "all_closed")
        else:
            # 3.5.90: a nameserver under a domain that doesn't exist can't
            # be reached at all, and is still the worst finding here.
            _p("Authoritative delegation",
               "unregistered" if ((unreg or {}).get("missing") or {}).get("ns") else "unprobed")
            _p("NS not open resolver",     "unprobed")
        # 3.5.12: both sides of the zone cut, and the servers' copies.
        outcome = _delegation_outcome(ns_health)
        if outcome:
            _p("Nameserver delegation match", outcome)
        if ns_health.get("glue_own"):                                   # 4.1.79
            _p("Nameserver addresses at the registry", "out_of_date" if ns_health.get("glue_old") else "match")
        outcome = ns_serial_outcome(ns_health)
        if outcome:
            _p("Nameserver SOA serials", outcome)
        # 3.5.62: NS names that are CNAMEs (RFC 2181 §10.3).
        if ns_health.get("probed", 0) > 0 and "ns_cname" in ns_health:
            _p("NS targets not CNAMEs", "cname_target" if ns_health["ns_cname"] else "clean")
        # 3.5.59: TCP, EDNS, and the SOA signature each server serves.
        got = ns_tcp_outcome(ns_health)
        if got:
            _p("Nameservers over TCP", got[0])
        got = ns_edns_outcome(ns_health)
        if got:
            _p("Nameserver EDNS", got[0])
        got = dnssec_sig_outcome(ns_health, dnssec)
        if got:
            _p("DNSSEC signature expiry", got[0])
        got = dns_ttl_outcome(ns_health, dnssec)
        if got:
            _p("DNS record TTLs", got)


def _score_infra(infra, has_mx_any, _p):
    """The nameserver and mail server address checks for one domain (3.5.86:
    also a redirect target's)."""
    infra = infra or {}
    ns_i = infra.get("ns") or {}
    if ns_i.get("hosts") and not ns_i.get("error"):
        with_v6 = sum(1 for h in ns_i["hosts"].values() if h.get("v6"))
        unread = sum(1 for h in ns_i["hosts"].values() if h.get("v6_failed"))        # 4.1.13
        _p("Nameservers on IPv6", "two_or_more" if with_v6 >= 2
           else "unchecked" if with_v6 + unread >= 2 else "fewer_than_two")
        asns = {l["asn"] for l in ns_i.get("lookups") or [] if l.get("asn") is not None}
        if asns:
            _p("Nameserver networks", "diverse" if len(asns) >= 2 else "single_network")
        outcome = _rpki_worst(ns_i.get("lookups"))
        if outcome:
            _p("Nameserver RPKI", outcome)
    mx_i = infra.get("mx") or {}
    if has_mx_any and mx_i.get("hosts") and not mx_i.get("error"):
        hosts = list(mx_i["hosts"].values())
        n6 = sum(1 for h in hosts if h.get("v6"))
        # 4.1.13: a host whose IPv6 lookup failed isn't known to have none.
        unread = any(h.get("v6_failed") for h in hosts)
        _p("Mail servers on IPv6", "all" if n6 == len(hosts) else
           "unchecked" if unread else "partial" if n6 else "none")
        outcome = _rpki_worst(mx_i.get("lookups"))
        if outcome:
            _p("Mail server RPKI", outcome)


def _score_starttls(starttls_mx, dane, sts_mode, _p, mail_web=None):
    """STARTTLS-MX, Mail server certificates and (3.5.86) Mail server
    password login for one domain's mail servers; `_p` adds the label with
    the domain's prefix (3.5.86: also used for a redirect target)."""
    outcome = dane_match_outcome(dane, starttls_mx)              # 4.1.13
    if outcome:
        _p("DANE record match", outcome)
    if starttls_mx and starttls_mx.get("mx_count", 0) > 0:
        # 4.1.13: only MTA-STS makes senders check the certificate's name.
        named = mail_cert_name_hosts(starttls_mx)
        if named and sts_mode in ("enforce", "testing"):
            _p("MTA-STS certificate names", "match" if all(named.values()) else f"mismatch_{sts_mode}")
        host_results = (starttls_mx.get("results") or {}).values()

        # Network-error classifier: distinguish "we never got a TLS
        # handshake from this host, so we have no STARTTLS evidence"
        # from "we got an EHLO and the server explicitly didn't
        # advertise STARTTLS". The latter is the no_starttls case
        # (operator's posture is bad); the former is unprobed (we
        # don't know).
        def _classify(host_info: dict) -> str:
            err = host_info.get("error") or ""
            if not err:
                ver = (host_info.get("tls_version") or "").upper()
                if ver in ("TLSV1.3",):
                    return "tls_1_3"
                if ver in ("TLSV1.2",):
                    return "tls_1_2"
                # 3.5.74: Python names TLS 1.0 "TLSv1".
                if ver in ("TLSV1.1", "TLSV1", "TLSV1.0", "SSLV3", "SSLV2"):
                    return "tls_legacy"
                # No error AND no TLS version: treat as unprobed
                # (shouldn't happen in practice — smtplib gives one
                # or the other — but defensive).
                return "unprobed"
            # Specific error string that means "server explicitly
            # rejected STARTTLS at EHLO"
            if "does not advertise STARTTLS" in err:
                return "no_starttls"
            # Everything else (timeout, connection refused, network
            # blocked port 25, SSL handshake error) → unprobed.
            # We could try to be more granular here (e.g. an SSL
            # handshake error after a successful STARTTLS upgrade
            # might indicate cert problems rather than missing
            # STARTTLS) but for scoring purposes the actionable
            # distinction is "did we observe STARTTLS work or not"
            # and the no_starttls bucket is reserved for the
            # explicit EHLO refusal.
            return "unprobed"

        classifications = [_classify(h) for h in host_results]
        # Worst-CONFIRMED-of aggregation. Severity (worst → best):
        #   no_starttls > tls_legacy > tls_1_2 > tls_1_3
        # Unprobed hosts are dropped from the aggregation when any
        # confirmed result exists. Rationale: a network error on one
        # host (port 25 blocked egress, timeout) shouldn't pull down
        # the score for a domain where the other MX hosts produced
        # clean handshakes. The score reflects what we could measure;
        # unprobed silently exits when measurement happened elsewhere.
        # Only when EVERY host was unprobed does the check evaluate
        # to "unprobed" (0/0) — a 0/0 row that still appears in the
        # breakdown so the operator sees the check ran but produced
        # no signal.
        severity = {
            "no_starttls": 4,
            "tls_legacy":  3,
            "tls_1_2":     1,
            "tls_1_3":     0,
        }
        confirmed = [k for k in classifications if k != "unprobed"]
        if confirmed:
            worst = max(confirmed, key=lambda k: severity.get(k, 0))
        else:
            worst = "unprobed"
        _p("STARTTLS-MX", worst)
        # 3.5.25: the certificates those servers presented.
        outcome = _mail_cert_outcome(starttls_mx, dane or {}, sts_mode == "enforce")
        if outcome:
            _p("Mail server certificates", outcome)
        # 3.5.86: password login offered before encryption (RFC 4954 §4).
        outcome = mail_login_outcome(starttls_mx)
        if outcome:
            _p("Mail server password login", outcome)
        # 3.5.90: the certificates' keys, and the software the greetings name.
        for label, fn in (("Mail server certificate key", mail_cert_key_outcome),
                          ("Mail server software", lambda st: mail_software_outcome(st, mail_web)),     # 4.1.62
                          ("Mail server version shown", mail_version_outcome)):
            outcome = fn(starttls_mx)
            if outcome:
                _p(label, outcome)


def _mail_cert_outcome(starttls_mx, dane, enforcing=True):
    """3.5.25: the certificates the mail servers presented over STARTTLS.

    "invalid" when one failed verification (expired, self-signed, unknown
    CA) on a server with no TLSA record (DANE authenticates its own way,
    RFC 7672, so a self-signed certificate there is fine); "renewal_overdue"
    when one is inside the last 10% of its lifetime; "valid" otherwise.
    The host name isn't judged: senders check it only under MTA-STS, which
    has its own checks. None when no server completed STARTTLS."""
    with_tlsa = set(dane.get("with_tlsa") or [])
    probed = [(h, r) for h, r in (starttls_mx.get("results") or {}).items()
              if r.get("tls_version") and r.get("cert_verified") is not None]
    if not probed:
        return None
    if any(not r["cert_verified"] and h not in with_tlsa for h, r in probed):
        # 3.5.47: it stops email only where senders must refuse it.
        return "invalid" if enforcing else "invalid_unenforced"
    pct = _THRESH["cert_renewal_min_remaining_pct"]
    if any(r["cert_verified"] and r.get("cert_remaining_pct") is not None and r["cert_remaining_pct"] < pct
           for _h, r in probed):
        return "renewal_overdue"
    return "valid"


def _shared_cacheable(srv):
    """3.5.25: may a shared cache store this response (RFC 9111 §3, §5.2.2)?
    Only explicit permission counts: public, s-maxage, max-age above 0, or
    an Expires date. private or no-store forbids it; no-cache makes every
    reuse wait for the origin, so the cookie isn't handed to someone else."""
    cc = (srv.get("cache_control") or "").lower()
    d = {}
    for part in cc.split(","):
        k, _, v = part.strip().partition("=")
        if k:
            d[k.strip()] = v.strip().strip('"')
    if "private" in d or "no-store" in d or "no-cache" in d:
        return False
    if "public" in d or "s-maxage" in d:
        return True
    try:
        if int(d.get("max-age", "0")) > 0:
            return True
    except ValueError:
        pass
    if "max-age" not in d and srv.get("expires"):
        try:
            from email.utils import parsedate_to_datetime
            exp = parsedate_to_datetime(srv["expires"])
            ref = parsedate_to_datetime(srv["date"]) if srv.get("date") else datetime.now(timezone.utc)
            return exp > ref
        except (TypeError, ValueError, IndexError):
            return False
    return False


# ── 3.5.38: ~all for domains that send mail, -all for those that don't ───────
# M3AAWG's Email Authentication Recommended Best Practices (2020): "SPF
# records should end in ~all" for domains that send mail, and "-all" on
# domains that do not. RFC 9989 §7.1: "some Mail Receiver architectures
# might implement SPF in advance of any DMARC operations", so "-all" "could
# cause a message to be rejected early in the SMTP transaction, before any
# DMARC processing takes place", and such rejections "will never appear in
# aggregate DMARC reports". DMARC counts only an aligned SPF pass, so to it
# ~all and -all give the same answer.
# 3.5.55: -all is rated only when ~all loses nothing: DMARC is at
# quarantine or reject (so DMARC does the rejecting) and a DKIM key is
# published (so forwarded email, which fails SPF, can still pass DMARC).
# Without DKIM, SPF is the only way email passes DMARC and forwarded email
# fails either way; at p=none, -all is the only signal to refuse spoofs.
# Microsoft recommends -all for Microsoft 365 domains; postfix-policyd-spf
# rejects on SPF fail by default (Mail_From_reject = Fail).
_SPF_AUTHORIZING = ("include:", "a", "mx", "ip4:", "ip6:", "exists:", "ptr", "redirect=")


def spf_sends_no_mail(record):
    """True when an SPF record authorizes no sender at all (no include:,
    a, mx, ip4:, ip6:, exists:, ptr or redirect=)."""
    for term in (record or "").lower().split()[1:]:
        t = term.lstrip("+-~?")
        if t.startswith("redirect=") or any(t == m or t.startswith(m + ":") or t.startswith(m + "/") or
                                            (m.endswith(":") and t.startswith(m)) for m in _SPF_AUTHORIZING):
            return False
    return True


def dmarc_discarded(dmarc):
    """3.5.42: True when more than one DMARC record is published. RFC 9989
    §4.10: "If multiple DMARC Policy Records are returned for a single
    target, they are all discarded", so the domain has no DMARC policy."""
    d = dmarc or {}
    return bool(d.get("present")) and (d.get("record_count") or 0) > 1


def dmarc_in_effect(dmarc):
    """True when a DMARC record is published and used (exactly one)."""
    return bool((dmarc or {}).get("present")) and not dmarc_discarded(dmarc)


# ── 3.5.59: nameserver TCP and EDNS, DNSSEC signatures, keys, CDS ─────────
def ns_tcp_outcome(ns_health):
    """("all"|"some_fail"|"none", [servers that failed]) for RFC 7766 §5,
    or None when no server was tested."""
    tcp = (ns_health or {}).get("tcp") or {}
    if not tcp:
        return None
    bad = sorted(h for h, ok in tcp.items() if not ok)
    return ("all" if not bad else "none" if len(bad) == len(tcp) else "some_fail"), bad


_EDNS_BROKEN = {"no_answer", "no_edns", "error"}


def ns_serial_outcome(ns_health):
    """"same", "differ" or None when fewer than two servers answered. 4.1.65:
    "separate" when they differ only between servers whose SOA records name
    different primary servers. A serial counts the versions of one primary's
    copy (RFC 1034 §4.3.5), so those of two DNS providers can't be compared."""
    h = ns_health or {}
    serials, primaries = h.get("serials") or {}, h.get("primaries") or {}
    if len(serials) < 2:
        return None
    if len(set(serials.values())) == 1:
        return "same"
    groups: dict = {}
    for host, serial in serials.items():
        groups.setdefault(primaries.get(host), set()).add(serial)
    return "differ" if None in groups or any(len(g) > 1 for g in groups.values()) else "separate"


def ns_edns_outcome(ns_health):
    """("compliant"|"version_wrong"|"broken", {server: problem}) for
    RFC 6891, worst first, or None when no server was tested."""
    edns = (ns_health or {}).get("edns") or {}
    if not edns:
        return None
    bad = {h: o for h, o in edns.items() if o != "ok"}
    if any(o in _EDNS_BROKEN for o in bad.values()):
        return "broken", bad
    return ("version_wrong" if bad else "compliant"), bad


def dnssec_sig_outcome(ns_health, dnssec, now=None):
    """3.5.59: ("valid"|"overdue"|"expired", server, seconds left) from the
    SOA signature each authoritative server serves, the soonest to expire.
    RFC 4034 §3.1.5: an RRSIG "MUST NOT be used for authentication after
    the expiration date". Overdue: under a tenth of the signature's
    validity period left, past the point any signer renews (BIND renews
    at a quarter). None when the zone isn't signed or nothing was read."""
    if not ((dnssec or {}).get("domain") or {}).get("dnskey"):
        return None
    sigs = (ns_health or {}).get("soa_sigs") or {}
    if not sigs:
        return None
    now = time.time() if now is None else now
    host, (inc, exp) = min(sigs.items(), key=lambda kv: kv[1][1])
    left = exp - now
    if left <= 0:
        return "expired", host, int(left)
    life = max(exp - inc, 1)
    return ("overdue" if left < life / 10 else "valid"), host, int(left)


def dnssec_rsa_outcome(dnssec):
    """3.5.59: "small" when an RSA DNSKEY is under 2048 bits (NIST SP
    800-131A Rev. 2, Table 2: RSA under 2048 bits is "Disallowed" for
    signature generation), "ok" when all are 2048 or more, None when the
    zone has no RSA key or isn't signed."""
    d = (dnssec or {}).get("domain") or {}
    bits = d.get("rsa_bits") or []
    if not d.get("dnskey") or not bits:
        return None
    return "small" if min(bits) < 2048 else "ok"


def dnssec_cds_outcome(dnssec):
    """3.5.59: "published", "delete" or "missing" (RFC 7344, RFC 8078),
    rated only for a zone whose DNSSEC validates."""
    d = (dnssec or {}).get("domain") or {}
    if not (d.get("dnskey") and d.get("ad_flag")) or not d.get("cds"):
        return None
    return d["cds"]


# ── 3.5.60: SPF size, DMARC failure reports, compression ─────────────────
def spf_size_outcome(spf):
    """"too_large" when the domain's TXT answer is over 512 octets (RFC 7208
    §3.4), "fits" otherwise; None without an SPF record or a size."""
    spf = spf or {}
    if spf.get("status") in (None, "missing", "error") or not spf.get("record") or spf.get("txt_size") is None:
        return None
    return "too_large" if spf["txt_size"] > 512 else "fits"


def dmarc_ruf_outcome(dmarc):
    """("own"|"external", [outside domains]) for ruf= mailto: addresses
    (RFC 9991 §7.1: failure reports "may include PII and non-public
    information"), or None when none are set or none could be read."""
    d = dmarc or {}
    if not dmarc_in_effect(d) or d.get("error") or "ruf_outside" not in d:
        return None
    if not any(u.lower().startswith("mailto:") and "@" in u for u in d.get("ruf") or []):
        return None
    outside = d.get("ruf_outside") or []
    return ("external" if outside else "own"), outside


_COMPRESSED = ("gzip", "br", "zstd", "deflate", "compress")


def compression_outcome(server):
    """"compressed" or "uncompressed" for the home page (RFC 9110 §8.4),
    rated for an HTML page over 1,400 bytes that answered 200; None
    otherwise. Lighthouse's "Enable text compression" audit uses the same
    1.4 KiB floor."""
    s = server or {}
    if s.get("error") or s.get("status_code") != 200 or s.get("bot_challenge") or s.get("refusal_title"):
        return None
    if "html" not in (s.get("content_type") or "").lower() or (s.get("body_bytes") or 0) < 1400:
        return None
    enc = (s.get("content_encoding") or "").lower()
    return "compressed" if any(c in enc for c in _COMPRESSED) else "uncompressed"


# ── 3.5.62 ───────────────────────────────────────────────────────────────
def redirect_permanence_outcome(http_redirect):
    """"permanent" when every redirect from http:// to HTTPS is 301 or 308,
    "temporary" when one is 302, 303 or 307 (RFC 9110 §15.4); None unless
    http:// redirects to HTTPS."""
    r = http_redirect or {}
    codes = r.get("redirect_codes") or []
    if r.get("status") != "https_only" or not codes:
        return None
    return "permanent" if all(c in (301, 308) for c in codes) else "temporary"


def charset_outcome(server):
    """"utf8", "not_utf8" or "missing" for an HTML page that answered 200
    (WHATWG HTML §4.2.5.4: a declaration "is required", and the encoding
    "must be UTF-8"); None otherwise."""
    s = server or {}
    if s.get("error") or s.get("status_code") != 200 or s.get("bot_challenge") or s.get("refusal_title") or "charset" not in s:
        return None
    if "html" not in (s.get("content_type") or "").lower():
        return None
    cs = s.get("charset")
    if not cs:
        return "missing"
    return "utf8" if cs.replace("_", "-") in ("utf-8", "utf8") else "not_utf8"


def cookie_domain_outcome(cookies):
    """"domain_scoped" when a cookie the site sets has a Domain attribute, so
    every subdomain receives it (RFC 10025 §4.1.2.3; OWASP: "the Domain
    attribute should not be set"), "host_only" otherwise; None without
    cookies. Cookies set by CDNs and bot defences don't count."""
    own = cookies_kept(cookies)
    if not own:
        return None
    return "domain_scoped" if any(c.get("domain") for c in own) else "host_only"


_DMARC_STRENGTH = {"none": 0, "quarantine": 1, "reject": 2}


def dmarc_np_base(dmarc):
    """3.5.58: the policy np= replaces for subdomains that don't exist:
    sp= when it is set to a valid policy, else p= (RFC 9989 §4.7: "If the
    "np" tag is absent, the policy specified by the "sp" tag (if the "sp"
    tag is present) or the policy specified by the "p" tag ... MUST be
    applied for non-existent subdomains"). Returns (tag, value)."""
    d = dmarc or {}
    sp = (d.get("sp") or "").lower()
    if sp in _DMARC_STRENGTH:
        return "sp", sp
    return "p", (d.get("policy") or "").lower()


def dmarc_np_outcome(dmarc):
    """3.5.58: "weaker" (Medium) when np= is a weaker policy than the one it
    replaces, "set" when it is as strict or stricter, "absent" when not
    set; None when it isn't rated: no DMARC in effect, a policy inherited
    from the organizational domain, or a base policy of none (np= can't
    weaken it) or one that isn't valid."""
    d = dmarc or {}
    if not dmarc_in_effect(d) or d.get("error") or d.get("inherited_from"):
        return None
    _tag, base = dmarc_np_base(d)
    if base not in ("quarantine", "reject"):
        return None
    np = (d.get("np") or "").lower()
    if np not in _DMARC_STRENGTH:
        return "absent" if not d.get("np") else None
    return "weaker" if _DMARC_STRENGTH[np] < _DMARC_STRENGTH[base] else "set"


def dmarc_applied(dmarc):
    """4.1.65: (tag, policy) that applies to the audited name's own mail. A
    record found at a parent applies with its sp=, and with p= only when it
    has none (RFC 9989 §4.10.1)."""
    d = dmarc or {}
    if d.get("inherited_from") and d.get("sp"):
        return "sp", d["sp"].lower()
    return "p", (d.get("policy") or "").lower()


def dmarc_enforcing(dmarc):
    """3.5.55: True when the DMARC policy in effect is quarantine or
    reject, so DMARC itself refuses or quarantines email that fails."""
    return dmarc_in_effect(dmarc or {}) and dmarc_applied(dmarc)[1] in ("quarantine", "reject")


def dmarc_covers_all_mail(dmarc):
    """4.1.14: True when the DMARC policy that applies to this name is
    quarantine or reject for all of its mail: no pct= under 100, not in test
    mode, and sp= rather than p= when the record is a parent's."""
    d = dmarc or {}
    if not dmarc_in_effect(d) or d.get("error") or d.get("testing") or d.get("pct") not in (None, 100):
        return False
    return dmarc_applied(d)[1] in ("quarantine", "reject")


def _signing_dkim_keys(dkim):
    """4.1.14: the published DKIM keys that make a signature count: not
    revoked, unreadable or under 1024 bits (RFC 8301 §3.2), and not in test
    mode, where signed mail is treated as unsigned (RFC 6376 §3.6.1)."""
    return [k for k in _live_dkim_keys(dkim)
            if k.get("strength") not in ("broken", "unparseable") and not k.get("testing")]


def spf_policy_outcome(spf, dmarc, dkim=None):
    """The SPF policy outcome: the record's own ending, refined by whether
    the domain sends mail (3.5.38), whether DMARC is at quarantine or
    reject, and whether a DKIM key is published (3.5.55, 3.5.56):

      no SPF record (4.1.14): Medium when a DKIM key and a DMARC policy that
      applies to all mail do the work without it, else Critical
      DMARC not enforcing (none, p=none, discarded): -all pass, ~all Low
      DMARC enforcing, DKIM key found:                -all Low,  ~all pass
      DMARC enforcing, no DKIM key found:             -all pass, ~all pass

    RFC 7208 §8.4/§8.5: -all lets email systems reject mail from unlisted
    servers, ~all says not to reject on that alone, so until DMARC
    enforces, -all is the ending that gets spoofed email rejected. With
    DMARC enforcing, both endings fail DMARC alike, and -all only risks
    forwarded email being rejected before DKIM is checked (RFC 9989 §7.1).
    ~all with DMARC enforcing but no DKIM key found passes: selectors are
    guessed, and a missing key has a DKIM finding of its own. A DMARC
    lookup error refines nothing."""
    s = (spf or {}).get("status", "")
    d = dmarc or {}
    if (spf or {}).get("include_pass_all") and s != "pass_all_DANGEROUS":
        return "include_pass_all"        # 4.1.13: an included record lets anyone in
    if s == "missing" and dmarc_covers_all_mail(d) and _signing_dkim_keys(dkim):
        return "missing_dkim_dmarc"      # 4.1.14
    if s == "hardfail" and dmarc_enforcing(d) and _live_dkim_keys(dkim):
        return "hardfail_with_dmarc"
    if s == "softfail" and spf_sends_no_mail((spf or {}).get("record")):
        return "softfail_no_mail"
    if s == "softfail" and not d.get("error") and not dmarc_enforcing(d):
        return "softfail_no_dmarc"
    return s


# ── 3.5.35: eight checks ─────────────────────────────────────────────────────

def _live_dkim_keys(dkim):
    return [k for k in ((dkim or {}).get("keys") or {}).values() if (k or {}).get("strength") != "revoked"]


def dkim_testing_outcome(dkim):
    """"testing" when a published (not revoked) DKIM key has t=y, "off"
    otherwise; None when no key was found."""
    keys = _live_dkim_keys(dkim)
    if not keys:
        return None
    return "testing" if any(k.get("testing") for k in keys) else "off"


def dkim_hash_outcome(dkim):
    """"sha1_only" when a key's h= leaves out sha256, which leaves only
    rsa-sha1 (RFC 8301: "MUST NOT be used for signing or verifying");
    "sha256" otherwise; None when no key was found."""
    keys = _live_dkim_keys(dkim)
    if not keys:
        return None
    return "sha1_only" if any(k.get("hashes") and "sha256" not in k["hashes"] for k in keys) else "sha256"


# An authorizing ip4:/ip6: term this wide or wider (prefix length at most
# this) lets a very large number of addresses send as the domain: a /8 is
# 16.7 million IPv4 addresses. 4.1.65: an IPv6 /32 doesn't count any more. It
# is the usual block one organization gets, two US agencies list their own,
# and RIPE gives out blocks up to /29 on request, so only wider ones do.
SPF_WIDE_V4 = 8
SPF_WIDE_V6 = 28


def spf_wide_ranges(record):
    """The ip4:/ip6: terms in an SPF record that authorize a very wide range
    (pass or no qualifier; -, ~ and ? terms don't authorize)."""
    wide = []
    for term in (record or "").split():
        q, t = (term[0], term[1:]) if term[:1] in "+-~?" else ("+", term)
        t = t.lower()
        if q != "+" or not t.startswith(("ip4:", "ip6:")) or "/" not in t:
            continue
        try:
            net = ipaddress.ip_network(t[4:], strict=False)
        except ValueError:
            continue
        if net.prefixlen <= (SPF_WIDE_V6 if net.version == 6 else SPF_WIDE_V4):
            wide.append(term)
    return wide


def viewport_blocks_zoom(content):
    """True when a <meta name="viewport"> content stops people zooming:
    user-scalable=no (or 0), or maximum-scale under 2 (WCAG 1.4.4 asks for
    text resizable to 200%; axe's meta-viewport rule uses the same test)."""
    params = {}
    for part in re.split(r"[,;]", content or ""):
        if "=" in part:
            k, v = part.split("=", 1)
            params[k.strip().lower()] = v.strip().lower()
    if params.get("user-scalable") in ("no", "0"):
        return True
    try:
        return "maximum-scale" in params and float(params["maximum-scale"]) < 2
    except ValueError:
        return False


# Domains run by the operator behind the 2024 polyfill.io supply-chain
# attack: polyfill.io served malware to sites that loaded it (Namecheap
# suspended it on 2024-06-27) and polyfill.com was launched after it; the
# other four were found in the same Cloudflare account (Censys, 2024-07-02;
# BleepingComputer). Only polyfill.io was seen serving malware, so all six
# are rated as untrusted, not as proven malicious.
UNTRUSTED_SCRIPT_DOMAINS = ("polyfill.io", "polyfill.com", "bootcdn.net", "bootcss.com",
                            "staticfile.net", "staticfile.org")


def _domain_exists(name, lifetime=2.0):
    """True when `name` exists in DNS, False on NXDOMAIN, None when the
    lookup failed."""
    resolver = _get_resolver()
    saved, log = resolver.lifetime, transcript.current()
    resolver.lifetime = lifetime
    try:
        transcript.note_answer(log, name, "NS", resolver.resolve(name, "NS", raise_on_no_answer=False))
        return True
    except dns.resolver.NXDOMAIN:
        transcript.note_dns(log, name, "NS", error="NXDOMAIN")
        return False
    except Exception:                   # noqa: BLE001 — undetermined
        return None
    finally:
        resolver.lifetime = saved


# ── Unregistered domains in DNS records (3.5.90) ─────────────────────────────
# A record that names a host or address under a domain that doesn't exist
# (never registered, expired or suspended) hands that role to whoever
# registers it: an SPF include or a: / mx: / exists: target lets them send
# email that passes SPF as you; an MX host, receive your email; a
# nameserver, answer for your whole domain; a DMARC, TLS-RPT or CAA iodef
# address, read your reports. One NS lookup per registered domain says
# whether it exists (NXDOMAIN: it doesn't).

_SPF_TARGET_RE = re.compile(r"(?i)(?:^|\s)[+?~-]?(?:include|a|mx|exists|ptr)[:]([^\s/]+)|(?:^|\s)redirect=([^\s]+)")
UNREGISTERED_MAX = 30


def spf_named_domains(record):
    """3.5.90: the domain names an SPF record names in include:, a:, mx:,
    exists:, ptr: and redirect=, without macros (RFC 7208 §7)."""
    out = []
    for m in _SPF_TARGET_RE.finditer(record or ""):
        name = (m.group(1) or m.group(2) or "").strip().lower().rstrip(".")
        if name and "%" not in name and "." in name:
            out.append(name)
    return list(dict.fromkeys(out))


def _mailto_or_https_host(uri):
    u = str(uri or "").strip()
    if u.lower().startswith("mailto:"):
        addr = u[7:].split("!", 1)[0]
        return addr.rsplit("@", 1)[-1].strip().lower().rstrip(".") if "@" in addr else None
    if u.lower().startswith(("https://", "http://")):
        return (urlparse(u).hostname or "").lower().rstrip(".") or None
    return None


def unregistered_candidates(results, domain):
    """3.5.90: {role: [(name the record names, its registered domain)]}
    for the records of `domain` that name another registered domain:
    "spf", "mx", "ns", "reports"."""
    own = _org_domain(domain) or domain
    roles = {"spf": [], "mx": [], "ns": [], "reports": []}

    def add(role, name):
        name = (name or "").strip().lower().rstrip(".")
        if not name or "." not in name:
            return
        try:
            ipaddress.ip_address(name)
            return
        except ValueError:
            pass
        org = _org_domain(name)
        if org and org != own and (name, org) not in roles[role]:
            roles[role].append((name, org))

    for n in spf_named_domains((results.get("spf") or {}).get("record")):
        add("spf", n)
    for e in (results.get("mx") or {}).get("entries") or []:
        add("mx", e.get("host"))
    for n in (results.get("ns_health") or {}).get("ns_list") or []:
        add("ns", n)
    dm = results.get("dmarc") or {}
    if not dm.get("inherited_from"):
        for u in list(dm.get("rua") or []) + list(dm.get("ruf") or []):
            add("reports", _mailto_or_https_host(u))
    rua, _bad = tls_rpt_addresses(results.get("tls_rpt"))
    for u in rua:
        add("reports", _mailto_or_https_host(u))
    for u in (results.get("caa") or {}).get("iodef") or []:
        add("reports", _mailto_or_https_host(u))
    return roles


def check_unregistered_domains(results, domain):
    """3.5.90: which of the registered domains the records name don't exist.
    {"checked": [orgs], "missing": {role: [names]}, "unknown": [orgs]}."""
    roles = unregistered_candidates(results, domain)
    orgs = list(dict.fromkeys(org for pairs in roles.values() for _n, org in pairs))[:UNREGISTERED_MAX]
    exists = {}
    if orgs:
        with ThreadPoolExecutor(max_workers=min(8, len(orgs))) as ex:
            exists = dict(zip(orgs, ex.map(_domain_exists, orgs)))
    missing = {role: [n for n, org in pairs if exists.get(org) is False] for role, pairs in roles.items()}
    return {"checked": orgs, "missing": {k: v for k, v in missing.items() if v},
            "unknown": [o for o in orgs if exists.get(o) is None]}


def unregistered_outcome(unreg):
    """3.5.90: the "Unregistered domains in records" check: "spf" when SPF
    names a domain that doesn't exist, "reports" when a report address
    does, "none" when every named domain exists, "unchecked" (4.1.13) when
    the lookup of one failed; None when nothing was checked. MX hosts and
    nameservers are rated by their own checks."""
    if not unreg or not unreg.get("checked"):
        return None
    m = unreg.get("missing") or {}
    if m.get("spf"):
        return "spf"
    if m.get("reports"):
        return "reports"
    return "unchecked" if unreg.get("unknown") else "none"


# 3.5.90: DNS providers where anyone can create a zone for a domain whose
# delegation still points at the provider's nameservers after its owner
# deleted it (a lame delegation): they then answer for the whole domain.
# From "Can I take over DNS?" (github.com/indianajson/can-i-take-over-dns,
# 2026-12): the providers marked Vulnerable, and Azure DNS (Edge Case there;
# abandoned Azure delegations were taken over in bulk in April 2026, Cyble).
CLAIMABLE_NS = (
    ("DigitalOcean", re.compile(r"^ns[123]\.digitalocean\.com$")),
    ("DNS Made Easy", re.compile(r"^ns[\w-]*\.dnsmadeeasy\.com$")),
    ("Domain.com", re.compile(r"^ns[12]\.domain\.com$")),
    ("Hurricane Electric", re.compile(r"^ns[1-5]\.he\.net$")),
    ("Linode", re.compile(r"^ns[1-5]\.linode\.com$")),
    ("Name.com", re.compile(r"^ns[1-4][\w-]*\.name\.com$")),
    ("TierraNet", re.compile(r"^ns[12]\.domaindiscover\.com$")),
    ("Reg.ru", re.compile(r"^ns[12]\.reg\.ru$")),
    ("Yahoo Small Business", re.compile(r"^yns[12]\.yahoo\.com$")),
    ("Azure DNS", re.compile(r"^ns[1-4]-\d+\.azure-dns\.(?:com|net|org|info)$")),
)


def claimable_provider(ns_host):
    """3.5.90: the provider name when `ns_host` belongs to a DNS provider in
    CLAIMABLE_NS, else None."""
    h = (ns_host or "").lower().rstrip(".")
    return next((name for name, rx in CLAIMABLE_NS if rx.match(h)), None)


def script_source_domains(html, audit_domain, page=None):
    """The registrable domains of other sites the page loads scripts from."""
    parser = page or parse_page(html)
    base_org = _org_domain(audit_domain) or audit_domain
    orgs = set()
    for sc in parser.scripts:
        src = sc["src"]
        if src.startswith("//"):
            src = "https:" + src
        if not src.startswith(("http://", "https://")):
            continue
        host = (urlparse(src).hostname or "").lower().rstrip(".")
        org = _org_domain(host) or host
        if org and org != base_org:
            orgs.add(org)
    return sorted(orgs)


PAGE_DOMAINS_MAX = 40


def _csp_hosts(policy):
    """4.1.60: the host names a Content-Security-Policy trusts."""
    out = []
    for name, values in _parse_csp_header(policy).items():
        if name in ("report-uri", "report-to", "sandbox") or (name.startswith("script-src") and "'strict-dynamic'" in values):
            continue                        # 'strict-dynamic' has browsers ignore the hosts listed beside it
        for v in values:
            m = re.fullmatch(r"(?:[a-z][a-z0-9+.-]*://)?(?:\*\.)?([a-z0-9_-]+(?:\.[a-z0-9_-]+)+)(?::(?:\d+|\*))?(?:/.*)?", v.lower())
            if m:
                out.append(m.group(1))
    return out


def page_source_domains(html, audit_domain, page=None, page_url=None, csp=None):
    """4.1.60: {registrable domain: how the page uses it} for other
    organizations' domains, worst use first: "script", "form", "frame" (a
    frame or a style sheet), "csp" or "image"."""
    parser = page or parse_page(html)
    own, out = _org_domain(audit_domain) or audit_domain, {}
    base = urllib.parse.urljoin(page_url or f"https://{audit_domain}/", parser.base_href or "")

    def add(use, host):
        host = (host or "").lower().rstrip(".")
        org = _org_domain(host)
        if org and org != own and not out.get(org):
            out[org] = use

    def host_of(url):
        try:
            u = urlparse(urllib.parse.urljoin(base, url or ""))
            return u.hostname if u.scheme in ("http", "https") else None
        except ValueError:
            return None

    for org in script_source_domains(html, audit_domain, parser):
        out[org] = "script"
    for use, urls in (("form", parser.form_actions), ("frame", [*parser.iframes, *(s["href"] for s in parser.stylesheets)])):
        for url in urls:
            add(use, host_of(url))
    for policy in (csp, parser.meta_csp_value):
        for host in _csp_hosts(policy or ""):
            add("csp", host)
    for url in parser.images:
        add("image", host_of(url))
    return out


def check_script_domains(html, audit_domain, page=None, page_url=None, csp=None):
    """3.5.35 (deep): whether the other sites the page loads scripts from
    still exist in DNS, and whether any is a known-untrusted CDN. A script
    domain that doesn't exist (unregistered, expired or suspended) can be
    registered by someone else, who then runs code on the page. 4.1.60: also
    the domains its forms, frames, style sheets, images and CSP name."""
    uses = page_source_domains(html, audit_domain, page, page_url, csp)
    rank = {"script": 0, "form": 1, "frame": 2, "csp": 3, "image": 4}
    orgs = sorted(uses, key=lambda o: (rank[uses[o]], o))[:PAGE_DOMAINS_MAX]
    exists = {}
    if orgs:
        with ThreadPoolExecutor(max_workers=min(16, len(orgs))) as ex:
            exists = dict(zip(orgs, ex.map(_domain_exists, orgs)))
    return {"checked": orgs, "uses": {o: uses[o] for o in orgs},
            "untrusted": [o for o in orgs if o in UNTRUSTED_SCRIPT_DOMAINS and uses[o] == "script"],
            "missing": [o for o in orgs if exists.get(o) is False],
            "unknown": [o for o in orgs if exists.get(o) is None]}


def script_domains_outcome(sd):
    if not sd or "checked" not in sd:
        return None
    if sd.get("untrusted"):
        return "untrusted_cdn"
    if sd.get("missing"):
        # 4.1.60: by the worst use. An older audit read only the scripts.
        found = {(sd.get("uses") or {}).get(o, "script") for o in sd["missing"]}
        return next(o for use, o in (("script", "missing"), ("form", "missing_form"), ("frame", "missing_frame"),
                                     ("csp", "missing_csp"), ("image", "missing_image")) if use in found)
    return "unchecked" if sd.get("unknown") else "ok"            # 4.1.13


# ── The site's own files (4.1.70, --deep) ─────────────────────────────────────
# The scripts and style sheets the home page loads from the site's own
# addresses, read as a browser reads them. Two checks use them: Source maps
# (3.5.90), and the library versions, which a site that serves its own
# copies often shows only inside the file.
#
# A script that ends with "//# sourceMappingURL=…" (or is served with a
# SourceMap header) tells anyone where its source map is, and the map
# usually holds the original, unminified source with its comments. The maps
# themselves are not fetched.

SITE_FILES_MAX = 10
SITE_STYLES_MAX = 3
SITE_FILES_AT_ONCE = 6                  # as many as a browser opens to one site
SITE_FILES_BUDGET = 2.0
SITE_FILE_READ_BYTES = 3_000_000        # to reach the end of a large script, where the source map is named
SITE_FILE_SEARCH_BYTES = 1_000_000      # of which the library versions are looked for in this much
SITE_FILES_SEARCH_S = 1.0               # processor time for that, over all files
_SOURCE_MAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"<>]+)")
_HAS_VERSION_RE = re.compile(r"\d+\.\d+\.\d+")
_LIKELY_LIBRARY_RE = re.compile(
    r"jquery|bootstrap|angular|react|vue|moment|lodash|underscore|knockout|vendor|bundle|plugin|lib|common|chunk|main|app"
    r"|script|global|core|combined|all|head|site|theme|index", re.I)
# Folders of site software that fixes flaws in the library copies it ships and
# keeps their version numbers: WordPress, Drupal, Joomla and Magento.
_MAKER_PATCHES_RE = re.compile(r"/wp-includes/|/misc/|/core/|/media/jui/|/media/vendor/|/static/version\d+/")


def _own_address(url, org):
    u = urlparse(url)
    host = (u.hostname or "").lower()
    return u.scheme == "https" and bool(host) and (_org_domain(host) or host) == org


def site_file_addresses(html, page_url, page=None):
    """4.1.70: [(address, "script" or "style")] of the site's own files to
    read, at most SITE_FILES_MAX: those the page loads over https:// from its
    own registered domain. When there are more, the likeliest to hold a library
    come first; a file whose address already gives a version comes last."""
    parser = page or parse_page(html)
    host = (urlparse(page_url).hostname or "").lower()
    org = _org_domain(host) or host
    found = {}
    for kind, addresses in (("script", [s["src"] for s in parser.scripts]), ("style", [s["href"] for s in parser.stylesheets])):
        for address in addresses:
            try:
                url = urllib.parse.urldefrag(urllib.parse.urljoin(page_url, address or "")).url
                if address and len(url) <= _MAX_SCRIPT_ADDRESS and _own_address(url, org):
                    found.setdefault(url, kind)
            except ValueError:          # not an address
                continue

    def rank(item):
        url, kind = item
        path = urlparse(url).path
        return (bool(_HAS_VERSION_RE.search(path)), kind == "style" and not re.search("bootstrap|awesome", path, re.I),
                not _LIKELY_LIBRARY_RE.search(path.rsplit("/", 1)[-1]))
    out, styles = [], 0
    for url, kind in sorted(found.items(), key=rank):
        styles += kind == "style"
        if kind == "script" or styles <= SITE_STYLES_MAX:
            out.append((url, kind))
    return out[:SITE_FILES_MAX]


def _read_site_file(url, kind, org, deadline):
    """One file: {"text", "map"} or {"error"}. A redirect is followed only to
    the site's own addresses."""
    try:
        for _hop in range(4):
            left = deadline - time.monotonic()
            if left <= 0:
                return {"error": "out of time"}
            with _get_client().stream("GET", url, follow_redirects=False,
                                      timeout=httpx.Timeout(left, connect=min(left, _http_connect_timeout))) as resp:
                if resp.status_code in (301, 302, 303, 307, 308):
                    url = urllib.parse.urljoin(url, resp.headers.get("Location") or "")
                    if not _own_address(url, org):
                        return {"error": "redirects to another site"}
                    continue
                if resp.status_code != 200:
                    return {"error": f"HTTP {resp.status_code}"}
                if "html" in (resp.headers.get("Content-Type") or "").lower():
                    return {"error": "a web page, not a file"}
                ref = resp.headers.get("SourceMap") or resp.headers.get("X-SourceMap")
                body = bytearray()
                for chunk in resp.iter_bytes():
                    body += chunk
                    if len(body) >= (SITE_FILE_READ_BYTES if kind == "script" else SITE_FILE_SEARCH_BYTES):
                        break
                    if time.monotonic() > deadline:
                        return {"error": "out of time"}
            if kind == "script" and not ref:
                m = list(_SOURCE_MAP_RE.finditer(body[-4096:].decode("utf-8", "replace")))
                ref = m[-1].group(1) if m else None
            return {"text": body[:SITE_FILE_SEARCH_BYTES].decode("utf-8", "replace"), "map": ref.strip() if ref else None}
    except Exception as e:              # noqa: BLE001 — a file not read is "not determined"
        return {"error": str(e)[:120] or type(e).__name__}
    return {"error": "too many redirects"}


def check_site_files(html, page_url, page=None):
    """4.1.70 (deep): read the site's own scripts and style sheets. {"files":
    [{"file", "kind", "map"}] read, "not_read": [{"file", "kind", "why"}],
    "libraries": [{"library", "version", "file", "eol_only"}]}, where eol_only
    marks a copy whose flaws can't be told from its version."""
    wanted = site_file_addresses(html, page_url, page)
    host = (urlparse(page_url).hostname or "").lower()
    org = _org_domain(host) or host
    deadline = time.monotonic() + SITE_FILES_BUDGET
    got = _run_bounded({url: (_read_site_file, (url, kind, org, deadline)) for url, kind in wanted},
                       SITE_FILES_BUDGET, SITE_FILES_AT_ONCE)
    files, not_read, libraries, spent = [], [], [], 0.0
    for url, kind in wanted:
        res = got.get(url)
        if not isinstance(res, dict) or res.get("error"):
            not_read.append({"file": url, "kind": kind, "why": res["error"] if isinstance(res, dict) else "out of time"})
            continue
        files.append({"file": url, "kind": kind, "map": res["map"]})
        if spent < SITE_FILES_SEARCH_S:
            began = time.perf_counter()
            for library, version in libraries_in_file(res["text"], style=kind == "style"):
                libraries.append({"library": library, "version": version, "file": url,
                                  "eol_only": kind == "style" or bool(_MAKER_PATCHES_RE.search(urlparse(url).path))
                                  or (library == "jquery-ui" and not _JQUERY_UI_FLAWED_RE.search(res["text"]))})
            spent += time.perf_counter() - began
    return {"files": files, "not_read": not_read, "libraries": libraries}


def check_source_maps(html, site_files):
    """3.5.90 (deep): which of the page's own scripts point to a source map,
    in an inline script or a file check_site_files read. {"checked": [urls
    read], "maps": [{"script", "map"}], "errors": [urls not read]}."""
    maps = []
    for m in _SOURCE_MAP_RE.finditer(html or ""):
        ref = m.group(1)
        maps.append({"script": "(inline script)", "map": "embedded (data: URL)" if ref.startswith("data:") else ref})
        break
    scripts = [f for f in (site_files or {}).get("files") or [] if f["kind"] == "script"]
    maps += [{"script": f["file"], "map": "embedded (data: URL)" if f["map"].startswith("data:") else f["map"]}
             for f in scripts if f["map"]]
    return {"checked": [f["file"] for f in scripts], "maps": maps,
            "errors": [f["file"] for f in (site_files or {}).get("not_read") or [] if f["kind"] == "script"]}


def source_map_outcome(sm):
    """3.5.90: "referenced" when a script points to a source map, "none"
    when scripts were read and none does, None when nothing was read."""
    if not sm or "maps" not in sm:
        return None
    if sm["maps"]:
        return "referenced"
    return "none" if sm.get("checked") else None


def nsec_outcome(dnssec):
    """3.5.90: "nsec" when the signed zone uses NSEC, which lets anyone
    list every name in it by walking the chain (RFC 4470 §1), "nsec3"
    with NSEC3; None when not signed or not looked up."""
    dom = (dnssec or {}).get("domain") or {}
    if not dom.get("dnskey") or dom.get("error") or "nsec3" not in dom:
        return None
    return "nsec" if dom["nsec3"] is None else "nsec3"


def caa_issuewild_outcome(caa, tls):
    """3.5.90: "missing" when CAA records name CAs that may issue but say
    nothing about wildcard certificates (issuewild), so the same CAs may
    issue those too (RFC 8659 §4.3), and the site's certificate isn't a
    wildcard; "set" when an issuewild record exists; None otherwise."""
    caa = caa or {}
    if caa.get("error") or not caa.get("present") or not caa.get("issue"):
        return None
    if caa.get("issue_wild"):           # 3.9.0: was read as "issuewild", which no CAA result has
        return "set"
    if wildcard_cert_outcome(tls or {}) == "wildcard":
        return None                     # wildcards in use: issue already governs them
    return "missing"


def nsec3_outcome(dnssec):
    """RFC 9276 on a signed zone's NSEC3 settings; None when not signed or
    not looked up."""
    dom = (dnssec or {}).get("domain") or {}
    if not dom.get("dnskey") or dom.get("error") or "nsec3" not in dom:
        return None
    n = dom["nsec3"]
    if n is None:
        return "ok"                     # NSEC: what RFC 9276 prefers
    it = n.get("iterations") or 0
    if it > NSEC3_SERVFAIL_AFTER:
        return "iterations_servfail"
    if it > NSEC3_INSECURE_AFTER:
        return "iterations_insecure"
    if it > 0:
        return "iterations"
    return "salt" if n.get("salt") else "ok"


# RFC 9276 Appendix A: thresholds measured interoperable at publication.
NSEC3_INSECURE_AFTER = 100
NSEC3_SERVFAIL_AFTER = 500


# 3.5.34: what a domain that sends no email should publish as DMARC
# (M3AAWG Protecting Parked Domains BCP, 2022; GOV.UK guidance for domains
# that don't send email).
NO_MAIL_DMARC = "v=DMARC1; p=reject"


def sends_and_receives_no_mail(spf, dkim, mx):
    """3.5.34: True when the domain plainly sends and receives no mail: its
    SPF is just "v=spf1 -all", no DKIM key was found at the selectors
    checked, and it has a null MX (RFC 7505) or no MX records. Unknown
    (an MX lookup error) counts as False."""
    if (spf or {}).get("status") != "null_sender" or (dkim or {}).get("found"):
        return False
    mx = mx or {}
    if mx.get("error"):
        return False
    return bool(mx.get("null_mx")) or not mx.get("entries")


def dmarc_alignment_outcome(dmarc, spf, dkim):
    """3.5.25: "strict", "mixed" or "relaxed", or None when the domain
    sends no mail. Alignment only matters for mail that passes SPF or DKIM;
    a domain whose SPF is just "v=spf1 -all" and that has no DKIM key at
    the selectors checked has none (RFC 9989 §4.4, RFC 7208 §8.4)."""
    if not (dmarc or {}).get("adkim") or not dmarc.get("aspf"):
        return None
    if (spf or {}).get("status") == "null_sender" and not (dkim or {}).get("found"):
        return None
    strict = (dmarc["adkim"] == "s") + (dmarc["aspf"] == "s")
    return ("relaxed", "mixed", "strict")[strict]


def _obsolete_cipher_outcome(legacy):
    """3.5.25: RC4 (RFC 7465: must not) is worse than 3DES (RFC 9325 §4.1:
    112-bit, should not); None when the probes couldn't tell."""
    rc4, des3 = legacy.get("rc4"), legacy.get("des3")
    if rc4 == "accepted":
        return "rc4"
    if des3 == "accepted":
        return "3des"
    if rc4 == "refused" and des3 == "refused":
        return "refused"
    return None


def _cbc_outcome(legacy):
    """3.5.25: CBC suites in TLS 1.2 (RFC 9325 §4.2)."""
    return {"accepted": "cbc", "refused": "aead_only"}.get(legacy.get("cbc"))


def _pq_outcome(legacy):
    """3.5.25: hybrid post-quantum key exchange offered in TLS 1.3.
    3.5.65: "not_offered_p256" when there is none and the server picks
    P-256 even with P-384 offered first; 3.5.67: "not_offered_x25519" when
    it picks X25519."""
    out = {"offered": "offered", "not_offered": "not_offered"}.get(legacy.get("pq"))
    if out == "not_offered" and legacy.get("classic_group") == "P-256":
        return "not_offered_p256"
    if out == "not_offered" and legacy.get("classic_group") == "X25519":
        return "not_offered_x25519"             # 3.5.67
    return out


def reneg_outcome(legacy):
    """3.5.67: "secure" or "insecure" (no renegotiation_info in the TLS 1.2
    ServerHello, RFC 5746 §3.6); None when TLS 1.2 wasn't offered or the
    probe got no answer. TLS 1.3 has no renegotiation."""
    return legacy.get("reneg") if legacy.get("reneg") in ("secure", "insecure") else None


def _cert_key_outcome(tls):
    """The leaf certificate's key size: "strong", "weak_key", "p256"
    (3.5.65), or None when the key wasn't read."""
    kind, bits = tls.get("cert_key_type"), tls.get("cert_key_bits")
    if not kind:
        return None
    if (kind == "RSA" and bits is not None and bits < 2048) or (kind == "EC" and bits is not None and bits < 256):
        return "weak_key"
    if kind == "EC" and tls.get("cert_key_curve") == "P-256":
        return "p256"                   # 3.5.65: a newly reported weakness
    return "strong"


def _cert_sig_outcome(tls):
    """The hash the leaf certificate is signed with: "strong",
    "weak_signature" (SHA-1 or MD5), or None when it wasn't read."""
    sig = (tls.get("cert_sig_alg") or "").lower()
    if not sig or not tls.get("cert_key_type"):
        return None
    return "weak_signature" if ("sha1" in sig or "md5" in sig) else "strong"


# DS digest types (RFC 8624 §3.3, RFC 9905): SHA-256 (2) and SHA-384 (4)
# are current; SHA-1 (1) and GOST R 34.11-94 (3) must not be used for new
# DS records, though validators still accept SHA-1.
_DS_MODERN_DIGESTS = {2, 4}
_DS_DEPRECATED_DIGESTS = {1, 3}


def _ds_digest_outcome(dom):
    """"modern", "sha1_extra" (a deprecated DS beside a current one),
    "sha1_only", or None when there are no DS records to judge."""
    types = set(dom.get("ds_digest_types") or [])
    if types & _DS_MODERN_DIGESTS:
        return "sha1_extra" if types & _DS_DEPRECATED_DIGESTS else "modern"
    if types & _DS_DEPRECATED_DIGESTS:
        return "sha1_only"
    return None


def delegation_diff(ns_health):
    """(parent set, zone set, per-server sets that differ) for the
    nameserver delegation check, or None when the parent's list wasn't
    read. The zone's own list is what its servers serve (falling back to
    the resolver's answer when none answered authoritatively)."""
    parent = set((ns_health.get("parent") or {}).get("ns") or [])
    if not parent:
        return None
    sets = {h: set(v) for h, v in (ns_health.get("ns_sets") or {}).items()}
    zone = set().union(*sets.values()) if sets else set(ns_health.get("ns_list") or [])
    if not zone:
        return None
    odd = {h: v for h, v in sets.items() if v != zone}
    return parent, zone, odd


def _delegation_outcome(ns_health):
    diff = delegation_diff(ns_health)
    if diff is None:
        return None
    parent, zone, odd = diff
    return "match" if parent == zone and not odd else "mismatch"


# DNSKEY algorithms fit for signing (RFC 8624, RFC 9905): RSASHA256,
# ECDSAP256SHA256, ECDSAP384SHA384, ED25519, ED448.
_DNSSEC_MODERN_ALGS = {8, 13, 14, 15, 16}


def dnssec_alg_outcome(dom):
    """"modern", "p256" (3.5.65: the only current algorithm is
    ECDSAP256SHA256, 13), "not_recommended" (RSASHA512, 10),
    "deprecated", or None when the zone isn't signed. A zone that also
    carries another current key (during a rollover) validates through it."""
    algs = set(dom.get("algorithms") or [])
    if not (dom.get("dnskey") and algs):
        return None
    if algs & (_DNSSEC_MODERN_ALGS - {13}):
        return "modern"
    if 13 in algs:
        return "p256"
    return "not_recommended" if 10 in algs else "deprecated"


def soa_ns_health(results):
    """4.1.77: the nameserver results for the zone ns_soa is about: a redirect
    target's when there is one. {} when they are other nameservers'."""
    h = results.get("redirect_target_ns_health") or results.get("ns_health") or {}
    return h if set(h.get("ns_list") or []) & set((results.get("ns_soa") or {}).get("nameservers") or []) else {}


def negative_ttl(soa, ns_health):
    """4.1.77: how long a "does not exist" answer may be saved: the lower of
    the SOA's minimum field and the SOA record's own TTL (RFC 2308 §5). None
    when no nameserver gave the TTL."""
    own = [t for t in ((ns_health or {}).get("soa_ttls") or {}).values() if isinstance(t, int)]
    return min(soa.get("minimum", 0), max(own)) if own else None


def _soa_issues(soa, ns_health=None):
    """Ways the SOA timers stray from RFC 1912 §2.2 / RFC 2308 guidance."""
    issues = []
    if soa.get("retry", 0) >= soa.get("refresh", 1):
        issues.append("retry is not shorter than refresh")
    if soa.get("expire", 0) < 604800:
        issues.append("expire is under 7 days")
    if soa.get("expire", 0) < soa.get("refresh", 0) + soa.get("retry", 0):
        issues.append("expire is shorter than refresh + retry")
    if (negative_ttl(soa, ns_health) or 0) > 86400:
        issues.append("a \"does not exist\" answer can be saved for over 1 day")
    return issues


def cert_days(issued, expires):
    """4.1.54: how many days a certificate is valid. Both its first and its
    last second count (RFC 5280 §4.1.2.5), so one that ends a second before
    the 90 days are up is a 90-day certificate."""
    return (expires - issued + timedelta(seconds=1)).days


def _rpki_worst(lookups):
    """Worst RPKI status over lookups, or "lookup_failed" when none answered."""
    statuses = [l.get("rpki_status") for l in lookups or []]
    if not statuses:
        return None
    known = [x for x in statuses if x in ("valid", "not-found", "invalid")]
    if not known:
        return "lookup_failed"
    for worst in ("invalid", "not-found"):
        if worst in known:
            return worst
    # 4.1.54: a lookup that failed isn't a route known to be valid. An address
    # nobody announces has no route to sign.
    failed = any(not l.get("rpki_status") and l.get("error") != NOT_ANNOUNCED for l in lookups)
    return "valid_so_far" if failed else "valid"


def _score_mta_sts(record, policy, pts, prefix="", mx=None):
    """MTA-STS outcome for one domain from its TXT record and policy fetch."""
    if record.get("error"):
        pts.append((f"{prefix}MTA-STS", "unchecked"))            # 4.1.13
        return
    if not record.get("present"):
        pts.append((f"{prefix}MTA-STS", "missing"))
        return
    if record.get("invalid"):
        pts.append((f"{prefix}MTA-STS", "record_invalid"))       # 4.1.19
        return
    mode = policy.get("mode") if policy.get("fetched") else None
    if policy.get("problems") or policy.get("failure") in _MTA_STS_BROKEN:
        # The policy file is missing or unusable, so sending servers ignore
        # the record. Same weight as having no MTA-STS at all.
        outcome = "policy_broken"
    elif mode in ("enforce", "testing", "none"):
        outcome = mode
    else:
        # Record published, policy not read (not fetched, or not reachable
        # from this audit). The mode is unknown; 3.5.47: Info, not a pass,
        # so an unverified policy doesn't score like a confirmed one.
        outcome = "published"
    pts.append((f"{prefix}MTA-STS", outcome))

    # 3.4: a usable policy must name the domain's real MX hosts, or mail
    # fails once the policy is enforced; and it should be cached for weeks.
    if outcome in ("enforce", "testing"):
        hosts = [e["host"] for e in ((mx or {}).get("entries") or []) if e.get("host")]
        patterns = policy.get("mx") or []
        if hosts:
            uncovered = [h for h in hosts if not any(_mx_pattern_match(p, h) for p in patterns)]
            pts.append((f"{prefix}MTA-STS policy MX match",
                        "all_covered" if not uncovered else f"uncovered_{outcome}"))
        max_age = policy.get("max_age")
        if isinstance(max_age, int):
            pts.append((f"{prefix}MTA-STS max_age",
                        "short" if max_age < _THRESH["mta_sts_min_max_age"] else "ok"))


def _spf_covered_by_dmarc(spf, dmarc, mx):
    """3.4.10: (domain whose DMARC record applies, "sp=reject"-style policy)
    when that policy covers a subdomain that has no SPF and sends no mail,
    else None.

    SPF is not inherited — receivers check it on the exact name — so a deep
    host such as staging.docs.example.co.ke rarely has its own record. DMARC
    is inherited: with no record on the subdomain, receivers apply the
    organisational domain's sp= (or p=). When that policy is quarantine or
    reject for all mail, forged mail from the subdomain fails DMARC and is
    acted on, so a missing SPF record there is not the gap it is on the
    registered domain itself."""
    if dmarc_discarded(dmarc):
        return None                          # 3.5.42: no DMARC in effect
    if (spf or {}).get("status") != "missing" or not dmarc or not dmarc.get("present"):
        return None
    if (mx or {}).get("error") or ((mx or {}).get("entries") and not (mx or {}).get("null_mx")):
        return None                          # it receives mail: SPF expected as usual
    name = (spf.get("domain") or "").lower()
    source = dmarc.get("inherited_from")
    if source:
        tag, policy = dmarc_applied(dmarc)
    else:
        org = _org_domain(name) if name else None
        if not org or org == name:
            return None                      # the registered domain itself, or unknown
        source, tag, policy = name, "p", dmarc.get("policy")
    if policy not in ("reject", "quarantine") or dmarc.get("pct") not in (None, 100):
        return None
    return source, f"{tag}={policy}"


def mx_resolve_outcome(mx):
    """3.5.43: "all" when every looked-up MX host has an address;
    "all_missing" (High) when no MX record is usable: every one is a host
    with no address or an IP address (RFC 5321 §5.1 makes that an error);
    "some_missing" (Medium) when a usable host may remain. Only the first
    five hosts are looked up, so a host past them counts as possibly usable."""
    hosts = (mx or {}).get("mx_hosts") or {}
    known = {h: i for h, i in hosts.items() if i.get("resolves") is not None}
    if all(i["resolves"] for i in known.values()):
        return "all"
    ips = set((mx or {}).get("mx_targets_ip") or [])
    entries = [e.get("host") for e in (mx or {}).get("entries") or [] if e.get("host")]
    dead = all(h in ips or (h in known and known[h]["resolves"] is False) for h in entries)
    return "all_missing" if entries and dead else "some_missing"


def mx_ip_outcome(mx):
    """3.5.43: "ip_literal_only" (High) when every MX record holds an IP
    address, so none is usable and RFC 5321 §5.1 makes delivery an error;
    "ip_literal" (Medium) when a usable MX host remains; else "clean"."""
    ips = set((mx or {}).get("mx_targets_ip") or [])
    if not ips:
        return "clean"
    hosts = [e.get("host") for e in (mx or {}).get("entries") or [] if e.get("host")]
    return "ip_literal_only" if hosts and all(h in ips for h in hosts) else "ip_literal"


def _score_email(spf, dmarc, mx, pts, prefix="", dkim=None, unreg=None):
    """Score SPF, DMARC, and MX for one domain, appending to `pts` list.
    `prefix` is prepended to label names to distinguish source vs redirect target."""
    def _p(label, outcome):
        pts.append((f"{prefix}{label}", outcome))

    spf_s   = spf.get("status", "")
    has_spf = spf_s not in ("error", "missing", "", None)

    # SPF policy is scored on EVERY domain the SPF lookup answered for,
    # mail-sending or not. A domain with no MX can still be forged in a From
    # address, and the practice for one is to publish "v=spf1 -all"
    # (null_sender, full marks). Missing therefore scores 0/18 whether or not
    # there is an MX. It used to be skipped on no-MX domains, which let a
    # parked domain that publishes nothing out-percentage one that does.
    # Not scored only when the lookup itself failed or was skipped — that
    # is missing data, not a missing record.
    if spf_s == "null_sender":
        _p("SPF policy", "null_sender")
    elif spf_s == "missing" and _spf_covered_by_dmarc(spf, dmarc, mx):
        _p("SPF policy", "missing_covered")
    elif spf_s == "error" or (not spf_s and spf.get("error")):
        _p("SPF policy", "unchecked")            # 4.1.13
    elif spf_s and spf_s != "error":
        # Direct lookup: the rubric's outcome keys match the spf_s values
        # for the eight non-null-sender outcomes. Default to 'missing' for
        # an unrecognised status to keep the denominator stable.
        if spf_s in _FINDINGS["SPF policy"]:
            _p("SPF policy", spf_policy_outcome(spf, dmarc, dkim))
        else:
            _p("SPF policy", "missing")

        # Refinements of a record that exists. With no record there is no
        # lookup count and no redirect to judge, so these rows are not
        # scored (previously a missing record still collected the 4 points
        # for "SPF redirect resolves").
        if has_spf:
            lc = spf.get("lookup_count")
            if lc is not None:
                # 4.1.13: a count at or under the limit isn't known to be
                # right when an included record couldn't be read.
                _p("SPF lookup count",
                   "exceeds_limit" if lc > _THRESH["spf_lookup_limit"]
                   else "unchecked" if spf.get("failed_lookups") else "within_limit")
            # 3.4: one record only (RFC 7208 §3.2), and the terms that make
            # evaluation fail or are deprecated. Worst first.
            if spf.get("record_count") is not None:
                _p("SPF single record", "multiple" if spf["record_count"] > 1 else "single")
            # 3.5.90: an include whose domain doesn't exist is rated by
            # "Unregistered domains in records", not here as well.
            unreg_spf = set(((unreg or {}).get("missing") or {}).get("spf") or [])
            if "void_lookups" in spf:
                if spf.get("missing_includes") and not set(
                        str(i).lower().rstrip(".") for i in spf["missing_includes"]) <= unreg_spf:
                    _p("SPF mechanisms", "missing_include")
                elif spf["void_lookups"] > 2:
                    _p("SPF mechanisms", "too_many_void")
                elif spf.get("uses_ptr"):
                    _p("SPF mechanisms", "uses_ptr")
                elif spf.get("failed_lookups"):
                    _p("SPF mechanisms", "unchecked")            # 4.1.13
                else:
                    _p("SPF mechanisms", "clean")
            # 3.5.35: authorizing address ranges that are very wide.
            # 4.1.13: the included records' too. With an include that lets
            # every address in, SPF policy says so, once.
            if spf.get("record") and not spf.get("include_pass_all"):
                _p("SPF address ranges",
                   "wide" if spf_wide_ranges(spf["record"]) or spf.get("include_wide") else "narrow")
            # 3.5.60: the TXT answer's size (RFC 7208 §3.4).
            outcome = spf_size_outcome(spf)
            if outcome:
                _p("SPF record size", outcome)
            # 3.5.62: a term that makes the record a permerror (RFC 7208 §4.6.1).
            if "syntax_errors" in spf:
                _p("SPF syntax", "invalid" if spf["syntax_errors"] else "valid")


    if not dmarc.get("error") and dmarc_discarded(dmarc):
        # 3.5.42: the records are all discarded (RFC 9989 §4.10), so the
        # one Critical says so and the other DMARC rows are not scored.
        _p("DMARC single record", "multiple")
    elif dmarc.get("error"):
        _p("DMARC policy", "unchecked")                          # 4.1.13
    else:
        present = dmarc.get("present")
        pol = dmarc_applied(dmarc)[1] if present else ""          # 4.1.65

        # Single combined DMARC policy check (max 18). Replaces the old
        # split of "DMARC present" (4) + "DMARC policy" (18), which
        # presented poorly — a missing DMARC showed as a trivial-looking
        # "0/4" line next to the real "0/18". Now one row carries the full
        # severity:
        #   missing    → 0/18  (no record at all)
        #   none       → 2/18  (record exists, p=none — monitoring only)
        #   quarantine → 10/18 (enforcing, not yet at reject)
        #   reject     → 18/18 (full enforcement)
        if not present and dmarc.get("not_first"):
            # 3.5.62: a record not starting with v=DMARC1 is ignored.
            _p("DMARC policy", "no_semicolon" if dmarc_start_problem(dmarc["not_first"]) == NO_SEMICOLON else "not_first")
        elif not present and dmarc.get("wrong_version"):
            _p("DMARC policy", "wrong_version")                  # 4.1.19
        elif not present and (dmarc.get("outside") or {}).get("covers"):
            _p("DMARC policy", "outside")                        # 4.1.29
        elif not present:
            _p("DMARC policy", "missing")
        elif dmarc.get("policy_error"):
            # 3.5.62: RFC 9989 §4.10.1: an invalid p=, sp= or np= is acted on
            # as p=none with a valid reporting URI, else not at all.
            _p("DMARC policy", "invalid" if dmarc.get("rua_valid") else "invalid_ignored")
        elif pol in ("reject", "quarantine"):
            _p("DMARC policy", pol)
        else:
            _p("DMARC policy", "none")

        # Refinements only apply when there's an enforcing policy.
        if present and pol in ("reject", "quarantine"):
            # 3.5.41: RFC 9989 removed pct= (Appendix A.6). Any value but
            # 100 is applied unpredictably (Medium); pct=100 does nothing (Low).
            pct = dmarc.get("pct")
            _p("DMARC pct", "absent" if pct is None else "obsolete_100" if pct == 100 else "partial")
            # 3.5.87: t=y asks for the policy one step weaker (RFC 9989 §4.7).
            _p("DMARC testing mode", "testing" if dmarc.get("testing") else "off")
            sp = dmarc.get("sp")
            if sp is not None and not dmarc.get("inherited_from"):     # else it's the policy just rated
                _p("DMARC sp", "none" if sp == "none" else "enforced")

        # 3.5.60: where failure reports go (RFC 9991).
        ruf_o = dmarc_ruf_outcome(dmarc) if present else None
        if ruf_o:
            _p("DMARC failure reports", ruf_o[0])

        # 3.5.58: np= (RFC 9989 §4.7) replaces, for subdomains that don't
        # exist, the policy they would otherwise get: sp=, else p=.
        np_out = dmarc_np_outcome(dmarc) if present else None
        if np_out:
            _p("DMARC np", np_out)

        # rua= aggregate report destination — score whenever DMARC is
        # present, regardless of policy. Operators on p=none still need
        # rua to know whether moving to quarantine/reject would drop
        # legitimate mail.
        if present:
            rua = dmarc.get("rua") or []
            # 3.5.34: reports are optional for a domain that sends and
            # receives no mail (M3AAWG parked domains BCP), so a missing
            # rua= isn't a finding there.
            if rua or not sends_and_receives_no_mail(spf, dkim, mx):
                # 3.5.62: an address email systems can't use sends nothing.
                # 4.1.57: nor does one at a domain that hasn't agreed to receive
                # them. "DMARC external reports" rates that, so this says nothing.
                if not rua or not dmarc.get("rua_valid", True) or dmarc_reports_arrive(dmarc):
                    _p("DMARC rua reporting", ("present" if dmarc.get("rua_valid", True) else "unusable") if rua else "missing")
            # 3.5.62: tags email systems ignore (RFC 9989 §4.7, §4.8).
            if "bad_tags" in dmarc:
                _p("DMARC tags", "ignored" if dmarc["bad_tags"] else "valid")
            # 3.5.25: identifier alignment modes (RFC 9989 §4.4).
            outcome = dmarc_alignment_outcome(dmarc, spf, dkim)
            if outcome:
                _p("DMARC alignment", outcome)
            # 3.4: one record only (RFC 9989 §4.10), and reports sent to
            # another organization must be authorized there (RFC 9990 §4).
            if dmarc.get("record_count") is not None:
                _p("DMARC single record", "multiple" if dmarc["record_count"] > 1 else "single")
            ext = dmarc_external_outcome(dmarc)
            if ext:
                _p("DMARC external reports", ext)

    if mx.get("error"):
        _p("MX hosts resolve", "unchecked")                      # 4.1.13
    elif mx.get("entries"):
        # MX targets (1.2; two checks since 3.5.10). An MX target that is
        # a CNAME breaks RFC 2181 §10.3, and one that is an IP address
        # breaks RFC 5321 §5.1. Each has its own fix, so each is its own
        # check. Only scored when MX entries exist.
        _p("MX targets not CNAMEs", "cname_target" if mx.get("mx_targets_cname") else "clean")
        _p("MX targets are hostnames", mx_ip_outcome(mx))

        # 3.4: every MX host must have an address, and mail servers
        # should have reverse DNS that maps back to them.
        hosts = mx.get("mx_hosts") or {}
        known = [h for h in hosts.values() if h.get("resolves") is not None]
        # 3.5.90: an MX host under a domain that doesn't exist.
        if ((unreg or {}).get("missing") or {}).get("mx"):
            _p("MX hosts resolve", "unregistered")
        elif known:
            outcome = mx_resolve_outcome(mx)
            # 4.1.13: some hosts answered, and the rest weren't read.
            _p("MX hosts resolve", "unchecked" if outcome == "all" and len(known) < len(hosts) else outcome)
        elif hosts:
            _p("MX hosts resolve", "unchecked")
        # 3.5.10: two checks. An address with no PTR record is fixed by
        # adding one; a PTR name that doesn't resolve back to the address is
        # fixed by correcting the name or its A/AAAA record. An address
        # with no PTR is not rated again under "matches".
        # 4.1.13: confirmed None with no name is a PTR lookup that failed;
        # with a name, the lookup back from that name did.
        ptrs = [p for h in hosts.values() for p in (h.get("ptr") or [])]
        if ptrs:
            _p("MX reverse DNS",
               "missing" if any(not p.get("name") and p.get("confirmed") is False for p in ptrs)
               else "unchecked" if any(not p.get("name") for p in ptrs) else "all_present")
            named = [p.get("confirmed") for p in ptrs if p.get("name")]
            if named:
                _p("MX reverse DNS matches", "mismatch" if False in named
                   else "unchecked" if None in named else "all_confirmed")


def _collect_outcomes(results):
    """Walk the audit results and return [(check label, outcome), ...].

    This is the branching: which checks apply to this domain and which
    outcome each one reached. Severity and wording are applied afterwards
    by assess_results().
    """
    pts = []

    def _p(label, outcome):
        pts.append((label, outcome))

    def _was_skipped(check_dict):
        """True when a check was skipped by the audit-level wall-clock deadline.

        The harness sets results[key] = {"error": "Skipped: audit deadline ..."}
        when a check doesn't return within AUDIT_WALL_DEADLINE_S. That's
        uncertainty, not failure — the host was dropping packets, the check
        couldn't decide. Treating it as a hard failure (penalising every
        TLS-dependent rubric row) is wrong: if the host comes back online
        five minutes later and serves a perfectly fine TLS endpoint, the
        score should reflect that. We surface skipped checks as info only,
        not as fails.
        """
        if not check_dict:
            return False
        err = check_dict.get("error", "")
        return isinstance(err, str) and err.startswith("Skipped:")

    spf    = results.get("spf",    {})
    dmarc  = results.get("dmarc",  {})
    mx     = results.get("mx",     {})
    ipr    = results.get("ip_routing", {})
    dnssec = results.get("dnssec", {})
    tls    = results.get("tls",    {})
    hsts   = results.get("hsts",   {})
    srv    = results.get("server_header", {})

    v4 = ipr.get("v4", {})
    v6 = ipr.get("v6", {})

    # ── No-web-presence detection ────────────────────────────────────────────
    # A domain with neither an A nor an AAAA record has no host to serve
    # HTTP/TLS. This is a legitimate configuration — an MX-only subdomain
    # that receives mail but hosts no website (records.example.com), or a
    # domain that only exists for DNS/mail. Scoring its absent web stack as
    # a pile of failures (TLS 0/13, HTTP 0/2, every header "missing") is
    # wrong: there's nothing to audit on the web side, so those rows should
    # be omitted entirely, not scored as zero.
    #
    # We detect this from ip_routing: both address families reported the
    # "no A record" / "no AAAA record" sentinel. We deliberately do NOT
    # trigger on lookup *errors* (timeouts, SERVFAIL) — those are
    # uncertainty, and the existing per-check error handling covers them.
    # We only skip the web rubric when DNS authoritatively says "there is
    # no address here."
    _v4_absent = v4.get("error") == "no A record"
    _v6_absent = v6.get("error") == "no AAAA record"
    no_web_presence = _v4_absent and _v6_absent

    # Whether the domain has any MX — used to decide whether "no web
    # presence" is the MX-only mail case (audit email, skip web) or a
    # domain that resolves to nothing useful at all.
    _has_mx = bool(mx.get("entries")) and not mx.get("error")

    # ── Email — source domain (always) ───────────────────────────────────────
    _score_email(spf, dmarc, mx, pts, dkim=results.get("dkim"), unreg=results.get("unregistered_domains"))
    outcome = broken_keys.outcome(results)                                  # 4.1.60
    if outcome:
        pts.append(("Known-broken keys", outcome))
    outcome = unregistered_outcome(results.get("unregistered_domains"))     # 3.5.90
    if outcome:
        pts.append(("Unregistered domains in records", outcome))

    # ── Email — redirect target (when redirected) ────────────────────────────
    redirected = results.get("redirect", {}).get("redirected", False)
    if redirected:
        _score_email(
            results.get("redirect_target_spf",   {}),
            results.get("redirect_target_dmarc", {}),
            results.get("redirect_target_mx",    {}),
            pts,
            prefix="redirect target: ",
            dkim=results.get("redirect_target_dkim"),
        )

    # ── IPv6 (always in denominator — capability + hygiene) ──────────────────
    # Skipped when the domain has no web presence at all: "no IPv6 web
    # address" is not a meaningful finding for an MX-only mail subdomain
    # or a DNS-only domain that intentionally has no A/AAAA.
    # 3.4.3: when the routing check itself didn't finish (audit deadline),
    # there's no address to judge by: IPv6 and RPKI are not rated rather
    # than reported as missing.
    routing_done = not _was_skipped(ipr)
    v6_present = bool(v6.get("address"))
    # An address no BGP route covers is published but unreachable from the
    # internet: as good as no IPv6, and RPKI/IRR have nothing to protect.
    v4_unrouted = bool(v4.get("address")) and v4.get("error") == _UNROUTED
    v6_unrouted = v6_present and v6.get("error") == _UNROUTED
    if not no_web_presence and routing_done:
        if not v6_present and str(v6.get("error") or "").startswith("AAAA record lookup failed"):
            _p("IPv6", "unchecked")                              # 4.1.13
        elif not v6_present:
            _p("IPv6", "missing")
        elif v6_unrouted:
            _p("IPv6", "unrouted")
        elif v6.get("rpki_status") in ("valid", "not-found", "invalid"):
            _p("IPv6", "routed")
        else:
            _p("IPv6", "present")          # 3.5.50: unverified, so Info

    # 3.4: HTTPS (SVCB) DNS record, RFC 9460. Optional, so Informational
    # when absent.
    https_rr = results.get("https_rr") or {}
    if not no_web_presence and https_rr.get("error"):
        _p("HTTPS DNS record", "unchecked")                      # 4.1.13
    elif not no_web_presence and https_rr.get("present") is not None:
        _p("HTTPS DNS record", "present" if https_rr["present"] else "missing")
        # 3.5.67: Encrypted Client Hello (RFC 9849), published in the HTTPS record (RFC 9848).
        if https_rr["present"]:
            _p("Encrypted Client Hello", "offered" if https_rr.get("ech") else "not_offered")

    # ── IPv4 routing ─────────────────────────────────────────────────────────
    if (not v4.get("error") or v4.get("address")) and not v4_unrouted:
        rpki4 = v4.get("rpki_status")
        if rpki4 in ("valid", "not-found", "invalid"):
            _p("IPv4 RPKI", rpki4)
            # IRR/RIS only meaningful when the RPKI/prefix lookup actually
            # ran. If RPKI returned a recognized state, the prefix
            # resolution worked, so IRR is a real signal.
            _p("IPv4 IRR/RIS", "lookup_failed" if v4.get("irr_in_ris") is None
               else "in_ris" if v4["irr_in_ris"] else "not_in_ris")
        elif v4.get("address"):
            # Lookup failed (RIPEstat error, missing prefix, missing ASN,
            # transient network blip). Surface as info rows so the user
            # sees "RPKI check failed" instead of the rows silently
            # disappearing from the report. (0,0) → severity info via
            # _severity_for_score; the rubric doesn't define an "error"
            # outcome for these labels, so _w returns (0,0) on the
            # unknown outcome and we get the same effect explicitly.
            pts.append(("IPv4 RPKI",    "lookup_failed"))
            pts.append(("IPv4 IRR/RIS", "lookup_failed"))

    # ── IPv6 routing — only scored when IPv6 present ─────────────────────────
    if v6_present and not v6_unrouted:
        rpki6 = v6.get("rpki_status")
        if rpki6 in ("valid", "not-found", "invalid"):
            _p("IPv6 RPKI", rpki6)
            _p("IPv6 IRR/RIS", "lookup_failed" if v6.get("irr_in_ris") is None
               else "in_ris" if v6["irr_in_ris"] else "not_in_ris")
        else:
            # Same fall-through as v4: lookup failed, surface as info
            # rather than silently drop.
            pts.append(("IPv6 RPKI",    "lookup_failed"))
            pts.append(("IPv6 IRR/RIS", "lookup_failed"))

    # 3.5.87: ROAs that allow longer prefixes than announced (RFC 9319).
    if not no_web_presence and routing_done:
        outcome = roa_outcome(ipr)
        if outcome:
            _p("ROA maxLength", outcome)

    # ── DNSSEC ────────────────────────────────────────────────────────────────
    tld_d = dnssec.get("tld", {})
    dom_d = dnssec.get("domain", {})
    if not tld_d.get("error"):
        _p("DNSSEC TLD signed", "signed" if tld_d.get("signed") else "unsigned")
    if dom_d.get("error") or dnssec.get("error"):
        _p("DNSSEC", "unchecked")                                # 4.1.13
    elif dom_d.get("outside"):
        _p("DNSSEC", "outside")                                  # 4.1.29
    else:
        _p("DNSSEC DNSKEY", "present" if dom_d.get("dnskey") else "missing")
        _p("DNSSEC AD flag", "set" if dom_d.get("ad_flag") else "unset")
        # 3.4: the signing algorithm. RFC 9905 forbids SHA-1 (5, 7) and RFC
        # 8624 forbids 1, 3, 6 and 12: validators treat a zone signed only
        # with those as unsigned. A zone that also carries a modern key
        # (during a rollover) validates through it.
        outcome = dnssec_alg_outcome(dom_d)
        if outcome:
            _p("DNSSEC algorithm", outcome)
        # 3.5.12: the DS digest in the parent zone.
        outcome = _ds_digest_outcome(dom_d) if dom_d.get("dnskey") else None
        if outcome:
            _p("DNSSEC DS digest", outcome)
        # 3.5.90: whether the zone's names can be listed by walking NSEC.
        outcome = nsec_outcome(dnssec)
        if outcome:
            _p("DNSSEC zone listing", outcome)
        # 3.5.35: NSEC3 settings (RFC 9276).
        outcome = nsec3_outcome(dnssec)
        if outcome:
            _p("NSEC3 parameters", outcome)
        # 3.5.59: RSA key size and CDS/CDNSKEY.
        outcome = dnssec_rsa_outcome(dnssec)
        if outcome:
            _p("DNSSEC RSA key size", outcome)
        outcome = dnssec_cds_outcome(dnssec)
        if outcome:
            _p("DNSSEC CDS/CDNSKEY", outcome)

    # ── TLS ───────────────────────────────────────────────────────────────────
    if not tls.get("error"):
        ver = tls.get("version", "")
        _p("TLS connection", "ok")
        if ver == "TLSv1.3":
            _p("TLS 1.3", "negotiated")
        elif ver == "TLSv1.2":
            _p("TLS 1.3", "tls_1_2")
        else:
            _p("TLS 1.3", "older")

        # 3.4: deprecated protocols and weak key exchange still accepted.
        legacy = results.get("tls_legacy") or {}
        if legacy and not legacy.get("error"):
            outcome = _legacy_tls_outcome(legacy)
            if outcome:
                _p("Legacy TLS disabled", outcome)
            outcome = _forward_secrecy_outcome(legacy)
            if outcome:
                _p("Forward secrecy", outcome)
            # 3.5.25: weak ciphers and post-quantum key exchange (tls_hello.py).
            for label, fn in (("Obsolete ciphers", _obsolete_cipher_outcome),
                              ("TLS 1.2 CBC ciphers", _cbc_outcome),
                              ("Post-quantum key exchange", _pq_outcome),
                              ("Secure renegotiation", reneg_outcome),
                              ("Extended master secret", ems_outcome),               # 4.1.13
                              ("TLS 1.2 SHA-1 signatures", sha1_sig_outcome)):
                outcome = fn(legacy)
                if outcome:
                    _p(label, outcome)

        # 3.4: the leaf certificate's key and signature (two checks since
        # 3.5.10: a new key and a new CA are different fixes).
        outcome = _cert_key_outcome(tls)
        if outcome:
            _p("Certificate key size", outcome)
        outcome = _cert_sig_outcome(tls)
        if outcome:
            _p("Certificate signature", outcome)
        outcome = ca_key_outcome(tls)          # 3.5.65
        if outcome:
            _p("Certificate CA key", outcome)
        # 3.5.90: the Chrome Root Store, wildcard names, DHE groups.
        outcome = chrome_trust(tls)[0]
        if outcome:
            _p("Certificate in browser root store", outcome)
        outcome = ct_outcome(tls)              # 4.1.13
        if outcome:
            _p("Certificate Transparency", outcome)
        outcome = wildcard_cert_outcome(tls)
        if outcome:
            _p("Wildcard certificate", outcome)
        outcome = dhe_outcome(results.get("tls_legacy"))
        if outcome:
            _p("DHE key exchange", outcome)

        lifetime = tls.get("cert_lifetime_days")
        if lifetime is not None:
            _p("Certificate lifetime",
               "short_lived" if lifetime <= _THRESH["cert_lifetime_max_days"] else "long_lived")

        # Renewal headroom: a certificate inside the last 10% of its lifetime
        # should already have been replaced. ACME clients renew with about a
        # third of the lifetime left (and around the halfway point for 6-day
        # certificates), so falling under 10% means renewal is failing or is
        # being done by hand at the last minute. Relative, not a day count,
        # so it means the same thing for a 6-day and a 199-day certificate.
        remaining_pct = tls.get("cert_remaining_pct")
        if remaining_pct is not None:
            _p("Certificate renewal",
               "on_schedule" if remaining_pct >= _THRESH["cert_renewal_min_remaining_pct"]
               else "overdue")

        names_match = tls.get("cert_names_match")
        if names_match is not None:
            _p("Certificate name match", "match" if names_match else
               "other_form_only" if cert_covers_other_form(_tls_host(results), tls.get("cert_san_names"))
               else "no_match")

        # Chain completeness — only score when chain inspection actually ran.
        # 'unsupported' (Python <3.13) and None drop out of the denominator
        # so results stay stable across Python versions.
        cs = tls.get("chain_status")
        if cs in ("complete", "incomplete", "unsupported"):
            _p("Cert chain completeness", cs)

        # ── HTTP version (only when TLS works) ────────────────────────────────
        # Single scoring entry covering all three tiers:
        #   http3 → 2/2 (modern, full credit)
        #   http2 → 1/2 (legacy but still TLS, half credit)
        #   http1 → 0/2 (no HTTP/2 support — server should be retired)
        hv      = results.get("http_version", {})
        hv_ver  = hv.get("version")
        srv_h   = results.get("server_header", {})
        http3   = http3_offered(results)
        if not hv.get("error") or http3 is not None:
            if http3:
                _p("HTTP version", "http3")
            elif hv_ver == "HTTP/2":
                _p("HTTP version", "http2")
            elif hv_ver is not None:
                _p("HTTP version", "http1")
        # 3.5.60: compression (RFC 9110 §8.4).
        comp = compression_outcome(srv_h)
        if comp:
            _p("Compression", comp)
        # 3.5.73: requests the site dropped during the audit.
        rel = (results.get("connection_reliability") or {}).get("status")
        if rel in ("ok", "some_dropped", "most_dropped", "stopped", "too_few"):
            _p("Connection reliability", rel)
    else:
        # TLS errored. Distinguish two cases:
        #   1. Hard error (connection refused, cert mismatch, etc.) — the
        #      site genuinely has a TLS problem. Apply the full rubric so
        #      the broken TLS shows up in the denominator and a broken
        #      site can't out-percentage a working one.
        #   2. Audit-deadline skip (host dropping packets, check timed out
        #      without deciding) — uncertainty, not failure. Skip the
        #      rubric entirely and let the partial-audit notice at the top
        #      of the report explain what happened. If the host comes back
        #      and later serves clean TLS, this row not having scored is
        #      the right answer; penalising it as 0/13 punishes a transient
        #      reachability problem.
        #   3. No web presence at all (no A/AAAA record) — an MX-only mail
        #      subdomain or a DNS-only domain. There is no host to serve
        #      TLS. Scoring the absent web stack as failures is wrong; the
        #      web rubric simply doesn't apply. Skip it.
        if not _was_skipped(tls) and not no_web_presence:
            # tls_cert_error=True → port 443 open, cert is self-signed/untrusted.
            # tls_cert_error=False → no port 443 at all.
            cert_err = tls.get("tls_cert_error", False)
            # One cause, one finding: with no working TLS there is no
            # protocol version, certificate lifetime or HTTP version to
            # judge, so those checks produce nothing. 3.4.2: the finding
            # names the cause when OpenSSL reported it.
            reason = tls.get("cert_error_reason")
            if not cert_err:
                _p("TLS connection", tls_failure_outcome(results))
            elif reason in ("expired", "not_yet_valid", "self_signed", "untrusted"):
                _p("TLS connection", f"cert_{reason}")
            elif reason == "missing_intermediate":
                # 4.1.24: only when the second pass, which reads the rest, got no answer.
                _p("Cert chain completeness", "incomplete")
            else:
                _p("TLS connection", "cert_error")

    # ── HTTP→HTTPS redirect ──────────────────────────────────────────────────
    hr = results.get("http_redirect", {})
    hr_s = _port80_outcome(results, hr)
    if no_web_presence:
        pass
    elif hr_s not in ("http_available", "https_downgrade") \
            and (results.get("http_redirect_typed") or {}).get("status") == "http_available":
        _p("HTTP→HTTPS redirect", "redirecting_available")          # 4.1.54
    elif hr_s in ("https_only", "http_error", "http_available", "https_downgrade", "challenge", "refused"):
        _p("HTTP→HTTPS redirect", hr_s)
    # 3.5.87: the other form of the name (with or without www). Not rated
    # when the audited name already serves plain HTTP: one cause, one finding.
    hro = results.get("http_redirect_other") or {}
    hro_s = _port80_outcome(results, hro)
    if hro_s in ("https_only", "http_error", "http_available", "challenge", "refused") and not no_web_presence \
            and hr_s not in ("http_available", "https_downgrade"):
        _p("HTTP→HTTPS on www and apex", hro_s)
    # "unreachable" → not scored

    # ── HSTS ──────────────────────────────────────────────────────────────────
    if not hsts.get("error") and not no_web_presence:
        # 3.5.90: worse when the page asks for a password, which is what
        # SSL stripping is after.
        # 4.1.3: max-age=0 tells browsers to forget HSTS (RFC 6797 §6.1.1),
        # so it's the same as no header.
        # 4.1.22: nor does a header without a valid max-age, which browsers
        # must ignore (§6.1.1, §8.1).
        on, invalid = bool(hsts.get("present") and hsts.get("max_age")), hsts_ignored(hsts)
        # 4.1.82: browsers that have the domain built in (the preload list) go
        # to HTTPS without the header, so what it's for still works there.
        _p("HSTS present", "present" if on else "missing_preloaded" if hsts.get("preloaded") else
           ("no_max_age" if invalid else "missing") + ("_login" if page_has_password(results) else ""))
        _p("HSTS includeSubDomains",
           "set" if hsts.get("includes_subdomains") else "unset")
        if not hsts.get("preload_error"):
            if hsts.get("preloaded"):
                _p("HSTS preloaded", "preloaded")
            elif hsts.get("preload_status") == "pending":
                # Submitted to hstspreload.org AND accepted, waiting for the
                # next Chromium release rollup. Same score as preload_directive
                # (deliberate operator action, not yet shipped) but reported
                # differently — telling a vendor who already submitted to
                # "submit your site" would be useless.
                _p("HSTS preloaded", "pending")
            elif hsts.get("preload_directive"):
                _p("HSTS preloaded", "preload_directive")
            else:
                _p("HSTS preloaded", "not_preloaded")

        # 3.5.86: the other form of the name sends HSTS too (RFC 6797 §8.1).
        outcome = hsts_other_form_outcome(results)
        if outcome:
            _p("HSTS on www and apex", outcome)

    # ── Server / disclosure ───────────────────────────────────────────────────
    if not srv.get("error") and not no_web_presence:
        kind = classify_server(srv.get("server"), srv.get("cdn"))
        if kind in ("absent", "good_proxy"):
            _p("Server header", "absent_or_proxy")
        elif kind == "origin_no_version":
            _p("Server header", "origin_no_version")
        else:
            _p("Server header", "origin_with_version")

        _p("X-Powered-By absent", "present" if srv.get("x_powered_by") else "absent")

        front = iis_front(srv)                 # 4.1.46
        if front:
            _p("Proxy in front of IIS", front[0])

    # ── Browser security headers ──────────────────────────────────────────────
    if not srv.get("error") and not no_web_presence:
        # NB: the basic "CSP" present/permissive/missing check was removed —
        # it was redundant with "CSP script-src safety" (scored below in the
        # detailed CSP block). If script-src scores, CSP exists; if there's
        # no CSP, script-src scores 0 (missing). Scoring both double-counted
        # the presence of CSP.
        xfo = (srv.get("x_frame_options") or "").split(",")[0].strip().upper()
        if srv.get("csp_frame_ancestors"):
            _p("X-Frame-Options", "set")
        else:
            _p("X-Frame-Options", "set" if xfo in ("DENY", "SAMEORIGIN") else "unset")

        # 4.1.19: the first of several values counts (Fetch §3.6), so a header
        # sent twice is still nosniff.
        xcto = (srv.get("x_content_type") or "").split(",")[0].strip().lower()
        _p("X-Content-Type-Options", "nosniff" if xcto == "nosniff" else "missing")

        rp = referrer_policy_in_use(srv.get("referrer_policy"))
        if rp in STRONG_REFERRER_POLICIES:
            _p("Referrer-Policy", "strong")
        elif rp:
            _p("Referrer-Policy", "weak")
        else:
            _p("Referrer-Policy", "missing")

        _p("Permissions-Policy", permissions_policy_outcome(srv.get("permissions_policy")))

    # ── Cookies ───────────────────────────────────────────────────────────────
    # Fixed 3-point budget (Secure / HttpOnly / SameSite). Worst-cookie-wins.
    # Infra cookies (CDN/WAF) excluded — operator can't control them.
    if not srv.get("error") and not no_web_presence:
        own = [ck for ck in (srv.get("cookies") or []) if not ck.get("infra")]
        if own:                                             # 4.1.84
            _p("Cookies browsers reject", "rejected" if any(ck.get("rejected") for ck in own) else "accepted")
            _p("Repeated cookie attributes", "repeated" if any(ck.get("repeated") for ck in own) else "none")
        cookies = cookies_kept(own)
        if cookies:
            all_secure   = all(ck["secure"]   for ck in cookies)
            # 4.1.22: a CSRF cookie the site's own scripts read isn't counted.
            open_to_scripts = [ck for ck in cookies if not ck["httponly"]]
            _p("Cookie Secure",   "all_secure"   if all_secure   else "some_insecure")
            # 4.1.5: a framework's default session cookie name.
            _p("Session cookie name",
               "default_name" if any(session_cookie_software(ck.get("name")) for ck in cookies) else "generic")
            _p("Cookie HttpOnly", "all_httponly" if not open_to_scripts else "all_but_csrf"
               if all(csrf_cookie_software(ck.get("name")) for ck in open_to_scripts) else "some_not")

            # SameSite worst-cookie-wins:
            # Strict/Lax → 1.0 (strict_or_lax)
            # None+Secure → 0.5 (none_with_secure)
            # everything else → 0.0 (missing_or_bad)
            def _ss_outcome(ck):
                ss = ck["samesite"]
                if ss in ("Strict", "Lax"):           return "strict_or_lax"
                if ss == "None":                      return "none_with_secure"     # without Secure: rejected, above
                return "missing_or_bad"
            _ORDER = {"strict_or_lax": 2, "none_with_secure": 1, "missing_or_bad": 0}
            worst = min(cookies, key=lambda ck: _ORDER[_ss_outcome(ck)])
            _p("Cookie SameSite", _ss_outcome(worst))

    # ── 3.5.62: private addresses, redirect permanence, debug headers,
    # character encoding, cookie scope ─────────────────────────────────────
    priv = results.get("private_addrs") or {}
    if priv.get("private"):
        _p("Private addresses in DNS", "private")
    elif priv.get("error"):
        # 4.1.13: a lookup that failed could have held a private address.
        _p("Private addresses in DNS", "unchecked")
    elif priv.get("names"):
        _p("Private addresses in DNS", "public")
    perm = redirect_permanence_outcome(results.get("http_redirect"))
    if perm and not no_web_presence:
        _p("HTTPS redirect permanent", perm)
    srv_62 = results.get("server_header") or {}
    if not srv_62.get("error") and not no_web_presence and "debug_headers" in srv_62:
        _p("Debug headers", "exposed" if srv_62["debug_headers"] else "none")
    cs = charset_outcome(srv_62)
    if cs and not no_web_presence:
        _p("Character encoding", cs)
    if not srv_62.get("error") and not no_web_presence:
        cd = cookie_domain_outcome(srv_62.get("cookies"))
        if cd:
            _p("Cookie Domain scope", cd)

    # ── 3.5.60: /.well-known/change-password ─────────────────────────────────
    cp = (results.get("change_password") or {}).get("outcome")
    if cp and not no_web_presence:
        _p("Change-password URL", cp)
    gpc = (results.get("gpc") or {}).get("outcome")           # 3.5.67
    if gpc and not no_web_presence:
        _p("Global Privacy Control", gpc)

    # ── security.txt ──────────────────────────────────────────────────────────
    sectxt = results.get("security_txt", {})
    if sectxt.get("error") and not no_web_presence:
        _p("security.txt", "unchecked")                          # 4.1.13
    elif not no_web_presence:
        if sectxt.get("present"):
            if not any(security_txt_contact_ok(c) for c in sectxt.get("contact") or []):
                _p("security.txt", "no_contact")         # 4.1.13: RFC 9116 §2.5.3
            elif sectxt.get("expired") is False and sectxt.get("expires_far"):
                _p("security.txt", "expires_far")        # 3.5.87: RFC 9116 §2.5.5
            elif sectxt.get("expired") is False:
                _p("security.txt", "present_with_expiry")
            elif sectxt.get("expired") is True:
                # Expired: one step below missing (Low), so Informational.
                _p("security.txt", "expired")
            else:
                _p("security.txt", "present_no_expiry")
            # 3.4: where it was found, and whether it says that is right.
            found = sectxt.get("found_at") or ""
            _p("security.txt location",
               "well_known" if "/.well-known/security.txt" in found else "legacy_path")
            canon = sectxt.get("canonical") or []
            if canon:
                here = {found, sectxt.get("final_url") or found}
                _p("security.txt Canonical", "match" if here & set(canon) else "mismatch")
            _p("security.txt Policy", security_txt_policy_outcome(sectxt))       # 4.1.13
        else:
            _p("security.txt", "not_rfc9116" if sectxt.get("unformatted_at") else "missing")       # 4.1.33

    # ── Default error page disclosure ─────────────────────────────────────────
    # Outcomes 'spa_or_2xx' and 'error' score 0/0 (no signal) but are still
    # passed through so the breakdown shows the check ran. The rubric handles
    # the 0/0 mapping; we just need to not skip them silently.
    epr = results.get("error_page", {})
    epo = epr.get("outcome")
    if not no_web_presence and epo in ("custom_404", "default_no_version",
                                       "default_with_version", "spa_or_2xx", "blocked", "error"):
        _p("Default error page", epo)

    # ── CORS configuration ────────────────────────────────────────────────────
    # Only the 'weak_*' outcomes count as findings (0/1). 'no_cors' (the
    # secure default) and 'error' both score 0/0 — pass-through to keep the
    # breakdown row visible without affecting the score.
    cors = results.get("cors", {})
    co_outcome = cors.get("outcome")
    if not no_web_presence and co_outcome in ("no_cors", "public_wildcard", "allow_listed",
                      "weak_wildcard_with_credentials",
                      "weak_null_origin", "weak_reflective", "error"):
        _p("CORS configuration", cors_outcome(cors))

    # ── SSL Labs grade ────────────────────────────────────────────────────────
    ssl_result = results.get("ssl_labs")
    if ssl_result is not None and not no_web_presence:
        grade = ssl_result.get("worst_grade")
        if grade in _FINDINGS["SSL Labs grade"]:
            _p("SSL Labs grade", grade)
        # grade=None / unknown → excluded

    # When --ssl wasn't used we don't synthesize an SSL Labs row at all.
    # The previous version emitted "SSL Labs grade: no_tls_at_all" (0/5)
    # whenever the local TLS check errored — including audit-deadline
    # skips on packet-dropping hosts, which had nothing to do with SSL
    # Labs. The TLS rubric above already covers absence-of-TLS findings;
    # a synthesized SSL Labs row was redundant at best and misleading
    # ("SSL Labs grade indicates serious TLS issues" when SSL Labs never
    # ran) at worst.

    # ─────────────────────────────────────────────────────────────────────────
    # 2.1.0 additions below this line
    # ─────────────────────────────────────────────────────────────────────────

    # ── CAA records ───────────────────────────────────────────────────────────
    caa = results.get("caa", {})
    if caa.get("error"):
        _p("CAA records", "unchecked")                           # 4.1.13
    else:
        if caa.get("present") and not caa.get("issue"):
            # 3.5.49: only iodef= or issuewild= — ordinary certificates are
            # unrestricted (RFC 8659 §4.2), so as weak as no CAA at all.
            _p("CAA records", "no_issue")
        elif caa.get("present"):
            _p("CAA records", "with_iodef" if caa.get("iodef") else "present")
        elif (caa.get("outside") or {}).get("covers"):
            _p("CAA records", "outside")                         # 4.1.29
        else:
            _p("CAA records", "missing")
    outcome = caa_binding_outcome(caa)        # 3.5.67
    if outcome:
        _p("CAA account binding", outcome)
    outcome = caa_issuewild_outcome(caa, tls)  # 3.5.90
    if outcome:
        _p("CAA wildcard rule", outcome)
    # 3.5.25: do those records still allow the CA that issued the current certificate?
    outcome = _caa_issuer_outcome(caa, tls) if not no_web_presence else None
    if outcome:
        _p("CAA allows current CA", outcome)

    has_mx_any = bool(mx.get("entries")) and not mx.get("null_mx")

    # ── Nameserver count ──────────────────────────────────────────────────────
    ns_soa = results.get("ns_soa", {})
    ns_count = ns_soa.get("ns_count", 0)
    # 3.5.74: none found is not rated; "single" means exactly one.
    if ns_soa.get("ns_error") or ns_soa.get("error"):
        _p("Nameserver count", "unchecked")                      # 4.1.13
    elif ns_soa.get("outside"):
        _p("Nameserver count", "outside")                        # 4.1.29
    elif ns_count:
        min_ns = _THRESH.get("min_nameservers", 2)
        _p("Nameserver count", "two_or_more" if ns_count >= min_ns else "single")

    # ── NS health: lame delegation + open recursive resolver (1.2) ───────────
    # Both scored worst-of across NS. Lame: RFC 1034 §4.2 — any NS listed
    # at the parent that doesn't set AA on a query for its own zone is
    # lame. Open resolver: RFC 5358 / BCP 140 — any authoritative NS that
    # recursively answers for a third-party zone is abusable for DNS
    # amplification. unprobed (couldn't reach any NS at all) → 0/0.
    _score_ns_health(results.get("ns_health", {}), results.get("dnssec"), _p,
                     results.get("unregistered_domains"))

    # ── 3.4: SOA timers, dangling CNAMEs, nameserver and mail addresses ─────
    soa = ns_soa.get("soa")
    if soa and not ns_soa.get("outside"):
        _p("SOA timers", "outside_guidance" if _soa_issues(soa, soa_ns_health(results)) else "within_guidance")

    dangling = results.get("dangling_cname") or {}
    ends = [n.get("end") for n in (dangling.get("names") or {}).values()]
    if ends:
        # 4.1.13: a name whose lookup failed isn't known to be sound.
        _p("Dangling CNAME", "dangling" if dangling.get("dangling") else
           "unchecked" if "error" in ends else "none")

    outcome = us_locality_outcome(results)                       # 4.1.29
    if outcome:
        _p("US .gov or locality domain", outcome)

    # 3.5.25: wildcard records (RFC 4592).
    wild = results.get("wildcard_dns") or {}
    if wild.get("wildcard"):
        _p("Wildcard DNS", "wildcard")
    elif wild.get("error"):
        _p("Wildcard DNS", "unchecked")                          # 4.1.13
    elif wild.get("wildcard") is False:
        _p("Wildcard DNS", "none")

    _score_infra(results.get("infra_routing"), has_mx_any, _p)
    # 3.5.86: the redirect target's nameservers and mail servers, when they're its own.
    if redirected:
        _rt = lambda label, outcome: _p(f"{_REDIRECT_PREFIX}{label}", outcome)   # noqa: E731
        if results.get("redirect_target_ns_health"):
            _score_ns_health(results["redirect_target_ns_health"], results.get("dnssec"), _rt)
        rt_mx = results.get("redirect_target_mx") or {}
        _score_infra(results.get("redirect_target_infra_routing"),
                     bool(rt_mx.get("entries")) and not rt_mx.get("null_mx"), _rt)

    # ── MTA-STS / TLS-RPT / DANE — only score when MX exists ─────────────────
    has_mx = bool(mx.get("entries")) and not mx.get("null_mx")
    # 3.4: a domain that receives no mail should say so with a null MX
    # (RFC 7505). Without any MX, senders fall back to the domain's A/AAAA
    # address and try to deliver there.
    if not mx.get("error") and not no_web_presence and not mx.get("entries"):
        _p("Null MX on no-mail domain", null_mx_outcome(mx, results.get("spf"), results.get("dkim")))
    if has_mx:
        _score_mta_sts(results.get("mta_sts", {}), results.get("mta_sts_policy", {}), pts, mx=mx)
    if redirected:
        rt_mx = results.get("redirect_target_mx", {}) or {}
        if rt_mx.get("entries") and not rt_mx.get("null_mx"):
            _score_mta_sts(results.get("redirect_target_mta_sts", {}) or {},
                           results.get("redirect_target_mta_sts_policy", {}) or {},
                           pts, prefix=_REDIRECT_PREFIX, mx=rt_mx)
            rt_tls_rpt = results.get("redirect_target_tls_rpt", {}) or {}
            if rt_tls_rpt:
                _p(f"{_REDIRECT_PREFIX}TLS-RPT",
                   "unchecked" if rt_tls_rpt.get("error") else tls_rpt_outcome(rt_tls_rpt))
            # 3.5.86: the redirect target's mail servers, probed too.
            rt = {"mta_sts": results.get("redirect_target_mta_sts"),
                  "mta_sts_policy": results.get("redirect_target_mta_sts_policy")}
            _score_starttls(results.get("redirect_target_starttls_mx", {}), results.get("redirect_target_dane"),
                            mta_sts_mode(rt), _rt)
            _score_dkim(results.get("redirect_target_dkim"), rt_mx, _rt)      # 4.1.57
    # 3.5.86: mail client settings (RFC 6186, RFC 8314 §4.5.2).
    outcome = mail_srv_outcome(results.get("mail_srv"))
    if outcome:
        _p("Mail client settings", outcome)
    if has_mx:
        tls_rpt = results.get("tls_rpt", {})
        _p("TLS-RPT", "unchecked" if tls_rpt.get("error") else tls_rpt_outcome(tls_rpt))     # 4.1.13

        # ── BIMI ─────────────────────────────────────────────────────────────
        # Scored 0/1..1/1. BIMI publishes a brand logo for authenticated mail,
        # but only renders when DMARC is at enforcement (p=quarantine/reject),
        # so the outcome depends on both the BIMI record and the DMARC policy:
        #   present     1/1  — logo published AND DMARC enforcing (will render)
        #   dmarc_weak  0.5  — logo published but DMARC p=none (won't render;
        #                      the fix is on the DMARC side, so partial credit)
        #   malformed   0/1  — record present but no logo (l=) URL
        #   missing     0/1  — no BIMI record
        # Only scored when MX exists (a mail domain); non-mail domains don't
        # get a BIMI row. 4.1.65: a record with an empty l= and no
        # certificate is the draft's way to opt out (§4.3.1, "Declination to
        # Publish"), not a mistake.
        bimi = results.get("bimi", {})
        if bimi.get("error"):
            _p("BIMI", "unchecked")                              # 4.1.13
        else:
            # 3.5.47: the BIMI draft's full test (§1, §7.1), not just p=.
            dmarc_enforcing = bimi_dmarc_blocker(dmarc) is None
            if not bimi.get("present"):
                _p("BIMI", "missing")
            elif bimi.get("selfassert") and not bimi.get("has_vmc"):
                _p("BIMI", "declined")                           # 4.1.65
            elif not bimi.get("has_logo"):
                _p("BIMI", "malformed")
            elif (dmarc or {}).get("error"):
                _p("BIMI", "dmarc_unchecked")                    # 4.1.19
            elif not dmarc_enforcing:
                _p("BIMI", "dmarc_weak")
            else:
                _p("BIMI", "present")

        dane = results.get("dane", {})
        # dane scoring: only meaningful if we have MX hosts to compare against
        if dane and dane.get("mx_count", 0) > 0:
            with_t = len(dane.get("with_tlsa", []))
            total  = dane["mx_count"]
            if with_t == total:
                _p("DANE TLSA on MX", "all_mx")
            elif with_t > 0 and with_t + len(dane.get("failed") or []) < total:
                _p("DANE TLSA on MX", "some_mx")
            elif dane.get("failed"):
                _p("DANE TLSA on MX", "unchecked")       # 4.1.13: a lookup that failed isn't "no record"
            else:
                _p("DANE TLSA on MX", "no_mx")
        elif dane.get("error"):
            _p("DANE TLSA on MX", "unchecked")

        # ── STARTTLS-MX (2.9.0) ───────────────────────────────────────────────
        # Worst-of aggregation across MX hosts. Mail delivery uses MX
        # preference order, but an attacker capable of network manipulation
        # can force delivery to the lowest-pref MX, so a single weak host
        # defines the actual exposure. Outcome ladder:
        #
        #   tls_1_3      — best: STARTTLS works AND negotiated TLS 1.3 on
        #                  every probed MX                            (2/2)
        #   tls_1_2      — STARTTLS works AND every probed MX negotiates
        #                  at least TLS 1.2                          (1.5/2)
        #   tls_legacy   — STARTTLS works but at least one MX still
        #                  negotiates TLS 1.0/1.1                     (1/2)
        #   no_starttls  — at least one MX did not advertise STARTTLS at
        #                  EHLO; SMTP delivery to that host is plaintext (0/2)
        #   unprobed     — every probe failed at the network layer (port
        #                  25 blocked egress, connection refused/timed
        #                  out, TLS handshake never reached); we cannot
        #                  conclude anything about the operator's STARTTLS
        #                  posture                                    (0/0)
        #
        # The unprobed row is intentionally still appended to the breakdown
        # so the operator sees in the report that the check was attempted.
        # Silent disappearance would let an operator wrongly conclude
        # STARTTLS is fine when port 25 was simply blocked. The check only
        # runs in --deep, so STARTTLS-MX won't appear in the breakdown
        # at all when --deep wasn't requested.
        _score_starttls(results.get("starttls_mx", {}), results.get("dane"), mta_sts_mode(results), _p, results.get("mail_web"))
        outcome = mail_weak_tls_outcome(results.get("mx_weak_tls"))        # 3.5.90
        if outcome:
            _p("Mail server legacy TLS", outcome)
        outcome = mail_pq_outcome(results.get("mx_weak_tls"))              # 4.1.61
        if outcome:
            _p("Mail server post-quantum key exchange", outcome)

        _score_dkim(results.get("dkim", {}), mx, _p)

    # ── Server clock accuracy ─────────────────────────────────────────────────
    clock = results.get("clock", {})
    co = clock.get("outcome")
    if co in ("in_sync", "minor_skew", "bad_skew"):
        _p("Server clock accuracy", co)
    # outcome=no_date → not scored

    # ── HSTS max-age strength ─────────────────────────────────────────────────
    # 4.1.4: one year passes (the preload list's minimum, and Cloudflare's
    # longest setting); six months to a year is Low; under six months Medium.
    if not hsts.get("error") and hsts.get("present") and not no_web_presence:
        ma = hsts.get("max_age")
        if ma is None:
            pass                                 # 4.1.22: rated as no HSTS, above
        elif ma >= _THRESH["hsts_max_age_min_seconds"]:
            _p("HSTS max-age strength", "one_year")
        elif ma >= _THRESH["hsts_max_age_low_seconds"]:
            _p("HSTS max-age strength", "six_months")
        else:
            _p("HSTS max-age strength", "under_six_months")

    # ── Detailed CSP analysis ─────────────────────────────────────────────────
    # Score only the two CSP directives that carry distinct weight:
    #   - CSP script-src safety (12): the primary CSP quality signal
    #   - CSP frame-ancestors (6): clickjacking protection (genuinely separate)
    # The other directives (object-src, base-uri, enforcement mode) are still
    # DETECTED and shown in the report's CSP detail section (that rendering is
    # independent of scoring), but they no longer each fire a separate penalty.
    # Previously all six CSP rows scored, so a site with no CSP lost ~34 points
    # across rows that were all measuring the same missing thing — a six-fold
    # double-count. script-src already captures "is there a usable CSP"
    # (scores 0/missing when absent), so no detection is lost by not scoring
    # the minor directives.
    #
    # 3.4: object-src and base-uri are rated again, but only when an
    # enforced CSP exists, so a site with no CSP is not counted three times
    # for one missing header. A CSP sent only as Report-Only blocks nothing:
    # script-src reports that in its own words, at the "missing" severity.
    csp_a = results.get("csp_analysis")
    if csp_a is not None and not no_web_presence:
        if csp_a.get("enforcement_outcome") == "report_only":
            _p("CSP script-src safety", "report_only")
        else:
            _p("CSP script-src safety", csp_a.get("script_src_outcome", "missing"))
        _p("CSP frame-ancestors",   csp_a.get("frame_ancestors_outcome", "missing"))
        if csp_a.get("present"):
            _p("CSP object-src", csp_a.get("object_src_outcome", "missing"))
            _p("CSP base-uri",   csp_a.get("base_uri_outcome", "missing"))
            if "form_action_outcome" in csp_a:
                _p("CSP form-action", csp_a["form_action_outcome"])      # 3.5.90
            if "trusted_types_outcome" in csp_a:
                _p("CSP Trusted Types", csp_a["trusted_types_outcome"])  # 3.5.93
    # 4.1.13: the same nonce in two responses (CSP Level 3 §7.1).
    outcome = (results.get("csp_nonce") or {}).get("outcome")
    if outcome in ("fresh", "reused") and not no_web_presence:
        _p("CSP nonce reuse", outcome)
    # 3.5.90: a CSP sent only in a <meta> tag (deep page analysis).
    outcome = csp_delivery_outcome(results)
    if outcome and not no_web_presence:
        _p("CSP delivery", outcome)

    # ── Cross-Origin headers (COOP/CORP) ──────────────────────────────────────
    if not srv.get("error") and not no_web_presence:
        coop = (srv.get("coop") or "").lower().strip()
        if coop == "same-origin":
            _p("Cross-Origin-Opener-Policy", "same_origin")
        elif coop == "same-origin-allow-popups":
            _p("Cross-Origin-Opener-Policy", "same_origin_allow_popups")
        else:
            _p("Cross-Origin-Opener-Policy", "missing")

        corp = (srv.get("corp") or "").lower().strip()
        if corp in ("same-origin", "same-site"):
            _p("Cross-Origin-Resource-Policy", "same_origin_or_site")
        elif corp == "cross-origin":
            _p("Cross-Origin-Resource-Policy", "cross_origin")
        else:
            _p("Cross-Origin-Resource-Policy", "missing")

        # X-XSS-Protection: deprecated header. We award full credit for absent
        # OR explicit `0` (disable filter). Penalise only `1; mode=block` or
        # similar enabled values per Mozilla / OWASP guidance.
        xxp = (srv.get("x_xss_protection") or "").lower().strip()
        if not xxp or xxp.startswith("0"):
            _p("X-XSS-Protection deprecated", "absent_or_zero")
        else:
            _p("X-XSS-Protection deprecated", "set_dangerous")

        # 3.4: HPKP can lock visitors out if its pinned keys are lost, and
        # browsers dropped it; Expect-CT does nothing now. Only rated when
        # the response was captured with these fields (3.4 and later).
        # Two checks since 3.5.10, so a response with both shows both.
        if "public_key_pins" in srv:
            _p("HPKP absent", "hpkp" if srv.get("public_key_pins") else "none")
            _p("Expect-CT absent", "expect_ct" if srv.get("expect_ct") else "none")
        # 4.1.5: only rated when the response was captured with the field.
        if "obsolete_csp_headers" in srv:
            _p("Obsolete CSP headers", "present" if srv.get("obsolete_csp_headers") else "none")
        outcome = integrity_policy_outcome(srv)          # 4.1.13
        if outcome:
            _p("Integrity-Policy", outcome)

    # ── Cookie name prefixes ──────────────────────────────────────────────────
    if not srv.get("error") and not no_web_presence:
        cookies = [ck for ck in (srv.get("cookies") or []) if not ck.get("infra")]
        prefixed = [ck for ck in cookies
                    if cookie_prefix(ck["name"])]
        if prefixed:
            invalid = []
            for ck in prefixed:
                if cookie_prefix(ck["name"]) == "__Secure-" and not ck["secure"]:
                    invalid.append(ck["name"])
                elif cookie_prefix(ck["name"]) == "__Host-":
                    if ("invalid_host_prefix" in (ck.get("issues") or ()) or not ck["secure"] or
                            ck.get("path", "/") != "/" or
                            ck.get("domain")):
                        invalid.append(ck["name"])
            _p("Cookie name prefixes", "invalid_prefix" if invalid else "valid")
        # If no prefixed cookies exist, we don't score — possible=0 in rubric
        # 3.5.25: may shared caches store the response that sets them?
        if cookies:
            _p("Cache-Control on cookie responses",
               "shared_cacheable" if _shared_cacheable(srv) else "not_shared")

    # ── Redirect first-hop hygiene ────────────────────────────────────────────
    # 3.5.36: from the http:// chain, where it applies (RFC 6797 §7.2): the
    # first redirect should go to https:// on the host that was asked for,
    # so that host's HSTS header is set. It used to be read from the
    # https:// request and rated only when the site moved to another
    # domain, so http://example.com → http://www.example.com was missed.
    hr_fh = results.get("http_redirect", {}) or {}
    if hr_fh.get("first_hop_url") and hr_fh.get("status") == "https_only" and not no_web_presence:
        _p("Redirect first-hop hygiene",
           "https_same_host" if first_hop_ok(hr_fh, results.get("_audit_domain")) else "off_host_first")

    # ── www and apex unified (1.1) ────────────────────────────────────────────
    # Mozilla deployment guidance: a domain should have one canonical web
    # entry, and the other variant should redirect there. We don't care
    # which variant is canonical — only that the OTHER form isn't a dead
    # end (NXDOMAIN) or a second, separate site. See check_www_apex_unification.
    # 3.5.10: two checks. "resolve" is whether both forms have DNS records;
    # "unified" is whether they lead to one site, and is only rated when
    # both exist (with one form missing there is nothing to unify).
    # 3.5.11: "resolve" reads only DNS, so it is rated whenever both
    # lookups answered, even when neither form could be fetched (an
    # IPv6-only site audited from a server without IPv6, for example).
    wau = results.get("www_apex_unified", {})
    wau_outcome = wau.get("outcome")
    if wau and not no_web_presence:
        if wau_outcome == "half_missing" and not www_expected(wau):
            pass        # 3.5.88: a subdomain such as support.example.com needs no www form
        elif wau_outcome == "half_missing":
            side = wau.get("missing_side")
            _p("www and apex resolve", f"half_missing_{side}" if side in ("apex", "www") else "half_missing")
        elif (wau.get("apex_resolves") is True and wau.get("www_resolves") is True) or \
                wau_outcome in ("unified", "canonical", "split"):
            _p("www and apex resolve", "both")
        if wau_outcome in ("unified", "canonical", "split"):
            _p("www and apex unified", wau_outcome)
    # "not_scored" (or absent) → no "unified" row.

    # ── Cert covers redirect variant ──────────────────────────────────────────
    cert_var = results.get("cert_variant", {})
    # 4.1.23: one cause, one finding: a certificate that covers neither form
    # is rated by "Certificate name match".
    # 4.1.24: nor a certificate that fails for the audited name too.
    if cert_var.get("outcome") in ("covers", "missing_variant", "expired", "untrusted") and not no_web_presence \
            and not (cert_var["outcome"] == "missing_variant" and tls.get("cert_names_match") is False) \
            and not (cert_var["outcome"] in ("expired", "untrusted") and tls.get("tls_cert_error")):
        _p("Cert covers www variant", cert_var["outcome"])
    # 4.1.24: the certificate of a domain that redirects to another.
    outcome = (results.get("redirecting_cert") or {}).get("outcome")
    if outcome and not no_web_presence:
        _p("Redirecting domain certificate", outcome)

    # ── Deep-mode: page-level ─────────────────────────────────────────────────
    page = results.get("page_signals", {})
    if page and page.get("parsed") and not no_web_presence:
        _p("Subresource Integrity", page["sri_outcome"])
        _p("Mixed content (in-page)", page["mixed_outcome"])
        a11y = page.get("a11y") or {}
        if "html_lang_set" in a11y:
            _p("Page language declared", "missing" if not a11y["html_lang_set"] else
               "invalid" if a11y.get("html_lang_valid") is False else "set")
        # 3.5.25: images, form fields and other sites' scripts.
        if a11y.get("images_total"):
            _p("Image alt text", "missing" if a11y.get("images_missing_alt") else "all")
        if a11y.get("inputs_total"):
            _p("Form labels", "missing" if a11y.get("inputs_unlabeled") else "all")
        if "third_party_script_origins" in page:
            _p("Third-party scripts", "listed" if page["third_party_script_origins"] else "none")
        # 3.5.35
        if page.get("forms_total") and page.get("forms_https_page"):
            _p("Forms submit over HTTPS", "http" if page.get("forms_http_action") else "https")
        if "viewport_blocks_zoom" in a11y:
            _p("Page zoom allowed", "blocked" if a11y["viewport_blocks_zoom"] else "allowed")
        if "title_set" in a11y:
            _p("Page title", "set" if a11y["title_set"] else "missing")
        # 3.5.60: a link to a privacy policy (CalOPPA, Cal. Bus. & Prof. Code §22577(b)).
        if "privacy_link" in a11y:
            _p("Privacy policy link", "found" if a11y["privacy_link"] else "missing")
        # 3.5.67: names for links, buttons and frames (WCAG 2.2 SC 2.4.4,
        # 4.1.2), a top-level heading, and password forms sent with GET.
        if "links_total" in a11y:
            if a11y["links_total"]:
                _p("Link names", "missing" if a11y.get("empty_links") else "all")
            if a11y.get("buttons_total"):
                _p("Button names", "missing" if a11y.get("empty_buttons") else "all")
            if a11y.get("iframes_shown"):
                _p("Frame titles", "missing" if a11y.get("iframes_untitled") else "all")
            _p("Page heading", "set" if a11y.get("h1_count") else
               "other_way" if a11y.get("main_shown") or a11y.get("skip_link") else "missing")
        # 4.1.74: a page that reloads by itself (WCAG 2.2 SC 2.2.1), ARIA that
        # doesn't work (4.1.2), and what contact fields are for (1.3.5).
        if "refresh_after" in a11y:
            _p("Automatic refresh", "timed" if 0 < (a11y["refresh_after"] or 0) <= REFRESH_MAX_S else "none")
            if a11y.get("aria_used"):
                _p("Screen reader labels", "broken" if a11y.get("aria_broken") else "valid")
            if a11y.get("contact_fields"):
                _p("Form autofill", "missing" if a11y.get("contact_fields_bare") else "all")
        outcome = password_form_outcome(a11y)
        if outcome:
            _p("Password form method", outcome)
    # 4.1.79: read from the page in every audit. Nothing found in the part of a
    # long page that was read says nothing about the rest.
    page = page if (page or {}).get("parsed") else results.get("page_contents") or {}
    if page.get("parsed") and "file_listing" in page and not no_web_presence:
        cut = (results.get("redirect") or {}).get("body_truncated")
        _p("Home page file listing", "listing" if page["file_listing"] else "page")
        kinds = sorted({kind for kind, _desc in page.get("plugins") or []})
        if kinds or not cut:
            _p("Retired browser plugins", "none" if not kinds else kinds[0] if len(kinds) == 1 else "several")
        if page.get("private_refs_total") or not cut:
            _p("Internal addresses in the page", "found" if page.get("private_refs_total") else "none")
    # 3.5.90 (deep): password fields that block pasting, and source maps.
    if not no_web_presence:
        outcome = paste_outcome(((results.get("page_signals") or {}).get("a11y")))
        if outcome:
            _p("Password paste allowed", outcome)
        outcome = source_map_outcome(results.get("source_maps"))
        if outcome:
            _p("Source maps", outcome)
    # 3.5.35 (deep): the domains the page loads scripts from; 4.1.60: and the others it uses.
    sd_outcome = script_domains_outcome(results.get("script_domains"))
    if sd_outcome and not no_web_presence:
        _p("Domains the page uses", sd_outcome)

    # ── EOL versioned libraries (2.9.0) ───────────────────────────────────────
    # Each detected EOL library is its own 0/1 penalty. Detected libraries
    # that are NOT EOL ('ok' status) are not scored — they don't earn points,
    # they just don't lose them. Libraries with 'unknown' status (detected
    # but not in library_eol.json) are also not scored, since absence of
    # EOL data is not evidence of EOL.
    #
    # Per-library scoring means the denominator floats with how many EOL
    # libraries the page loads: a site running 3 EOL libraries gets 0/3
    # contribution to its overall score; a site running zero EOL libraries
    # contributes 0/0 (no impact on the percentage). This mirrors the
    # rubric's existing partial-check convention (DKIM not_found → 0/0).
    #
    # Labels are "EOL library: <lib> <version>" so each library is its own
    # row in the breakdown, and they all map to the Website category via
    # the prefix-aware category lookup in audit_render.
    vlibs = (results.get("versioned_libs") or {}).get("libraries") or []
    # 3.5.25: library versions with known vulnerabilities (retire.js data).
    vuln = (results.get("versioned_libs") or {}).get("vulnerable")
    if vuln is not None and not no_web_presence:
        # 4.1.13: nothing found in the part that was read says nothing about
        # the rest of a page longer than the audit reads.
        cut = (results.get("redirect") or {}).get("body_truncated")
        _p("Known-vulnerable libraries", vuln.get("worst") or ("unchecked" if cut else "none"))
    outcome = kev_outcome(results)               # 3.5.70: CISA KEV
    if outcome:
        _p("Known exploited vulnerabilities", outcome)
    if not no_web_presence:
        for lib in vlibs:
            if lib.get("eol_status") == "eol":
                label = f"EOL library: {lib.get('library', '?')} {lib.get('version', '?')}"
                pts.append((label, "eol"))

    # ── EOL operating system (2.9.0) ──────────────────────────────────────────
    # Big penalty: each detected EOL OS contributes 0/3 to the score. This
    # is the same shape as the EOL library scoring but with a heavier weight
    # because an EOL OS is a much more serious finding than an EOL client-
    # side library — it implies the entire stack is unpatched, not just
    # one front-end dependency.
    #
    # Same rules: 'ok' (in-floor / known-supported) and 'unknown' (detected
    # but no EOL data, or detected without enough version info to make a
    # claim) do not contribute to the score in either direction. Only
    # confirmed EOL findings produce a 0/3 row.
    os_eol = results.get("os_eol") or {}
    for finding in os_eol.get("os_findings") or []:
        # 4.1.69: a mail server's or nameserver's system counts without a website too.
        if not no_web_presence or str(finding.get("os")).startswith(("mail-", "dns-")):
            if finding.get("eol_status") == "eol":
                os_name = finding.get("os", "?")
                ver     = finding.get("version") or ""
                # Strip the placeholder "?" version (used when distro was named
                # but no version string was recovered) so the breakdown label
                # doesn't read "EOL OS: centos ?". For 999-floor OSes that's
                # the common case and the version doesn't add information.
                if ver in ("?", ""):
                    label = f"EOL OS: {os_name}"
                else:
                    label = f"EOL OS: {os_name} {ver}"
                pts.append((label, "eol"))

    # ── EOL server-side tech (PHP / ASP.NET) ──────────────────────────────────
    # Each disclosed EOL runtime/framework version is its own 0/16 penalty.
    # Weighted between EOL library (0/12) and EOL OS (0/20): an unsupported
    # PHP is more serious than a stale front-end library (it's the whole
    # server-side runtime, and PHP CVEs are actively exploited) but less
    # sweeping than an EOL operating system (which implies the kernel and
    # every system package is unpatched too). These are the heaviest
    # penalties in the whole rubric — running unsupported software is the
    # worst best-practice failure a vendor can have. Same 'ok'/'unknown'
    # → not scored convention as the other two EOL checks.
    #
    # Label prefix "EOL tech:" gets top-tier criticality via _criticality_rank
    # (same treatment as EOL OS / EOL library) so these lead the Possible
    # Issues list, and maps to the Website category (Email for mail server
    # software; see _category_for_label).
    tech_eol = results.get("tech_eol") or {}
    for t in tech_eol.get("techs") or []:
        # Mail server (3.5.4) and nameserver (3.5.9) software counts
        # without a website too.
        if no_web_presence and t.get("source") not in ("smtp_banner", "version_bind", "mail_web"):
            continue
        if t.get("eol_status") in ("eol", "undetermined"):
            tech_name = t.get("tech", "?")
            ver       = t.get("version") or ""
            label = f"EOL tech: {tech_name} {ver}".rstrip()
            pts.append((label, t["eol_status"]))
    outcome = software_updates_outcome(results.get("software_updates"))     # 4.1.62
    if outcome and not no_web_presence:
        pts.append(("Software updates", outcome))

    return pts


def _merge_outcomes(raw):
    """One cause, one finding. Several raw checks describe the same thing and
    are folded into a single check here:

      HSTS present / includeSubDomains / max-age / preloaded → HSTS, and
          when the header is set, "HSTS max-age" and "HSTS includeSubDomains"
          (3.5.10; a missing header is one finding), plus an "HSTS preload"
          row when the domain is not on the preload list: Low once the
          header qualifies, Info until then
      DNSSEC DNSKEY + AD flag → DNSSEC
      X-Frame-Options + CSP frame-ancestors → Clickjacking protection
    """
    by = dict(raw)
    drop = set()
    extra = []   # (label, outcome, insert_after_label)

    if "HSTS present" in by:
        drop |= {"HSTS present", "HSTS includeSubDomains", "HSTS max-age strength", "HSTS preloaded"}
        if by["HSTS present"] != "present":
            extra.append(("HSTS", by["HSTS present"], "HSTS present"))
        else:
            strength = by.get("HSTS max-age strength")
            short = strength == "under_six_months"
            nosub = by.get("HSTS includeSubDomains") == "unset"
            pre   = by.get("HSTS preloaded")
            extra.append(("HSTS", "ok_preloaded" if pre == "preloaded" else "ok", "HSTS present"))
            if "HSTS max-age strength" in by:
                extra.append(("HSTS max-age", "short" if short else
                              "six_months" if strength == "six_months" else "long", "HSTS present"))
            extra.append(("HSTS includeSubDomains", "unset" if nosub else "set", "HSTS present"))
            # 3.5.8: not being preloaded is Low, but only once the header
            # itself qualifies; until then the max-age or includeSubDomains
            # finding says what to fix.
            if pre in ("preload_directive", "not_preloaded") and (short or nosub):
                pre = "not_ready"
            if pre in ("pending", "preload_directive", "not_preloaded", "not_ready"):
                extra.append(("HSTS preload", pre, "HSTS present"))

    if "DNSSEC DNSKEY" in by:
        drop |= {"DNSSEC DNSKEY", "DNSSEC AD flag"}
        if by["DNSSEC DNSKEY"] != "present":
            outcome = "not_enabled"
        elif by.get("DNSSEC AD flag") == "set":
            outcome = "ok"
        else:
            outcome = "chain_incomplete"
        extra.append(("DNSSEC", outcome, "DNSSEC DNSKEY"))

    if "X-Frame-Options" in by or "CSP frame-ancestors" in by:
        anchor = "X-Frame-Options" if "X-Frame-Options" in by else "CSP frame-ancestors"
        drop |= {"X-Frame-Options", "CSP frame-ancestors"}
        protected = by.get("X-Frame-Options") == "set" or by.get("CSP frame-ancestors") == "set"
        extra.append(("Clickjacking protection", "set" if protected else "missing", anchor))

    out = []
    for label, outcome in raw:
        for new_label, new_outcome, anchor in extra:
            if anchor == label:
                out.append((new_label, new_outcome))
        if label not in drop:
            out.append((label, outcome))
    return out


def _category_for_label(label):
    """Report category for a check label."""
    if label.startswith(_REDIRECT_PREFIX):
        label = label[len(_REDIRECT_PREFIX):]
    if label.startswith(("EOL tech: exim ", "EOL tech: exchange ", "EOL OS: mail-")):
        return "Email"
    if label.startswith(("EOL tech: bind ", "EOL OS: dns-")):
        return "DNS"
    if label.startswith("EOL "):
        return "Website"
    for cat, labels in (RUBRIC.get("categories") or {}).items():
        if label in labels:
            return cat
    return "Website"


# ── The audit host's own IPv6 (3.4.3) ────────────────────────────────────────
# An audit server without IPv6 can't connect to an IPv6-only site at all:
# every connection fails with "Network is unreachable" before it leaves the
# machine. That says nothing about the site, so those checks must not be
# rated as failures.

_UNROUTED = "no BGP prefix announced for this IP"


def auditor_has_ipv6():
    """Whether this machine has a route for IPv6 traffic. A UDP connect()
    sends nothing; it only asks the kernel for a route to a public IPv6
    address (Google Public DNS)."""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.connect(("2001:4860:4860::8888", 53))
        return True
    except OSError:
        return False


def auditor_cannot_reach(results):
    """True when the site has only IPv6 addresses and the audit host has
    no IPv6, so no website, TLS or HTTP check could connect."""
    if (results.get("_scan") or {}).get("auditor_ipv6") is not False:
        return False
    ipr = results.get("ip_routing") or {}
    v4, v6 = ipr.get("v4") or {}, ipr.get("v6") or {}
    return v4.get("error") == "no A record" and bool(v6.get("address"))


# Checks in the connection-based categories that read DNS, not the site,
# and so stay rated when the site can't be reached.
_DNS_BASED_WEB_CHECKS = {"HTTPS DNS record", "www and apex resolve"}


# Checks that run only with --deep / Deep checks (deep_only=True in their
# declaration, checks/), and only with --ssl (CLI). Everything else in
# rubric.json runs on every scan where it applies.
DEEP_ONLY_CHECKS = _checks.deep_only()
SSL_ONLY_CHECKS = {"SSL Labs grade"}


def check_counts():
    """How many checks rubric.json defines, for the front page and README.

    End-of-life findings are not counted here: there is one for each
    operating system, server or library version a scan detects."""
    cats = RUBRIC["categories"]
    every = [label for labels in cats.values() for label in labels]
    return {
        "total": len(every),
        "standard": len([x for x in every if x not in DEEP_ONLY_CHECKS | SSL_ONLY_CHECKS]),
        "deep_extra": len([x for x in every if x in DEEP_ONLY_CHECKS]),
        "ssl_extra": len([x for x in every if x in SSL_ONLY_CHECKS]),
        "categories": list(cats),
    }


# 3.5.72: TLS alerts and handshake failures: the server answered on 443 and
# turned the connection down, usually because nothing is set up for the name.
_TLS_REFUSED = re.compile(r"ALERT_|HANDSHAKE_FAILURE|UNRECOGNIZED_NAME", re.I)


def other_form_works(results, elsewhere=True):
    """3.5.72: the other form of the audited name (www, or the bare domain),
    when it ended at an https:// page in the www/apex check, else None.
    3.5.88: with elsewhere, only when that page isn't on the audited name
    itself: an other form that redirects back to a name whose HTTPS failed
    shows that name answering some connections, not the other form working.
    3.5.85: the check records the final host name, not a URL, and whether
    that page came over https:// in <side>_final_https; before, this looked
    for "https://" at the start of the host name and never matched."""
    w = results.get("www_apex_unified") or {}
    host = (results.get("tls") or {}).get("host", "").rsplit(":", 1)[0].lower() or None
    for side, other in (("apex", "www"), ("www", "apex")):
        if host and (w.get(f"{side}_host") or "").lower() == host:
            final = w.get(f"{other}_final") or ""
            https = w.get(f"{other}_final_https")
            if elsewhere and final.lower().rstrip(".") == host:
                return None
            return w.get(f"{other}_host") if final and https else None
    return None


def www_expected(wau):
    """3.5.88: whether the name needs both a bare and a www form: a
    registered domain (example.com, example.co.uk) or its www form does; a
    subdomain such as support.example.com doesn't, unless its www form
    exists anyway."""
    apex = (wau or {}).get("apex_host") or ""
    return (_org_domain(apex) or apex) == apex or bool((wau or {}).get("www_resolves"))


def https_got_through(results):
    """3.5.88: a request during the audit that reached the name the TLS check
    failed on over HTTPS, described for the report, or None: the home page
    fetch, or the www/apex check landing on that name."""
    host = (results.get("tls") or {}).get("host", "").rsplit(":", 1)[0].lower()
    if not host:
        return None
    r = results.get("redirect") or {}
    url = r.get("final_url") or ""
    if not r.get("error") and urlparse(url).scheme == "https" and (urlparse(url).hostname or "").lower() == host:
        return f"the home page fetch ({url})"
    w = results.get("www_apex_unified") or {}
    for side in ("apex", "www"):
        if (w.get(f"{side}_final") or "").lower().rstrip(".") == host and w.get(f"{side}_final_https"):
            start = w.get(f"{side}_host")
            return f"https://{start}" + (f" (ends at {host})" if start != host else "")
    return None


def security_txt_contact_ok(value):
    """4.1.13: whether a security.txt Contact value can be used: a URI
    (RFC 9116 §2.5.3: mailto: for an email address, tel: for a phone
    number), and "https://" when it is a web address."""
    v = (value or "").strip()
    if v.lower().startswith("mailto:"):
        return bool(re.fullmatch(r"(?i)mailto:[^@\s]+@[^@\s]+", v))
    return bool(re.match(r"(?i)[a-z][a-z0-9+.\-]*:\S", v)) and not v.lower().startswith("http:")


def security_txt_policy_outcome(sectxt):
    """4.1.13: "present" when security.txt links to a vulnerability
    disclosure policy, "not_https" when that link is an http:// address
    (RFC 9116 §2.5.7: web URIs "MUST begin with "https://""), "missing"."""
    policy = ((sectxt or {}).get("policy") or "").strip().lower()
    if not policy:
        return "missing"
    return "not_https" if policy.startswith("http:") else "present"


def security_txt_expires_far(sectxt):
    """3.5.87: True when security.txt's Expires is more than a year ahead.
    RFC 9116 §2.5.5: "It is RECOMMENDED that the value of this field be less
    than a year into the future to avoid staleness." """
    raw = (sectxt or {}).get("expires") or ""
    try:
        when = datetime.fromisoformat(raw.replace("Z", "+00:00").replace("z", "+00:00"))
    except ValueError:
        return False
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when > datetime.now(timezone.utc) + timedelta(days=366)


def roa_loose(addr):
    """3.5.87: the ROAs validating the website's route that allow longer
    prefixes than the one announced: a maxLength above its length. RFC 9319
    (BCP 185): operators "SHOULD use 'minimal ROAs'"; a looser one lets
    anyone announce a more-specific part of the range with the authorized
    network number (a forged-origin sub-prefix hijack). [] when none does,
    None when RIPEstat gave no ROA list."""
    roas = (addr or {}).get("roas")
    prefix = (addr or {}).get("prefix") or ""
    if roas is None or "/" not in prefix or (addr or {}).get("rpki_status") != "valid":
        return None
    length = int(prefix.rsplit("/", 1)[1])
    return [r for r in roas if isinstance(r.get("max_length"), int) and r["max_length"] > length]


def roa_outcome(ip_routing):
    """3.5.87: "loose" when a ROA behind the website's IPv4 or IPv6 route
    allows longer prefixes than announced, "minimal" when the ones checked
    don't, None when there was nothing to check."""
    seen = [roa_loose((ip_routing or {}).get(fam)) for fam in ("v4", "v6")]
    seen = [x for x in seen if x is not None]
    if not seen:
        return None
    return "loose" if any(seen) else "minimal"


def tls_rpt_addresses(tls_rpt):
    """3.5.86: the record's rua= addresses, and the ones that aren't a
    mailto: or https: URI (RFC 8460 §3)."""
    rua = (tls_rpt or {}).get("rua") or []
    if isinstance(rua, str):
        rua = rua.split(",")
    rua = [u.strip() for u in rua if u and u.strip()]
    bad = [u for u in rua
           if not re.fullmatch(r"(?i)mailto:[^@\s]+@[^@\s]+\.[^@\s]+|https://[^\s/]+\.[^\s]+", u)]
    return rua, bad


def tls_rpt_outcome(tls_rpt):
    """3.5.86: "present", "bad_address" (no rua=, or one that isn't a
    mailto: or https: address, so reports can't all be sent), "missing"."""
    if not (tls_rpt or {}).get("present"):
        return "missing"
    if (tls_rpt.get("record_count") or 1) > 1:
        return "multiple"                                        # 4.1.19
    rua, bad = tls_rpt_addresses(tls_rpt)
    return "bad_address" if bad or not rua else "present"


# 3.5.86: SASL mechanisms that send the password itself (RFC 4616 PLAIN,
# and LOGIN), so readable by anyone on the network without TLS.
_PLAINTEXT_AUTH = frozenset({"PLAIN", "LOGIN"})


def mail_login_hosts(starttls_mx):
    """3.5.86: {host: [mechanisms]} for mail servers that offered PLAIN or
    LOGIN before STARTTLS, and how many servers' EHLO replies were seen."""
    bad, seen = {}, 0
    for host, res in ((starttls_mx or {}).get("results") or {}).items():
        mechs = (res or {}).get("auth_before_tls")
        if mechs is None:               # not reached
            continue
        seen += 1
        plain = sorted(set(mechs) & _PLAINTEXT_AUTH)
        if plain:
            bad[host] = plain
    return bad, seen


def mail_login_outcome(starttls_mx):
    """3.5.86: "before_tls" when a mail server offered password login
    (PLAIN or LOGIN) before encryption, "none" when every server whose EHLO
    reply was seen didn't, None when none was seen."""
    bad, seen = mail_login_hosts(starttls_mx)
    if not seen:
        return None
    return "before_tls" if bad else "none"


def hsts_other_form(results):
    """3.5.86: (other host, its first response's HSTS header or "") for the
    form of the domain (with or without www) that the HSTS finding isn't
    about, when it answers over HTTPS; else (None, None).

    4.1.50: the HSTS finding reads the home page, so it is about the form the
    home page is on. Before, it was taken to be about the name typed: with
    example.com redirecting to www.example.com, the header from www was
    counted for both, and a bare name that sent none passed."""
    w = results.get("www_apex_unified") or {}
    page = hsts_host(results)
    for side, mine in (("apex", "www"), ("www", "apex")):
        if page and (w.get(f"{mine}_host") or "").lower() == page:
            header = w.get(f"{side}_first_hsts")
            if w.get(f"{side}_final") and w.get(f"{side}_final_https") and header is not None:
                return w.get(f"{side}_host"), header
    return None, None


def home_page_host(results):
    """4.1.50: the host the home page came from, after redirects."""
    s = results.get("server_header") or {}
    return (urlparse(s.get("final_url") or "").hostname or "").lower().rstrip(".")


def hsts_host(results):
    """4.1.50: the host the HSTS finding is about: the home page's, when that
    is the name audited or its other form, else the name audited."""
    host = ((results.get("tls") or {}).get("host") or _tls_host(results)).rsplit(":", 1)[0].lower().rstrip(".")
    page = home_page_host(results)
    return page if page and page in (host, other_form(host)) else host


def hsts_other_form_outcome(results):
    """3.5.86: "sent" when the form of the domain the home page isn't on
    (www, or the bare domain) sends HSTS on its own first HTTPS response,
    "covered" when it is the www form and the home page's HSTS has
    includeSubDomains, "missing" otherwise. None when the home page sends no
    HSTS (that is the HSTS finding) or the other form doesn't answer over
    HTTPS."""
    hsts = results.get("hsts") or {}
    if not hsts.get("present") or not hsts.get("max_age"):
        return None
    other, header = hsts_other_form(results)
    if other is None:
        return None
    m = re.search(r'(?i)max-age\s*=\s*"?(\d+)', header or "")
    if m and int(m.group(1)) > 0:
        return "sent"
    w = results.get("www_apex_unified") or {}
    if other == w.get("www_host") and hsts.get("includes_subdomains"):
        return "covered"
    return "missing"


# 4.1.15: the operating system's words for a name lookup that failed.
_NAME_LOOKUP_FAILED = re.compile(r"name resolution|name or service not known|nodename nor servname|"
                                 r"no address associated", re.I)


def web_lookup_failed(results):
    """4.1.15: True when the HTTPS connection was never tried, because the
    DNS lookup for the website's address failed. A name DNS says has no
    address isn't this: its website checks are skipped, not failed."""
    tls = results.get("tls") or {}
    err = str(tls.get("error") or "")
    if not err or tls.get("tls_cert_error") or tls.get("address"):
        return False
    if _NAME_LOOKUP_FAILED.search(err):
        return True
    if "timed out" not in err.lower() and "timeout" not in err.lower():
        return False
    # The time limit covers the lookup too. With no address from the audit's
    # own lookups either, the wait was for DNS, not for the site.
    return address_unknown(results)


def address_unknown(results):
    """4.1.15: True when the audit found no address for the website and at
    least one of its two lookups failed, so there may be one."""
    ipr = results.get("ip_routing") or {}
    found = [ipr.get(af) or {} for af in ("v4", "v6")]
    return (not any(f.get("address") for f in found)
            and any("record lookup failed" in str(f.get("error") or "") for f in found))


def lookups_unanswered(results):
    """4.1.16: for a domain with no address and no MX records: True when a
    failed lookup is why, False when DNS answered that it has none."""
    return (address_unknown(results) or bool((results.get("ip_routing") or {}).get("error"))
            or bool((results.get("mx") or {}).get("error")))


def lookup_failed_message(domain):
    """4.1.16: said in place of "did not resolve" when DNS gave no answer, on
    the website and on the command line."""
    return (f"The DNS lookup for {domain} failed or timed out, so the domain couldn't be audited. Try again in "
            "a minute. If it fails every time, its nameservers aren't answering properly.")


def tls_failure_outcome(results):
    """3.5.72: why the TLS connection failed, for a failure that isn't a
    certificate error: "unchecked" (4.1.15) when the name lookup failed, so
    nothing was tried, "other_form_works" when the other form of the name
    serves the site over HTTPS (whatever the cause), "intermittent" (3.5.88)
    when another request during the audit reached this name over HTTPS,
    "old_tls_only" (4.1.24) when it accepts TLS 1.0 or 1.1 and nothing newer,
    "handshake_refused"
    when the server answered on 443 and refused the handshake, one of
    website_silence's three (4.1.67) when http:// gave nothing either, else
    "no_tls", or "no_tls_no_http" when http:// answers without serving the site."""
    if web_lookup_failed(results):
        return "unchecked"
    if other_form_works(results):
        return "other_form_works"
    if https_got_through(results):
        return "intermittent"                   # 3.5.88
    # 4.1.24: it does have HTTPS, only versions that browsers no longer speak.
    if "accepted" in ((results.get("tls_legacy") or {}).get("tls1_0"), (results.get("tls_legacy") or {}).get("tls1_1")):
        return "old_tls_only"
    if _TLS_REFUSED.search(str((results.get("tls") or {}).get("error") or "")):
        return "handshake_refused"
    return website_silence(results) or ("no_tls" if serves_plain_http(results) else "no_tls_no_http")


def website_silence(results):
    """4.1.67: when neither https:// nor http:// gave the audit any answer:
    "silent" (a port accepted the connection and nothing came), "no_website"
    (both refused it), "no_answer" (anything else: down, or a firewall that
    drops the audit's packets, which look the same from here); else None."""
    tls, http = results.get("tls") or {}, results.get("http_redirect") or {}
    if not tls.get("error") or tls.get("tls_cert_error") or not (results.get("redirect") or {}).get("error"):
        return None
    if http.get("status") not in (None, "unreachable", "no_answer") or http.get("redirect_codes") or http.get("status_code"):
        return None                         # http:// answered
    said = str(tls["error"])
    if "non-public" in said:
        return None                         # the audit didn't try
    https = tls.get("port") or port_state(said)
    if https == "accepted" and "[SSL" in said and "EOF" not in said:
        return None                         # it answered, only not with TLS
    plain = http.get("port") or ("accepted" if http.get("status") == "no_answer" else None)
    if "accepted" in (https, plain):
        return "silent"
    return "no_website" if https == plain == "refused" else "no_answer"


def reliability_text(results, outcome):
    """3.5.73: the Connection reliability line, with the audit's numbers."""
    c = results.get("connection_reliability") or {}
    n, k = c.get("requests") or 0, c.get("dropped") or 0
    if not n:
        return None
    if outcome == "ok":
        return (f"Your site answered all {n} of the audit's HTTPS requests" if not k
                else f"Your site answered {n - k} of the audit's {n} HTTPS requests")
    if outcome == "some_dropped":
        return (f"Your site dropped {k} of the audit's {n} HTTPS requests — visitors may see slow pages or errors "
                "until they reload")
    if outcome == "most_dropped":
        return (f"Your site dropped {k} of the audit's {n} HTTPS requests — many visitors may get an error instead "
                "of your site")
    if outcome == "stopped":
        return (f"Your site answered {n - k} of the audit's {n} HTTPS requests, then stopped — it may have blocked the "
                "audit or gone down; Vendor Audit can't tell which")
    return None


def _port80_outcome(results, answer):
    """4.1.65: a port 80 check's status, "refused" when port 80 turned the
    audit away and the site did the same over HTTPS: visitors may well get
    pages there, so it says nothing about the site."""
    status = (answer or {}).get("status")
    turned_away = home_page_refused(results) or (results.get("server_header") or {}).get("bot_challenge")
    return "refused" if status == "http_error" and answer.get("status_code") in _REFUSED and turned_away else status


def serves_plain_http(results):
    """3.5.72: True when http:// answers with pages (no redirect to https)."""
    return (results.get("http_redirect") or {}).get("status") in ("http_available", "https_downgrade")


def assess_results(results):
    """Return the findings for an audit: a list of dicts, one per check that
    applied, in assessment order.

        {"label": "DMARC policy", "outcome": "missing", "severity": "critical",
         "category": "Email", "text": "No DMARC record — email that pretends to be from you is likely to be delivered"}

    severity is one of SEVERITIES. 'text' is the rubric's sentence for the
    outcome; renderers refine it where the sentence carries live values
    (end-of-life names and dates, certificate time left). Outcomes the
    rubric does not list produce no finding.
    """
    from .schema import strict
    results = strict(results)           # 3.9.0: tests read only declared fields
    eol_sev = RUBRIC.get("eol_severity") or {}
    # When a bot defence answered instead of the site, the checks that read
    # the home-page response describe that defence's page. A failure there
    # says nothing about the site, so it is Informational ("undetermined").
    # 3.5.61: and so is a pass: the challenge page's <title> or headers
    # aren't the site's, so they are neither failed nor passed.
    challenged = bool((results.get("server_header") or {}).get("bot_challenge"))
    refused = home_page_refused(results)                        # 4.1.50
    shell = bool((results.get("page_signals") or results.get("page_contents") or {}).get("js_shell"))       # 4.1.51
    findings = []
    for label, outcome in _merge_outcomes(_collect_outcomes(results)):
        if label.startswith("EOL "):
            kind, product = label.split(":", 1)[0], label.rsplit(" ", 1)[0]                          # 4.1.71: "EOL library: font-awesome"
            entry = ("info" if outcome == "undetermined" else eol_sev.get(product) or eol_sev.get(kind, "high"), label)
        else:
            entry = _finding_entry(label, outcome)
        if not entry:
            continue
        category = _category_for_label(label)
        severity, text = entry[0], entry[1]
        if challenged and (category == "Website" or label in _CHALLENGE_AFFECTED) \
                and label not in _CHALLENGE_PROOF:
            if severity in ISSUE_SEVERITIES:
                severity = "info"
                text = f"{text} — not rated: the site answered with a bot challenge"
            elif severity == "pass":
                severity = "info"
                text = f"{label}: not checked — the site answered with a bot challenge page"
        if refused and _on_the_home_page(label, category, outcome, severity):
            severity = "info"
            text = f"{label}: not checked — the site refused the audit's request ({refused})"
        elif shell and not challenged and (label in _FILLED_BY_SCRIPT
                                           or label in _ADDED_BY_SCRIPT and severity == "pass"):
            severity = "info"
            text = f"{label}: not checked — JavaScript builds the page, and Vendor Audit doesn't run it"
        if label in ("TLS 1.3", "IPv6"):
            text = _name_the_form(results, label, outcome, text)            # 4.1.50
        if label == "Connection reliability":
            text = reliability_text(results, outcome) or text
        if label == "DMARC policy" and (results.get("dmarc") or {}).get("inherited_from"):
            tag = dmarc_applied(results["dmarc"])[0]                        # 4.1.65
            text = re.sub(r"\(p=(\w+)\)", rf"({tag}=\1 at {results['dmarc']['inherited_from']})", text)
        findings.append({
            "label":    label,
            "outcome":  outcome,
            "severity": severity,
            "category": category,
            "text":     text,
        })
    if auditor_cannot_reach(results):
        # 3.4.3: IPv6-only site, audit host without IPv6 — the website,
        # TLS and HTTP checks never reached the site. Not rated.
        findings = [f for f in findings
                    if f["category"] not in ("TLS", "HTTP", "Website") or f["label"] in _DNS_BASED_WEB_CHECKS]
    return findings


# Checks outside the Website category that also read the home-page
# response, so a bot challenge stands in for the site there too. The rest
# of the HTTP and TLS checks come from the connection itself (TLS, ALPN,
# the port-80 redirect) and stay rated.
_CHALLENGE_AFFECTED = {"HSTS", "HSTS max-age", "HSTS includeSubDomains", "HSTS on www and apex",
                       "www and apex unified"}      # 4.1.3: both names answer with the challenge

# 3.5.61: Website checks a challenge page can't pass by accident, so they
# stay rated: security.txt must hold real Contact and Expires fields, and
# the change-password URL must redirect somewhere a made-up address doesn't.
_CHALLENGE_PROOF = {"security.txt", "security.txt location", "security.txt Canonical", "security.txt Policy",
                    "Change-password URL", "Global Privacy Control"}

# 4.1.50: what a refusal can still show. Software that gives away its version
# there is still software the site runs, or that answers for it.
_REFUSAL_SHOWS = {"Server header", "X-Powered-By absent", "Known exploited vulnerabilities"}


def _on_the_home_page(label, category, outcome, severity):
    """4.1.50: whether a finding was read from the home page or its headers,
    so a refusal in its place says nothing about it."""
    if label == "Default error page":                           # a request of its own
        return False
    if label in _CHALLENGE_PROOF:                               # requests of their own, most likely refused too
        return outcome == "missing" and label in ("Change-password URL", "Global Privacy Control")
    if severity in ISSUE_SEVERITIES and (label in _REFUSAL_SHOWS or label.startswith("EOL ")):
        return False
    return category == "Website" or label in _CHALLENGE_AFFECTED


# 4.1.51: on a page that JavaScript builds (page_is_shell), what the browser
# ends up with isn't in the HTML the server sends. These can't be read at all:
_FILLED_BY_SCRIPT = {"Page title", "Page language declared", "Page heading", "Image alt text", "Form labels", "Link names",
                     "Button names", "Frame titles", "Forms submit over HTTPS", "Password form method",
                     "Password paste allowed", "Privacy policy link", "Screen reader labels", "Form autofill"}
# and these are only right when they find something: the script can add more.
_ADDED_BY_SCRIPT = {"Subresource Integrity", "Mixed content (in-page)", "Third-party scripts", "Domains the page uses",
                    "Known-vulnerable libraries", "Automatic refresh", "Retired browser plugins",
                    "Internal addresses in the page"}


def _name_the_form(results, label, outcome, text):
    """4.1.50: the TLS and address checks read the name that was audited. When
    only that one lacks TLS 1.3 or IPv6 and its other form (with or without
    www) has it, "Your site doesn't support it" isn't true, so say which."""
    host = (_tls_host(results) or "").lower().rstrip(".")
    other = other_form(host) if host else ""
    if label == "TLS 1.3" and outcome == "tls_1_2":
        v = results.get("cert_variant") or {}
        if v.get("host") == other and v.get("tls_version") == "TLSv1.3":
            return text.replace("Your site doesn't support TLS 1.3, which",
                                f"{host} doesn't support TLS 1.3 ({other} does), which", 1)
    if label == "IPv6" and outcome == "missing":
        names = (results.get("private_addrs") or {}).get("names") or {}
        if any(":" in str(ip) for ip in names.get(other) or []):
            return text.replace("Your website has no IPv6 address", f"{host} has no IPv6 address ({other} has one)", 1)
    return text


def severity_counts(findings):
    """{severity: count} over every severity, zero-filled."""
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        if f.get("severity") in counts:
            counts[f["severity"]] += 1
    return counts
