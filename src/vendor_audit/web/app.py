"""vendor_audit.web.app — FastAPI application.

The web layer wraps the audit library in a small HTTP service:

  GET  /                       — input form
  POST /audit                  — run an audit, render result
  GET  /audit/<domain>.md      — text report (Markdown), cached or re-run
  GET  /audit/<domain>.html    — offline copy of the result page
  GET  /healthz                — liveness probe (no audit)
  GET  /robots.txt             — front page open to crawlers, /audit closed
  GET  /learn/                 — index of the explainer pages (web/learn.py)
  GET  /learn/example-report   — example report for a fictional vendor
  GET  /learn/checks-and-ratings — every check, its standard and every rated result
  GET  /learn/it-maturity      — how the IT maturity result is worked out
                                 (web/example.py), plus .md and .html
  GET  /learn/<page>           — explainer page for one topic
  GET  /privacy                — what is logged, and who else sees something
  GET  /statistics             — how common each setting is among the domains
                                 audited here (web/stats_page.py)
  GET  /sitemap.xml            — the front page and the explainer pages

The application is meant to bind to 127.0.0.1 only and sit behind cloudflared
(or another tunnel) which provides TLS and the public path. Direct exposure
on the LAN is not supported.

DESIGN DECISIONS
----------------

Process pool, not thread pool. Each audit runs in a forked child process, so
that catastrophic-backtracking regexes on adversarial HTML, OOM in a parser,
or any other process-crashing bug only takes out one worker. The pool fills
gradually as workers are reaped and replaced.

Wall-clock timeout per audit. asyncio.wait_for() bounds the time we spend
waiting on a future. If the timeout fires, we cancel the future, but the
worker process keeps running until the audit's own internal timeouts finish
the job — that's why the pool is sized larger than peak concurrency: we can
afford some workers to be slow-stragglers without blocking new requests.

Rate limiting via slowapi. In-memory storage; one instance per app process.
This is intentional: a single uvicorn worker is the deployment target, and
we don't need cross-instance coordination. If we ever go multi-worker we'll
plug in a Redis backend and update this comment.

No shared state between requests. The app keeps two things on disk: how many
audits it has run (counter.py), and, when it has a key, statistics with no
domain names or addresses (stats.py, 4.1.80). Audit results aren't
cached (the handoff explicitly defers caching). Refreshing the result page
re-runs the audit; that's fine for v1 traffic.
"""
from __future__ import annotations

import asyncio
import base64
import functools
import hashlib
import json
import logging
import multiprocessing
import os
import re
import secrets
import tempfile
import time
import zlib
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware

from .. import audit, audit_checks, audit_txt_report, netguard
from .. import progress as audit_progress
from ..report import Report
from markupsafe import Markup

from . import counter, example, learn, render_html, stats, stats_page, theme
from .validate import ValidationError, validate_domain_input

log = logging.getLogger("vendor_audit.web")

# The audit log: one line per audit a visitor asks for, with the visitor's
# address. The front page promises these are kept for 30 days; the service
# logs to its own journal namespace that deletes them after that (see
# deploy/journald@vendor-audit.conf), and deploy/vendor-audit-log reads
# them back. Both formats are parsed by that tool, so change them together.
AUDIT_LOG_REQUEST = "audit request: original=%r normalized=%r addresses=%s ip=%s%s%s"
AUDIT_LOG_CACHE_HIT = "audit cache hit (%s): domain=%r ip=%s%s"
# 4.1.77: a report someone downloaded, "md" or "html". privacy.html says so.
AUDIT_LOG_DOWNLOAD = "audit download (%s): domain=%r ip=%s%s"

# Configure our logger to actually emit. Uvicorn configures its own
# loggers (the "INFO: ..." lines you see at startup) but doesn't set up
# anything that captures application-level loggers like ours. Without
# this block our log.info() / log.warning() calls would be silently
# discarded — bad for operational visibility.
#
# stderr → captured by systemd → visible in `journalctl --namespace=vendor-audit -u vendor-audit`.
# We set propagate=False so that if a future operator calls
# logging.basicConfig() elsewhere, we don't get duplicate lines.
if not log.handlers:
    _h = logging.StreamHandler()
    _h.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    log.addHandler(_h)
    log.setLevel(logging.INFO)
    log.propagate = False

# ── Configuration (env vars, with sensible defaults for dev) ─────────────────

# Number of process-pool workers. Audits are mixed CPU+I/O — network
# waits dominate but TLS handshakes, regex evaluation, and JSON parsing
# are real CPU work. Sized at roughly 1.5× core count for a typical
# small VM (10 cores → 16 workers), giving margin for I/O-blocked
# workers during sustained bursts. Going past ~2× core count adds
# context-switch overhead without throughput because the GIL serializes
# in-process Python work.
#
# Memory: each worker is ~80MB resident (Python + tldextract +
# httpx + audit deps), so 16 workers = ~1.3GB. Adjust systemd's
# MemoryMax accordingly.
#
# Override with VENDOR_AUDIT_WORKERS for tuning.
WORKERS = int(os.environ.get("VENDOR_AUDIT_WORKERS", "16"))

# Wall-clock cap per audit at the web layer. The audit itself has its own
# internal deadlines: check_redirect (6s hard), parallel-checks pool
# (~15s — see audit.AUDIT_WALL_DEADLINE_S), post-pool jobs (~7s). Worst
# case: 6 + 15 + 7 = 28s. This outer timeout is the safety net if those
# deadlines are bypassed. 35s leaves slack above the audit's ~28s worst
# case for synthesis (CSP analysis, etc.) and for rendering the result.
AUDIT_TIMEOUT_S = int(os.environ.get("VENDOR_AUDIT_TIMEOUT_S", "35"))

# Per-IP rate limits. Tuned by handoff guidance ("~3 per 10s") but expressed
# as slowapi-compatible strings. The /audit POST endpoint is the expensive
# one; the form page is lightly limited just to stop pure flooding. The
# download endpoints share LIMIT_AUDIT: a cache hit is free, but a miss
# runs a full audit.
LIMIT_AUDIT = os.environ.get("VENDOR_AUDIT_LIMIT_AUDIT", "3/10seconds")
LIMIT_FORM  = os.environ.get("VENDOR_AUDIT_LIMIT_FORM",  "60/minute")
# 3.5.75: the waiting page asks for its progress once a second.
LIMIT_STATUS = os.environ.get("VENDOR_AUDIT_LIMIT_STATUS", "300/minute")

# 3.5.75: where workers write their progress notes for the waiting page.
# Under the systemd unit (PrivateTmp=yes) this is the service's own /tmp,
# shared by the web process and its workers.
PROGRESS_DIR = os.environ.get("VENDOR_AUDIT_PROGRESS_DIR") or os.path.join(
    tempfile.gettempdir(), "vendor-audit-progress")

# 3.5.78: RIPEstat answers shared by every worker (audit_checks.set_ripe_cache_file).
# 4.1.64: in the service's own folder (StateDirectory=), so a restart doesn't
# empty it. The temp folder when there's none, or it can't be written to.
def _ripe_cache_file():
    named = os.environ.get("VENDOR_AUDIT_RIPE_CACHE_FILE")
    if named:
        return named
    folder = (os.environ.get("STATE_DIRECTORY") or "").split(":")[0]
    if not (folder and os.path.isdir(folder) and os.access(folder, os.W_OK | os.X_OK)):
        folder = tempfile.gettempdir()
    return os.path.join(folder, "vendor-audit-ripe-cache.sqlite")


RIPE_CACHE_FILE = _ripe_cache_file()
# The other shared lookups (3.5.80) name domains, so they stay in the temp folder.
SHARED_CACHE_FILE = os.path.join(tempfile.gettempdir(), "vendor-audit-shared-cache.sqlite")

# When True, the app trusts the X-Forwarded-For / CF-Connecting-IP headers.
# This must be True in production (cloudflared sends connections from
# 127.0.0.1 with the real client IP in headers) and False in local dev.
TRUST_PROXY_HEADERS = os.environ.get("VENDOR_AUDIT_TRUST_PROXY", "1") == "1"

# Public URL of this service. Embedded in security.txt's Canonical: line
# (RFC 9116) so vulnerability researchers can verify they're looking at
# the canonical file. Self-hosters should set this to their own URL.
SERVICE_URL = os.environ.get("VENDOR_AUDIT_SERVICE_URL", "https://vendoraudit.org")


# ── HTML result-page cache ────────────────────────────────────────────────────
#
# Caches the rendered result-page HTML for each audited domain. The reason
# is the viral-link case: a popular share of a single audit URL drives
# many simultaneous requests, all of which would otherwise run identical
# audits. With this cache, only the first hit pays the audit cost; the
# rest are served from cache for the duration of the TTL.
#
# 24 hours: most vendor security postures don't change daily; cache hits
# across a full day of viral-link traffic save substantial worker-pool
# work. The age of the cached result is displayed prominently to the
# user ("Scanned N hours ago") so a stale view is honest rather than
# deceptive — and the re-audit form posts with ?fresh=1 to bypass this
# cache for anyone explicitly asking for a fresh audit.
HTML_CACHE_TTL_S = int(os.environ.get("VENDOR_AUDIT_HTML_CACHE_TTL_S", "86400"))

# Hard cap on the number of result-page cache entries. Each entry holds
# both the HTML page and the text report, compressed: about 45-50KB for a
# domain with many findings (the page is ~200KB and the report ~25KB before
# compression), so 5000 entries is roughly 250MB at most. Sized for sustained worldwide use beyond a single viral
# link burst: technical users auditing their vendor lists collectively
# touch thousands of distinct domains over a 24-hour window. At 1000 the
# cache would fill within a few days of broad usage and start evicting
# entries that are still being actively viewed (popular vendors get
# repeat traffic for weeks). 5000 keeps a comfortable cushion against
# memory while preserving cache hits across the full TTL.
HTML_CACHE_MAX_ENTRIES = int(os.environ.get("VENDOR_AUDIT_HTML_CACHE_MAX", "5000"))


# ── Unified result cache (HTML + text report) ────────────────────────────────────────
#
# Module-level dict, intentionally simple. FastAPI request handlers run
# on a single asyncio loop thread, so dict access between awaits is
# atomic. The race on concurrent first-cache-misses (two requests both
# run the audit, last one wins on cache_set) is benign — the work is
# idempotent and the wasted audit is bounded to one duplicate per
# domain per TTL window in the worst case.
#
# Both rendering forms (HTML and the Markdown text report) are stored
# together so a download triggered from a cached HTML view returns the
# report that corresponds *exactly* to that HTML — same audit run, same
# timestamp, same findings. Without this unification the two caches
# drift independently and a cached 12-hour-old HTML view would show a
# fresh audit's report
# (which contradicts what the user is reading on screen).
#
# Entries: {domain: (html_z, md_z, md_headers, audit_ts, expires)}
#   html_z       — rendered result-page HTML with <!--AGO--> placeholder,
#                  UTF-8 and zlib-compressed
#   md_z         — rendered .md text report (final, no placeholder), likewise
#   md_headers   — Content-Disposition etc. for the .md response
#   audit_ts     — unix timestamp of the audit; powers "ago" display
#   expires      — unix timestamp; eviction trigger
#
# Eviction: lazy on read (expired entries are dropped when accessed),
# plus an explicit prune on write when len(_result_cache) hits the cap.
#
# Compression: Python keeps a str that contains any character outside
# Latin-1 (the page has "—", "·" and "✓") at two bytes per character, so
# an uncompressed entry is about 440KB in memory and a full cache over
# 2GB, close to the service's MemoryMax. Compressed, it is ~10% of that.
# Compressing costs a few ms once per audit; unpacking on a hit costs
# well under a millisecond. Callers see plain strings either way.

_result_cache: dict = {}
_CACHE_ZLIB_LEVEL = 6


def _pack(text: str) -> bytes:
    return zlib.compress(text.encode("utf-8"), _CACHE_ZLIB_LEVEL)


def _unpack(blob: bytes) -> str:
    return zlib.decompress(blob).decode("utf-8")


def _result_cache_get(key: str):
    """Return (html, md, md_headers, audit_ts) tuple if cached and not
    expired, else None.

    All four fields are returned together so the caller picks what it
    needs. The HTML serve path uses html+audit_ts; the .md download
    path uses md+md_headers.
    """
    entry = _result_cache.get(key)
    if entry is None:
        return None
    html_z, md_z, md_headers, audit_ts, expires = entry
    if time.time() >= expires:
        # Lazy eviction — drop and return miss
        _result_cache.pop(key, None)
        return None
    return (_unpack(html_z), _unpack(md_z), md_headers, audit_ts)


def _result_cache_set(key: str, html: str, md: str, md_headers: dict, audit_ts: float):
    """Store the rendered page and text report with HTML_CACHE_TTL_S TTL.

    Approximate LRU: dropping the soonest-to-expire entry isn't true
    LRU (which would require tracking access times) but it's close
    enough — that entry was going to be gone shortly anyway, and the
    approximation avoids the complexity of separate access tracking.
    """
    expires = time.time() + HTML_CACHE_TTL_S
    if len(_result_cache) >= HTML_CACHE_MAX_ENTRIES and key not in _result_cache:
        oldest_key = min(_result_cache, key=lambda k: _result_cache[k][4])
        _result_cache.pop(oldest_key, None)
    _result_cache[key] = (_pack(html), _pack(md), md_headers, audit_ts, expires)


def _format_age(seconds: float) -> str:
    """Format a duration as 'N minutes/hours/days ago' for display.

    Thresholds:
      < 1 min   → 'just now'
      < 60 min  → 'N minute(s) ago'
      < 24 hr   → 'N hour(s) ago'
      ≥ 24 hr   → 'N day(s) ago'
    """
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        n = int(seconds // 60)
        return f"{n} minute{'s' if n != 1 else ''} ago"
    if seconds < 86400:
        n = int(seconds // 3600)
        return f"{n} hour{'s' if n != 1 else ''} ago"
    n = int(seconds // 86400)
    return f"{n} day{'s' if n != 1 else ''} ago"


def _inject_age(html: str, audit_ts: float) -> str:
    """Replace the <!--AGO--> placeholder in rendered HTML with the
    appropriate "scanned status" string for this request.

    Two cases the user can be in:
      1. They just triggered an audit (form submit or re-audit). They
         sat through the loading page and got a result. From their
         perspective they ran an audit. Show "just now" — *not* "from
         cache" — even though the 303-redirect mechanics mean the
         response technically came through the cache that their own
         fresh=1 request populated milliseconds earlier.
      2. They opened a shared link or refreshed a previous result.
         The data was prepared by someone else's prior request. Show
         "From cache, N ago".

    The two cases differ by cache-entry age. Measured round-trip on
    the production VM is ~2-3s under load (fresh audit completion +
    303 + browser follow + handler dispatch on a busy worker pool),
    so a sub-10-second-old entry is almost certainly being served to
    the user who triggered the audit. An older entry is a genuine
    cache hit by a different visitor.

    Edge case: if user B opens a shared link 8 seconds after user
    A's audit completes, user B sees "just now" instead of "From
    cache, just now." Benign — the data IS fresh, and "just now" is
    accurate even if the framing is slightly off.

    The placeholder pattern lets us cache HTML domain-keyed (one entry
    per domain) and still produce per-request text — each visitor
    gets the substitution that matches their moment of viewing.
    """
    age = time.time() - audit_ts
    # Sub-10-second threshold: the user is almost certainly viewing a
    # result they just triggered (303-redirect round trip, which can
    # run 2-3s on the production VM under load).
    if age < 10:
        replacement = " · just now"
    else:
        replacement = f" · From cache, {_format_age(age)}"
    return html.replace("<!--AGO-->", replacement)


# security.txt content (RFC 9116). Configured via env so the operator can
# rotate the contact address or extend the expiry without a code deploy.
# All values are strings; the endpoint assembles the file from them.
#
# Expires must be ISO 8601 UTC (e.g. "2027-01-01T00:00:00Z"). Per RFC 9116
# the value should not be more than a year out; Vendor Audit's own checker
# warns at >12 months. Default is "1 year from server start" which is a
# safe value but means restarting the service rolls Expires forward.
SECURITY_CONTACT  = os.environ.get(
    "VENDOR_AUDIT_SECURITY_CONTACT",
    "https://github.com/chrono1313/Vendor-Audit/security/advisories/new",
)
_default_expires = (datetime.now(timezone.utc) + timedelta(days=365)).strftime(
    "%Y-%m-%dT%H:%M:%SZ"
)
SECURITY_EXPIRES  = os.environ.get("VENDOR_AUDIT_SECURITY_EXPIRES", _default_expires)
SECURITY_LANG     = os.environ.get("VENDOR_AUDIT_SECURITY_LANG", "en")


# ── Client-IP resolution for rate limiting ───────────────────────────────────

def _client_ip(request: Request) -> str:
    """Return the originating client IP for rate-limit keying.

    In production the request hits 127.0.0.1 from cloudflared, so
    request.client.host is always 127.0.0.1 — useless for per-client
    limits. Cloudflare sets CF-Connecting-IP with the real public IP;
    that's what we key on when TRUST_PROXY_HEADERS is set.

    Falls back to X-Forwarded-For (first hop) if CF-Connecting-IP isn't
    present, then to request.client.host. The fallback chain matters for
    local testing without Cloudflare.
    """
    if TRUST_PROXY_HEADERS:
        cf = request.headers.get("CF-Connecting-IP")
        if cf:
            return cf.strip()
        xff = request.headers.get("X-Forwarded-For")
        if xff:
            # XFF is comma-separated; left-most is the original client.
            return xff.split(",")[0].strip()
    return get_remote_address(request)


limiter = Limiter(key_func=_client_ip)


# ── Process pool lifecycle ───────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Spin up the process pool on startup, shut it down on exit."""
    log.info("starting process pool with %d workers", WORKERS)
    # 3.5.75: the waiting page's progress notes. Without the directory,
    # workers skip the notes and the waiting page shows what it does today.
    try:
        os.makedirs(PROGRESS_DIR, mode=0o700, exist_ok=True)
    except OSError as exc:
        log.warning("no progress directory %s: %s", PROGRESS_DIR, exc)
    audit_checks.tidy_ripe_cache(RIPE_CACHE_FILE)          # 4.1.64: before any worker opens it
    # max_tasks_per_child recycles each worker process after this many
    # audits, capping any per-process state buildup. The audit's
    # deadline path can leak threads (sockets stuck on blackholing
    # hosts that exit only after their TCP connect timeout fires);
    # those threads are harmless but use memory until they wind down.
    # Recycling at 50 tasks bounds the worst case to ~50 leaked threads
    # per worker before a fresh process replaces it. Python 3.11+
    # supports this kwarg; on older runtimes the worker just lives
    # longer (still correct, just bigger memory ceiling).
    # Each worker guards its own connections (netguard): no audit can reach
    # a non-public address, whatever DNS answers after input validation.
    # 3.5.27: the workers share one limit on RIPEstat requests in flight
    # (RIPEstat allows 8 from one IP address). "spawn" is what the pool used
    # already: max_tasks_per_child rules out "fork".
    app.state.pool = _new_pool()
    stats.start(busy=lambda: bool(_inflight))              # 4.1.80: rows are written while no audit runs
    try:
        yield
    finally:
        await asyncio.to_thread(stats.stop)
        log.info("shutting down process pool")
        app.state.pool.shutdown(wait=False, cancel_futures=True)


def _new_pool() -> ProcessPoolExecutor:
    ctx = multiprocessing.get_context("spawn")
    ripe_slots = ctx.BoundedSemaphore(audit_checks.RIPE_MAX_IN_FLIGHT)
    return ProcessPoolExecutor(max_workers=WORKERS, max_tasks_per_child=50, mp_context=ctx,
                               initializer=_worker_init, initargs=(ripe_slots,))


def _replace_pool(old: ProcessPoolExecutor, why: str) -> ProcessPoolExecutor:
    """4.1.17: a working pool in place of `old`; the one another request
    already put there, when it was first. Audits running in `old` end with
    BrokenProcessPool and are run again in the new one."""
    current = getattr(app.state, "pool", None)
    if current is not None and current is not old:
        return current
    log.error("replacing the worker pool: %s", why)
    app.state.pool = _new_pool()
    old.kill_workers()
    return app.state.pool


# ── Worker entry point (runs in a child process) ─────────────────────────────

def _worker_init(ripe_slots) -> None:
    """Run once in each worker process as it starts."""
    netguard.install()
    audit_checks.set_ripe_slots(ripe_slots)
    audit_checks.set_ripe_cache_file(RIPE_CACHE_FILE, SHARED_CACHE_FILE)      # 3.5.78


def _worker_audit(domain: str, *, deep: bool = False, progress_id: str | None = None,
                  fresh: bool = False) -> dict:
    """Top-level function for the process pool. Must be picklable.

    safe_run_audit handles the per-worker config setters (set_deep,
    set_http_timeout) and returns the {ok, error, ...} envelope. Any
    exception escaping THIS function reaches the caller as an exception;
    safe_run_audit catches everything internally so this should never
    happen. A worker that dies breaks the whole pool: see _replace_pool.
    """
    netguard.install()          # already done by the pool initializer; cheap and idempotent
    try:
        path = _progress_path(progress_id) if progress_id else None
        return audit.safe_run_audit(domain, deep=deep, progress_path=path, ripe_fresh=fresh)
    finally:
        # 3.5.7: nothing this audit opened stays open once it has returned:
        # connections a check's deadline cut off, and idle keep-alive ones
        # in the audit's finished threads. Not logged: the idle ones make
        # the count nonzero after almost every audit.
        netguard.close_leftover_connections()


# ── Templates ────────────────────────────────────────────────────────────────

_TEMPLATE_DIR = os.path.join(os.path.dirname(__file__), "templates")
templates = Jinja2Templates(directory=_TEMPLATE_DIR)
# 3.5.87: long learn-page paragraphs are split at a sentence break.
templates.env.filters["paragraphs"] = learn.split_paragraph
# 3.5.91: the light/dark theme's tags and toggle, on every template page.
templates.env.globals["theme_head"] = Markup(theme.HEAD)
templates.env.globals["theme_toggle"] = Markup(theme.toggle_html(corner=True))


# ── App construction ─────────────────────────────────────────────────────────

app = FastAPI(
    title="Vendor Audit",
    description="Passive domain best-practice audit.",
    version=audit.__version__,
    docs_url=None,        # no public OpenAPI docs
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)
app.state.limiter = limiter


# ── Exception handlers ───────────────────────────────────────────────────────

# Replace FastAPI/Starlette's default JSON error responses with our HTML
# error page. Reasons:
#   1. Consistency: validation errors already render error.html; 404 / 405
#      / 429 / 500 should match.
#   2. Audience: most people landing on a 404 are users who mistyped a URL
#      or followed a stale link, not API clients. JSON is hostile to them.
#   3. Tone: a 500 in particular is exactly when a "what happened, what
#      to do" message is most valuable. The default JSON shape is just
#      anxiety-inducing.
#
# The HTTP status code is preserved (we still return 404, 429, 500) — only
# the body shape changes from JSON to HTML.

def _render_error_page(
    request: Request,
    *,
    status_code: int,
    title: str,
    message: str,
    code: str,
    form: bool = False,
    domain: str = "",
    deep: int | bool = 1,
) -> HTMLResponse:
    """Render error.html with the given context.

    Helper so the four handlers below stay short and consistent.
    form: with the audit box (4.1.72), holding `domain` so a typo can be fixed.
    """
    return templates.TemplateResponse(
        request=request,
        name="error.html",
        context={
            "title": title,
            "message": message,
            "code": code,
            "version": audit.__version__,
            "form": form,
            "domain": (domain or "").strip()[:253],
            "deep": deep,
        },
        status_code=status_code,
    )


def _not_audited(request, http_status, message, code, domain, deep):
    """4.1.72: the page for a domain that wasn't audited, one title for each case."""
    if http_status != status.HTTP_400_BAD_REQUEST:
        title = "Audit could not be completed"
    else:
        title = f"That {'domain' if code in ('cannot_resolve', 'non_public') else 'input'} couldn't be audited"
    # Never a person's address (4.1.14): only what follows the @.
    return _render_error_page(request, status_code=http_status, title=title, message=message, code=code,
                              form=True, domain=(domain or "").rsplit("@", 1)[-1], deep=deep)


async def _http_exception_handler(request: Request, exc: StarletteHTTPException):
    """Catch 404, 405, and other framework-raised HTTPException responses.

    FastAPI itself raises StarletteHTTPException for unmatched routes (404)
    and method-not-allowed (405); explicit HTTPException(...) raises in our
    code path through here too.
    """
    if exc.status_code == 404:
        return _render_error_page(
            request,
            status_code=404,
            title="Page not found",
            message=(
                "This address doesn't match any page on this site. The link may "
                "be old, or the address may have a typo."
            ),
            code="not_found",
            form=True,
        )
    if exc.status_code == 405:
        response = _render_error_page(
            request,
            status_code=405,
            title="That action isn't supported",
            message=(
                "This URL exists but doesn't accept the request method that "
                "was used. Head back to the home page to start an audit."
            ),
            code="method_not_allowed",
        )
        # RFC 9110 §15.5.6: a 405 must say which methods are allowed. Every
        # GET route also answers HEAD (HeadAsGetMiddleware).
        allowed = [m.strip() for m in ((exc.headers or {}).get("Allow") or "GET").split(",") if m.strip()]
        if "GET" in allowed and "HEAD" not in allowed:
            allowed.append("HEAD")
        response.headers["Allow"] = ", ".join(allowed)
        return response
    # Catch-all for any other HTTPException we haven't tailored. Preserves
    # the original status code and uses the exception's detail as the body.
    return _render_error_page(
        request,
        status_code=exc.status_code,
        title=f"Error {exc.status_code}",
        message=str(exc.detail) if exc.detail else "An error occurred handling that request.",
        code=f"http_{exc.status_code}",
    )


async def _rate_limit_handler(request: Request, exc: RateLimitExceeded):
    """Replace slowapi's default JSON 429 with our HTML error page.

    The default response is a plain `{"error": "Rate limit exceeded: 3 per
    10 second"}` — accurate but unhelpful to a user who just hit refresh
    too fast. The HTML page tells them what to do.
    """
    return _render_error_page(
        request,
        status_code=429,
        title="Too many requests",
        message=(
            "You've sent more requests than the rate limit allows. This is "
            "to keep the service responsive for everyone. Wait a few "
            "seconds and try again."
        ),
        code="rate_limited",
    )


async def _server_error_handler(request: Request, exc: Exception):
    """Catch any unhandled exception and render a generic 500 page.

    The exception is logged at error level so we can investigate; the
    user just sees a friendly "something went wrong" message rather than
    a stack trace or the default JSON.
    """
    log.exception("unhandled exception during request: path=%s", request.url.path)
    return _render_error_page(
        request,
        status_code=500,
        title="Something went wrong",
        message=(
            "An error occurred handling that request. The error has been "
            "logged. Try again, or head back to the home page to start a "
            "new audit."
        ),
        code="server_error",
    )


app.add_exception_handler(StarletteHTTPException, _http_exception_handler)
app.add_exception_handler(RateLimitExceeded, _rate_limit_handler)
app.add_exception_handler(Exception, _server_error_handler)


# ── Security headers middleware ──────────────────────────────────────────────

def _style_hashes() -> str:
    """CSP source list for every <style> block the site serves.

    The pages carry their CSS inline (one response per page, nothing else
    to fetch), so instead of 'unsafe-inline' the CSP names each block by
    its SHA-256. The blocks are fixed text — the result page's CSS in
    render_html._DOC_HEAD and one block in each template, none containing
    Jinja syntax — so the hashes are computed once, here, from the same
    text that is served. tests/test_web.py checks every page against them.
    """
    blocks = re.findall(r"<style>(.*?)</style>", render_html._DOC_HEAD, re.S)
    for name in sorted(os.listdir(_TEMPLATE_DIR)):
        if name.endswith(".html"):
            with open(os.path.join(_TEMPLATE_DIR, name), encoding="utf-8") as fh:
                blocks += re.findall(r"<style>(.*?)</style>", fh.read(), re.S)
    digests = sorted({base64.b64encode(hashlib.sha256(b.encode("utf-8")).digest()).decode()
                      for b in blocks})
    # 3.5.91: the theme's block, inserted into every page (web/theme.py).
    return " ".join([f"'sha256-{d}'" for d in digests] + [theme.STYLE_HASH])


_STYLE_SRC = f"style-src 'self' {_style_hashes()}"


def _loading_script_hash() -> str:
    """3.5.75: the waiting page's one inline <script>, allowed by its hash.
    Inline, so the page loads nothing more and the result request starts
    exactly as soon as before."""
    with open(os.path.join(_TEMPLATE_DIR, "loading.html"), encoding="utf-8") as fh:
        blocks = re.findall(r"<script[^>]*>(.*?)</script>", fh.read(), re.S)
    return " ".join("'sha256-" + base64.b64encode(hashlib.sha256(b.encode("utf-8")).digest()).decode() + "'"
                    for b in blocks)
_LOADING_SCRIPT = _loading_script_hash()


@functools.lru_cache(maxsize=1)
def front_page_figures():
    """3.5.53: the headline numbers on the front page, from the code itself:
    every check, every rated result, the distinct RFCs the checks cite, and
    the known library vulnerabilities in the bundled retire.js data."""
    import re
    from .. import audit_records
    labels = [l for ls in audit_checks.RUBRIC["categories"].values() for l in ls]
    standards = " ".join(audit_records._STANDARD.get(l) or "" for l in labels)
    return {
        "checks": len(labels),
        "results": sum(len(audit_checks.RUBRIC["findings"][l]) for l in labels),
        "rfcs": len(set(re.findall(r"RFC\s*(\d{3,5})", standards))),
        "library_vulns": sum(len(v.get("vulnerabilities") or []) for v in audit_checks.LIBRARY_VULNS.values()),
    }


# 3.5.45: Cloudflare Web Analytics' beacon, allowed by the hash in the
# integrity attribute of the <script> tag Cloudflare inserts (a hash in
# script-src matches an external script's integrity: Chrome 59, Edge 79,
# Firefox 116, Safari 15.6). Beacon version 2024.11.0. When Cloudflare
# updates the beacon, browsers block it (analytics stop, the console logs
# a CSP error) until this is updated. Cloudflare only inserts the tag for
# browser-like requests. 3.5.64: tools/check_beacon_hash.py reads the live
# page, compares its hash with this one, and prints the new line if it
# changed.
CF_BEACON_HASH = "'sha512-UKNk8GbxkABxKcXYuLkO16EleLGUkcvJWtpSNmExE0Too3ZaFAxTscNWEc1OdAv5/BikHawapSCaiD2XCmp+Bw=='"


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Apply baseline security headers to every response.

    Vendor Audit's whole purpose is grading other domains on their security
    headers. Our own headers being right is table stakes — and the tool
    will (correctly) flag itself otherwise.

    The CSP is intentionally tight because the result page renders
    user-provided domain names. We don't reflect them in any way that
    allows HTML injection (Jinja autoescapes), but a strict CSP is the
    right belt-and-suspenders.

    All our pages are JS-free except for the result page, which loads
    /static/result.js for the check filters and the check detail panel.
    The CSP for the result page allows script-src 'self' (own-origin
    only, no inline, no eval); every other page allows no script of its
    own. Every page also allows Cloudflare Web Analytics' beacon, which
    Cloudflare inserts at the edge, by its hash (3.5.45).
    """

    async def dispatch(self, request: Request, call_next):
        response: Response = await call_next(request)

        # Most pages are JS-free: no script of their own (until 3.5.44,
        # script-src 'none'; now only the Cloudflare beacon's hash). The
        # result page loads /static/result.js for the check filters and
        # detail panel, so for that path we allow script-src
        # 'self' — own-origin scripts only, no inline, no 'unsafe-eval',
        # no third-party.
        #
        # We match by URL path. The result page is served from
        # /audit/result; the /static/result.js path itself doesn't need
        # script-src for its own response (it IS the script, not a page
        # that loads scripts), but it doesn't hurt to keep the headers
        # consistent.
        path = request.url.path
        is_result_page = (
            path in ("/audit/result", example.PATH) or path == "/static/result.js"
        )
        # 3.5.44: Cloudflare Web Analytics inserts its beacon script into
        # every HTML page at the edge (automatic setup). 3.5.45: it is
        # allowed by its hash, not its host (see CF_BEACON_HASH). It reports
        # to /cdn-cgi/rum on this origin, which default-src 'self' already
        # covers (developers.cloudflare.com/web-analytics/faq/).
        # 3.5.91: every page carries the theme script, allowed by its hash.
        if is_result_page:
            script_src = f"script-src 'self' {theme.SCRIPT_HASH} {CF_BEACON_HASH}"
        elif path in ("/audit", "/audit/") and _LOADING_SCRIPT:
            script_src = f"script-src {_LOADING_SCRIPT} {theme.SCRIPT_HASH} {CF_BEACON_HASH}"   # 3.5.75
        else:
            script_src = f"script-src {theme.SCRIPT_HASH} {CF_BEACON_HASH}"

        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            f"{script_src}; "
            f"{_STYLE_SRC}; "  # the inline <style> blocks, by hash
            "img-src 'self' data:; "
            "object-src 'none'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = (
            "geolocation=(), camera=(), microphone=(), payment=()"
        )
        # X-Frame-Options redundant with frame-ancestors but cheap insurance
        # for older browsers / proxies.
        response.headers["X-Frame-Options"] = "DENY"

        # Cross-Origin isolation headers. We set the strictest values
        # because the site has no cross-origin embedding needs:
        #   COOP=same-origin: a top-level browsing context with this
        #     header cannot share a browsing-context group with cross-
        #     origin pages — defends against tab-nabbing and Spectre.
        #   CORP=same-origin: any cross-origin loader (image, iframe,
        #     script tag elsewhere) cannot embed our resources at all.
        # Together these enable cross-origin isolation; we don't actually
        # need that capability (no SharedArrayBuffer), but the headers
        # are also good defense in depth on their own.
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"

        # HSTS is set by Cloudflare at the edge. We don't set it here because
        # it's the proxy that terminates TLS; setting it on the upstream
        # plain-HTTP response is meaningless.
        return response


app.add_middleware(SecurityHeadersMiddleware)


class HeadAsGetMiddleware:
    """Answer HEAD on every GET route (RFC 9110 §9.3.2).

    FastAPI registers GET routes for GET only, so HEAD got 405. This turns
    a HEAD into a GET for everything downstream — routing, the rate limit,
    the result cache, the security headers — and drops the body on the way
    out, keeping the headers (Content-Length included) the GET would send.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or scope.get("method") != "HEAD":
            return await self.app(scope, receive, send)
        scope = dict(scope, method="GET")
        sent_body = False

        async def send_headless(message):
            nonlocal sent_body
            if message["type"] == "http.response.body":
                if sent_body:
                    return
                if message.get("more_body"):
                    return              # swallow every chunk; send one empty end
                sent_body = True
                message = {"type": "http.response.body", "body": b"", "more_body": False}
            await send(message)

        await self.app(scope, receive, send_headless)


# Added last, so it is outermost: everything inside sees a GET.
app.add_middleware(HeadAsGetMiddleware)


# ── Endpoints ────────────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
@limiter.limit(LIMIT_FORM)
async def form_page(request: Request):
    """The audit input form."""
    return templates.TemplateResponse(
        request=request,
        name="form.html",
        context={"version": audit.__version__, "counts": audit_checks.check_counts(),
                 "site": learn.SITE, "figures": front_page_figures(), "audits_run": counter.line(),
                 "statistics": stats.public()},
    )


@app.get("/learn", include_in_schema=False)
async def learn_redirect():
    return RedirectResponse("/learn/", status_code=301)


@app.get("/learn/", response_class=HTMLResponse)
@limiter.limit(LIMIT_FORM)
async def learn_index(request: Request):
    return templates.TemplateResponse(
        request=request, name="learn_index.html",
        context={"ix": learn.index(), "version": audit.__version__},
    )


@app.get("/sitemap.xml", include_in_schema=False)
async def sitemap():
    return Response(content=learn.sitemap_xml([stats_page.PATH] if stats.public() else []), media_type="application/xml")


# 3.5.69: every check, its standard and every result with its rating.
# Registered before /learn/{topic}, which would match this path.
@app.get(learn.CHECKS_PATH, response_class=HTMLResponse)
@limiter.limit(LIMIT_FORM)
async def checks_and_ratings(request: Request):
    return templates.TemplateResponse(
        request=request, name="learn_checks.html",
        context={"c": learn.checks_and_ratings(), "version": audit.__version__},
    )


# 4.1.46: how the IT maturity result is worked out, and every sign.
@app.get(learn.MATURITY_PATH, response_class=HTMLResponse)
@limiter.limit(LIMIT_FORM)
async def it_maturity(request: Request):
    return templates.TemplateResponse(
        request=request, name="learn_maturity.html",
        context={"m": learn.it_maturity(), "version": audit.__version__},
    )


@app.get(learn.PRIVACY_PATH, response_class=HTMLResponse)
@limiter.limit(LIMIT_FORM)
async def privacy(request: Request):
    return templates.TemplateResponse(
        request=request, name="privacy.html",
        context={"url": learn.SITE + learn.PRIVACY_PATH, "hours": HTML_CACHE_TTL_S // 3600, "version": audit.__version__,
                 "statistics": stats.public()},
    )


# 4.1.81: the public statistics, from memory (web/stats.py). The question form
# sends its answers in the address, so it works without a script and an answer
# has a link of its own. Anything that isn't on the form's lists is ignored.
@app.get(stats_page.PATH, response_class=HTMLResponse)
@limiter.limit(LIMIT_FORM)
async def statistics_page(request: Request, show: str = "", where: str = "", also: str = Query("", alias="and")):
    if not stats.on():
        raise HTTPException(status_code=404)
    page = stats.page()
    if page is None:                            # the first moments after a start
        raise HTTPException(status_code=503, detail="The statistics are still loading. Try again in a few seconds.")
    return templates.TemplateResponse(
        request=request, name="statistics.html",
        context={"url": learn.SITE + stats_page.PATH, "min": stats_page.MIN, "version": audit.__version__,
                 "page": page.fixed() if page.open else None, "asked": page.ask(show, where, also) if page.open and show else None,
                 "show": show, "where": where, "also": also},
        headers={"Cache-Control": "no-store"},  # 4.1.82: a CDN's copy would outlast an update
    )


# The example report (web/example.py). Fixed sample results, rendered by the
# live code on every request, so it always shows the current ratings and
# wording. Registered before /learn/{topic}, which would match these paths.
@app.get(example.PATH, response_class=HTMLResponse)
@limiter.limit(LIMIT_FORM)
async def example_report(request: Request):
    return HTMLResponse(render_html.render_result(example.envelope()).replace("<!--AGO-->", ""))


@app.get(example.PATH + ".md", response_class=PlainTextResponse)
@limiter.limit(LIMIT_FORM)
async def example_report_md(request: Request):
    return PlainTextResponse(
        content=example.markdown(), media_type=_MD_TYPE,
        headers={"Content-Disposition": f'attachment; filename="{example.FILENAME}.md"'})


# 4.1.58: a saved copy has to arrive as it was made. Cloudflare changes the
# pages it passes on (it swaps scripts for Rocket Loader and adds its analytics
# script), and the header tells it not to (RFC 9111 §5.2.2.6).
_AS_SENT = {"Cache-Control": "no-transform"}


@app.get(example.PATH + ".html", response_class=HTMLResponse)
@limiter.limit(LIMIT_FORM)
async def example_report_html(request: Request):
    page = render_html.render_result(example.envelope())
    return HTMLResponse(
        content=render_html.to_standalone(page, SERVICE_URL, _FAVICON_SVG),
        headers={**_AS_SENT, "Content-Disposition": f'attachment; filename="{example.FILENAME}.html"'})


@app.get("/learn/{topic}", response_class=HTMLResponse)
@limiter.limit(LIMIT_FORM)
async def learn_page(request: Request, topic: str):
    """An explainer page (web/learn.py). Static text built from the audit's
    own data; it never runs an audit, so crawlers are welcome."""
    if topic in learn.MOVED:                    # 4.0.3: old links keep working
        return RedirectResponse(f"/learn/{learn.MOVED[topic]}", status_code=301)
    p = learn.page(topic)
    if p is None:
        raise HTTPException(status_code=404)
    return templates.TemplateResponse(
        request=request, name="learn_topic.html",
        context={"p": p, "version": audit.__version__},
    )


@app.get("/audit", include_in_schema=False)
@app.get("/audit/", include_in_schema=False)
@limiter.limit(LIMIT_FORM)
async def audit_get(
    request: Request,
    domain: str = "",
    fresh: int = 0,
    deep: int = 0,
    from_: str = Query("", alias="from"),
):
    """GET entry point — bookmarkable / shareable URL.

    With no `?domain=` query param, redirects to the form page (303).
    With a domain, returns a small "Auditing example.com..." loading
    page that meta-refreshes to /audit/result?domain=foo where the
    audit actually runs. The two-step gives the user immediate visual
    feedback during slow audits (blackholed hosts in particular)
    instead of staring at a blank page until the audit's deadline
    fires.

    The shareable URL is /audit?domain=foo — recipients always see the
    loading page first, then the result. The result URL itself is also
    bookmarkable for power users who want to skip the brief loading
    flash.

    fresh=1 is forwarded through to /audit/result, so the re-audit
    button (which submits here with fresh=1) shows the loading page
    too — important now that re-audit always runs a fresh audit (the
    cache is 24h, so re-audit is a real 3-5s operation, not the
    sub-second cache hit it used to be when TTL was 60s).

    `from` is an optional hidden field set by the inline audit-another-
    domain form on the result page. It carries the domain currently
    displayed in the report. When the submitted `domain` matches
    `from` (case-insensitive, trimmed), we promote the request to
    fresh=1 — the user is asking to re-audit the same domain and
    expects a real re-audit, not a cache hit. Equivalent to clicking
    a "Re-audit this domain" button without needing one. Without
    this, typing the current domain and clicking Audit would just
    return the same cached page.

    deep=1 enables --deep-mode checks (DANE, STARTTLS-MX, page parse).
    The form's checkbox sends this (ticked by default since 3.5.77). The
    flag is forwarded through to /audit/result and contributes to the cache key, so
    deep and non-deep results don't poison each other's cache.

    Rate-limited under LIMIT_FORM (60/min) since this endpoint does no
    audit work — the actual audit happens at /audit/result, where
    LIMIT_AUDIT (3/10s) applies. If we used LIMIT_AUDIT here too, every
    form submission would burn TWO tokens (loading + result), cutting
    user capacity in half.

    We do basic shape validation here (cheap, no network) so obviously-
    bad input goes straight to the error page without the loading
    detour. The /audit/result endpoint re-validates with the full
    SSRF-guard pipeline before doing any audit work.
    """
    if not domain or not domain.strip():
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)

    # Same-domain re-audit: when the form's `from` field matches the
    # submitted `domain`, promote to fresh=1 so the cache is bypassed.
    # The form on the result page sets `from` to the displayed domain;
    # the home form does not set it. Comparison is case-insensitive
    # and whitespace-trimmed, so 'Example.com' submitted against a
    # report for 'example.com' still triggers the bypass.
    # 3.5.37: both are normalized first, as the audit itself normalizes
    # what's typed, so https://www.example.com/ re-audits example.com
    # instead of finding it in the cache.
    if from_ and audit.normalize_domain(domain) == audit.normalize_domain(from_):
        fresh = 1

    # Cheap pre-flight: catch obviously bad input here so the user
    # doesn't see a loading page that resolves to an error. The full
    # SSRF/DNS validation runs in /audit/result; if THAT fails (e.g.
    # private IP), the user lands on the error page after the loading
    # flash. Slightly worse UX than catching everything here, but
    # keeping this endpoint network-free preserves the "instant
    # response" property we want.
    try:
        name = validate_domain_input(domain, dns_check=False).domain
    except ValidationError as exc:
        return _not_audited(request, status.HTTP_400_BAD_REQUEST, str(exc), exc.code, domain, deep)

    # 4.1.14: an email address was typed. Go to this page's own address for the
    # domain, so the address bar, the browser's history and a link copied from
    # it don't carry the person's address.
    from urllib.parse import quote
    if "@" in domain:
        return RedirectResponse(url=f"/audit?domain={quote(name)}" + ("&fresh=1" if fresh else "")
                                + ("&deep=1" if deep else ""),
                                status_code=status.HTTP_303_SEE_OTHER, headers={"Cache-Control": "no-store"})

    # Pass the domain (and the fresh / deep flags if set) through. We
    # URL-encode the domain to be safe against any character that might
    # survive shape validation but confuse the URL parser. 4.1.14: the name
    # that will be audited, not the web address it was typed as.
    result_url = f"/audit/result?domain={quote(name)}"
    if fresh:
        result_url += "&fresh=1"
    if deep:
        result_url += "&deep=1"
    # 3.5.75: a random token ties this page's status requests to the audit
    # the result request starts (or joins). It names no domain.
    token = secrets.token_urlsafe(12)
    result_url += f"&p={token}"
    _issue_token(token)                 # 3.5.82: so /audit/result knows it came from here
    return templates.TemplateResponse(
        request=request,
        name="loading.html",
        context={
            "display_domain": name,
            "result_url": result_url,
            "status_url": f"/progress?p={token}",
            # 3.5.76: the list's lines, all waiting, for the first paint.
            "lines": audit_progress.lines(None, name, bool(deep)),
        },
        # Each copy carries its own token, so no cache may keep or share it.
        headers={"Cache-Control": "no-store"},
    )


@app.get("/audit/result", include_in_schema=False)
@limiter.limit(LIMIT_AUDIT)
async def audit_result(request: Request, domain: str = "", fresh: int = 0, deep: int = 0, p: str = ""):
    """Actual audit-running endpoint. Renders the result page.

    Shape: same as the old /audit GET — validate, run audit, render.
    Reachable directly (e.g. bookmarked from the URL bar) and reached
    via meta refresh from /audit. Also where the form page submits
    its result requests via the GET form. 3.5.82: only a request with a
    token the waiting page just issued runs an audit; any other request
    gets the cached report, or is sent to the waiting page.

    fresh=1 bypasses the result-page HTML cache (and refreshes the
    cache entry with the new result). The re-audit form submits with
    fresh=1 so a user explicitly asking for a fresh audit always gets
    one, not a 60-second-old cache hit.

    deep=1 enables the audit's --deep-mode checks. Becomes part of the
    cache key — a deep-mode result and a regular result for the same
    domain are stored separately so the user always sees what they
    asked for, not an opportunistically-cached different mode.
    """
    if not domain or not domain.strip():
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    # 3.5.82: a bookmark, a shared link or the log site's View link has no
    # token from the waiting page (or an old one). It still gets a cached
    # report at once; without one it goes to the waiting page, which shows
    # the audit's progress, instead of a blank page while the audit runs.
    waiting_url = None
    if not _take_issued_token(p):
        from urllib.parse import quote
        try:
            name = validate_domain_input(domain, dns_check=False).domain
        except ValidationError:
            name = domain.strip()       # refused below, with the reason
        waiting_url = (f"/audit?domain={quote(name)}" + ("&fresh=1" if fresh else "")
                       + ("&deep=1" if deep else ""))
    return await _run_audit_and_render(request, domain,
                                        fresh=bool(fresh), deep=bool(deep), waiting_url=waiting_url,
                                        progress_token=p if _TOKEN_RE.fullmatch(p or "") else None)


@app.get("/progress", include_in_schema=False)
@limiter.limit(LIMIT_STATUS)
async def audit_status(request: Request, p: str = ""):
    """3.5.75: the waiting page's progress, as JSON.

    {"state": "waiting"} until the result request has started or joined an
    audit (or when it was answered from the cache); {"state": "queued"}
    while the audit waits for a free worker; otherwise the lines to show.
    Reads one small file. Never cached.
    """
    headers = {"Cache-Control": "no-store"}
    entry = _tokens.get(p) if _TOKEN_RE.fullmatch(p or "") else None
    if entry is None or time.monotonic() - entry[3] > TOKEN_TTL_S:
        return JSONResponse({"state": "waiting"}, headers=headers)
    job_id, deep, domain, since = entry
    try:
        with open(_progress_path(job_id), encoding="utf-8") as fh:
            snap = json.load(fh)
    except (OSError, ValueError):
        state = "queued" if time.monotonic() - since > 1 else "waiting"
        return JSONResponse({"state": state}, headers=headers)
    return JSONResponse({"state": "running", "elapsed": audit_progress.elapsed_now(snap),
                         "lines": audit_progress.lines(snap, domain, deep)}, headers=headers)


async def _run_audit_and_render(request: Request, domain: str, *,
                                 fresh: bool = False, deep: bool = False,
                                 progress_token: str | None = None,
                                 waiting_url: str | None = None):
    """Shared audit→render flow used by both POST and GET /audit.

    Returns:
        - HTMLResponse on success (the result page)
        - TemplateResponse(error.html, 400) on validation failure
        - TemplateResponse(error.html, 5xx-ish) on audit failure

    The validation step runs synchronously (DNS resolution included via
    the SSRF guard); the audit itself goes to the worker pool.

    fresh=True bypasses the HTML cache check; the audit runs and the
    new result is stored in the cache. fresh=False (default) returns a
    cached result if one exists, otherwise runs the audit and caches.

    deep=True enables the audit's --deep-mode checks (DANE, STARTTLS-MX,
    page parse). Cache lookup honors deep-as-superset: a regular
    request first checks its own slot, then falls back to the deep
    slot if present. A deep request only checks the deep slot — it
    never serves a regular-cached result, because the regular result
    doesn't have the deep checks the user asked for.
    """
    # Two-stage validation: shape-only first (cheap, no I/O) so we can
    # check the cache without a DNS round-trip. Full validation with the
    # SSRF guard runs only on cache miss, before we actually run the
    # audit. Without this split, every request — even cache hits — would
    # block on DNS for 1-5s, defeating the cache's purpose.
    try:
        shape_only = validate_domain_input(domain, dns_check=False)
    except ValidationError as exc:
        return _not_audited(request, status.HTTP_400_BAD_REQUEST, str(exc), exc.code, domain, deep)

    # Cache keys: regular at <domain>, deep at <domain>::deep.
    cache_key = shape_only.domain + ("::deep" if deep else "")

    # Cache check, with deep-as-superset fallback.
    #
    # Lookup order:
    #   - Regular request: own slot first; if miss, deep slot.
    #     Rationale: a deep audit ran every check a regular audit
    #     would have, plus more. Serving deep-cached to a regular
    #     requester is honest (the page declares --deep) and avoids
    #     a redundant audit run when we already have the answer.
    #   - Deep request: only the deep slot. Never falls back to
    #     regular — that would silently downgrade what the user
    #     asked for.
    # Skipped when fresh=True (re-audit / explicit cache bypass).
    if not fresh:
        cached = _result_cache_get(cache_key)
        cache_hit_kind = "exact" if cached else None
        if cached is None and not deep:
            # Regular request, regular cache missed → try the deep slot.
            cached = _result_cache_get(shape_only.domain + "::deep")
            if cached is not None:
                cache_hit_kind = "deep-fallback"
        if cached is not None:
            cached_html, _, _, cached_audit_ts = cached
            log.info(AUDIT_LOG_CACHE_HIT,
                     cache_hit_kind, shape_only.domain, _client_ip(request),
                     " deep=1" if deep else "")
            return HTMLResponse(content=_inject_age(cached_html, cached_audit_ts))

    # 3.5.82: not from the waiting page: go there to run the audit.
    if waiting_url:
        return RedirectResponse(url=waiting_url, status_code=status.HTTP_303_SEE_OTHER)

    # Cache miss (or fresh=True): full validation with DNS / SSRF guard
    # before running the audit. This is the slow path.
    try:
        # In a thread: the DNS lookups block, and this process serves
        # every request on one event loop.
        validated = await asyncio.to_thread(validate_domain_input, domain)
    except ValidationError as exc:
        no_answer = exc.code == "lookup_failed"         # 4.1.16
        return _not_audited(request, _status_for_error_kind("lookup_failed" if no_answer else "validation"),
                            str(exc), exc.code, shape_only.domain, deep)

    log.info(
        AUDIT_LOG_REQUEST,
        validated.original, validated.domain,
        ",".join(validated.addresses), _client_ip(request),
        " fresh=1" if fresh else "",
        " deep=1" if deep else "",
    )

    envelope = await _run_audit_shared(
        request.app.state.pool, validated.domain, deep=deep, progress_token=progress_token, fresh=fresh)

    if envelope["ok"]:
        body = render_html.render_result(envelope)
        # Convert audit timestamp (ISO 8601 UTC) to unix seconds for the
        # cache and the age-injection helper. Falls back to "now" if the
        # timestamp can't be parsed (defensive — would mean a worker bug).
        try:
            audit_ts = datetime.fromisoformat(
                envelope["timestamp"].replace("Z", "+00:00")
            ).timestamp()
        except (ValueError, AttributeError):
            audit_ts = time.time()
        # Render the text report eagerly and cache it alongside the HTML, so
        # a download triggered later from this cached page returns the report
        # corresponding to *exactly* this audit run. ~tens of ms of extra
        # work per audit, in exchange for consistency between the on-
        # screen view and the downloadable artifact.
        md, md_headers = _render_report(validated, envelope)
        # Store in cache regardless of fresh flag — fresh requests should
        # update the cache so subsequent hits get the latest result. Use
        # the deep-aware cache_key, not the bare domain.
        _result_cache_set(cache_key, body, md, md_headers, audit_ts)

        # On a fresh audit, redirect to the canonical URL (without
        # fresh=1, but keeping deep=1 if it was set). Otherwise the
        # browser's address bar shows the ?fresh=1 query, and any reload
        # or shared link forces another cache-bypassing audit. The
        # redirect strips the fresh flag so the next hit is a normal
        # cache lookup. The follow-up request finds the entry we just
        # populated and serves it instantly (~tens of ms), so the extra
        # round-trip is negligible.
        if fresh:
            from urllib.parse import quote
            canonical = f"/audit/result?domain={quote(validated.domain)}"
            if deep:
                canonical += "&deep=1"
            return RedirectResponse(
                url=canonical,
                status_code=status.HTTP_303_SEE_OTHER,
            )

        return HTMLResponse(content=_inject_age(body, audit_ts))
    else:
        return _render_error_page(
            request,
            status_code=_status_for_error_kind(envelope["error"]["kind"]),
            title="Audit could not be completed",
            message=envelope["error"]["message"],
            code=envelope["error"]["kind"],
            form=True, domain=validated.domain, deep=deep,
        )


async def _cached_or_audit(request: Request, domain: str, deep: bool):
    """The cached result for a download, running the audit on a miss.

    Returns (entry, None) on success, where entry is the
    (html, md, md_headers, audit_ts) cache tuple, or (None, error) where
    error is (http_status, message, code).

    Cache: shared with the HTML serve path. Same TTL, same key. Deep and
    non-deep audits use distinct cache keys so a download always matches
    the page that linked to it. A regular request falls back to the deep
    slot; a deep request only checks the deep slot (see
    _run_audit_and_render for the rationale). A miss renders and caches
    both forms, so a later view of the page matches this download.
    """
    # Two-stage validation: shape-only first (cheap, no I/O) so a cache
    # hit doesn't pay the DNS round-trip. Same pattern as the HTML serve
    # path, and the same cache key.
    try:
        shape_only = validate_domain_input(domain, dns_check=False)
    except ValidationError as exc:
        return None, (status.HTTP_400_BAD_REQUEST, str(exc), exc.code)

    cache_key = shape_only.domain + ("::deep" if deep else "")
    cached = _result_cache_get(cache_key)
    if cached is None and not deep:
        cached = _result_cache_get(shape_only.domain + "::deep")
    if cached is not None:
        return cached, None

    # Cache miss: full validation with DNS / SSRF guard before running
    # the audit.
    try:
        # In a thread: the DNS lookups block, and this process serves
        # every request on one event loop.
        validated = await asyncio.to_thread(validate_domain_input, domain)
    except ValidationError as exc:
        kind = "lookup_failed" if exc.code == "lookup_failed" else "validation"     # 4.1.16
        return None, (_status_for_error_kind(kind), str(exc), exc.code)

    # 3.5.3: a download that runs an audit is logged like a page request.
    log.info(
        AUDIT_LOG_REQUEST,
        validated.original, validated.domain,
        ",".join(validated.addresses), _client_ip(request),
        " via=download",
        " deep=1" if deep else "",
    )
    envelope = await _run_audit_shared(
        request.app.state.pool, validated.domain, deep=deep)
    if not envelope["ok"]:
        return None, (_status_for_error_kind(envelope["error"]["kind"]),
                      envelope["error"]["message"], envelope["error"]["kind"])

    body = render_html.render_result(envelope)
    md, md_headers = _render_report(validated, envelope)
    try:
        audit_ts = datetime.fromisoformat(
            envelope["timestamp"].replace("Z", "+00:00")
        ).timestamp()
    except (ValueError, AttributeError):
        audit_ts = time.time()
    _result_cache_set(cache_key, body, md, md_headers, audit_ts)
    return (body, md, md_headers, audit_ts), None


def _log_download(request, kind, domain, deep):
    """4.1.77: one line per report sent. The domain has passed validation."""
    log.info(AUDIT_LOG_DOWNLOAD, kind, validate_domain_input(domain, dns_check=False).domain, _client_ip(request),
             " deep=1" if deep else "")


@app.get("/audit/{domain}.md", response_class=PlainTextResponse)
@limiter.limit(LIMIT_AUDIT)
async def download_md(request: Request, domain: str, deep: int = 0):
    """The text report (Markdown), from the result cache or a new audit.

    Until 3.5.0 this was /audit/<domain>.txt. That path is gone and
    answers 404: the report changed format, and an old link should not
    quietly hand back a different file.

    Rate-limited under LIMIT_AUDIT, the same limit as /audit/result,
    because a cache miss here runs a full audit. Without it this URL was
    an unmetered way to make the service audit arbitrary domains.
    Cloudflare applies its own limits in front, but the application does
    not rely on them. A normal download follows a page view, is a cache
    hit, and stays far under the limit.
    """
    entry, error = await _cached_or_audit(request, domain, bool(deep))
    if error is not None:
        http_status, message, _code = error
        heading = "# Vendor Audit\n\n"
        text = (f"Input rejected: {message}\n" if http_status == status.HTTP_400_BAD_REQUEST
                else f"Audit could not be completed: {message}\n")
        return PlainTextResponse(content=heading + text, status_code=http_status,
                                 media_type=_MD_TYPE)
    _, md, md_headers, _ = entry
    _log_download(request, "md", domain, deep)
    return PlainTextResponse(content=md, headers=md_headers, media_type=_MD_TYPE)


@app.get("/audit/{domain}.html", response_class=HTMLResponse)
@limiter.limit(LIMIT_AUDIT)
async def download_html(request: Request, domain: str, deep: int = 0):
    """Saved copy of the result page, as a file that works offline.

    Built from the cached page by render_html.to_standalone(): the script
    is inlined, the audit form and download links are dropped, and a note
    marks it as a snapshot. No re-render and no audit on a cache hit, so
    the file matches the page on screen. Same rate limit and cache as the
    .md download.

    Sent as an attachment. The response still carries the site CSP
    (script-src 'none' on this path), so if a browser ever displayed it
    in place, the inlined script would not run on this origin. Opened
    from disk, it runs with no CSP and makes no requests.
    """
    entry, error = await _cached_or_audit(request, domain, bool(deep))
    if error is not None:
        http_status, message, code = error
        return _not_audited(request, http_status, message, code, domain, deep)
    page, _, md_headers, _ = entry
    _log_download(request, "html", domain, deep)
    body = render_html.to_standalone(page, SERVICE_URL, _FAVICON_SVG)
    disposition = md_headers["Content-Disposition"]
    if disposition.endswith('.md"'):
        disposition = disposition[: -len('.md"')] + '.html"'
    return HTMLResponse(content=body, headers={**_AS_SENT, "Content-Disposition": disposition})


@app.get("/healthz", response_class=PlainTextResponse)
async def healthz():
    """Liveness probe — does not run an audit, doesn't touch the pool.

    Returning the version makes a /healthz curl useful for confirming
    rolling deployments. No rate limit because Cloudflare's health check
    will hit it.
    """
    return PlainTextResponse(
        content=f"ok\nversion={audit.__version__}\n",
        status_code=status.HTTP_200_OK,
    )


@app.get("/robots.txt", response_class=PlainTextResponse)
async def robots():
    """The front page may be crawled and indexed; everything under /audit
    may not.

    Fetching an /audit URL runs an audit of someone else's domain, so a
    crawler following result links would make this server audit sites on
    its behalf. The results also don't belong in a search index: they're
    re-run each time, and indexing them would suggest they're
    authoritative longer than they are. (Before going public this was
    "Disallow: /", as the handoff specified.)
    """
    return PlainTextResponse(content=f"User-agent: *\nDisallow: /audit\nDisallow: /progress\nSitemap: {learn.SITE}/sitemap.xml\n")


# ── security.txt (RFC 9116) ──────────────────────────────────────────────────

# Per RFC 9116 the canonical location is /.well-known/security.txt. The
# RFC also permits /security.txt at the root for backward compatibility;
# we serve the same content from both paths so legacy crawlers find it.
#
# The body is assembled once at module load (it's static apart from
# config) so the endpoint is a near-zero-cost lookup.
def _build_security_txt() -> str:
    lines = [
        f"Contact: {SECURITY_CONTACT}",
        f"Expires: {SECURITY_EXPIRES}",
        f"Preferred-Languages: {SECURITY_LANG}",
        f"Canonical: {SERVICE_URL}/.well-known/security.txt",
    ]
    return "\n".join(lines) + "\n"


_SECURITY_TXT_BODY = _build_security_txt()


@app.get("/.well-known/security.txt", response_class=PlainTextResponse)
async def security_txt_well_known():
    """Vulnerability disclosure metadata, per RFC 9116."""
    return PlainTextResponse(content=_SECURITY_TXT_BODY)


@app.get("/security.txt", response_class=PlainTextResponse)
async def security_txt_root():
    """Compatibility alias for the RFC 9116 file."""
    return PlainTextResponse(content=_SECURITY_TXT_BODY)


# ── favicon ──────────────────────────────────────────────────────────────────

# Modern browsers all accept SVG favicons. Same SVG used elsewhere on the
# site (form page header, result page header, error page header). Cached
# aggressively because it never changes during a release.

_FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96" '
    'role="img" aria-label="Vendor Audit">'
    # Default text color for tab strips in dark UAs is white-ish, in
    # light UAs it's dark. Use a neutral mid-tone that reads on both —
    # we pin to the brand accent so the icon matches the site.
    '<circle cx="40" cy="40" r="28" fill="none" stroke="#7eb6ff" stroke-width="6"/>'
    '<line x1="60" y1="60" x2="82" y2="82" stroke="#7eb6ff" stroke-width="10" stroke-linecap="round"/>'
    '<circle cx="32" cy="38" r="5" fill="#7eb6ff"/>'
    '<circle cx="46" cy="34" r="5" fill="#7eb6ff"/>'
    '<circle cx="50" cy="48" r="5" fill="#7eb6ff"/>'
    '</svg>'
)


@app.get("/favicon.ico")
async def favicon_ico():
    """Browsers request /favicon.ico by default. We serve the SVG version
    with the right MIME type — modern browsers (Chrome 80+, Firefox 41+,
    Safari 9+) all handle SVG favicons.

    The icon is a simplified version of the page logo: thicker strokes
    and larger nodes so it remains legible at 16x16 px in a tab strip.
    """
    return Response(
        content=_FAVICON_SVG,
        media_type="image/svg+xml",
        headers={"Cache-Control": "public, max-age=86400"},
    )


@app.get("/favicon.svg")
async def favicon_svg():
    """Modern <link rel="icon"> path; same body as /favicon.ico."""
    return Response(
        content=_FAVICON_SVG,
        media_type="image/svg+xml",
        headers={"Cache-Control": "public, max-age=86400"},
    )


# ── Static JS for the result page ────────────────────────────────────────────

# Small client-side script for the result page: check filters and the check
# detail panel. Served as an external file at /static/result.js so the result-page
# CSP can stay at script-src 'self' — own-origin only, no inline, no eval,
# no third-party.
#
# Behavior:
#   - Click "Expand all details" → open every <details class="detail-section">
#     and every <details class="subsection"> on the page. Does NOT toggle
#     the deeper "More about this check" disclosures (those stay opt-in).
#   - Click "Collapse all details" → close everything in the same set.
#
# The script is tolerant: if anything's missing (no buttons, no details,
# JS disabled) the page still works because the buttons are convenience
# only — every <details> remains independently clickable.
#
# The JS source lives in render_html.py (as _RESULT_JS) so it can be
# kept alongside the HTML it operates on; this endpoint just serves it.
from .render_html import _RESULT_JS


@app.get("/static/result.js")
async def result_js():
    """Serves the result-page client-side script.

    Cached aggressively — the file changes only when render_html.py
    changes. Cloudflare in front will further cache by URL.
    """
    return Response(
        content=_RESULT_JS,
        media_type="application/javascript; charset=utf-8",
        headers={
            "Cache-Control": "public, max-age=86400",
            "Cross-Origin-Resource-Policy": "same-origin",
        },
    )


# ── Helpers ──────────────────────────────────────────────────────────────────

# 3.4.9: one audit per domain at a time. A result is cached only when its
# audit finishes, so a visitor who clicks Audit again (or reloads) while the
# first run is still going would otherwise start a second and third full
# audit. Requests for a domain that is already being audited wait for that
# run instead. A regular request can also join a running deep audit, which
# covers every regular check. Keys match the result cache: <domain> and
# <domain>::deep.
_inflight: dict[str, asyncio.Future] = {}

# 3.5.75: live progress for the waiting page. Each audit run gets a random
# job id, and its worker writes notes to PROGRESS_DIR/<job id>.json. Each
# waiting page gets a random token (see the /audit route); the result
# request maps its token to the job it starts or joins. Tokens expire after
# TOKEN_TTL_S, and a job's file is deleted when its audit ends.
_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{16,32}")
TOKEN_TTL_S = 180
_job_of_key: dict[str, str] = {}
_tokens: dict[str, tuple] = {}          # token -> (job id, deep, domain, monotonic time)


# 3.5.82: tokens the waiting page was given, until its result request uses
# them. Kept a short while: the waiting page asks for the result at once.
ISSUED_TTL_S = 120
_issued: dict[str, float] = {}          # token -> monotonic time issued


def _issue_token(token: str) -> None:
    now = time.monotonic()
    if len(_issued) > 1000:
        for t in [t for t, at in _issued.items() if now - at > ISSUED_TTL_S]:
            _issued.pop(t, None)
    _issued[token] = now


def _take_issued_token(token: str) -> bool:
    """True, once, for a token the waiting page was given in the last
    ISSUED_TTL_S seconds."""
    if not _TOKEN_RE.fullmatch(token or ""):
        return False
    at = _issued.pop(token, None)
    return at is not None and time.monotonic() - at <= ISSUED_TTL_S


def _progress_path(job_id: str) -> str:
    return os.path.join(PROGRESS_DIR, f"{job_id}.json")


def _remember_token(token: str, job_id: str, deep: bool, domain: str) -> None:
    now = time.monotonic()
    if len(_tokens) > 1000:
        for t in [t for t, v in _tokens.items() if now - v[3] > TOKEN_TTL_S]:
            _tokens.pop(t, None)
    _tokens[token] = (job_id, deep, domain, now)


async def _run_audit_shared(pool: ProcessPoolExecutor, domain: str,
                            *, deep: bool = False, progress_token: str | None = None,
                            fresh: bool = False) -> dict:
    """_run_audit_in_pool, shared with any request already auditing `domain`."""
    key = domain + ("::deep" if deep else "")
    task = _inflight.get(key)
    joined = key
    if task is None and not deep:
        joined = domain + "::deep"
        task = _inflight.get(joined)
    if task is not None:
        log.info("audit joined a run in progress: domain=%r%s", domain, " deep=1" if deep else "")
        job_id = _job_of_key.get(joined)
        if progress_token and job_id:
            _remember_token(progress_token, job_id, joined.endswith("::deep"), domain)
    else:
        job_id = secrets.token_hex(12)
        _job_of_key[key] = job_id
        if progress_token:
            _remember_token(progress_token, job_id, deep, domain)
        task = asyncio.ensure_future(_run_audit_in_pool(pool, domain, deep=deep, progress_id=job_id, fresh=fresh))
        _inflight[key] = task

        def _done(t, key=key, job_id=job_id):
            if _inflight.get(key) is t:
                del _inflight[key]
            if _job_of_key.get(key) == job_id:
                del _job_of_key[key]
            try:
                os.remove(_progress_path(job_id))
            except OSError:
                pass
            # 4.1.55: an audit that gave a result, counted once however many asked for it.
            if not t.cancelled() and not t.exception() and t.result().get("ok"):
                asyncio.get_running_loop().run_in_executor(None, counter.add)
                # 4.1.80: into a queue in memory; a row is written once the page is long sent.
                stats.offer(domain, t.result()["results"], t.result().get("audit_domain"))
        task.add_done_callback(_done)
    # shield: a visitor who closes the tab cancels their own request, not
    # the audit other requests are waiting for.
    return await asyncio.shield(task)


async def _run_audit_in_pool(pool: ProcessPoolExecutor, domain: str,
                              *, deep: bool = False, progress_id: str | None = None,
                              fresh: bool = False) -> dict:
    """Submit the audit to the worker pool with a wall-clock cap.

    Returns the safe_run_audit envelope. On wall-clock timeout we
    synthesize a timeout envelope here rather than waiting for the worker
    to finish; the worker will eventually return its own result, but we
    don't await it.

    `deep` toggles --deep-mode checks.
    """
    started_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    started_mono = time.monotonic()
    submit = functools.partial(_worker_audit, domain, deep=deep, progress_id=progress_id, fresh=fresh)
    try:
        # 4.1.17: a pool that lost a worker (killed for memory, say) refuses
        # every job from then on, so until 4.1.17 no audit worked again before
        # a restart. Now the audit moves to a new pool. Twice, because the
        # new one can be lost to the same audit while this one waits in it.
        for _ in range(3):
            try:
                job = pool.submit(submit)
                return await asyncio.wait_for(asyncio.wrap_future(job), timeout=AUDIT_TIMEOUT_S)
            except BrokenProcessPool:
                pool = _replace_pool(pool, "a worker process died")
        log.error("audit lost its worker process three times: domain=%r%s", domain, " deep=1" if deep else "")
        return _failed_envelope(domain, started_iso, started_mono, "internal",
                                "The audit stopped unexpectedly. Try again in a minute.")
    except asyncio.TimeoutError:
        log.warning("audit timed out after %ds: domain=%r%s",
                    AUDIT_TIMEOUT_S, domain, " deep=1" if deep else "")
        # Deliberately do NOT cancel the future — ProcessPoolExecutor
        # cancellation of an already-running task isn't supported, and
        # the worker will finish its own work via internal timeouts. We
        # just stop waiting on it, and 4.1.17: check that it does finish.
        _keep(asyncio.ensure_future(_stop_if_stuck(pool, job, domain)))
        return _failed_envelope(domain, started_iso, started_mono, "timeout",
                                f"The audit took longer than {AUDIT_TIMEOUT_S} seconds and was stopped.")


def _failed_envelope(domain: str, started_iso: str, started_mono: float, kind: str, message: str) -> dict:
    """safe_run_audit's envelope for an audit that returned nothing."""
    return {
        "ok": False,
        "domain": None,
        "original_input": domain,
        "timestamp": started_iso,
        "duration_ms": int((time.monotonic() - started_mono) * 1000),
        "results": None,
        "audit_domain": None,
        "error": {"kind": kind, "message": message, "detail": None},
    }


# 4.1.17: how long a worker may keep working on an audit nobody waits for any
# more. Its own deadlines end it well before this; one still busy then is
# stuck, and holds one of WORKERS places.
STUCK_WORKER_S = 60
_background: set = set()


def _keep(task):
    """asyncio holds tasks weakly; hold this one until it is done."""
    _background.add(task)
    task.add_done_callback(_background.discard)


async def _stop_if_stuck(pool: ProcessPoolExecutor, job, domain: str) -> None:
    waited = 0.0
    while waited < STUCK_WORKER_S:
        await asyncio.sleep(min(1.0, STUCK_WORKER_S))
        waited += min(1.0, STUCK_WORKER_S)
        if job.done():
            return
    _replace_pool(pool, f"a worker was still busy {STUCK_WORKER_S} s after its audit of {domain!r} timed out")


def _status_for_error_kind(kind: str) -> int:
    """Map an error envelope's kind to an HTTP status code."""
    return {
        "validation": status.HTTP_400_BAD_REQUEST,
        "resolution": status.HTTP_400_BAD_REQUEST,
        # 4.1.16: nothing wrong with what was typed; worth another try.
        "lookup_failed": status.HTTP_503_SERVICE_UNAVAILABLE,
        "timeout":    status.HTTP_504_GATEWAY_TIMEOUT,
        "internal":   status.HTTP_500_INTERNAL_SERVER_ERROR,
    }.get(kind, status.HTTP_500_INTERNAL_SERVER_ERROR)


# Served as Markdown. Browsers download it (Content-Disposition), and a
# text editor or Markdown viewer opens it.
_MD_TYPE = "text/markdown"


def _render_report(validated, envelope):
    """(report, headers): the Markdown text report for one audit, and the
    Content-Disposition that names it <domain>_<ISO time>.md."""
    # 4.1.14: the domain audited, not what was typed: a report asked for as
    # https://example.com/ said "on https://example.com/" where it named it.
    md = audit_txt_report.markdown_report(Report(
        validated.domain, envelope["audit_domain"],
        envelope["results"], envelope["timestamp"],
    ))
    headers = {
        "Content-Disposition": (
            f'attachment; filename="{validated.domain}_'
            f'{envelope["timestamp"].replace(":", "-")}.md"'
        ),
    }
    return md, headers
