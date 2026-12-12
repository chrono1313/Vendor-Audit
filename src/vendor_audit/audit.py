"""vendor_audit.audit — single-domain orchestrator.

Imported by both the CLI and the web layer. Has no opinion on output format,
no terminal colors, and no print() calls. Status messages are emitted via
stdlib `logging`; the caller installs whatever handler it likes (or none at
all). The CLI installs a thread-locked colored handler that mimics the
historic _tprint() output. The web layer leaves logging unconfigured, so
messages are silently dropped by Python's lastResort handler.

Two public entry points:

  run_audit(domain, *, ssl_active=False) -> dict
      Runs all checks for one domain. Returns a dict with keys:
      domain, audit_domain, results, timestamp. Raises on configuration
      errors and on hard failures inside checks (individual check failures
      are absorbed into results[<check>] = {"error": str(exc)} as before).

  safe_run_audit(domain, *, deep=False, http_timeout=5, dns_server=None,
                 ssl_active=False) -> dict
      Wraps run_audit() with exception handling and ALWAYS returns a
      uniform {ok, error, ...} envelope. This is the function the web
      layer should call. It also handles per-call configuration setters
      (set_deep, set_http_timeout, set_dns_server) so a fresh process-pool
      worker picks up the right settings on the first invocation.

VERSIONING
----------
This file participates in the cross-module version sanity check enforced
by cli.py at startup. __version__ here must equal __version__ in cli.py,
audit_checks.py, audit_render.py, and audit_txt_report.py, and must equal
rubric_version in rubric.json. See the docstring in cli.py for the
versioning policy.
"""
from __future__ import annotations

import logging
import os
import threading
import time
import traceback
from concurrent.futures import (
    FIRST_COMPLETED, ThreadPoolExecutor, as_completed, wait,
    TimeoutError as FutureTimeoutError,
)
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

import idna


# Wall-clock budget for a single audit. If the parallel-checks pool hasn't
# completed by this many seconds, we collect what we have, mark the rest as
# deadline-skipped, and return a partial-results envelope.
#
# Healthy audits finish in 1-3 seconds. Several checks chain serial HTTP
# fetches under their own _http_timeout (security.txt has two attempts:
# /.well-known/security.txt then /security.txt; redirect target audits do
# those again on the destination). With _http_timeout at 5s per request,
# the worst-case sequential chain is ~10-15s for a fully-blackholed host.
# Setting the deadline to 15s lets such checks fail naturally without
# tripping the partial-audit path on hosts where individual fetches are
# slow but ultimately succeed.
AUDIT_WALL_DEADLINE_S = 15

from . import audit_checks
from . import progress as _progress_mod
from .audit_checks import (
    analyze_csp,
    check_caa,
    check_cert_covers_variant,
    check_clock_skew,
    check_cors,
    check_dane,
    check_dkim_common,
    check_http_redirect_other,
    check_mail_srv,
    check_dmarc,
    check_dnssec,
    check_error_page,
    check_hsts,
    check_http_redirect,
    check_http_version,
    check_ip_routing,
    check_mta_sts,
    check_mta_sts_policy,
    check_bimi,
    check_mx,
    check_ns_soa,
    check_ns_health,
    check_infra_routing,
    check_dangling_cname,
    check_https_rr,
    auditor_has_ipv6,
    check_os_eol,
    check_page_security_signals,
    check_script_domains,
    check_redirect,
    check_security_txt,
    check_change_password,
    check_gpc,
    check_private_addresses,
    check_server_header,
    check_spf,
    check_starttls_mx,
    check_mx_weak_tls,
    check_unregistered_domains,
    check_source_maps,
    check_tls,
    check_tls_legacy,
    check_tls_rpt,
    check_tech_eol,
    check_versioned_libraries,
    check_wildcard_dns,
    check_www_apex_unification,
)

__version__ = "3.8.1"

log = logging.getLogger(__name__)

# Configure our logger to emit. See web/app.py for the full rationale —
# in short: nothing else attaches a handler that captures our messages.
# This applies in both the parent FastAPI process (where audit.py is
# imported normally) and in each ProcessPoolExecutor worker (where the
# module is re-imported in a fresh interpreter).
if not log.handlers:
    _h = logging.StreamHandler()
    _h.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    log.addHandler(_h)
    log.setLevel(logging.INFO)
    log.propagate = False


# ── Domain normalisation ─────────────────────────────────────────────────────


# Plain names for the jobs a partial-audit banner may list, and which of
# them depend on an outside data source rather than the audited host.
_JOB_NAMES = {
    "ip_routing": "routing lookup (RIPEstat)", "infra_routing": "nameserver and mail server routing (RIPEstat)",
    "tls": "TLS connection", "tls_legacy": "legacy TLS probes", "hsts": "HSTS",
    "server_header": "home page headers", "redirect": "redirect check", "http_redirect": "HTTP redirect",
    "http_redirect_other": "HTTP redirect on the other form of the name",
    "security_txt": "security.txt", "error_page": "error page", "cors": "CORS", "http_version": "HTTP version",
    "dnssec": "DNSSEC", "ns_soa": "nameservers", "ns_health": "nameserver health", "caa": "CAA",
    "spf": "SPF", "dmarc": "DMARC", "mx": "MX", "dkim": "DKIM", "mta_sts": "MTA-STS", "tls_rpt": "TLS-RPT",
    "bimi": "BIMI", "dangling_cname": "dangling CNAME", "https_rr": "HTTPS DNS record", "wildcard_dns": "wildcard DNS",
    "mta_sts_policy": "MTA-STS policy", "dane": "DANE", "starttls_mx": "STARTTLS on MX",
    "page_signals": "page analysis", "script_domains": "script source domains",
    "unregistered_domains": "unregistered domains", "source_maps": "source maps",       # 3.5.90
    "mx_weak_tls": "mail server legacy TLS",
    "versioned_libs": "library versions", "ssllabs": "SSL Labs",
}
_UPSTREAM_JOBS = {"ip_routing", "infra_routing", "ssllabs"}
_MAIL_PROBE_JOBS = {"starttls_mx", "redirect_target_starttls_mx", "mx_weak_tls"}
# 3.5.81: checks that start with the home page fetch. They only ask about
# the domain that was typed, whatever it redirects to, and none of them
# contacts its website (all are DNS or RIPEstat lookups), so the fetch is
# still the only request to the site while it runs. The email checks start
# then too. www_apex_unified also asks only about the typed domain, but it
# fetches the site, so it waits.
_EARLY_WEB = frozenset({"private_addrs", "ns_health", "infra_routing", "dangling_cname", "wildcard_dns"})
# Checks added to the pool after it starts: the redirect target's six email
# checks, its nameserver and routing checks (3.5.86), and the typed domain's
# four mail-server checks (3.5.90: legacy TLS).
_MAX_LATER_JOBS = 12


def _partial_reason(keys, total, deadline, follow_up=False):
    """Banner text for checks cut off by a deadline: which ones, and the
    likely cause (a slow outside source, a mail server, or the host)."""
    names = ", ".join(_JOB_NAMES.get(k, k.replace("_", " ")) for k in sorted(keys))
    if keys and set(keys) <= _UPSTREAM_JOBS:
        cause = ("An outside data source answered too slowly; the audited host was fine. "
                 "Running the audit again normally completes it.")
    elif keys and set(keys) <= _MAIL_PROBE_JOBS:
        cause = "A mail server was slow to answer; mail servers often delay or limit connections from unknown hosts."
    else:
        cause = "The host may be unreachable (packets dropped rather than refused)."
    which = "follow-up checks (run after the main checks)" if follow_up else "checks"
    return (f"{len(keys)} of {total} {which} did not complete within {deadline}s: {names}. "
            f"{cause} Checks that did not finish are not rated.")

def normalize_domain(raw: str) -> str:
    """Convert a URL or messy input into a bare ASCII (Punycode) domain name.

    Examples:
      https://www.co.coos.or.us/foo/bar  →  co.coos.or.us
      https://例え.jp                    →  xn--r8jz45g.jp
      WWW.EXAMPLE.com.                   →  example.com

    IDNA encoding (RFC 5891): non-ASCII labels are converted to their A-label
    Punycode form. Domain checks (DNS, TLS handshake, HTTP) all need ASCII.
    Without this, dnspython raises and the user sees an inscrutable error.

    If IDNA encoding fails (a label contains characters that don't round-trip
    through Punycode — usually a paste with control chars or emoji), we fall
    back to the original lowercased string and let downstream checks surface
    the failure on their own terms; this function never raises so callers in
    bulk mode can keep going on a per-domain basis.
    """
    raw = raw.strip()
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    domain = parsed.netloc.lower()
    domain = domain.split(":")[0]    # strip port
    if domain.startswith("www."):
        domain = domain[4:]
    domain = domain.rstrip(".")

    # Pure-ASCII fast path: skip IDNA work entirely (the common case).
    if domain.isascii():
        return domain

    # IDNA encoding for IDN domains. Use the `idna` package because Python's
    # stdlib .encode('idna') uses IDNA 2003 (deprecated) and rejects some
    # valid IDNA 2008 labels.
    try:
        return idna.encode(domain, uts46=True).decode("ascii")
    except idna.IDNAError:
        # Bad label — return the lowercased original; downstream DNS lookup
        # will fail with a clearer error than the IDNA exception would give.
        return domain


# ── Single-domain audit ──────────────────────────────────────────────────────

def _site_hosts(*hosts) -> set:
    """Each host in its bare and www forms (3.5.32: the hosts a slow site's
    limit covers: what the user typed, where the checks went, where the
    homepage redirected)."""
    names = set()
    for h in hosts:
        h = (h or "").lower().rstrip(".")
        if h:
            bare = h[4:] if h.startswith("www.") else h
            names.update((bare, "www." + bare))
    return names


def run_audit(domain: str, *, ssl_active: bool = False) -> dict:
    """Run all checks for a single domain. Thread-safe.

    Returns a dict:
        {
            "domain":       str,   # the normalized input domain
            "audit_domain": str,   # post-redirect (may equal `domain`)
            "results":      dict,  # full results map (unchanged shape)
            "timestamp":    str,   # ISO 8601 UTC, scan start time
        }

    Status messages are emitted via the module logger ("vendor_audit.audit"):
      - INFO  at scan start ("Running checks for example.com…")
      - INFO  on completion ("done example.com (1.4s)")
      - WARNING when the input domain redirects to a different domain

    Configure DNS server, HTTP timeout, and deep mode before calling, via
    audit_checks.set_dns_server() / set_http_timeout() / set_deep(). When
    running under a process pool, those setters must be invoked inside the
    worker process (module state does not cross process boundaries).
    safe_run_audit() handles this.

    `ssl_active` is informational only — used to label the start-of-scan log
    line so the operator can see at a glance which flags are in effect. The
    actual SSL Labs assessment is run separately by the CLI; it has its own
    rate-limit / sequencing rules that don't fit the per-domain check
    pipeline.
    """
    # 3.8.1: the declared collectors on one scheduler (scheduler.py) run every
    # audit; VENDOR_AUDIT_ENGINE=3 runs the old pool below instead, for one
    # release, in case the server needs to go back without a redeploy.
    if os.environ.get("VENDOR_AUDIT_ENGINE", "4").strip() != "3":
        return _scheduler.run_audit(domain, ssl_active=ssl_active)
    domain = normalize_domain(domain)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    deep = audit_checks.is_deep()

    # Build the same flag list the CLI banner builds (--deep, --ssl), so the
    # per-domain progress line agrees with the top-of-output banner.
    active_flags = []
    if deep:
        active_flags.append("--deep")
    if ssl_active:
        active_flags.append("--ssl")
    flag_suffix = f"  [{' '.join(active_flags)}]" if active_flags else ""

    log.info("Running checks for %s...%s", domain, flag_suffix)

    # ── Per-check timing — used by render() for the "Scan info" footer and
    # by CSV output. A check-name -> seconds dict so we can spot which
    # network call is dominating wall time.
    check_timings: dict = {}
    scan_t0 = time.monotonic()
    # 3.5.32: no limit left over from an earlier audit in this process; the
    # homepage fetch below is the only request to the site while it runs (3.5.81: DNS and
    # email checks run beside it) and decides this audit's.
    audit_checks.clear_slow_site()

    # ── Pre-flight: www fallback for apex-less domains (1.1) ─────────────
    # If the apex has no A/AAAA but www.<apex> does, route the web/TLS
    # checks at www instead of apex. Email/DNS checks still hit the apex
    # because that's where MX/SPF/DMARC/etc. live. This handles sites
    # like sutherlinoregon.gov where the registrar can't ALIAS the apex
    # to a CDN, so the operator publishes A records on www only.
    #
    # The new www-and-apex-unification check runs separately and will
    # flag this as a half_missing finding — so we route around the
    # missing apex to produce a complete report AND surface the issue
    # to the vendor.
    web_host = domain
    www_fallback = False
    if not domain.startswith("www."):
        apex_has_addr = audit_checks._has_a_or_aaaa(domain)
        if apex_has_addr is False:
            www_candidate = "www." + domain
            www_has_addr  = audit_checks._has_a_or_aaaa(www_candidate)
            if www_has_addr is True:
                web_host = www_candidate
                www_fallback = True
                log.warning(
                    "%s has no A/AAAA \u2014 routing web/TLS checks at %s "
                    "(email checks still target %s)",
                    domain, web_host, domain,
                )

    # ── Redirect check first — determines which domain web checks run
    # against. In --deep mode we ask for a 5MB body cap (vs 256KB default)
    # so the page parser, which only runs under --deep, can see large
    # server-rendered CMS pages. In default mode the body chunk is consumed
    # by server/CMS fingerprinting (the _BODY_SIGNALS regex table) and
    # versioned library detection (check_versioned_libraries), both of
    # which fit comfortably in 256KB.
    body_cap = (
        audit_checks._DEEP_BODY_SNIFF_BYTES if deep else audit_checks._BODY_SNIFF_BYTES
    )
    # 3.5.73: note which requests to the site are answered or dropped.
    watched = _site_hosts(web_host)
    audit_checks.watch_site(watched, reset=True)
    # 3.5.80: DNS answers under these names are never taken from the cache.
    audit_checks.set_own_names([domain, web_host], reset=True)

    # ── Check menu (3.5.81: before the home page fetch) ──────────────────
    # Email checks run against the source domain (always). Web/TLS checks
    # run against audit_domain (after redirect resolution). Email
    # infrastructure belongs to the source — that's the envelope domain
    # regardless of where the website itself resolves.
    email_checks = [
        ("spf",     lambda d: check_spf(d)),
        ("dmarc",   lambda d: check_dmarc(d)),
        # 3.5.81: the MTA-STS policy, DANE and STARTTLS start once MX is in.
        ("mx",      lambda d: _mx_then_mail(d)),
        ("mta_sts", lambda d: check_mta_sts(d)),
        ("tls_rpt", lambda d: check_tls_rpt(d)),
        ("bimi",    lambda d: check_bimi(d)),
        ("dkim",    lambda d: check_dkim_common(d)),
        ("mail_srv", lambda d: check_mail_srv(d)),      # 3.5.86
    ]

    web_checks = [
        ("ip_routing",       lambda d: check_ip_routing(d)),
        ("dnssec",           lambda d: check_dnssec(d)),
        ("tls",              lambda d: check_tls(d)),
        # 3.4: deprecated protocols and weak key exchange, one handshake each.
        ("tls_legacy",       lambda d: check_tls_legacy(d)),
        ("http_version",     lambda d: check_http_version(d, _cached_response=cached_resp)),
        ("hsts",             lambda d: check_hsts(d, _cached_response=cached_resp)),
        ("http_redirect",    lambda d: check_http_redirect(d)),
        ("http_redirect_other", lambda d: check_http_redirect_other(d)),   # 3.5.87
        ("server_header",    lambda d: check_server_header(d, _cached_response=cached_resp)),
        ("security_txt",     lambda d: check_security_txt(d)),
        # 3.5.60: /.well-known/change-password (W3C).
        ("change_password",  lambda d: check_change_password(d)),
        # 3.5.67: /.well-known/gpc.json (Global Privacy Control).
        ("gpc",              lambda d: check_gpc(d)),
        # 3.5.62: private addresses in the site's DNS records.
        ("private_addrs",    lambda _d: check_private_addresses(domain)),
        ("error_page",       lambda d: check_error_page(d)),
        ("cors",             lambda d: check_cors(d)),
        ("caa",              lambda d: check_caa(d)),
        ("ns_soa",           lambda d: check_ns_soa(d)),
        # ns_health probes each authoritative NS directly for lame
        # delegation (RFC 1034) and open recursion (RFC 5358 / BCP 140).
        # Keyed off the ORIGINAL input domain — DNS delegation belongs
        # to the source zone, not the redirect target. (Same reasoning
        # as www/apex unification below: a redirect-target audit
        # shouldn't ask "is your customer's NS lame?")
        ("ns_health",        lambda _d: check_ns_health(domain)),
        # 3.4: nameserver and mail server addresses (IPv6, network, RPKI),
        # keyed off the original domain like ns_health. Runs alongside
        # ip_routing, which takes about as long.
        ("infra_routing",    lambda _d: check_infra_routing(domain)),
        # 3.4: CNAMEs of what the user typed and its www form that point
        # at names which no longer exist (subdomain takeover).
        ("dangling_cname",   lambda _d: check_dangling_cname(domain)),
        # 3.5.25: a wildcard record under what the user typed.
        ("wildcard_dns",     lambda _d: check_wildcard_dns(domain)),
        ("https_rr",         lambda d: check_https_rr(d)),
        # The www/apex-unification probe is keyed off the ORIGINAL input
        # domain, not audit_domain — we want to ask "do the apex and www
        # forms of what the user typed unify?" Routing this through
        # audit_domain would mean a redirect-target audit asks the
        # question about the redirect target instead of the source, which
        # would silently drop the half_missing finding when the source
        # apex itself is the unresolvable one.
        ("www_apex_unified", lambda _d: check_www_apex_unification(domain)),
    ]

    # 3.5.81: checks that only ask about what was typed and never contact
    # the website start now, while the home page is fetched; the rest wait
    # for it, since they audit where it redirects or reuse its response.
    # The fetch is still the only request to the site while it runs, so
    # its time still measures the site alone (set_slow_site below).
    early_checks = (
        [(key, fn, domain) for key, fn in email_checks] +
        [(key, fn, domain) for key, fn in web_checks if key in _EARLY_WEB]
    )

    # Each check is wrapped in a timer so we can attribute slow wall-time
    # to specific network calls (RIPEstat, hstspreload.org, security.txt
    # candidates, etc.). The wrapper returns (result, elapsed_s, exc).
    def _timed(fn, target, key):
        t0 = time.monotonic()
        _progress.start(key)
        try:
            return fn(target), time.monotonic() - t0, None
        except Exception as e:
            return None, time.monotonic() - t0, e
        finally:
            _progress.done(key)

    # One pool for every check before the follow-ups. Futures are added as
    # checks become possible: the early ones now, the mail-server checks
    # when MX is in, the rest after the fetch. Once the pool is closed
    # (deadline or error), nothing more is added.
    pool_lock = threading.Lock()
    pool_futs: dict = {}                # future -> key
    pool_closed = threading.Event()
    ex = ThreadPoolExecutor(max_workers=len(email_checks) + len(web_checks) + _MAX_LATER_JOBS)

    def _submit(key, fn, target):
        with pool_lock:
            if pool_closed.is_set():
                return
            pool_futs[ex.submit(_timed, fn, target, key)] = key

    def _close_pool():
        # wait=False: don't block on stuck threads.
        # cancel_futures=True (3.9+): drop any not-yet-started work.
        with pool_lock:
            pool_closed.set()
            ex.shutdown(wait=False, cancel_futures=True)

    def _mx_then_mail(d):
        # The checks of the domain's own mail servers need only its MX
        # list, so they start as soon as it is in. They're noted on the
        # waiting page before MX is marked done, so the email line doesn't
        # tick and then reopen.
        res = check_mx(d)
        entries = (res or {}).get("entries") or []
        if entries:
            jobs = [("mta_sts_policy", lambda _d: check_mta_sts_policy(domain))]
            if deep:
                jobs += [("dane",        lambda _d: check_dane(domain, entries)),
                         ("starttls_mx", lambda _d: check_starttls_mx(entries)),
                         # 3.5.90: TLS 1.0/1.1, RC4 and 3DES over STARTTLS.
                         ("mx_weak_tls", lambda _d: check_mx_weak_tls(entries))]
            _progress.plan([key for key, _fn in jobs])
            for key, fn in jobs:
                _submit(key, fn, domain)
        return res

    # Every check known now is noted at once, so a line of the waiting page
    # gets its tick only when all of its checks are done.
    _progress.plan([key for key, _fn in email_checks] + [key for key, _fn in web_checks], "pool")
    for key, fn, target in early_checks:
        _submit(key, fn, target)

    _progress.start("redirect")                 # 3.5.75: for the waiting page
    t = time.monotonic()
    # Hard-timeout check_redirect so it can't eat the audit's whole
    # budget on a blackholing host. check_redirect tries https:// then
    # http:// — each can wait the full _http_timeout (5s default) on
    # a host that drops packets, so the inner default upper bound is
    # ~10s. We give it 6s here so a normal multi-hop redirect chain
    # has time, but a hard blackhole gives up fast and the parallel
    # pool gets to run.
    # 3.5.73: 8s, as the second try now waits up to 3s to connect.
    REDIRECT_HARD_TIMEOUT_S = 8
    try:
        redirect = audit_checks._run_with_hard_timeout(
            lambda: check_redirect(web_host, body_cap=body_cap),
            timeout=REDIRECT_HARD_TIMEOUT_S,
        )
    except TimeoutError:
        # Synthesize a "no usable response" envelope so downstream code
        # behaves the same as if the host returned no body. The audit
        # continues against `web_host` (no redirect resolution possible);
        # checks that need a body will hit their own per-call timeouts.
        log.warning(
            "redirect-check hard timeout (%ds) for %s — proceeding without "
            "redirect/body data",
            REDIRECT_HARD_TIMEOUT_S, web_host,
        )
        redirect = {
            "redirected":             False,
            "final":                  web_host,
            "first_hop_url":          None,
            "first_hop_https":        None,
            "first_hop_same_host":    None,
            "elapsed_ms":             REDIRECT_HARD_TIMEOUT_S * 1000.0,
            "body_truncated":         False,
            "body_cap_used":          body_cap,
            "body_looks_like_html":   False,
            "error": (
                f"redirect-check timed out after {REDIRECT_HARD_TIMEOUT_S}s "
                "(host did not respond)"
            ),
        }
    except BaseException:
        _close_pool()                   # 3.5.81: the early checks too
        raise
    check_timings["redirect"] = round(time.monotonic() - t, 3)
    _progress.done("redirect")

    # Annotate the redirect envelope with the www-fallback flag so the
    # renderers can explain WHY web checks targeted www when the user
    # typed the apex. This is distinct from a real redirect (apex →
    # www at the HTTP layer): there's no redirect at all, the apex
    # simply has no A/AAAA.
    if www_fallback:
        redirect["www_fallback"] = True
        redirect["www_fallback_host"] = web_host

    audit_domain = redirect["final"] if redirect["redirected"] else web_host
    watched |= _site_hosts(audit_domain)
    audit_checks.watch_site(watched)
    audit_checks.set_own_names([audit_domain])

    if redirect["redirected"]:
        log.warning(
            "%s redirects to %s — email audited for both domains, "
            "web/TLS checks against redirect target",
            web_host, audit_domain,
        )

    # Pop the cached response before storing redirect (live Response is not
    # serialisable through pickle / process-pool boundaries).
    cached_resp = redirect.pop("_response", None)

    # 3.5.32: a site whose homepage, the only request to it so far, took a second or more
    # gets at most audit_checks.SLOW_SITE_IN_FLIGHT requests at a time from
    # the checks below, rather than all of them at once (audit_checks,
    # set_slow_site, has the measurements).
    if (redirect.get("elapsed_ms") or 0) >= audit_checks.SLOW_SITE_AFTER_MS:
        names = _site_hosts(domain, web_host, audit_domain)
        audit_checks.set_slow_site(names)
        redirect["slow_site"] = True
        log.info("%s answered in %.0f ms: at most %d requests at a time to %s",
                 web_host, redirect["elapsed_ms"], audit_checks.SLOW_SITE_IN_FLIGHT, ", ".join(sorted(names)))

    results: dict = {
        "redirect":      redirect,
        "_audit_domain": audit_domain,
        "_deep_mode":    deep,
    }

    redirect_email_checks: list = []
    if redirect["redirected"]:
        redirect_email_checks = [
            ("redirect_target_spf",     lambda d: check_spf(d)),
            ("redirect_target_dmarc",   lambda d: check_dmarc(d)),
            ("redirect_target_mx",      lambda d: check_mx(d)),
            ("redirect_target_mta_sts", lambda d: check_mta_sts(d)),
            ("redirect_target_tls_rpt", lambda d: check_tls_rpt(d)),
            ("redirect_target_dkim",    lambda d: check_dkim_common(d)),
        ]
    # 3.5.86: a redirect to another registered domain also gets its own
    # nameservers and their and its mail servers' routes checked.
    redirect_infra_checks: list = []
    def _org(name):
        return audit_checks._org_domain(name) or name
    if redirect["redirected"] and _org(audit_domain) != _org(domain):
        redirect_infra_checks = [
            ("redirect_target_ns_health",     lambda d: check_ns_health(d)),
            ("redirect_target_infra_routing", lambda d: check_infra_routing(d)),
        ]
    later_checks = (
        [(key, fn, audit_domain) for key, fn in web_checks if key not in _EARLY_WEB] +
        [(key, fn, audit_domain) for key, fn in redirect_email_checks] +
        [(key, fn, audit_domain) for key, fn in redirect_infra_checks]
    )

    # ── Run the rest in parallel ─────────────────────────────────────────
    # The deadline counts from here, as before 3.5.81, so the early checks
    # get the home page fetch's time on top and no audit runs longer.
    pool_t0 = time.monotonic()
    partial_envelope_reason = None
    # Manual ExecutorPool management instead of `with ... as ex:` — the
    # `with` block calls shutdown(wait=True) on exit, which would block
    # us on stuck threads that the deadline was supposed to escape from.
    # We need shutdown(wait=False, cancel_futures=True) on the timeout
    # path so abandoned threads don't pin the worker past the audit
    # deadline.
    #
    # Risk: abandoned threads keep running until their per-call timeouts
    # fire (typically 5-20s after we leave). They use worker memory until
    # they finish, but they don't block subsequent audits in this worker
    # because the next audit creates its own pool. The worker process
    # itself eventually recycles, capping the leak.
    _progress.plan([key for key, _fn in redirect_email_checks + redirect_infra_checks])
    handled: set = set()

    def _take(future):
        handled.add(future)
        key = pool_futs[future]
        res, elapsed, exc = future.result()
        check_timings[key] = round(elapsed, 3)
        if exc is None:
            results[key] = res
        elif key == "mta_sts_policy":
            results[key] = {"fetched": False, "error": str(exc)}
        else:
            results[key] = {"error": str(exc)}

    try:
        for key, fn, target in later_checks:
            _submit(key, fn, target)
        deadline = pool_t0 + AUDIT_WALL_DEADLINE_S
        while True:
            # The mail-server checks can be added while this waits, so the
            # set to wait on is taken again each time round.
            with pool_lock:
                pending = [f for f in pool_futs if f not in handled]
            if not pending:
                break
            done, _ = wait(pending, timeout=max(0.0, deadline - time.monotonic()),
                           return_when=FIRST_COMPLETED)
            for future in done:
                _take(future)
            if done:
                continue
            # Wall-clock deadline tripped. Mark unfinished checks as
            # skipped and bail. Don't wait for threads — see explanation
            # at the top of this block.
            with pool_lock:
                pool_closed.set()       # nothing more is added
                left = [f for f in pool_futs if f not in handled]
            for future in [f for f in left if f.done()]:
                _take(future)
            unfinished = [(f, pool_futs[f]) for f in left if f not in handled]
            for _fut, key in unfinished:
                results[key] = {"error":
                    f"Skipped: audit deadline ({AUDIT_WALL_DEADLINE_S}s) reached"}
                check_timings[key] = AUDIT_WALL_DEADLINE_S
            partial_envelope_reason = _partial_reason(
                [key for _fut, key in unfinished], len(pool_futs), AUDIT_WALL_DEADLINE_S)
            log.warning(
                "audit deadline exceeded for %s: %d/%d checks unfinished: %s",
                domain, len(unfinished), len(pool_futs),
                ", ".join(sorted(key for _fut, key in unfinished)),
            )
            break
    finally:
        _close_pool()
    check_timings["_pool_wall"] = round(time.monotonic() - pool_t0, 3)

    # ── Post-server-header derived analyses (synchronous, near-instant) ──
    srv = results.get("server_header") or {}

    # CSP analysis from the header we already have
    if not srv.get("error"):
        results["csp_analysis"] = analyze_csp(
            srv.get("csp"),
            csp_report_only=bool(srv.get("csp_report_only")),
        )

    # Server clock skew from the Date: header we already captured
    results["clock"] = check_clock_skew(srv.get("date"))

    # Cert covers redirect-source/target variant
    tls_r = results.get("tls") or {}
    sans = tls_r.get("cert_san_names") or []
    results["cert_variant"] = check_cert_covers_variant(audit_domain, domain, sans)

    # ── Mark unresolvable domains ────────────────────────────────────────
    # A domain is "unresolvable" (nothing to audit) only when it has neither
    # a web presence (A/AAAA) nor mail (MX). A mail-only domain — MX but no
    # A/AAAA, e.g. a dedicated mail-receiving subdomain like
    # records.example.com — IS auditable: the email, DNS, and mail-transport
    # checks all run, and score_results skips the web-side rubric for it.
    # So we only set _unresolvable when there's no MX either.
    ipr = results.get("ip_routing", {})
    no_v4 = not ipr.get("v4", {}).get("address")
    no_v6 = not ipr.get("v6", {}).get("address")
    mx_r = results.get("mx", {}) or {}
    has_mx = bool(mx_r.get("entries")) and not mx_r.get("null_mx")
    if no_v4 and no_v6 and not has_mx:
        results["_unresolvable"] = True

    # ── Post-pool extras (run in parallel) ───────────────────────────────
    # Default-mode jobs (always run):
    #   - versioned_libs: regex-scan the captured body for client-side
    #     library versions (jQuery, Bootstrap, Font Awesome, etc.) and
    #     cross-reference against library_eol.json. Pure local CPU on
    #     existing data.
    #   - the redirect target's MTA-STS policy: one HTTPS GET to
    #     mta-sts.<target>. (3.5.81: the typed domain's MTA-STS policy,
    #     DANE and STARTTLS start as soon as its MX is in; see _mx_then_mail.)
    #
    # --deep-only jobs (require explicit opt-in):
    #   - page-level analysis: pure local CPU on the body chunk, but the
    #     body chunk itself is expensive to capture (up to 5MB under
    #     --deep) and a meaningful share of pages are bot-mitigation
    #     challenges that produce unreliable findings — opt-in via --deep
    #     so default scans don't pay the bandwidth or get noisy results
    #     from challenge pages.
    #   - DANE TLSA on each of the redirect target's MX hosts: TLSA queries to MX hosts that don't
    #     have DANE deployed routinely take 5+ seconds each because many
    #     recursive resolvers handle TLSA poorly when the zone isn't
    #     DNSSEC-signed.
    #
    # All jobs in the batch run concurrently, so the wall-time addition
    # is bounded by the slowest single one.
    rt_mx_entries: list = []
    if redirect["redirected"]:
        rt_mx_entries = (results.get("redirect_target_mx") or {}).get("entries") or []

    if not results.get("_unresolvable"):
        page_url   = redirect.get("final") or audit_domain
        body_bytes = getattr(cached_resp, "_body_chunk", b"") if cached_resp is not None else b""
        body_html  = body_bytes.decode("utf-8", errors="replace") if body_bytes else ""

        # 3.5.36: http:// → https:// that then goes back to http://.
        audit_checks.note_https_downgrade(results)
        post_pool_jobs: list = []

        # Default-mode jobs
        # 3.5.90: whether the domains the SPF record, MX hosts, nameservers
        # and report addresses name exist. Needs those results, so it runs
        # here.
        post_pool_jobs.append(("unregistered_domains", lambda: check_unregistered_domains(results, domain)))
        if body_html:
            post_pool_jobs.append((
                "versioned_libs",
                lambda: check_versioned_libraries(body_html),
            ))
        # The redirect target's policy matters when the target receives mail,
        # whether or not the original domain does.
        if redirect["redirected"] and rt_mx_entries:
            post_pool_jobs.append((
                "redirect_target_mta_sts_policy",
                lambda: check_mta_sts_policy(audit_domain),
            ))

        # --deep-only jobs
        if deep:
            if body_html:
                post_pool_jobs.append((
                    "page_signals",
                    lambda: check_page_security_signals(
                        body_html,
                        page_url=f"https://{page_url}/" if not page_url.startswith("http") else page_url,
                        audit_domain=audit_domain,
                    ),
                ))
                # 3.5.35: whether the sites it loads scripts from still exist.
                post_pool_jobs.append(("script_domains", lambda: check_script_domains(body_html, audit_domain)))
                # 3.5.90: whether its own scripts point to source maps.
                post_pool_jobs.append(("source_maps", lambda: check_source_maps(
                    body_html, f"https://{page_url}/" if not page_url.startswith("http") else page_url)))
            if rt_mx_entries:
                post_pool_jobs.append((
                    "redirect_target_dane",
                    lambda: check_dane(audit_domain, rt_mx_entries),
                ))
                # 3.5.86: the redirect target's mail servers, probed like the typed domain's.
                post_pool_jobs.append((
                    "redirect_target_starttls_mx",
                    lambda: check_starttls_mx(rt_mx_entries),
                ))

        if post_pool_jobs:
            # Use a zero-arg timed wrapper since these callables don't take
            # a target argument (we baked it into the lambda above).
            def _timed_call(fn, key):
                t0 = time.monotonic()
                _progress.start(key)
                try:
                    return fn(), time.monotonic() - t0, None
                except Exception as e:
                    return None, time.monotonic() - t0, e
                finally:
                    _progress.done(key)

            # Manual pool management instead of `with` — same reason as
            # the main pool above: don't block on stuck threads after
            # the deadline trips.
            pp_ex = ThreadPoolExecutor(max_workers=len(post_pool_jobs))
            try:
                _progress.plan([key for key, _fn in post_pool_jobs], "post")
                pp_futs = {pp_ex.submit(_timed_call, fn, key): key for key, fn in post_pool_jobs}
                # Post-pool deadline: half the main pool's budget, with
                # a 3-second floor since these jobs are individually fast
                # and we don't need much. Without this, mta_sts_policy on
                # an unreachable domain could hang for the full
                # _http_timeout plus retries.
                pp_deadline = max(3, AUDIT_WALL_DEADLINE_S // 2)
                try:
                    for fut in as_completed(pp_futs, timeout=pp_deadline):
                        key = pp_futs[fut]
                        res, elapsed, exc = fut.result()
                        check_timings[key] = round(elapsed, 3)
                        if exc is not None:
                            if key == "page_signals":
                                results[key] = {"parsed": False, "error": str(exc)}
                            elif key == "versioned_libs":
                                results[key] = {"libraries": [], "any_eol": False, "error": str(exc)}
                            elif key in ("dane", "redirect_target_dane", "starttls_mx", "redirect_target_starttls_mx"):
                                results[key] = {"error": str(exc)}
                            else:
                                results[key] = {"fetched": False, "error": str(exc)}
                        else:
                            results[key] = res
                except FutureTimeoutError:
                    # Same handling as the main pool: mark unfinished
                    # jobs and continue. Surfaces as a partial-results
                    # banner via the same _partial_reason channel.
                    unfinished_pp = [(f, k) for f, k in pp_futs.items() if not f.done()]
                    for fut, key in unfinished_pp:
                        results[key] = {"error":
                            f"Skipped: post-pool deadline ({pp_deadline}s) reached"}
                        check_timings[key] = pp_deadline
                    if partial_envelope_reason is None:
                        partial_envelope_reason = _partial_reason(
                            [key for _fut, key in unfinished_pp], len(post_pool_jobs), pp_deadline,
                            follow_up=True)
                    log.warning(
                        "post-pool deadline exceeded for %s: %d/%d unfinished: %s",
                        domain, len(unfinished_pp), len(post_pool_jobs),
                        ", ".join(sorted(key for _fut, key in unfinished_pp)),
                    )
            finally:
                pp_ex.shutdown(wait=False, cancel_futures=True)

    # ── OS EOL detection (default mode) ──────────────────────────────────
    # Pure CPU on data already collected (Server and X-Powered-By headers,
    # error-page banner, TLS result), so
    # we run it synchronously after the post-pool join. No network I/O, no
    # thread pool needed. Robust against missing inputs: check_os_eol takes
    # an empty header and a None tls_result.
    server_hdr = (results.get("server_header") or {}).get("server") or ""
    tls_result = results.get("tls") or {}
    os_t0 = time.monotonic()
    try:
        results["os_eol"] = check_os_eol(
            server_hdr, tls_result,
            x_powered_by=(results.get("server_header") or {}).get("x_powered_by") or "",
            error_banner=(results.get("error_page") or {}).get("banner") or "",
        )
    except Exception as exc:
        results["os_eol"] = {
            "os_findings":   [],
            "any_eol":       False,
            "tls_old_stack": False,
            "tls_signals":   [],
            "error":         str(exc),
        }
    check_timings["os_eol"] = round(time.monotonic() - os_t0, 3)

    # ── Server-side tech EOL detection ───────────────────────────────────
    # Pure CPU on the already-collected server_header and error_page results.
    # No network I/O. Flags end-of-life server software disclosed in headers
    # or a default error page (Apache httpd, nginx, OpenSSL, PHP, Tomcat,
    # ASP.NET, SharePoint, ...). Robust against missing/errored inputs
    # (check_tech_eol returns empty in that case).
    tech_t0 = time.monotonic()
    try:
        results["tech_eol"] = check_tech_eol(results.get("server_header") or {},
                                             results.get("error_page") or {},
                                             starttls_mx=results.get("starttls_mx"),
                                             ns_health=results.get("ns_health"))
    except Exception as exc:
        results["tech_eol"] = {"techs": [], "any_eol": False, "error": str(exc)}
    check_timings["tech_eol"] = round(time.monotonic() - tech_t0, 3)

    # 3.5.73: requests the site dropped. Ones still in flight are left out.
    results["connection_reliability"] = audit_checks.connection_reliability(
        audit_checks.take_site_requests(watched))

    # ── Record total scan wall time + per-check timings for the report ───
    scan_elapsed = round(time.monotonic() - scan_t0, 3)
    results["_scan"] = {
        "elapsed_s":     scan_elapsed,
        "check_timings": check_timings,
        "deep":          deep,
        "version":       __version__,
        # 3.4.3: whether this machine could reach IPv6-only sites at all.
        "auditor_ipv6":  auditor_has_ipv6(),
        # 3.5.80: what came from the shared cache: {kind: {"count", "oldest"}}
        "cache":         audit_checks.cache_use(),
    }

    log.info("done %s (%.1fs)", domain, scan_elapsed)

    # If the wall-clock deadline tripped, surface that to the renderer so
    # the user sees "audit is partial" up front, not just missing data
    # in the per-section views.
    if partial_envelope_reason is not None:
        results["_partial"] = True
        results["_partial_reason"] = partial_envelope_reason

    # No-web-presence note: a domain with neither A nor AAAA has no host to
    # serve a website. This is a legitimate configuration (MX-only mail
    # subdomain, DNS-only domain). The scorer already omits the web-side
    # rubric; this note tells the reader *why* the TLS / HTTP / headers
    # sections are empty, so an empty web section reads as "not applicable"
    # rather than "the audit broke."
    ipr = results.get("ip_routing", {})
    v4_absent = ipr.get("v4", {}).get("error") == "no A record"
    v6_absent = ipr.get("v6", {}).get("error") == "no AAAA record"
    if v4_absent and v6_absent:
        mx_present = bool(results.get("mx", {}).get("entries")) and \
            not results.get("mx", {}).get("error")
        if mx_present:
            results["_no_web_note"] = (
                "This domain has no A or AAAA record — no web server to audit. "
                "It does have MX records, so it's configured for mail only "
                "(e.g. a mail-receiving subdomain). Email, DNS, and mail-"
                "transport checks were run; website checks (TLS, HTTP, "
                "security headers) were skipped as not applicable."
            )
        else:
            results["_no_web_note"] = (
                "This domain has no A or AAAA record — there is no web server "
                "to audit. DNS-level checks were run; website checks (TLS, "
                "HTTP, security headers) were skipped as not applicable."
            )

    return {
        "domain":       domain,
        "audit_domain": audit_domain,
        "results":      results,
        "timestamp":    timestamp,
    }


# ── Safe wrapper: classifies failures into the unified error envelope ────────

class _ValidationError(Exception):
    """Internal marker — input failed normalization or basic shape checks."""


class _ResolutionError(Exception):
    """Internal marker — domain doesn't resolve to anything."""


# 3.5.75: where run_audit notes its progress; a no-op unless the web
# waiting page is watching (safe_run_audit's progress_path).
_progress = _progress_mod.NULL


def safe_run_audit(
    domain: str,
    *,
    deep: bool = False,
    http_timeout: int = 5,
    dns_server: Optional[str] = None,
    ssl_active: bool = False,
    progress_path: Optional[str] = None,
    ripe_fresh: bool = False,
) -> dict:
    """Run an audit and ALWAYS return the {ok, error, ...} envelope.

    Every exception is caught and classified. This is the function the web
    layer (and CI / automation users of the library) should call; the CLI's
    main loop calls run_audit() directly because it has its own
    print-the-traceback behaviour for hard failures.

    Configuration setters are invoked here, INSIDE the wrapper. This is the
    correct place for them when running under a process pool: the setters
    mutate module state in audit_checks, and module state lives per-process,
    not per-call. Putting the setters in safe_run_audit means a fresh
    worker process picks up the right config on the first call without any
    further dance.

    Return shape (always):

        {
            "ok":             bool,
            "domain":         str | None,   # normalized; None on validation failure
            "original_input": str,          # the raw input from the caller
            "timestamp":      str,          # ISO 8601 UTC, scan start
            "duration_ms":    int,
            "results":        dict | None,  # populated when ok=True
            "audit_domain":   str | None,   # populated when ok=True
            "error":          dict | None,  # populated when ok=False
        }

    When ok=False, error is:

        {"kind": str, "message": str, "detail": str | None}

    where kind is one of:
      "validation"  — input failed normalization or basic shape checks
                      (no audit was attempted)
      "resolution"  — the domain does not resolve to any IP address
      "timeout"     — reserved for a future wall-clock guard (currently
                      unreachable; safe_run_audit itself does not impose a
                      timeout)
      "internal"    — anything else; `detail` carries the traceback for logs
    """
    started_mono = time.monotonic()
    started_iso  = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    original_input = domain

    try:
        # 1. Normalize and basic shape validation
        try:
            normalized = normalize_domain(domain)
        except Exception as exc:
            raise _ValidationError(f"Could not parse input: {exc}") from exc
        if not normalized or "." not in normalized:
            raise _ValidationError("Input does not look like a domain name.")

        # 2. Configure module state (per-worker)
        audit_checks.set_deep(deep)
        audit_checks.set_http_timeout(http_timeout)
        audit_checks.set_ripe_fresh(ripe_fresh)         # 3.5.78: re-audit
        if dns_server is not None:
            audit_checks.set_dns_server(dns_server)

        # 3. Run the audit
        # 3.5.75: progress notes for the web waiting page, when it asked.
        global _progress
        if progress_path:
            try:
                _progress = _progress_mod.Progress(progress_path)
            except (OSError, RuntimeError):
                _progress = _progress_mod.NULL
        try:
            outcome = run_audit(normalized, ssl_active=ssl_active)
        finally:
            _progress.close()
            _progress = _progress_mod.NULL

        # 4. Detect "domain doesn't resolve" — distinct from internal
        # errors because it's a normal user-facing outcome, not a bug.
        if outcome["results"].get("_unresolvable"):
            raise _ResolutionError(
                f"{normalized} did not resolve to any IPv4 or IPv6 address."
            )

        return {
            "ok":             True,
            "domain":         normalized,
            "original_input": original_input,
            "timestamp":      outcome["timestamp"],
            "duration_ms":    int((time.monotonic() - started_mono) * 1000),
            "results":        outcome["results"],
            "audit_domain":   outcome["audit_domain"],
            "error":          None,
        }

    except _ValidationError as exc:
        return _err_envelope(
            original_input, started_iso, started_mono,
            kind="validation", message=str(exc), detail=None,
        )
    except _ResolutionError as exc:
        return _err_envelope(
            original_input, started_iso, started_mono,
            kind="resolution", message=str(exc), detail=None,
        )
    except TimeoutError as exc:
        # Currently unreachable — run_audit doesn't raise TimeoutError today.
        # Reserved for the wall-clock guard the web layer will add (a
        # subprocess-level deadline that interrupts a runaway audit).
        return _err_envelope(
            original_input, started_iso, started_mono,
            kind="timeout",
            message="The audit took longer than the allowed time and was stopped.",
            detail=str(exc),
        )
    except Exception:
        return _err_envelope(
            original_input, started_iso, started_mono,
            kind="internal",
            message="An unexpected error occurred while running the audit.",
            detail=traceback.format_exc(),
        )


def _err_envelope(original, started_iso, started_mono, *, kind, message, detail):
    return {
        "ok":             False,
        "domain":         None,
        "original_input": original,
        "timestamp":      started_iso,
        "duration_ms":    int((time.monotonic() - started_mono) * 1000),
        "results":        None,
        "audit_domain":   None,
        "error":          {"kind": kind, "message": message, "detail": detail},
    }


# 3.8.1: loaded with this module, not on the first audit, so no audit pays
# for it. Last, as it reads this module's checks when it runs.
from . import scheduler as _scheduler  # noqa: E402
