"""Declared collectors and one scheduler (3.8.0, phase 3 of 4.0).

Each data-gathering job is declared once in COLLECTORS: what it runs, which
other jobs' results it needs, whether it runs at all for this audit, whether
only Deep checks run it, and how its failure is recorded. The scheduler
starts every job the moment what it needs is in, so a mail-server probe
starts as soon as MX answers and the page analysis as soon as the home page
is fetched, instead of waiting for every other check.

It replaced the hand-wired pool in audit.run_audit, which 3.8.2 removed
(ARCHITECTURE.md, "The scheduler"). The results it returns have the same
keys and values as the old pool's for the same answers; only the timings
differ. tests/golden/scheduler.json holds what the old pool returned.

The home page fetch ("redirect") is not a collector: it runs on the
calling thread, as before, because what it finds decides where the website
checks point. Jobs that only ask about the typed domain start before it.
"""
from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from . import audit as _a
from . import audit_checks
from . import schema
from . import transcript

log = logging.getLogger("vendor_audit.audit")

REDIRECT = "redirect"            # the home page fetch, which several jobs need


def _error(msg):
    return {"error": msg}


def _not_fetched(msg):
    return {"fetched": False, "error": msg}


@dataclass(frozen=True)
class Collector:
    """One job of an audit.

    key        where its result goes in the results dict
    run        fn(audit) -> result
    needs      keys (or REDIRECT) whose results it reads; it starts once
               they are in. A key that doesn't run in this audit counts as in.
    when       fn(audit) -> bool, asked once `needs` are in: run it at all?
    deep_only  only Deep checks run it
    follow_up  a follow-up check: the old pool ran it after every other
               check, and its deadline and the partial-audit banner say so
    error      fn(message) -> the result recorded when it raises
    store      False for a step that updates other results and stores
               nothing of its own
    """
    key: str
    run: Callable[[Any], Any]
    needs: tuple = ()
    when: Callable[[Any], bool] | None = None
    deep_only: bool = False
    follow_up: bool = False
    error: Callable[[str], dict] = _error
    store: bool = True


def _mx_entries(key):
    return lambda au: (au.results.get(key) or {}).get("entries") or []


def _page_url(au):
    """Where the home page came from, which its relative addresses start at.
    4.1.54: the address itself, not only the name without www."""
    page = au.redirect.get("final_url") or au.redirect.get("final") or au.audit_domain
    return page if page.startswith("http") else f"https://{page}/"


def _generator_header(au):
    """The home page's X-Generator header, "" when it has none."""
    return getattr(au.redirect.get("_response"), "headers", {}).get("X-Generator") or ""


# The website checks that contact the site, which the old pool ran before
# any follow-up. The source-map fetches wait for them, so the site still
# gets the same requests at a time as before.
_SITE_CHECKS = ("tls", "tls_legacy", "cert_variant", "redirecting_cert", "http_version", "hsts", "http_redirect", "http_redirect_other",
                "http_redirect_typed", "server_header", "security_txt", "change_password", "gpc", "error_page", "cors",
                "www_apex_unified")

_redirected = lambda au: au.redirect.get("redirected")                              # noqa: E731
_other_org = lambda au: au.redirected_other_org                                    # noqa: E731
_has_body = lambda au: bool(au.body_html)                                          # noqa: E731
_resolvable = lambda au: not au.results.get("_unresolvable")                       # noqa: E731

COLLECTORS = (
    # ── Email, the typed domain (start with the home page fetch) ──
    Collector("spf", lambda au: _a.check_spf(au.domain)),
    Collector("dmarc", lambda au: _a.check_dmarc(au.domain)),
    Collector("mx", lambda au: _a.check_mx(au.domain)),
    Collector("mta_sts", lambda au: _a.check_mta_sts(au.domain)),
    Collector("tls_rpt", lambda au: _a.check_tls_rpt(au.domain)),
    Collector("bimi", lambda au: _a.check_bimi(au.domain)),
    Collector("dkim", lambda au: _a.check_dkim_common(au.domain)),
    Collector("mail_srv", lambda au: _a.check_mail_srv(au.domain)),
    Collector("ms_setup", lambda au: _a.check_ms_setup(au.domain)),                             # 4.1.56
    # Its mail servers, once MX is in.
    Collector("mta_sts_policy", lambda au: _a.check_mta_sts_policy(au.domain), needs=("mx",),
              when=lambda au: bool(_mx_entries("mx")(au)), error=_not_fetched),
    Collector("dane", lambda au: _a.check_dane(au.domain, _mx_entries("mx")(au)), needs=("mx",),
              when=lambda au: bool(_mx_entries("mx")(au)), deep_only=True),
    Collector("starttls_mx", lambda au: _a.check_starttls_mx(_mx_entries("mx")(au)), needs=("mx",),
              when=lambda au: bool(_mx_entries("mx")(au)), deep_only=True),
    Collector("mail_web", lambda au: _a.check_mail_web(au.results.get("starttls_mx")), needs=("starttls_mx",),                  # 4.1.62
              when=lambda au: _a.greets_as_exchange(au.results.get("starttls_mx")), deep_only=True, follow_up=True),
    Collector("mx_weak_tls", lambda au: _a.check_mx_weak_tls(_mx_entries("mx")(au)), needs=("mx",),
              when=lambda au: bool(_mx_entries("mx")(au)), deep_only=True),
    # ── DNS and routing of what was typed (start with the home page fetch) ──
    Collector("private_addrs", lambda au: _a.check_private_addresses(au.domain)),
    Collector("ns_health", lambda au: _a.check_ns_health(au.domain)),
    Collector("infra_routing", lambda au: _a.check_infra_routing(au.domain)),
    Collector("dangling_cname", lambda au: _a.check_dangling_cname(au.domain)),
    Collector("wildcard_dns", lambda au: _a.check_wildcard_dns(au.domain)),
    # ── The website and its domain, after the home page fetch ──
    Collector("ip_routing", lambda au: _a.check_ip_routing(au.audit_domain), needs=(REDIRECT,)),
    Collector("site_names", lambda au: _a.check_site_names(au.audit_domain), needs=(REDIRECT,)),   # 4.1.56
    Collector("dnssec", lambda au: _a.check_dnssec(au.audit_domain), needs=(REDIRECT,)),
    Collector("tls", lambda au: _a.check_tls(au.audit_domain), needs=(REDIRECT,)),
    Collector("tls_legacy", lambda au: _a.check_tls_legacy(au.audit_domain), needs=(REDIRECT,)),
    Collector("http_version", lambda au: _a.check_http_version(au.audit_domain, _cached_response=au.cached_resp),
              needs=(REDIRECT,)),
    Collector("hsts", lambda au: _a.check_hsts(au.audit_domain, _cached_response=au.cached_resp), needs=(REDIRECT,)),
    Collector("http_redirect", lambda au: _a.check_http_redirect(au.audit_domain), needs=(REDIRECT,)),
    Collector("http_redirect_other", lambda au: _a.check_http_redirect_other(au.audit_domain), needs=(REDIRECT,)),
    # 4.1.54: the name that was typed, when it leads to another organization's domain.
    Collector("http_redirect_typed", lambda au: _a.check_http_redirect(au.web_host), needs=(REDIRECT,), when=_other_org),
    Collector("server_header", lambda au: _a.check_server_header(au.audit_domain, _cached_response=au.cached_resp),
              needs=(REDIRECT,)),
    Collector("security_txt", lambda au: _a.check_security_txt(au.audit_domain), needs=(REDIRECT,)),
    Collector("change_password", lambda au: _a.check_change_password(au.audit_domain), needs=(REDIRECT,)),
    Collector("gpc", lambda au: _a.check_gpc(au.audit_domain), needs=(REDIRECT,)),
    Collector("error_page", lambda au: _a.check_error_page(au.audit_domain), needs=(REDIRECT,)),
    Collector("cors", lambda au: _a.check_cors(au.audit_domain), needs=(REDIRECT,)),
    Collector("caa", lambda au: _a.check_caa(au.audit_domain), needs=(REDIRECT,)),
    Collector("ns_soa", lambda au: _a.check_ns_soa(au.audit_domain), needs=(REDIRECT,)),
    Collector("https_rr", lambda au: _a.check_https_rr(au.audit_domain), needs=(REDIRECT,)),
    # Asks about what was typed, but fetches the site, so it waits for the fetch.
    Collector("www_apex_unified", lambda au: _a.check_www_apex_unification(au.domain, _cached_response=au.cached_resp),
              needs=(REDIRECT,)),
    # ── The redirect target's email, nameservers and routes ──
    *(Collector(f"redirect_target_{k}", (lambda fn: lambda au: fn(au.audit_domain))(fn), needs=(REDIRECT,),
                when=_redirected)
      for k, fn in (("spf", lambda d: _a.check_spf(d)), ("dmarc", lambda d: _a.check_dmarc(d)),
                    ("mx", lambda d: _a.check_mx(d)), ("mta_sts", lambda d: _a.check_mta_sts(d)),
                    ("tls_rpt", lambda d: _a.check_tls_rpt(d)), ("dkim", lambda d: _a.check_dkim_common(d)))),
    Collector("redirect_target_ns_health", lambda au: _a.check_ns_health(au.audit_domain), needs=(REDIRECT,),
              when=_other_org),
    Collector("redirect_target_infra_routing", lambda au: _a.check_infra_routing(au.audit_domain), needs=(REDIRECT,),
              when=_other_org),
    Collector("redirect_target_ms_setup", lambda au: _a.check_ms_setup(au.audit_domain), needs=(REDIRECT,), when=_other_org),
    # ── Steps on results already in (no network) ──
    Collector("csp_analysis", lambda au: _a.analyze_csp(
        (au.results.get("server_header") or {}).get("csp"),
        csp_report_only=bool((au.results.get("server_header") or {}).get("csp_report_only"))),
        needs=("server_header",), when=lambda au: not (au.results.get("server_header") or {}).get("error")),
    # 4.1.13: one more request for the home page, only when its CSP has a nonce.
    Collector("csp_nonce", lambda au: _a.check_csp_nonce(au.results.get("server_header")), needs=("server_header",),
              when=lambda au: bool(_a.csp_nonces((au.results.get("server_header") or {}).get("csp"))
                                   and not (au.results.get("server_header") or {}).get("bot_challenge")
                                   and not audit_checks.home_page_refused(au.results))),
    Collector("clock", lambda au: _a.check_clock_skew((au.results.get("server_header") or {}).get("date"),
                                                      (au.results.get("server_header") or {}).get("age")),
              needs=("server_header",)),
    Collector("cert_variant", lambda au: _a.check_cert_covers_variant(au.audit_domain), needs=(REDIRECT,)),
    # 4.1.24: only when the domain redirects to one that isn't its own www or bare form.
    Collector("redirecting_cert", lambda au: _a.check_redirecting_cert(au.domain), needs=(REDIRECT,),
              when=lambda au: _redirected(au) and au.audit_domain not in (au.domain, audit_checks.other_form(au.domain))),
    Collector("_unresolvable", lambda au: au.mark_unresolvable(), needs=("ip_routing", "mx"), store=False),
    Collector("_https_downgrade", lambda au: audit_checks.note_https_downgrade(au.results),
              needs=(REDIRECT, "http_redirect", "_unresolvable"), when=_resolvable, store=False),
    # ── Follow-ups ──
    Collector("unregistered_domains", lambda au: _a.check_unregistered_domains(au.results, au.domain),
              needs=("spf", "dmarc", "mx", "ns_health", "caa", "tls_rpt", "_unresolvable"),
              when=_resolvable, follow_up=True, error=_not_fetched),
    # These need only the home page, which a domain with no website doesn't have.
    Collector("versioned_libs", lambda au: _a.check_versioned_libraries(
        au.body_html, _generator_header(au), files=(au.results.get("site_files") or {}).get("libraries")),
              needs=(REDIRECT, "site_files"), when=_has_body, follow_up=True,
              error=lambda m: {"libraries": [], "any_eol": False, "error": m}),
    Collector("page_signals", lambda au: _a.check_page_security_signals(
        au.body_html, page_url=_page_url(au), audit_domain=au.audit_domain, page=au.page), needs=(REDIRECT,),
        when=_has_body, deep_only=True, follow_up=True, error=lambda m: {"parsed": False, "error": m}),
    # 4.1.35: the same reading of the page in a normal audit, for the Vendor
    # profile only: no request, and no check rates it.
    Collector("page_contents", lambda au: _a.check_page_security_signals(
        au.body_html, page_url=_page_url(au), audit_domain=au.audit_domain, page=au.page), needs=(REDIRECT,),
        when=lambda au: bool(au.body_html) and not au.deep, follow_up=True,
        error=lambda m: {"parsed": False, "error": m}),
    Collector("script_domains", lambda au: _a.check_script_domains(
        au.body_html, au.audit_domain, page=au.page, page_url=_page_url(au),
        csp=(au.results.get("server_header") or {}).get("csp")), needs=(REDIRECT, "server_header"), when=_has_body, deep_only=True, follow_up=True, error=_not_fetched),
    Collector("site_files", lambda au: _a.check_site_files(au.body_html, _page_url(au), page=au.page),        # 4.1.70
              needs=(REDIRECT, *_SITE_CHECKS), when=_has_body, deep_only=True, follow_up=True, error=_not_fetched),
    Collector("source_maps", lambda au: _a.check_source_maps(au.body_html, au.results.get("site_files")),
              needs=("site_files",), when=_has_body, deep_only=True, follow_up=True, error=_not_fetched),
    Collector("redirect_target_mta_sts_policy", lambda au: _a.check_mta_sts_policy(au.audit_domain),
              needs=("redirect_target_mx",), when=lambda au: bool(_mx_entries("redirect_target_mx")(au)),
              follow_up=True, error=_not_fetched),
    Collector("redirect_target_dane", lambda au: _a.check_dane(au.audit_domain, _mx_entries("redirect_target_mx")(au)),
              needs=("redirect_target_mx",), when=lambda au: bool(_mx_entries("redirect_target_mx")(au)),
              deep_only=True, follow_up=True),
    Collector("redirect_target_starttls_mx", lambda au: _a.check_starttls_mx(_mx_entries("redirect_target_mx")(au), late=True),
              needs=("redirect_target_mx",), when=lambda au: bool(_mx_entries("redirect_target_mx")(au)),
              deep_only=True, follow_up=True),
    # ── End of life, from the headers, error page and mail banners ──
    Collector("os_eol", lambda au: _a.check_os_eol(
        (au.results.get("server_header") or {}).get("server") or "", au.results.get("tls") or {},
        x_powered_by=(au.results.get("server_header") or {}).get("x_powered_by") or "",
        error_banner=(au.results.get("error_page") or {}).get("banner") or "",
        own_tls=audit_checks.tls_is_the_web_servers(au.results),                     # 4.1.50
        starttls_mx=au.results.get("starttls_mx"), ns_health=au.results.get("ns_health")),        # 4.1.69
        needs=("server_header", "tls", "error_page", "starttls_mx", "ns_health"),
        error=lambda m: {"os_findings": [], "any_eol": False, "tls_old_stack": False, "tls_signals": [], "error": m}),
    Collector("tech_eol", lambda au: _a.check_tech_eol(
        au.results.get("server_header") or {}, au.results.get("error_page") or {},
        starttls_mx=au.results.get("starttls_mx"), ns_health=au.results.get("ns_health"), mail_web=au.results.get("mail_web")),
        needs=("server_header", "error_page", "starttls_mx", "ns_health", "mail_web"),
        error=lambda m: {"techs": [], "any_eol": False, "error": m}),
    Collector("software_updates", lambda au: _a.check_software_updates(                                                     # 4.1.62
        au.results.get("tech_eol"), au.results.get("versioned_libs")), needs=("tech_eol", "versioned_libs"),
        error=lambda m: {"items": [], "error": m}),
)

# Steps that aren't checks: not timed in "Slowest checks", not counted in
# the partial-audit banner, never cut off by a deadline (they take no time).
_STEPS = {"csp_analysis", "clock", "_unresolvable", "_https_downgrade"}
# The old pool timed these two after the follow-ups, outside both pools.
_AFTER = {"os_eol", "tech_eol", "software_updates"}
# Jobs the waiting page lists as soon as MX answers with hosts, before MX is
# marked done, so the email line doesn't tick and then reopen.
_PLAN_ON = {"mx": ("mta_sts_policy", "dane", "starttls_mx", "mx_weak_tls"),
            "redirect_target_mx": ("redirect_target_mta_sts_policy", "redirect_target_dane",
                                   "redirect_target_starttls_mx")}


class _Audit:
    """What the collectors read: the names, the home page and the results."""

    def __init__(self, domain, deep):
        self.domain = domain
        self.deep = deep
        self.web_host = domain
        self.audit_domain = None
        self.redirect: dict = {}
        self.redirected_other_org = False
        self.cached_resp = None
        self.body_html = ""
        self.results: dict = {}
        self._page = None
        self._page_lock = threading.Lock()

    @property
    def page(self):
        """3.8.3: the home page parsed once, on first use, for the page
        analysis, the script source domains and the source maps."""
        with self._page_lock:
            if self._page is None:
                self._page = audit_checks.parse_page(self.body_html)
            return self._page

    def mark_unresolvable(self):
        ipr = self.results.get("ip_routing", {}) or {}
        mx_r = self.results.get("mx", {}) or {}
        has_mx = bool(mx_r.get("entries")) and not mx_r.get("null_mx")
        if not ipr.get("v4", {}).get("address") and not ipr.get("v6", {}).get("address") and not has_mx:
            self.results["_unresolvable"] = True


def run_audit(domain: str, *, ssl_active: bool = False) -> dict:
    """audit.run_audit, with the declared collectors on one scheduler."""
    progress = _a._progress
    domain = _a.normalize_domain(domain)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    deep = audit_checks.is_deep()
    flags = [f for f, on in (("--deep", deep), ("--ssl", ssl_active)) if on]
    log.info("Running checks for %s...%s", domain, f"  [{' '.join(flags)}]" if flags else "")

    au = _Audit(domain, deep)
    check_timings: dict = {}
    scan_t0 = time.monotonic()
    audit_checks.clear_slow_site()
    transcript.start()                  # 4.1.21

    # A domain with no address of its own, but a www form that has one: the
    # website checks go to the www form (the email checks stay on the domain).
    www_fallback = False
    if not domain.startswith("www.") and audit_checks._has_a_or_aaaa(domain) is False:
        if audit_checks._has_a_or_aaaa("www." + domain) is True:
            au.web_host, www_fallback = "www." + domain, True
            log.warning("%s has no A/AAAA — routing web/TLS checks at %s (email checks still target %s)",
                        domain, au.web_host, domain)

    body_cap = audit_checks._DEEP_BODY_SNIFF_BYTES if deep else audit_checks._BODY_SNIFF_BYTES
    watched = _a._site_hosts(au.web_host)
    audit_checks.watch_site(watched, reset=True)
    audit_checks.set_own_names([domain, au.web_host], reset=True)

    # ── The scheduler's state ──
    active = [c for c in COLLECTORS if deep or not c.deep_only]
    by_key = {c.key: c for c in active}
    lock = threading.Lock()
    finished: set = set()              # keys whose result (or skip) is in
    dropped: set = set()               # keys whose `when` said no
    started: dict = {}                 # future -> key
    closed = threading.Event()
    pool = ThreadPoolExecutor(max_workers=len(active))
    pool_t0 = None                     # set after the home page fetch

    def _timed(c):
        """Run one job on a pool thread, record its result, and start what
        that unblocks right away (3.8.1: not only when the calling thread
        next looks, which it doesn't during the home page fetch)."""
        t0 = time.monotonic()
        quiet = c.key in _STEPS or c.key in _AFTER      # the waiting page never listed these
        if not quiet:
            progress.start(c.key)
        res = exc = None
        try:
            res = c.run(au)
            if c.key in _PLAN_ON and (res or {}).get("entries"):
                progress.plan([k for k in _PLAN_ON[c.key] if k in by_key])
        except Exception as e:                              # noqa: BLE001
            exc = e
        elapsed = time.monotonic() - t0
        with lock:
            if c.key not in finished and not closed.is_set():   # not cut off by a deadline
                if c.key not in _STEPS:
                    check_timings[c.key] = round(elapsed, 3)
                if exc is not None:
                    au.results[c.key] = c.error(str(exc))
                elif c.store:
                    au.results[c.key] = res
                finished.add(c.key)
        if not quiet:
            progress.done(c.key)
        _schedule()

    def _in(key):
        """Whether `key`'s result is in, for a job that needs it."""
        if key == REDIRECT:
            return pool_t0 is not None
        return key in finished or key in dropped or key not in by_key

    def _schedule():
        """Start every job whose needs are in; drop those whose `when` says no."""
        newly = []
        with lock:
            if closed.is_set():
                return
            waiting = [c for c in active if c.key not in finished and c.key not in dropped
                       and c.key not in started.values()]
            for c in waiting:
                if not all(_in(n) for n in c.needs):
                    continue
                if c.when is not None and not c.when(au):
                    dropped.add(c.key)
                    newly.append(None)
                    continue
                started[pool.submit(_timed, c)] = c.key
                newly.append(c.key)
        if None in newly:
            _schedule()                 # a dropped job may be what another needs

    # The waiting page lists every check known to run now; the mail-server,
    # redirect-target and follow-up checks join it once they're known.
    progress.plan([c.key for c in active if not c.needs and c.key not in _STEPS] +
                  [c.key for c in active if c.needs == (REDIRECT,) and c.when is None and not c.follow_up
                   and c.key not in _STEPS], "pool")
    _schedule()

    # ── The home page fetch, on this thread ──
    progress.start("redirect")
    t = time.monotonic()
    try:
        redirect = audit_checks._run_with_hard_timeout(
            lambda: _a.check_redirect(au.web_host, body_cap=body_cap), timeout=_REDIRECT_HARD_TIMEOUT_S)
    except TimeoutError:
        log.warning("redirect-check hard timeout (%ds) for %s — proceeding without redirect/body data",
                    _REDIRECT_HARD_TIMEOUT_S, au.web_host)
        redirect = {
            "redirected": False, "final": au.web_host, "first_hop_url": None,
            "elapsed_ms": _REDIRECT_HARD_TIMEOUT_S * 1000.0, "body_truncated": False,
            "body_cap_used": body_cap, "body_looks_like_html": False,
            "error": f"redirect-check timed out after {_REDIRECT_HARD_TIMEOUT_S}s (host did not respond)",
        }
    except BaseException:
        with lock:
            closed.set()
            pool.shutdown(wait=False, cancel_futures=True)
        raise
    check_timings["redirect"] = round(time.monotonic() - t, 3)
    progress.done("redirect")
    if www_fallback:
        redirect["www_fallback"] = True
        redirect["www_fallback_host"] = au.web_host

    audit_domain = redirect["final"] if redirect["redirected"] else au.web_host
    watched |= _a._site_hosts(audit_domain)
    audit_checks.watch_site(watched)
    audit_checks.set_own_names([audit_domain])
    if redirect["redirected"]:
        log.warning("%s redirects to %s — email audited for both domains, web/TLS checks against redirect target",
                    au.web_host, audit_domain)
    cached_resp = redirect.pop("_response", None)
    if (redirect.get("elapsed_ms") or 0) >= audit_checks.SLOW_SITE_AFTER_MS:
        names = _a._site_hosts(domain, au.web_host, audit_domain)
        audit_checks.set_slow_site(names)
        redirect["slow_site"] = True
        log.info("%s answered in %.0f ms: at most %d requests at a time to %s",
                 au.web_host, redirect["elapsed_ms"], audit_checks.SLOW_SITE_IN_FLIGHT, ", ".join(sorted(names)))

    org = lambda name: audit_checks._org_domain(name) or name                            # noqa: E731
    body = getattr(cached_resp, "_body_chunk", b"") if cached_resp is not None else b""
    au.audit_domain, au.redirect, au.cached_resp = audit_domain, redirect, cached_resp
    au.body_html = body.decode("utf-8", errors="replace") if body else ""
    au.redirected_other_org = bool(redirect["redirected"]) and org(audit_domain) != org(domain)
    with lock:
        au.results.update({"redirect": redirect, "_audit_domain": audit_domain, "_deep_mode": deep})
        pool_t0 = time.monotonic()
    progress.plan([f"redirect_target_{k}" for k in ("spf", "dmarc", "mx", "mta_sts", "tls_rpt", "dkim")]
                  if redirect["redirected"] else [])
    progress.plan(["redirect_target_ns_health", "redirect_target_infra_routing", "http_redirect_typed",
                   "redirect_target_ms_setup"] if au.redirected_other_org else [])

    # ── Run until every job is in, or the deadlines pass ──
    # Checks: AUDIT_WALL_DEADLINE_S from the end of the home page fetch, as
    # before. Follow-ups: half that again, counted from when the last check
    # finished (the old pool started them then).
    deadline = pool_t0 + _a.AUDIT_WALL_DEADLINE_S
    follow_budget = max(3, _a.AUDIT_WALL_DEADLINE_S // 2)
    checks_done_at = None
    partial = None
    planned: set = set()

    try:
        _schedule()
        while True:
            with lock:
                pending = [f for f, k in started.items() if k not in finished]
                waiting = [c for c in active if c.key not in finished and c.key not in dropped]
                begun = list(started.values())
            # Note the checks now known to run (some may already be done).
            new = [k for k in begun if k not in planned and k not in _STEPS and k not in _AFTER]
            if new:
                planned.update(new)
                progress.plan(new)
            checks_left = [c for c in waiting if not c.follow_up and c.key not in _STEPS and c.key not in _AFTER]
            if checks_done_at is None and not checks_left:
                checks_done_at = time.monotonic()
                check_timings["_pool_wall"] = round(checks_done_at - pool_t0, 3)
                progress.plan([], "post")
            if not pending:
                if not waiting:
                    break
                _schedule()             # nothing running, but something may now start
                with lock:
                    if not [k for k in started.values() if k not in finished]:
                        break           # what's left can never start
                continue
            limit = deadline if checks_done_at is None else checks_done_at + follow_budget
            done, _ = wait(pending, timeout=max(0.0, limit - time.monotonic()), return_when=FIRST_COMPLETED)
            if done:
                continue                # each job recorded itself and started what it unblocks
            # A deadline passed: what's still running is skipped.
            follow = checks_done_at is not None
            # The checks' deadline cuts off checks; a follow-up that started
            # early keeps its own budget, as it would have in the old pool.
            with lock:
                unfinished = [k for k in started.values() if k not in finished
                              and (follow or not (by_key[k].follow_up or k in _AFTER))]
            budget = follow_budget if follow else _a.AUDIT_WALL_DEADLINE_S
            text = (f"Skipped: post-pool deadline ({budget}s) reached" if follow
                    else f"Skipped: audit deadline ({budget}s) reached")
            with lock:
                for key in unfinished:
                    au.results[key] = {"error": text}
                    check_timings[key] = budget
                    finished.add(key)
            counted = [k for k in unfinished if k not in _STEPS and k not in _AFTER]
            if counted and partial is None:
                total = len([k for k in started.values() if k not in _STEPS and k not in _AFTER
                             and by_key[k].follow_up == follow])
                partial = _a._partial_reason(counted, total, budget, follow_up=follow)
                log.warning("%s deadline exceeded for %s: %d unfinished: %s", "post-pool" if follow else "audit",
                            domain, len(counted), ", ".join(sorted(counted)))
            if follow:
                break
            checks_done_at = time.monotonic()           # the follow-ups get their budget from here
            check_timings["_pool_wall"] = round(checks_done_at - pool_t0, 3)
            progress.plan([], "post")
            _schedule()
    finally:
        with lock:
            closed.set()
            pool.shutdown(wait=False, cancel_futures=True)

    results = au.results
    results["connection_reliability"] = audit_checks.connection_reliability(audit_checks.take_site_requests(watched))
    clock = audit_checks.take_site_clock(watched)                                   # 4.1.82
    if results.get("clock"):
        results["clock"] = audit_checks.settle_clock(results["clock"], clock)
    results["transcript"] = transcript.take(domain, audit_domain, results)
    scan_elapsed = round(time.monotonic() - scan_t0, 3)
    results["_scan"] = {
        "elapsed_s": scan_elapsed, "check_timings": check_timings, "deep": deep, "version": _a.__version__,
        "auditor_ipv6": _a.auditor_has_ipv6(), "cache": audit_checks.cache_use(),
    }
    # 3.9.0: a result that doesn't follow its declaration in schema.py.
    for problem in schema.problems(results):
        log.warning("%s: result shape: %s", domain, problem)
    log.info("done %s (%.1fs)", domain, scan_elapsed)
    if partial is not None:
        results["_partial"] = True
        results["_partial_reason"] = partial
    ipr = results.get("ip_routing", {})
    if ipr.get("v4", {}).get("error") == "no A record" and ipr.get("v6", {}).get("error") == "no AAAA record":
        results["_no_web_note"] = _no_web_note(bool(results.get("mx", {}).get("entries"))
                                               and not results.get("mx", {}).get("error"))
    return {"domain": domain, "audit_domain": audit_domain, "results": results, "timestamp": timestamp}


_REDIRECT_HARD_TIMEOUT_S = 8


def _no_web_note(mx_present):
    if mx_present:
        return ("This domain has no A or AAAA record — no web server to audit. "
                "It does have MX records, so it's configured for mail only "
                "(e.g. a mail-receiving subdomain). Email, DNS, and mail-"
                "transport checks were run; website checks (TLS, HTTP, "
                "security headers) were skipped as not applicable.")
    return ("This domain has no A or AAAA record — there is no web server "
            "to audit. DNS-level checks were run; website checks (TLS, "
            "HTTP, security headers) were skipped as not applicable.")
