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
import re
import time
import traceback
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

import idna


# Wall-clock budget for a single audit. If the checks haven't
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
# The checks the scheduler calls, looked up here when it runs them, so a
# test can replace one with mock.patch.object(audit, "check_spf", ...).
from .audit_checks import (  # noqa: F401
    analyze_csp,
    check_caa,
    check_cert_covers_variant,
    check_redirecting_cert,
    check_clock_skew,
    check_cors,
    check_csp_nonce,
    csp_nonces,
    check_dane,
    check_dkim_common,
    check_http_redirect_other,
    check_mail_srv,
    check_ms_setup,
    check_site_names,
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
    check_mail_web,
    check_mx_weak_tls,
    check_software_updates,
    greets_as_exchange,
    check_unregistered_domains,
    check_site_files,
    check_source_maps,
    check_tls,
    check_tls_legacy,
    check_tls_rpt,
    check_tech_eol,
    check_versioned_libraries,
    check_wildcard_dns,
    check_www_apex_unification,
)

from . import __version__  # noqa: E402,F401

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
    "tls": "TLS connection", "tls_legacy": "legacy TLS probes",
    "cert_variant": "certificate on the other form of the name", "hsts": "HSTS",
    "redirecting_cert": "certificate of the redirecting domain",
    "server_header": "home page headers", "redirect": "redirect check", "http_redirect": "HTTP redirect",
    "http_redirect_other": "HTTP redirect on the other form of the name",
    "http_redirect_typed": "HTTP redirect on the name that redirects",
    "security_txt": "security.txt", "error_page": "error page", "cors": "CORS", "http_version": "HTTP version",
    "dnssec": "DNSSEC", "ns_soa": "nameservers", "ns_health": "nameserver health", "caa": "CAA",
    "spf": "SPF", "dmarc": "DMARC", "mx": "MX", "dkim": "DKIM", "mta_sts": "MTA-STS", "tls_rpt": "TLS-RPT",
    "bimi": "BIMI", "dangling_cname": "dangling CNAME", "https_rr": "HTTPS DNS record", "wildcard_dns": "wildcard DNS",
    "mta_sts_policy": "MTA-STS policy", "dane": "DANE", "starttls_mx": "STARTTLS on MX",
    "page_signals": "page analysis", "page_contents": "page contents", "script_domains": "domains the page uses",
    "unregistered_domains": "unregistered domains", "site_files": "the site's own files", "source_maps": "source maps",       # 3.5.90
    "mx_weak_tls": "mail server legacy TLS", "mail_web": "mail server software version",
    "versioned_libs": "library versions", "ssllabs": "SSL Labs",
}
_UPSTREAM_JOBS = {"ip_routing", "infra_routing", "ssllabs"}
_MAIL_PROBE_JOBS = {"starttls_mx", "redirect_target_starttls_mx", "mx_weak_tls", "mail_web"}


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

def _email_domain(raw: str) -> str | None:
    """4.1.14: the part after the @ when `raw` is one email address, else None.

    Takes a bare address, a mailto: link and "Name <address>". Text with more
    than one address is left alone, so it's refused instead of one address
    being picked, and so is a web address with an @ in its path
    (medium.com/@name)."""
    s = raw.strip()
    if "@" not in s or "://" in s:
        return None
    if s.lower().startswith("mailto:"):
        s = s[7:].split("?", 1)[0]
    m = re.search(r"<([^<>\s]+)>[\s,;.]*$", s)
    if m:
        if "@" in s[:m.start()]:
            return None
        s = m.group(1)
    s = s.strip().rstrip(",;.")
    if re.search(r"[\s,;<>]", s):
        return None
    before_path = re.split(r"[/?#]", s, maxsplit=1)[0]
    if "@" not in before_path and "." in before_path:
        return None
    return s.rsplit("@", 1)[-1] or None


def normalize_domain(raw: str) -> str:
    """Convert a URL or messy input into a bare ASCII (Punycode) domain name.

    Examples:
      https://www.co.sample.or.us/foo/bar  →  co.sample.or.us
      https://例え.jp                    →  xn--r8jz45g.jp
      WWW.EXAMPLE.com.                   →  example.com
      sam.spade@example.com              →  example.com    (4.1.14)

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
    raw = _email_domain(raw) or raw
    typed_url = "://" in raw
    if not typed_url:
        raw = "https://" + raw
    parsed = urlparse(raw)
    domain = parsed.netloc.lower()
    if typed_url:
        domain = domain.rsplit("@", 1)[-1]      # 4.1.14: https://name@example.com/ is example.com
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
    # 3.8.2: the declared collectors on one scheduler (scheduler.py) run every
    # audit; the old hand-wired pool that was here is gone.
    return _scheduler.run_audit(domain, ssl_active=ssl_active)


# ── Safe wrapper: classifies failures into the unified error envelope ────────

def input_problem(name: str) -> str | None:
    """4.1.20: why `name` (from normalize_domain) isn't a domain to audit, or
    None. The website and the command line both ask this."""
    if re.search(r"[@\s,;<>]", name):
        return "Please enter one domain or one email address (e.g. example.com)."
    if "." not in name:
        return "Please enter a full domain name (e.g. example.com)."
    return None


def unresolved(results: dict, name: str) -> tuple[str, str] | None:
    """4.1.20: (kind, message) when an audit found nothing at `name` to rate,
    else None: "resolution" when DNS says it has no address and no mail
    server, "lookup_failed" when DNS didn't answer. Its results must not be
    rated: every missing record would count against a domain that may not
    exist."""
    if not results.get("_unresolvable"):
        return None
    if audit_checks.lookups_unanswered(results):
        return "lookup_failed", audit_checks.lookup_failed_message(name)
    return "resolution", f"{name} did not resolve to any IPv4 or IPv6 address."


class _ValidationError(Exception):
    """Internal marker — input failed normalization or basic shape checks."""


class _NothingThereError(Exception):
    """Internal marker — nothing to rate: (kind, message) from unresolved()."""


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
      "lookup_failed" — the DNS lookups failed or timed out, so it isn't
                      known whether the domain resolves (4.1.16)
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
        nothing = unresolved(outcome["results"], normalized)
        if nothing:
            raise _NothingThereError(*nothing)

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
    except _NothingThereError as exc:
        kind, message = exc.args
        return _err_envelope(
            original_input, started_iso, started_mono,
            kind=kind, message=message, detail=None,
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
