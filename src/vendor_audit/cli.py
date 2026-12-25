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
vendor_audit.cli — the vendor-audit command: arguments, single and bulk
runs, SSL Labs, and the terminal, CSV, Markdown and JSON outputs.

ARCHITECTURE.md describes how the modules fit together.

VERSIONING
----------
One MAJOR.MINOR.BUGFIX number, shown by --version. It is written once, as
__version__ in __init__.py; tools/build_rubric.py copies it to rubric.json,
and a rubric.json with another number refuses to run.

    BUGFIX   bug fixes, doc and help-text edits, wording.
    MINOR    new checks, flags or features; rating fixes.
    MAJOR    breaking changes: a changed result schema (schema.py), CSV
             columns, removed flags or changed CLI meaning.

The EOL data files (library_eol.json, os_eol.json) carry their own
_verified_on dates and are updated separately.

Usage:
    vendor-audit example.com
    vendor-audit example.com --json
    vendor-audit example.com --deep
    vendor-audit example.com --report
    vendor-audit example.com --outcsv out.csv
    vendor-audit --file domains.txt --outcsv results.csv --report reports/
    vendor-audit example.com --ssl you@yourorg.com
    vendor-audit --compare before.json after.json

Exit codes:
    0 — ran (what the domain's checks found doesn't change it)
    1 — hard failure: bad arguments, missing file, startup error

Needs Python 3.14 or later; dependencies are in pyproject.toml.
"""
from __future__ import annotations

from . import __version__  # noqa: E402,F401

import os
import sys
import csv
import json
import time
import random
import argparse
import ipaddress
import logging
import threading
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor

# ── Dependency check (must run BEFORE importing audit_checks) ─────────────────
# audit_checks imports dnspython/requests/httpx/tldextract at module level, so
# if any of those are missing we want a friendly install message rather than
# a raw ImportError. We do this check by attempting each import here first.

_MISSING = []
try:
    import dns.resolver  # noqa: F401
    import dns.message   # noqa: F401
    import dns.query     # noqa: F401
    import dns.rdatatype # noqa: F401
    import dns.flags     # noqa: F401
    import dns.exception # noqa: F401
except ImportError:
    _MISSING.append("dnspython")

try:
    import httpx  # noqa: F401
    try:
        import h2  # noqa: F401
    except ImportError:
        _MISSING.append("httpx[http2]")
except ImportError:
    _MISSING.append("httpx[http2]")

try:
    import tldextract  # noqa: F401
except ImportError:
    _MISSING.append("tldextract")

try:
    import idna  # noqa: F401
except ImportError:
    _MISSING.append("idna")

if _MISSING:
    print("[!] Missing dependencies. Install with:\n")
    for dep in _MISSING:
        # Square brackets need quoting in zsh/bash to suppress glob expansion.
        quoted = f"'{dep}'" if "[" in dep else dep
        print(f"    pip install {quoted}")
    print()
    sys.exit(1)

# Now safe to import the rest of the package
from . import audit_checks
from . import audit  # extracted run_audit, normalize_domain, safe_run_audit
from .audit_checks import set_dns_server, set_http_timeout, set_deep
from .audit_render import (
    render, results_to_csv_row, error_csv_row, CSV_FIELDS,
    BOLD, GREY, RED, GREEN, YELLOW, CYAN, RESET, c,
)

# ── Cross-module version sanity check ─────────────────────────────────────────
# All four files (this one, audit_checks, audit_render, rubric.json)
# carry their own version. If they're out of sync — usually because someone
# updated one file but not the others — fail loudly at startup rather than
# producing subtly wrong scores.

from . import audit_render  # for version check
from . import audit_txt_report  # for version check
from .report import Report  # 3.7.0: one Report per audit, for every output
_RUBRIC_VERSION = audit_checks.RUBRIC.get("rubric_version", "?")
_VERSIONS = {
    "cli.py":               __version__,
    "audit.py":             audit.__version__,
    "audit_checks.py":      audit_checks.__version__,
    "audit_render.py":      audit_render.__version__,
    "audit_txt_report.py":  audit_txt_report.__version__,
    "rubric.json":          _RUBRIC_VERSION,
}
if len(set(_VERSIONS.values())) > 1:
    print("[!] Version mismatch across audit modules:")
    for name, ver in _VERSIONS.items():
        print(f"      {name:<24}  {ver}")
    print("\n  All five components must carry the same version. Refusing to run with mismatched components.")
    sys.exit(1)


# ── Bulk-mode defaults ────────────────────────────────────────────────────────

DOMAIN_WORKERS = 10  # domains audited concurrently; all checks are I/O-bound

# Score-percentage thresholds for colorizing the per-domain bulk progress
# line. Same thresholds the terminal report's score panel uses (lives in
# audit_render as _SCORE_GREEN/_SCORE_YELLOW). We read directly from the
# rubric here rather than importing the underscore-prefixed constants from
# audit_render — the rubric is the source of truth, audit_render is just
# another consumer.


# Sentinel used by argparse when --outcsv is passed without a value. Resolved
# by _resolve_outcsv() into a real filename.
_OUTCSV_AUTO_SENTINEL = "__AUTO__"

# Default output directory for auto-named CSV and TXT reports. Created on
# first auto-name; ignored when the user passes an explicit path. Keeping
# generated files out of the project root makes batch runs cleaner.
_DEFAULT_REPORTS_DIR = "reports"


def _ensure_reports_dir() -> str:
    """Create the default reports directory if it doesn't exist and return
    its path. Used by both auto-name helpers below."""
    os.makedirs(_DEFAULT_REPORTS_DIR, exist_ok=True)
    return _DEFAULT_REPORTS_DIR


def _auto_outcsv_name() -> str:
    """Generate a timestamped path for auto-named CSVs, inside ./reports/.

    Format: reports/vendor_audit_2026-04-26T13-42-09.csv (ISO 8601 date +
    'T' separator + dash-separated time; no colons since some filesystems
    and shells dislike them). Local time, since CSVs are typically reviewed
    by an operator on the same machine that produced them.
    """
    fname = datetime.now().strftime("vendor_audit_%Y-%m-%dT%H-%M-%S.csv")
    return os.path.join(_ensure_reports_dir(), fname)


def _resolve_outcsv(value):
    """Map an argparse --outcsv value to a final filename or None.

    value is one of:
      None                         → user did not pass --outcsv            → None
      _OUTCSV_AUTO_SENTINEL        → user passed bare --outcsv             → auto-named
      directory-shaped str         → existing dir, or trailing /\\         → auto-named inside it
      str (anything else)          → user passed an explicit path          → that path
    """
    if value is None:
        return None
    if value == _OUTCSV_AUTO_SENTINEL:
        return _auto_outcsv_name()
    # Directory case: trailing separator or pre-existing directory means
    # "put an auto-named file in here", not "use this literal string as a
    # filename" (which would fail on Windows with [Errno 22] Invalid argument).
    if value.endswith(("/", "\\")) or os.path.isdir(value):
        os.makedirs(value, exist_ok=True)
        # Just the bare filename — caller specified the directory, so we
        # do NOT use _auto_outcsv_name() here (it would prefix ./reports/).
        fname = datetime.now().strftime("vendor_audit_%Y-%m-%dT%H-%M-%S.csv")
        return os.path.join(value, fname)
    return value


# Same sentinel mechanism for --report (text technical report). Auto-name
# is "<domain>_<ISO-with-time>.md" — domain-keyed rather than
# vendor_audit-prefixed because the report is single-domain by design,
# so the filename should lead with the domain it describes.
_REPORT_AUTO_SENTINEL = "__AUTO__"


def _auto_report_name(domain, in_default_dir: bool = True):
    """Return a default --report path (or filename) for the given domain.

    Uses the same ISO-with-time format as the CSV auto-naming so timestamps
    sort lexicographically and a CSV + report pair from the same scan sit next
    to each other in a directory listing.

    in_default_dir=True   → returns reports/<domain>_<ISO>.md and creates
                            the dir. New auto-naming default.
    in_default_dir=False  → returns just <domain>_<ISO>.md (bare filename) —
                            for callers that already have a destination
                            directory in hand: bulk mode with an explicit
                            --report DIR, or the directory-shaped path
                            branch in _resolve_report.
    """
    safe_domain = domain.replace("/", "_").replace("\\", "_")
    fname = datetime.now().strftime(f"{safe_domain}_%Y-%m-%dT%H-%M-%S.md")
    if in_default_dir:
        return os.path.join(_ensure_reports_dir(), fname)
    return fname


def _resolve_report(value, domain):
    """Map an argparse --report value to a final filename or None.
    Mirrors _resolve_outcsv but needs the domain for auto-naming.

    Directory-shaped values (existing directory, or string with a trailing
    / or \\) are treated as "auto-name a file inside this directory" —
    needed because os.fdopen on a path ending in a separator fails with
    [Errno 22] on Windows.
    """
    if value is None:
        return None
    if value == _REPORT_AUTO_SENTINEL:
        return _auto_report_name(domain)
    if value.endswith(("/", "\\")) or os.path.isdir(value):
        os.makedirs(value, exist_ok=True)
        return os.path.join(value, _auto_report_name(domain, in_default_dir=False))
    return value


# ── Thread-safe print + timestamp + logging bridge ────────────────────────────

_print_lock = threading.Lock()


class _CliLogHandler(logging.Handler):
    """Logging handler that mimics _tprint() output: timestamped, colored
    by severity, and thread-locked using the same lock as _tprint() so that
    log records and direct _tprint() calls never interleave.

    The audit module (vendor_audit.audit) emits its progress via
    logging.getLogger("vendor_audit.audit"); this handler is what makes
    those messages show up on the terminal in the same style as the rest
    of the CLI's output.
    """

    _LEVEL_COLOR = {
        logging.DEBUG:    GREY,
        logging.INFO:     "",      # default terminal color
        logging.WARNING:  YELLOW,
        logging.ERROR:    RED,
        logging.CRITICAL: RED,
    }

    def emit(self, record):
        try:
            ts = datetime.now().strftime("%H:%M:%S")
            color = self._LEVEL_COLOR.get(record.levelno, "")
            msg = record.getMessage()
            line = f"{c(GREY, ts)}  {color}{msg}{RESET if color else ''}"
            with _print_lock:
                print(line, file=sys.stderr)
        except Exception:
            self.handleError(record)


def _install_audit_logging():
    """Wire the audit module's logger to the CLI's terminal output.

    Idempotent: safe to call more than once (won't add duplicate handlers).
    The web layer never calls this; logging stays unconfigured there and
    audit messages are silently dropped by Python's lastResort handler.
    """
    audit_log = logging.getLogger("vendor_audit.audit")
    if any(isinstance(h, _CliLogHandler) for h in audit_log.handlers):
        return
    audit_log.addHandler(_CliLogHandler())
    audit_log.setLevel(logging.INFO)
    audit_log.propagate = False  # don't double-print via root


def _tprint(*args, **kwargs):
    """Print with a lock so parallel domain output doesn't interleave.
    Prefixes each line with a HH:MM:SS timestamp for timing diagnostics.

    Used by the rest of the CLI (SSL Labs polling, bulk-mode progress,
    main()'s top-of-output banner). The audit module emits its own
    progress through logging, which the _CliLogHandler above merges into
    the same output stream using the same lock.
    """
    ts = datetime.now().strftime("%H:%M:%S")
    with _print_lock:
        if args and isinstance(args[0], str):
            print(f"{c(GREY, ts)}  {args[0]}", *args[1:], **kwargs)
        else:
            print(f"{c(GREY, ts)} ", *args, **kwargs)


# ── SSL Labs integration ──────────────────────────────────────────────────────

_SSLLABS_BASE     = "https://api.ssllabs.com/api/v4"
_SSL_BACKOFF_SECS = 60   # seconds to wait after a 429 before retrying
_SSL_MAX_WAIT_SECS = 1800   # 4.1.20: then the audit goes on without a grade


class SslLabsRateLimitError(RuntimeError):
    """Raised when SSL Labs returns HTTP 429 Too Many Requests."""


def _ssllabs_call(path, email=None, params=None, method="GET", json_body=None, timeout=60):
    """Make a request to the SSL Labs API v4.

    Per the API docs:
      - All calls use GET except /register, which must use POST.
      - The registered email is passed as an HTTP header (not a query param)
        and is mandatory for analyze and getEndpointData.
      - Content-Type: application/json is only sent on POST requests.

    timeout is intentionally 60 s rather than the configured per-op timeout —
    SSL Labs responses can be slow (the server queues assessments and may
    take many seconds to reply), so the tighter per-operation timeout used
    for domain checks would produce false 'API unreachable' errors here.

    Raises RuntimeError on known error codes (400, 429, 441, 500, 503, 529).
    Returns (data, response_headers).
    """
    url = f"{_SSLLABS_BASE}/{path}"

    if method == "POST":
        headers = {"Content-Type": "application/json"}
        if email:
            headers["email"] = email
        kwargs = {"headers": headers, "json": json_body or {}}
    else:
        headers = {}
        if email:
            headers["email"] = email
        kwargs = {"headers": headers, "params": params or {}}
    # 3.5.7: read under the API size cap, like every other fetch, with
    # this call's own (long) time limit for the body too.
    with httpx.Client(timeout=timeout, headers={"User-Agent": audit_checks.USER_AGENT}) as client:
        resp = audit_checks._request_capped(client, method, url,
                                            max_bytes=audit_checks._API_MAX_BYTES,
                                            budget_s=timeout, **kwargs)

    if resp.status_code == 400:
        try:
            errs = resp.json().get("errors", [])
            detail = "; ".join(f"{e.get('field','?')}: {e.get('message','?')}" for e in errs)
        except Exception:
            detail = resp.text
        raise RuntimeError(f"SSL Labs returned 400 Bad Request — {detail}")
    if resp.status_code == 429:
        raise SslLabsRateLimitError(
            "SSL Labs returned 429 Too Many Requests."
        )
    if resp.status_code == 441:
        raise RuntimeError(
            "SSL Labs returned 441 Unauthorized — register your email first with --sslregistration."
        )
    if resp.status_code == 500:
        raise RuntimeError(
            "SSL Labs returned 500 Internal Server Error — the assessment has been marked as flawed; "
            "you may retry, but if 500s persist, stop and try again later."
        )
    if resp.status_code == 503:
        raise RuntimeError(
            "SSL Labs returned 503 Service Unavailable (maintenance) — wait ~15 minutes then retry."
        )
    if resp.status_code == 529:
        raise RuntimeError(
            "SSL Labs returned 529 Overloaded — wait 15-30 minutes then retry."
        )

    resp.raise_for_status()
    return resp.json(), resp.headers


def cmd_sslregistration():
    """Interactive SSL Labs API registration flow.

    Prompts for first name, last name, email, and organisation, shows a
    confirmation, then POSTs to /register.
    """
    print(f"\n{c(BOLD+CYAN, '━'*56)}")
    print(c(BOLD, "  SSL Labs API Registration"))
    print(f"{c(BOLD+CYAN, '━'*56)}")
    print(c(GREY, "  One-time registration required before using --ssl."))
    print(c(GREY, "  Use a non-free-email-service address (no Gmail, Yahoo, etc.)."))
    print()

    def _prompt(label, required=True):
        while True:
            val = input(f"  {label}: ").strip()
            if val:
                return val
            if not required:
                return ""
            print(f"  {c(RED, '✘')} {label} is required.")

    first_name   = _prompt("First name")
    last_name    = _prompt("Last name")
    email        = _prompt("Email (organisation address)")
    organisation = _prompt("Organisation")

    print()
    print(c(BOLD, "  Confirm registration details:"))
    print(f"    Name:         {first_name} {last_name}")
    print(f"    Email:        {email}")
    print(f"    Organisation: {organisation}")
    print()

    confirm = input("  Submit? [y/N]: ").strip().lower()
    if confirm != "y":
        print(c(YELLOW, "\n  Registration cancelled."))
        return

    print()
    print(c(GREY, "  Submitting registration to SSL Labs…"))

    try:
        data, _ = _ssllabs_call(
            "register",
            method="POST",
            json_body={
                "firstName":    first_name,
                "lastName":     last_name,
                "email":        email,
                "organization": organisation,
            },
        )
        reg_status  = data.get("status", "")
        reg_message = data.get("message", "")

        if reg_status == "failure" or (reg_status and reg_status != "success"):
            print(c(RED, f"\n  ✘ Registration rejected by SSL Labs: {reg_message or reg_status}"))
            return

        print(c(GREEN, "\n  ✔ Registration accepted."))
        if reg_message:
            print(f"  {c(GREY, reg_message)}")
        print()
        print(c(BOLD, "  Next step:"))
        print(f"    vendor-audit example.com {c(CYAN, f'--ssl {email}')}")
        print()
    except RuntimeError as exc:
        print(c(RED, f"\n  ✘ Registration failed: {exc}"))
    except Exception as exc:
        print(c(RED, f"\n  ✘ Unexpected error: {exc}"))


# ── SSL Labs response decoder ────────────────────────────────────────────────
# Single helper that walks the SSL Labs response and returns a list of
# observations: things SSL Labs measured that the user might want to address.
#
# Design choice: we do NOT try to classify which observations affect the grade
# and which don't. SSL Labs's grading rules are richer than the public Rating
# Guide documents (warnings, A→A- demotions, scoring nuances), and pretending
# to know which signals are grade-relevant would mislead readers. The grade
# itself is the verdict; this list reports the conditions SSL Labs saw.
#
# Field reference:   https://github.com/ssllabs/ssllabs-scan/blob/master/ssllabs-api-docs-v4.md
# Rating guide:      https://github.com/ssllabs/research/wiki/SSL-Server-Rating-Guide

def _ssllabs_leaf_cert(host_data):
    """Find the leaf (server) certificate in the response's top-level certs[]
    array. The leaf is the one referenced by the endpoint's certChains.certIds
    in position 0 — but as a robust fallback we pick the first cert whose
    subject matches the assessed hostname. Returns None if not findable."""
    certs = host_data.get("certs") or []
    if not certs:
        return None

    # Fast path: certChains[0].certIds[0] points to the leaf.
    for ep in host_data.get("endpoints") or []:
        chains = (ep.get("details") or {}).get("certChains") or []
        for chain in chains:
            cert_ids = chain.get("certIds") or []
            if cert_ids:
                leaf_id = cert_ids[0]
                for cert in certs:
                    if cert.get("id") == leaf_id:
                        return cert

    # Fallback: pick the first cert whose subject CN equals the host.
    host = (host_data.get("host") or "").lower()
    for cert in certs:
        subj = (cert.get("subject") or "").lower()
        if f"cn={host}" in subj:
            return cert

    # Last resort: just return the first cert.
    return certs[0]


def _ssllabs_protocols_set(details):
    """Return a set of protocol-version strings, e.g. {'TLS 1.2', 'TLS 1.3'}.
    Empty set if no protocol info present."""
    out = set()
    for p in details.get("protocols") or []:
        ver = p.get("version")
        name = p.get("name") or "TLS"
        if ver:
            out.add(f"{name} {ver}")
    return out


def _extract_ssllabs_findings(host_data):
    """Decode SSL Labs response into a list of human-readable observations.

    Returns a deduped list of strings. Empty list = SSL Labs reported nothing
    we know how to surface. We do not interpret which observations affect the
    grade — the grade itself is the verdict; this list reports what SSL Labs
    saw. Wording is plain ("Vulnerable to Heartbleed (CVE-2014-0160)"), with
    no inference about grade impact.
    """
    findings = []
    seen     = set()

    def add(msg):
        if msg not in seen:
            seen.add(msg)
            findings.append(msg)

    LONG_MAX_AGE = 31536000   # 4.1.3: one year, the preload list's minimum (was 180 days)

    for ep in host_data.get("endpoints") or []:
        details = ep.get("details") or {}

        # ── Protocol support ─────────────────────────────────────────────────
        protocols = _ssllabs_protocols_set(details)
        if protocols:
            for obsolete in ("SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1"):
                if obsolete in protocols:
                    add(f"Obsolete protocol supported: {obsolete}")
            if "TLS 1.2" not in protocols:
                add("TLS 1.2 not supported")
            if "TLS 1.3" not in protocols:
                add("TLS 1.3 not supported")

        # TLS 1.3 mandatory cipher suite.
        if details.get("implementsTLS13MandatoryCS") is False and "TLS 1.3" in protocols:
            add("TLS 1.3 mandatory cipher suite (TLS_AES_128_GCM_SHA256) not implemented")

        # ── Named vulnerabilities (boolean fields) ───────────────────────────
        bool_vulns = [
            ("vulnBeast",        "Vulnerable to BEAST"),
            ("heartbleed",       "Vulnerable to Heartbleed (CVE-2014-0160)"),
            ("poodle",           "Vulnerable to POODLE (SSLv3)"),
            ("freak",            "Vulnerable to FREAK"),
            ("logjam",           "Vulnerable to Logjam (weak DH parameters)"),
            ("drownVulnerable",  "Vulnerable to DROWN"),
        ]
        for field, message in bool_vulns:
            if details.get(field) is True:
                add(message)

        # ── Named vulnerabilities (status integers) ──────────────────────────
        # 1 = not vulnerable, 0 or less = not known. 4.1.23: above that each
        # field has its own values; ticketbleed 3 is "not vulnerable, but a
        # similar bug", and bleichenbacher 4 is "inconsistent results".
        status_vulns = [
            ("openSslCcs", (3,),        "Vulnerable to OpenSSL CCS injection (CVE-2014-0224)"),
            ("openSslCcs", (2,),        "Possibly vulnerable to OpenSSL CCS injection (CVE-2014-0224), but not exploitable"),
            ("openSSLLuckyMinus20", (2,), "Vulnerable to Lucky Minus 20 (CVE-2016-2107)"),
            ("ticketbleed", (2,), "Vulnerable to Ticketbleed (CVE-2016-9244)"),
            ("bleichenbacher", (2, 3), "Vulnerable to ROBOT (Bleichenbacher's oracle)"),
            ("zombiePoodle", (2, 3), "Vulnerable to Zombie POODLE"),
            ("goldenDoodle", (4, 5), "Vulnerable to GOLDENDOODLE"),
            ("zeroLengthPaddingOracle", (6, 7), "Vulnerable to 0-Length Padding Oracle (CVE-2019-1559)"),
            ("sleepingPoodle", (10, 11), "Vulnerable to Sleeping POODLE"),
            ("poodleTls", (2,), "Vulnerable to POODLE TLS"),
        ]
        for field, bad, message in status_vulns:
            if details.get(field) in bad:
                add(message)

        # ── Cipher / key-exchange posture ────────────────────────────────────
        if details.get("supportsRc4") is True:
            add("RC4 cipher suites supported")
        if details.get("rc4Only") is True:
            add("Server supports ONLY RC4 cipher suites")
        if details.get("supportsAead") is False:
            add("AEAD cipher suites not supported")

        # forwardSecrecy is a bitfield. Bit 2 (4) = FS with all simulated
        # clients. 0 = no FS at all. 1-3 = partial FS.
        fs = details.get("forwardSecrecy")
        if isinstance(fs, int):
            if fs == 0:
                add("Forward secrecy not supported")
            elif not (fs & 4):
                add("Forward secrecy not achieved with all reference clients")

        # ── Renegotiation ────────────────────────────────────────────────────
        # bit 0 (1) = insecure client-initiated renegotiation supported.
        reneg = details.get("renegSupport")
        if isinstance(reneg, int) and (reneg & 1):
            add("Insecure client-initiated renegotiation supported")

        # ── DH parameters ────────────────────────────────────────────────────
        dh_known = details.get("dhUsesKnownPrimes")
        if dh_known == 2:
            add("Weak well-known DH primes in use")
        elif dh_known == 1:
            add("Common DH primes in use (potential Logjam exposure)")
        if details.get("dhYsReuse") is True:
            add("DH ephemeral server value reused across sessions")
        if details.get("ecdhParameterReuse") is True:
            add("ECDHE parameters reused across sessions")

        # ── 0-RTT (TLS 1.3 replay surface) ───────────────────────────────────
        if details.get("zeroRTTEnabled") == 1:
            add("TLS 1.3 0-RTT enabled (replay attack surface)")

        # ── Certificate chain issues ─────────────────────────────────────────
        # certChains[].issues bitfield: bit 1 (2) incomplete, bit 2 (4)
        # unrelated/duplicate, bit 3 (8) wrong order, bit 5 (32) couldn't
        # validate. We OR across all chains and decode bit-by-bit.
        chain_issues = 0
        for chain in details.get("certChains") or []:
            ci = chain.get("issues")
            if isinstance(ci, int):
                chain_issues |= ci
        if chain_issues & 2:
            add("Certificate chain incomplete")
        if chain_issues & 4:
            add("Certificate chain contains unrelated or duplicate certs")
        if chain_issues & 8:
            add("Certificate chain in incorrect order")
        if chain_issues & 32:
            add("Certificate chain could not be validated")

        # ── HSTS ─────────────────────────────────────────────────────────────
        hsts = details.get("hstsPolicy") or {}
        hsts_status = hsts.get("status")
        if hsts_status in ("absent", "missing", "disabled", "invalid"):
            add(f"HSTS not properly configured: {hsts_status}")
        elif hsts_status == "present":
            max_age = hsts.get("maxAge")
            if isinstance(max_age, int) and max_age < LONG_MAX_AGE:
                days = max_age // 86400
                add(f"HSTS max-age is {max_age} seconds ({days} days); at least one year (31536000) "
                    "recommended")
            if hsts.get("includeSubDomains") is False:
                add("HSTS missing 'includeSubDomains' directive")
            if hsts.get("preload") is False:
                add("HSTS missing 'preload' directive")

        # ── HSTS preload list status ─────────────────────────────────────────
        # Site advertises preload in its HSTS header but isn't actually on
        # any browser's preload list. Common — preload submission is a
        # separate step at hstspreload.org.
        preloads = details.get("hstsPreloads") or []
        absent_sources = [p.get("source") for p in preloads
                          if p.get("status") in ("absent", "unknown")]
        if preloads and len(absent_sources) == len(preloads):
            if hsts.get("preload") is True:
                add("HSTS header claims 'preload' but host is not on any browser preload list")

        # ── OCSP stapling ────────────────────────────────────────────────────
        if details.get("ocspStapling") is False:
            add("OCSP stapling not enabled")

        # ── Session resumption / tickets ─────────────────────────────────────
        # 0 = not enabled, 1 = IDs returned but not resumed, 2 = working.
        sr = details.get("sessionResumption")
        if sr == 0:
            add("Session resumption not enabled")
        elif sr == 1:
            add("Session resumption: IDs returned but not resumed")
        if details.get("sessionTickets") == 0:
            add("TLS session tickets not enabled")

        # ── Weak cipher suites offered ───────────────────────────────────────
        # A suite SSL Labs calls weak (CBC mode, RSA key exchange without
        # forward secrecy, etc.) has q = 1, an insecure one q = 0, and a
        # strong one has no q. 4.1.23: the insecure ones were left out.
        weak_suite_names, insecure_suite_names = [], []
        for suite_grp in details.get("suites") or []:
            for s in suite_grp.get("list") or []:
                names = {0: insecure_suite_names, 1: weak_suite_names}.get(s.get("q"))
                if names is not None and s.get("name") and s["name"] not in names:
                    names.append(s["name"])
        for word, names in (("insecure", insecure_suite_names), ("weak", weak_suite_names)):
            if names:
                more = f" + {len(names) - 3} more" if len(names) > 3 else ""
                add(f"{len(names)} {word} cipher suite(s) offered: {', '.join(names[:3])}{more}")

    # ── Cert-level checks (run once on the leaf cert across endpoints) ──────
    leaf = _ssllabs_leaf_cert(host_data)
    if leaf:
        # Insecure signature algorithms.
        sig_alg = (leaf.get("sigAlg") or "").upper()
        if "MD5" in sig_alg or "MD2" in sig_alg:
            add(f"Insecure certificate signature algorithm: {sig_alg}")
        elif "SHA1" in sig_alg:
            add(f"Certificate signed with SHA1 ({sig_alg})")

        # Weak key sizes.
        key_alg  = leaf.get("keyAlg") or ""
        key_size = leaf.get("keySize")
        if isinstance(key_size, int):
            if key_alg == "RSA" and key_size < 2048:
                add(f"Weak certificate key: {key_alg} {key_size} bits")
            elif key_alg == "EC" and key_size < 256:
                add(f"Weak certificate key: {key_alg} {key_size} bits")

        # Cert.issues is a bitfield. Decode the documented bits.
        ci = leaf.get("issues")
        if isinstance(ci, int) and ci:
            if ci & 1:
                add("Certificate: no chain of trust")
            if ci & 2:
                add("Certificate: not before date is in the future")
            if ci & 4:
                add("Certificate: expired")
            if ci & 8:
                add("Certificate: hostname mismatch")
            if ci & 16:
                add("Certificate: revoked")
            if ci & 32:
                add("Certificate: bad common name")
            if ci & 64:
                add("Certificate: self-signed")
            if ci & 128:
                add("Certificate: blacklisted")
            if ci & 256:
                add("Certificate: insecure signature")
            if ci & 512:
                add("Certificate: insecure key")

        # CAA DNS record.
        if leaf.get("dnsCaa") is False:
            add("CAA DNS record not published")

        # Certificate transparency — no SCT in leaf cert.
        if leaf.get("sct") is False:
            add("Certificate transparency: no SCT embedded in leaf cert")

    return findings


def cmd_ssl_scan(domain, email, publish=False, from_cache=True, max_age=24):
    """Run a Qualys SSL Labs assessment for domain and return grade data.

    By default requests a cached report (fromCache=on, maxAge=24 h).
    SSL Labs starts a fresh assessment automatically when the cached result
    is older than maxAge — or when Qualys has already evicted it from
    their cache, which can happen well before maxAge.

    Per the API docs, fromCache and startNew are mutually exclusive.
    """
    # Track wall time and which path we took (cache hit vs fresh scan) so
    # we can emit a one-line diagnostic at the end. The original symptom
    # that motivated this — a weekend-old scan re-running a day later —
    # was invisible because the runner just said "querying example.com…"
    # regardless of which path the API took.
    scan_start_time = datetime.now()
    was_cache_hit   = None  # set after the first _ssllabs_call returns
    if from_cache:
        cache_note = f"accept cache up to {max_age}h"
    else:
        cache_note = "forcing new scan"
    _tprint(c(GREY, f"  SSL Labs: querying {domain}…  {c(GREY, f'[{cache_note}]')}"))
    if publish:
        _tprint(c(YELLOW, "  ⚠ SSL Labs results will be published to the public scoreboard."))

    if from_cache:
        init_params = {
            "host":      domain,
            "fromCache": "on",
            "maxAge":    str(max_age),
            "all":       "done",
            "publish":   "on" if publish else "off",
        }
    else:
        init_params = {
            "host":     domain,
            "startNew": "on",
            "all":      "done",
            "publish":  "on" if publish else "off",
        }

    gives_up = time.monotonic() + _SSL_MAX_WAIT_SECS

    def _waited_too_long():
        if time.monotonic() < gives_up:
            return False
        _tprint(c(RED, f"  ✘ SSL Labs had no result after {_SSL_MAX_WAIT_SECS // 60} minutes; going on without a grade"))
        return True

    while True:
        try:
            data, _resp_hdrs = _ssllabs_call("analyze", email=email, params=init_params)
            break
        except SslLabsRateLimitError:
            if _waited_too_long():
                return None
            _tprint(c(YELLOW, f"  ⚠ SSL Labs rate limit hit — waiting {_SSL_BACKOFF_SECS}s before retrying…"))
            time.sleep(_SSL_BACKOFF_SECS)
        except RuntimeError as exc:
            _tprint(c(RED, f"  ✘ {exc}"))
            return
        except Exception as exc:
            _tprint(c(RED, f"  ✘ Could not reach SSL Labs API: {exc}"))
            return

    # Detect cache hit. fromCache=on with a usable cached result returns
    # status=READY on the first call; any other status (DNS, IN_PROGRESS)
    # means SSL Labs decided to start (or had already started) a fresh
    # assessment. With from_cache=False (--ssl-no-cache) we passed
    # startNew=on, so this is always a fresh scan.
    if not from_cache:
        was_cache_hit = False
    else:
        was_cache_hit = (data.get("status") == "READY")

    # ── Poll until terminal state ─────────────────────────────────────────────
    # Per the API spec:
    #   - startNew must NEVER be repeated in poll calls — doing so triggers a
    #     new assessment on every request, creating an assessment loop.
    #   - fromCache defaults to off, which also starts a new assessment.
    #   - Therefore, all poll calls must use fromCache=on regardless of how
    #     the initial request was made.
    #   - The v4 spec documents maxAge as "Maximum report age in hours if
    #     retrieving from cache (fromCache parameter)" — implying the two
    #     parameters travel together. The reference Go client always pairs
    #     them on every call. Match that here so the poll uses the same
    #     cache window as the initial request.
    poll_params = {
        "host":      domain,
        "fromCache": "on",
        "maxAge":    str(max_age),
        "all":       "done",
        "publish":   "on" if publish else "off",
    }

    last_eta = None

    while True:
        status     = data.get("status", "")
        status_msg = data.get("statusMessage", "")

        if status == "READY":
            break
        if status == "ERROR":
            _tprint(c(RED, f"  ✘ SSL Labs returned an error: {status_msg}"))
            return

        if _waited_too_long():
            return None
        endpoints_in_progress = data.get("endpoints", [])
        etas = [ep.get("eta") for ep in endpoints_in_progress
                if ep.get("eta") is not None and ep.get("eta") > 0]
        current_eta = min(etas) if etas else None
        if current_eta is not None and (last_eta is None or current_eta <= last_eta):
            eta_str  = f"  (~{current_eta}s remaining)"
            last_eta = current_eta
        else:
            eta_str = ""
        progress_label = status_msg if status_msg and status_msg != "None" else status
        _tprint(c(GREY, f"  … {progress_label}{eta_str}"))

        for ep in endpoints_in_progress:
            ip      = ep.get("ipAddress", "?")
            detail  = ep.get("statusDetailsMessage") or ep.get("statusMessage") or ""
            ep_eta  = ep.get("eta")
            if detail and detail != "None":
                eta_part = f"  (~{ep_eta}s)" if ep_eta and ep_eta > 0 else ""
                _tprint(c(GREY, f"       · {ip} — {detail}{eta_part}"))

        # Per API docs: poll every 5s before IN_PROGRESS, every 10s after.
        poll_sleep = 10 if status == "IN_PROGRESS" else 5
        time.sleep(poll_sleep + random.uniform(0, 2))

        try:
            data, _resp_hdrs = _ssllabs_call(
                "analyze",
                email=email,
                params=poll_params,
            )
        except SslLabsRateLimitError:
            _tprint(c(YELLOW, f"  ⚠ SSL Labs rate limit hit — waiting {_SSL_BACKOFF_SECS}s before retrying…"))
            time.sleep(_SSL_BACKOFF_SECS)
        except RuntimeError as exc:
            _tprint(c(RED, f"\n  ✘ {exc}"))
            return
        except Exception as exc:
            _tprint(c(RED, f"\n  ✘ Poll failed: {exc}"))
            return

    # ── Extract grade ─────────────────────────────────────────────────────────
    endpoints = data.get("endpoints", [])
    if not endpoints:
        _tprint(c(YELLOW, "  ⚠ SSL Labs: no endpoints returned"))
        return None

    # Use the rubric's grade order so cli.py and audit_checks.py agree.
    grade_order = audit_checks.SSL_GRADE_ORDER
    all_grades  = []
    unknown_grades = []
    for ep in endpoints:
        grade = ep.get("grade") or ep.get("gradeTrust") or "?"
        if grade in grade_order:
            all_grades.append(grade)
        elif grade != "?":
            unknown_grades.append(grade)

    if unknown_grades:
        _tprint(c(YELLOW, f"  ⚠ SSL Labs returned unrecognised grade(s): {', '.join(unknown_grades)} — scoring may be incomplete"))

    worst_grade = None
    for g in grade_order:
        if g in all_grades:
            worst_grade = g
            break

    # Cache-hit vs fresh-scan diagnostic. data.testTime is "Assessment
    # completion time, in milliseconds since 1970" per the v4 spec — for
    # a cache hit it tells the reader how stale the cached result is; for
    # a fresh scan it just confirms we got one. The wall-clock elapsed
    # for a fresh scan is more useful in that case.
    if was_cache_hit:
        test_ms = data.get("testTime")
        if test_ms:
            try:
                age_secs = (datetime.now(timezone.utc) -
                            datetime.fromtimestamp(test_ms / 1000, tz=timezone.utc)
                            ).total_seconds()
                if age_secs < 3600:
                    age_str = f"{int(age_secs // 60)} minutes ago"
                elif age_secs < 86400:
                    age_str = f"{int(age_secs // 3600)} hours ago"
                else:
                    age_str = f"{int(age_secs // 86400)} days ago"
                _tprint(c(GREY, f"  SSL Labs: cache hit (assessed {age_str})"))
            except Exception:
                _tprint(c(GREY, "  SSL Labs: cache hit"))
        else:
            _tprint(c(GREY, "  SSL Labs: cache hit"))
    else:
        elapsed_s = (datetime.now() - scan_start_time).total_seconds()
        _tprint(c(GREY, f"  SSL Labs: fresh assessment ({int(elapsed_s)}s)"))

    _tprint(c(GREEN, f"  ✔ SSL Labs grade: {worst_grade}"))

    # Decode the SSL Labs response into a single deduped list of observations.
    # The extractor walks endpoints internally and merges results — multi-IP
    # setups usually have near-identical configuration.
    merged_findings = _extract_ssllabs_findings(data)

    return {
        "worst_grade":      worst_grade,
        "grades":           all_grades,
        "test_time_ms":     data.get("testTime"),
        "findings":         merged_findings,
        "criteria_version": data.get("criteriaVersion"),
    }


# ── Bulk runner ───────────────────────────────────────────────────────────────

def _bulk_progress_line(domain, row):
    """Format a per-domain progress line for bulk runs from a row dict.

    Pulls the severity counts from the row that results_to_csv_row() has
    already produced, so this is bookkeeping only — no scoring is
    re-computed. Returns an empty string if the row has no score
    populated (errored audits, which take a different code path
    anyway).
    """
    counts = {s: row.get(f"findings_{s}", "") for s in ("critical", "high", "medium", "low")}
    if all(v == "" for v in counts.values()):
        return ""
    try:
        n = {s: int(v or 0) for s, v in counts.items()}
    except (TypeError, ValueError):
        return ""
    color = RED if (n["critical"] or n["high"]) else YELLOW if (n["medium"] or n["low"]) else GREEN
    summary = " · ".join(f"{v} {s}" for s, v in n.items() if v) or "no issues"
    # The line is color-coded by the worst severity present, so no
    # [OK]/[FAIL] tag is needed.
    return f"  {c(color, '•')} {domain}: {c(color, summary)}"


class _NotRated(Exception):
    """4.1.20: an audit with nothing to rate: (kind, message)."""


def _audit_one(raw, ssl_args=None):
    """Audit one domain and return its Report. Raises _NotRated for something
    that isn't a domain, a domain that doesn't exist and one DNS gave no
    answer for. Until 4.1.20 all three were rated, with a Critical for each
    record they didn't have."""
    problem = audit.input_problem(audit.normalize_domain(raw))
    if problem:
        raise _NotRated("validation", f"not a domain: {raw.strip()[:80]!r}")
    outcome = audit.run_audit(raw, ssl_active=bool(ssl_args))
    nothing = audit.unresolved(outcome["results"], outcome["domain"])
    if nothing:
        raise _NotRated(*nothing)
    if ssl_args:
        # Before the Report, so the grade is rated with everything else.
        result = cmd_ssl_scan(outcome["audit_domain"], **ssl_args)
        if result:
            outcome["results"]["ssl_labs"] = result
    return Report(outcome["domain"], outcome["audit_domain"], outcome["results"], outcome["timestamp"])


def _csv_problem(path):
    """4.1.20: why rows can't be added to the CSV at `path`, or None. Asked
    before the first audit, not after the last."""
    folder = os.path.dirname(path) or "."
    if not os.path.isdir(folder):
        return f"there is no folder {folder!r}"
    if not os.path.exists(path):
        return None if os.access(folder, os.W_OK) else f"{folder!r} can't be written to"
    try:
        with open(path, newline="", encoding="utf-8") as fh:
            header = next(csv.reader(fh), None)
    except (OSError, ValueError) as e:
        return str(e)
    if header not in (None, CSV_FIELDS):
        return (f"{path!r} has other columns: it was written by another version of vendor-audit. "
                "Rename or remove it first")
    return None if os.access(path, os.W_OK) else f"{path!r} can't be written to"


def _append_csv(path, rows):
    new = not os.path.exists(path) or not os.path.getsize(path)
    with open(path, "a", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        if new:
            writer.writeheader()
        writer.writerows(rows)


def _read_domains(path):
    """(the domains a --file lists, each once, how many repeats were left out)."""
    with open(path, encoding="utf-8-sig") as fh:
        lines = [x.strip() for x in fh]
    seen, repeats = {}, 0
    for line in lines:
        if not line or line.startswith("#"):
            continue
        name = audit.normalize_domain(line)
        repeats += name in seen
        seen.setdefault(name, line)
    return list(seen.values()), repeats


def run_bulk(domains, outcsv_path, ssl_args=None, concurrency=None, report_dir=None):
    """Audit several domains, add a row for each to a CSV, and write a text
    report for each into report_dir when given. Returns how many were rated.

    Without ssl_args, `concurrency` at a time; with them one at a time, since
    each SSL Labs assessment has to finish before the next starts.

    A domain that couldn't be rated gets a row that says why, and no report.
    DNS server and HTTP timeout must be configured globally before calling.
    """
    rows = [None] * len(domains)
    started = time.time()
    reports = {"written": 0, "failed": 0}

    def one(index, raw):
        try:
            report = _audit_one(raw, ssl_args)
            rows[index] = results_to_csv_row(report)
        except Exception as e:                      # noqa: BLE001 — one domain must not end the run
            message = e.args[1] if isinstance(e, _NotRated) else f"{type(e).__name__}: {e}"
            now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            rows[index] = error_csv_row(raw, message, now)
            _tprint(f"  {c(RED, '✘')} {raw}: {message}")
            return False
        _tprint(_bulk_progress_line(report.original_domain, rows[index]))
        if report_dir:
            try:
                name = _auto_report_name(report.original_domain, in_default_dir=False)
                audit_txt_report.write_md_report(report, os.path.join(report_dir, name))
                reports["written"] += 1
            except OSError as e:
                reports["failed"] += 1
                _tprint(f"  {c(RED, '✘')} {raw}: the report couldn't be written: {e}")
        return True

    workers = 1 if ssl_args else concurrency or DOMAIN_WORKERS
    with ThreadPoolExecutor(max_workers=workers) as ex:
        rated = sum(ex.map(one, range(len(domains)), domains))

    _append_csv(outcsv_path, rows)
    minutes, seconds = divmod(int(time.time() - started), 60)
    not_rated = len(domains) - rated
    _tprint(f"\n{c(BOLD, f'{rated} of {len(domains)} domains rated in {minutes} min {seconds} s.')}"
            + (f" {not_rated} couldn't be; the CSV says why." if not_rated else "")
            + f"\n{c(GREEN, '✔')} Results written to {c(BOLD, outcsv_path)}")
    if report_dir:
        failed = f", {reports['failed']} failed" if reports["failed"] else ""
        _tprint(f"{c(GREEN, '✔')} Reports written to {c(BOLD, report_dir)}  ({reports['written']} written{failed})")
    return rated


# ── Entry point ───────────────────────────────────────────────────────────────

def _whole_number(text):
    """An option's value, 1 or more."""
    try:
        value = int(text)
    except ValueError:
        value = 0
    if value < 1:
        raise argparse.ArgumentTypeError(f"{text!r} isn't a whole number of 1 or more")
    return value


def _ip_address(text):
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} isn't an IP address") from None


def main():
    parser = argparse.ArgumentParser(
        description="Lightweight passive best-practice audit for a domain or list of domains.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
WHAT IS CHECKED
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  SPF            Sender Policy Framework record — presence, policy strength
                 (-all / ~all / +all), DNS lookup count (RFC limit: 10),
                 and redirect chain validity.

  DMARC          Domain-based Message Authentication record — presence,
                 policy level (none / quarantine / reject), pct= enforcement
                 percentage, and sp= subdomain policy.

  MX             Mail exchanger records — presence, null MX (RFC 7505),
                 and host list.

  IP / ASN       Resolves IPv4 and IPv6 addresses, looks up the BGP prefix
                 and originating ASN via RIPEstat, checks RPKI validity
                 (valid / invalid / not-found), and verifies IRR/RIS
                 route presence.

  DNSSEC         Checks whether the TLD is signed, whether the domain
                 publishes a DNSKEY, and whether a validating resolver
                 returns the AD (Authenticated Data) flag.

  TLS            Connects on port 443, records the negotiated TLS version,
                 certificate validity dates, lifetime, issuer, and whether
                 the certificate SANs match the domain.

  HTTP→HTTPS     Follows the full redirect chain from http:// and reports
                 whether plain HTTP is reachable or redirects to HTTPS.
                 Note: browser behaviour may differ (browsers auto-upgrade
                 to HTTPS). Use  curl -v http://domain  or  iwr http://domain
                 to verify the raw HTTP response.

  HSTS           Checks for the Strict-Transport-Security header, max-age,
                 includeSubDomains, preload directive, and whether the TLD
                 is on the HSTS preload list.

  Server         Inspects Server and X-Powered-By headers, infers OS from
                 IIS version strings, fingerprints the technology stack
                 (WordPress, Drupal, Next.js, Shopify, etc.), and checks
                 browser security headers: CSP, X-Frame-Options,
                 X-Content-Type-Options, Referrer-Policy, Permissions-Policy.

  Redirect       Detects HTTP → HTTPS redirects at the domain level.
  (email split)  When a website redirects to a different domain, SPF,
                 DMARC, and MX are fully audited and assessed for both the
                 source domain and the redirect target independently.
                 Both appear as separate sections in the report.

  SSL Labs       Optional deep TLS assessment via the Qualys SSL Labs API v4.
                 Requires a registered email (--sslregistration) and the
                 --ssl flag. Returns a grade (A+ through F, plus T and M)
                 worth up to 5 points, plus a Findings list of the specific
                 conditions affecting the grade (obsolete protocols, named
                 CVEs like Heartbleed/ROBOT/POODLE, RC4 support, partial
                 forward secrecy, certificate chain issues, etc.). Cached
                 reports are accepted up to 24 hours old; Qualys may evict
                 sooner.

  CAA            DNS Certification Authority Authorization records (RFC 8659):
                 which CAs may issue certificates for this domain. Missing
                 CAA = any public CA can issue. Walks up the label tree.

  Mail transport Hardening for inbound mail: MTA-STS DNS record (RFC 8461),
                 TLS-RPT reporting endpoint (RFC 8460), DANE/TLSA records
                 on each MX host (RFC 7672), and a probe of common DKIM
                 selectors. The DKIM probe is a partial check only — DKIM
                 selectors are arbitrary, so absence proves nothing.

  CSP detail     Google CSP Evaluator-style breakdown of any
                 Content-Security-Policy header: script-src safety
                 (strict / nonce-or-hash / host-allowlist / unsafe-inline /
                 wildcard-or-scheme), object-src, base-uri, frame-ancestors,
                 enforcement mode (Content-Security-Policy vs. Report-Only).

  Cross-origin   Cross-Origin-Opener-Policy (COOP), Cross-Origin-Resource-
                 Policy (CORP), Cross-Origin-Embedder-Policy (COEP),
                 Origin-Agent-Cluster.

  Misc hardening Server clock skew (Date: header vs. local UTC),
                 Redirect first-hop hygiene (Mozilla rule: first hop should
                 be HTTPS on the same host), Cert SAN coverage of www
                 variant, X-XSS-Protection deprecation warning, HSTS
                 max-age strength (≥6 months), Cookie name prefixes
                 (__Host- / __Secure-) validated per RFC 6265bis,
                 Nameserver count (RFC 1034 ≥2 recommended),
                 HTTPS response-time estimate from the redirect GET.

  Page-level     SRI on external scripts/stylesheets, in-page mixed
                 content (HTTP resources on HTTPS pages), third-party
                 origin inventory (Webbkoll-style), and indicative
                 accessibility signals (alt, label, lang — NOT a
                 substitute for WAVE/Axe/pa11y). Gated to --deep,
                 since bot-mitigation challenge pages produce unreliable
                 findings on a meaningful share of real domains and the
                 body capture costs ~1MB per domain.

  Versioned      Detects ~185 client-side JavaScript and CSS libraries from
  libraries      script src filenames, CDN paths, inline banner comments, and
                 generator meta tags (frameworks, UI kits, charts, editors,
                 utilities, CMS). Of these, 28 common libraries (jQuery,
                 Bootstrap, Angular, Vue, etc.) are checked against curated
                 EOL data in library_eol.json — old majors are flagged with
                 their last-release dates. The remaining ~150 are reported
                 with their detected version but no EOL judgment. Runs by
                 default.

  --deep checks  The slow / thorough additions that --deep enables:

                 DANE TLSA      DNS TLSA queries on each MX host (RFC
                                7672). 5s lifetime per host because
                                resolvers handle TLSA poorly when the
                                MX zone isn't DNSSEC-signed; the slowest
                                single host bounds the wall time.

                 STARTTLS-MX    Opens port 25 to each MX host,
                                EHLO/STARTTLS, inspects the cert. 10s
                                timeout per host. Port 25 egress is
                                blocked from many cloud providers and
                                residential ISPs — partial results are
                                normal in those environments.

                 Page Analysis  SRI, mixed content, third-party origins,
                                and a11y signals from a parse of the
                                page HTML. Gated to --deep because
                                bot-mitigation challenge pages produce
                                unreliable findings.

                 5MB body cap   Page-body capture is raised from 256KB
                                (default — enough for server/CMS finger-
                                printing and library version detection)
                                to 5MB so the page parser can see large
                                server-rendered CMS pages. Costs extra
                                bandwidth on big pages but gives accurate
                                <img> / <input> / SRI counts.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SWITCHES
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  domain         Positional. The domain to audit. May be passed with or
                 without a scheme (https:// is stripped automatically).
                   vendor-audit example.com

  --domain DOMAIN
                 Named alternative to the positional argument. Useful when
                 calling from scripts where positional args are awkward.
                   vendor-audit --domain example.com

  --file FILE    Path to a plain-text file with one domain per line.
                 Lines starting with # are treated as comments and skipped.
                 Domains are audited concurrently (10 at a time).
                 Requires --outcsv.
                   vendor-audit --file domains.txt --outcsv out.csv

  --outcsv CSV   Path to the CSV output file.
                 - Required when --file is used.
                 - Optional in single-domain mode (terminal output is shown
                   either way).
                 - If the file already exists, rows are appended and the
                   header is not repeated, so you can accumulate results
                   across multiple runs.
                   vendor-audit example.com --outcsv results.csv

  --json         Print raw JSON to stdout instead of the formatted report.
                 Single-domain mode only. Useful for piping into jq or
                 other tooling. --outcsv can be combined with --json.
                   vendor-audit example.com --json | jq .spf
                 The banner lines go to stderr, so > scan.json saves pure JSON.

  --compare BEFORE AFTER
                 Compare two scans saved with --json: what was fixed, what
                 got worse, what is new and what is still open. Both scans
                 are rated with this version's rules, so differences are
                 changes on the site. Runs no new audit.
                   vendor-audit --compare before.json after.json

  --dns-server IP
                 Use a specific DNS resolver for all queries instead of
                 the system default. Useful for testing against authoritative
                 nameservers or comparing results between resolvers.
                 Accepts any valid IPv4 address.
                   vendor-audit example.com --dns-server 1.1.1.1
                   vendor-audit example.com --dns-server 8.8.8.8

  --http-timeout SECONDS
                 Per-operation socket timeout in seconds (default: 5). Applies
                 to each connect/recv individually. A black-holed host that never
                 responds may still take 2-3x this value before the script moves
                 on, due to https->http fallback retries within each check.
                 Lower for faster bulk scans; raise for legitimately slow servers.
                   vendor-audit example.com --http-timeout 5
                   vendor-audit --file domains.txt --outcsv out.csv --http-timeout 5

  --sslregistration
                 Interactive one-time registration with the Qualys SSL Labs API.
                 Required before --ssl can be used. Prompts for name, email,
                 and organisation, then submits to the SSL Labs /register endpoint.
                 Use a non-free-email-service address (no Gmail, Yahoo, etc.).
                   vendor-audit --sslregistration

  --ssl EMAIL    Run a Qualys SSL Labs assessment for the domain using the given
                 registered email address. The grade becomes a finding with its
                 own severity, and the report includes a Findings list
                 explaining the conditions affecting the grade (vulnerable
                 protocols, missing forward secrecy, chain issues, etc.).
                 Cached reports up to 24 hours old are accepted by default;
                 Qualys may evict sooner.
                   vendor-audit example.com --ssl you@yourorg.com

  --ssl-no-cache
                 Force a fresh SSL Labs assessment, switching from
                 fromCache=on to startNew=on (the two are mutually exclusive).
                 Note: a fresh scan can also be triggered automatically
                 without this flag if Qualys has evicted the cached result.
                   vendor-audit example.com --ssl you@yourorg.com --ssl-no-cache

  --ssl-max-age HOURS
                 Client-side filter on cached SSL Labs reports — older than
                 this is treated as a miss (default: 24 hours, matching
                 the SSL Labs reference clients). Does not extend Qualys's
                 retention. Ignored when --ssl-no-cache.
                   vendor-audit example.com --ssl you@yourorg.com --ssl-max-age 168

  --ssl-publish  Publish the SSL Labs results to the public scoreboard at
                 ssllabs.com. Default is private. Use with caution on sensitive
                 or internal domains.
                   vendor-audit example.com --ssl you@yourorg.com --ssl-publish

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
COMMON RECIPES
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Single domain, terminal output only:
    vendor-audit example.com

  Single domain, save to CSV:
    vendor-audit example.com --outcsv results.csv

  Single domain, raw JSON:
    vendor-audit example.com --json

  See what changed since an earlier scan:
    vendor-audit example.com --json > before.json
    vendor-audit example.com --json > after.json     (later)
    vendor-audit --compare before.json after.json

  Bulk audit from a file, results to CSV:
    vendor-audit --file domains.txt --outcsv results.csv

  Bulk audit using Cloudflare DNS:
    vendor-audit --file domains.txt --outcsv results.csv --dns-server 1.1.1.1

  Bulk audit with one text report (.md) per domain (in cwd):
    vendor-audit --file domains.txt --outcsv results.csv --report

  Bulk audit with reports written to a named directory:
    vendor-audit --file domains.txt --outcsv results.csv --report reports/

  Single domain with SSL Labs assessment:
    vendor-audit example.com --ssl you@yourorg.com

  Force a fresh SSL Labs scan (bypass cache):
    vendor-audit example.com --ssl you@yourorg.com --ssl-no-cache

  Accumulate results across multiple runs (CSV is appended, not overwritten):
    vendor-audit batch1.txt --outcsv master.csv
    vendor-audit batch2.txt --outcsv master.csv

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
EXIT CODES
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  0  Script ran successfully. Domain-level findings (missing SPF, bad
     DMARC policy, etc.) do not affect the exit code.
  1  Hard failure: bad arguments, missing --file path, or unrecoverable
     startup error.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
PROJECT
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Source, issues, and contributions:
  https://github.com/chrono1313/Vendor-Audit
""",
    )

    # ── Input — mutually exclusive ───────────────────────────────────────────
    input_group = parser.add_mutually_exclusive_group()
    input_group.add_argument("domain", nargs="?",
                             help="Domain to audit, e.g. example.com; an email address or a web address "
                                  "works too, and its domain is audited")
    input_group.add_argument("--domain", dest="domain_flag", metavar="DOMAIN",
                             help="Domain to audit (named alternative to positional argument)")
    input_group.add_argument("--file", metavar="FILE",
                             help="Text file with one domain per line; lines starting with # are skipped")

    # ── Output ────────────────────────────────────────────────────────────────
    # --outcsv semantics:
    #   --outcsv path.csv   → explicit path (string)
    #   --outcsv            → AUTO sentinel; auto-generate timestamped name
    #   (omitted)           → None; do not write a CSV
    # The sentinel disambiguates "omitted" from "passed bare without a value":
    # without it, argparse would produce None for both and a bare --outcsv
    # would silently drop the CSV in single-domain mode.
    parser.add_argument("--outcsv", metavar="CSV", nargs="?", const="__AUTO__",
                        help="Add the results to this CSV file, or to a new file in this folder. "
                             "Without a value, and always with --file, the default is "
                             "reports/vendor_audit_YYYY-MM-DDTHH-MM-SS.csv.")
    parser.add_argument("--concurrency", metavar="N", type=_whole_number, default=None,
                        help=f"Number of domains audited in parallel during --file bulk runs "
                             f"(default: {DOMAIN_WORKERS}). Ignored when --ssl is set: "
                             f"--ssl forces sequential execution (one domain at a time) "
                             f"because each domain's SSL Labs assessment must complete in "
                             f"full before the next starts.")
    parser.add_argument("--json", action="store_true",
                        help="Print raw JSON instead of the formatted report (single-domain mode only)")

    # Detailed text report (Markdown). Pre-resolves to an auto-named
    # "<domain>_<ISO-with-time>.md" when the flag is given without a
    # value, mirroring --outcsv's pattern. In single-domain mode an
    # explicit value is treated as the output file path. In bulk mode
    # (with --file) an explicit value is treated as a destination
    # *directory* — one file per domain is written into it.
    parser.add_argument("--report", metavar="MD_OR_DIR", nargs="?", const="__AUTO__",
                        help="Write a detailed technical report as a Markdown text file. "
                             "One domain: to this file, or to a new file in this folder; "
                             "without a value, to reports/<domain>_<ISO-with-time>.md. "
                             "With --file: one report for each domain rated, into this folder, "
                             "which is created if needed; without a value, into reports/. The files are "
                             "UTF-8 encoded, one finding per line.")

    # ── DNS / network ─────────────────────────────────────────────────────────
    parser.add_argument("--dns-server", metavar="IP", type=_ip_address,
                        help="DNS resolver IP for all queries, e.g. 1.1.1.1 or 8.8.8.8 (default: system resolver)")
    parser.add_argument("--http-timeout", metavar="SECONDS", type=_whole_number, default=5,
                        help="Per-operation socket timeout in seconds (default: 5); a dead host may take 2-3x this value before moving on")

    # ── SSL Labs ──────────────────────────────────────────────────────────────
    parser.add_argument("--ssl", metavar="EMAIL",
                        help="Run a Qualys SSL Labs assessment for the domain using this registered email. "
                             "The email is sent to Qualys as an HTTP header on every API call (plaintext over TLS). "
                             "Example: vendor-audit example.com --ssl you@yourorg.com")
    parser.add_argument("--sslregistration", action="store_true",
                        help="Interactively register an email address with the SSL Labs API (one-time). "
                             "Required before --ssl can be used.")
    parser.add_argument("--ssl-publish", action="store_true",
                        help="Publish SSL Labs results to the public scoreboard (default: private).")
    parser.add_argument("--ssl-no-cache", action="store_true",
                        help="Force a fresh SSL Labs assessment even if a cached result is available. "
                             "Note: Qualys may evict their own cache before maxAge — a fresh "
                             "assessment can be triggered automatically even without this flag.")
    parser.add_argument("--ssl-max-age", metavar="HOURS", type=_whole_number, default=24,
                        help="Client-side filter on cached SSL Labs reports — reports older than "
                             "this are treated as a miss, triggering a fresh scan "
                             "(default: 24 hours). Does not extend Qualys's retention. "
                             "Ignored when --ssl-no-cache is set.")

    # ── Deep mode ─────────────────────────────────────────────────────────────
    parser.add_argument("--deep", action="store_true",
                        help="Run a slower, more thorough scan. Adds five things on top of the "
                             "default: (1) DANE TLSA records on every MX host (5s DNS lifetime, "
                             "frequently slow when the MX zone isn't DNSSEC-signed); (2) the "
                             "STARTTLS-MX probe (10s timeout per MX host, often blocked outbound "
                             "from cloud and residential networks); (3) Page Analysis (SRI, "
                             "mixed content, third-party origins, a11y signals — gated to --deep "
                             "because bot-mitigation pages produce unreliable findings and the "
                             "body capture costs ~1MB per domain); (4) a 5MB page-body capture "
                             "cap (vs 256KB default), so the page parser sees the full HTML "
                             "even on large server-rendered CMS pages; (5) up to 10 of the site's own "
                             "scripts and style sheets, read for library versions and source maps "
                             "(2s at most). Adds 5-30s to the scan.")

    # ── Compare two saved scans ──────────────────────────────────────────────
    parser.add_argument("--compare", nargs=2, metavar=("BEFORE", "AFTER"),
                        help="Compare two scans saved with --json and list what was fixed, "
                             "what got worse and what is still open. Runs no new audit.")

    # ── Versioning ────────────────────────────────────────────────────────────
    parser.add_argument("--version", action="store_true",
                        help="Print version info for all components and exit.")

    args = parser.parse_args()

    # Wire audit module log messages into the CLI's stderr output.
    # The audit module emits its progress via logging.getLogger("vendor_audit.audit");
    # without this call, those messages are silently dropped.
    _install_audit_logging()

    if args.version:
        for name, ver in _VERSIONS.items():
            print(f"  {name:<22}  {ver}")
        return

    # ── Compare two saved scans (standalone — no domain, no network) ─────────
    if args.compare:
        from .compare import CompareError, compare, load_scan, render_compare
        try:
            before, after = (load_scan(p) for p in args.compare)
        except CompareError as e:
            print(f"vendor-audit: --compare: {e}", file=sys.stderr)
            sys.exit(1)
        print(render_compare(compare(before, after), __version__))
        return

    # ── SSL Labs registration (standalone — no domain required) ───────────────
    if args.sslregistration:
        cmd_sslregistration()
        return

    if args.json and args.file:
        parser.error("--json works with one domain, not with --file; the CSV holds the results of each")

    flags = []
    if args.deep:
        flags.append("--deep")
    if args.ssl:
        flags.append("--ssl")
    flag_str = ("   [" + " ".join(flags) + "]") if flags else ""
    # With --json the banner goes to stderr, so `--json > scan.json` saves
    # a file that is JSON and nothing else.
    banner_to = sys.stderr if args.json else sys.stdout
    print(f"vendor-audit  v{__version__}{flag_str}", file=banner_to)
    print(f"{c(GREY, 'Free software, GNU GPL v3 — no warranty. See LICENSE.')}", file=banner_to)
    print(f"{c(GREY, 'https://github.com/chrono1313/Vendor-Audit')}", file=banner_to)
    print(file=banner_to)

    # ── One-time global configuration ────────────────────────────────────────
    # Set via the audit_checks setters (no cross-module global mutation).
    # Must happen BEFORE any worker thread starts.
    if args.http_timeout is not None:
        set_http_timeout(args.http_timeout)
    if args.dns_server:
        set_dns_server(args.dns_server)
    set_deep(args.deep)

    exit_code = 0
    ssl_args = {"email": args.ssl, "publish": args.ssl_publish, "from_cache": not args.ssl_no_cache,
                "max_age": args.ssl_max_age} if args.ssl else None

    # ── Validation / dispatch ────────────────────────────────────────────────
    if args.file:
        # Bulk mode: always write a CSV. If --outcsv wasn't given (None) or
        # was given without a value (sentinel), auto-generate a timestamped
        # name in the cwd. _resolve_outcsv() returns None only for None
        # input, which we then convert to an auto name; for the sentinel and
        # explicit paths it returns the right thing directly.
        outcsv_path = _resolve_outcsv(args.outcsv) or _auto_outcsv_name()
        if args.outcsv in (None, _OUTCSV_AUTO_SENTINEL):
            print(c(GREY, f"  No --outcsv path given — writing to {c(BOLD, outcsv_path)}"))

        # In bulk mode --report (when given) means "one .md per domain".
        # The argparse value is interpreted as a destination *directory*
        # rather than a single filename — a single path can't hold N
        # reports. Sentinel (bare flag) → ./reports/; explicit value → that
        # directory, created if it does not exist; None → reports off.
        report_dir = None
        if args.report is not None:
            if args.report == _REPORT_AUTO_SENTINEL:
                report_dir = _ensure_reports_dir()
            else:
                report_dir = args.report
                try:
                    os.makedirs(report_dir, exist_ok=True)
                except OSError as e:
                    parser.error(f"cannot create --report directory {report_dir!r}: {e}")
            print(c(GREY, f"  Reports will be written to {c(BOLD, report_dir)}"))

        try:
            domains, repeats = _read_domains(args.file)
        except (OSError, UnicodeDecodeError) as e:
            parser.error(f"cannot read --file: {e}")
        if not domains:
            parser.error(f"--file {args.file!r} contains no domains")
        if repeats:
            print(c(GREY, f"  {repeats} repeated line{'s' if repeats != 1 else ''} left out"))
        problem = _csv_problem(outcsv_path)
        if problem:
            parser.error(f"--outcsv: {problem}")
        if ssl_args:
            print(c(GREY, "  SSL Labs bulk mode: one domain at a time — backs off 60s if rate limited"))

        if not run_bulk(domains, outcsv_path, ssl_args=ssl_args, concurrency=args.concurrency, report_dir=report_dir):
            exit_code = 1

    else:
        domain = args.domain_flag or args.domain
        if not domain:
            parser.error(
                "a domain is required — pass it positionally, via --domain, or use --file"
            )
        # Resolve --outcsv: explicit path, AUTO sentinel (bare --outcsv),
        # or None (flag omitted). Sentinel becomes a timestamped filename;
        # None means "don't write a CSV".
        outcsv_path = _resolve_outcsv(args.outcsv)
        problem = _csv_problem(outcsv_path) if outcsv_path else None
        if problem:
            parser.error(f"--outcsv: {problem}")

        try:
            report = _audit_one(domain, ssl_args)
        except _NotRated as e:
            kind, message = e.args
            if args.json:
                # With "error" in place of the results, so a script can tell.
                from .schema import SCHEMA
                print(json.dumps({"schema": SCHEMA, "error": {"kind": kind, "message": message}}, indent=2))
            else:
                print(f"  {c(RED, '✘')} {message}")
            sys.exit(1)

        results, timestamp = report.results, report.timestamp
        if args.json:
            # Strip non-serialisable internals before dumping. We keep
            # _scan (timing + version metadata) since it's useful to
            # consumers, but rename it to drop the underscore prefix.
            scan_meta = results.get("_scan")
            results_clean = {k: v for k, v in results.items() if not k.startswith("_")}
            if scan_meta:
                results_clean["scan"] = scan_meta
            # The findings and their counts, so a JSON consumer gets the
            # same severities the reports show.
            results_clean["findings"] = report.findings
            results_clean["summary"] = report.summary()
            # 3.9.0: the result shapes this JSON follows (schema.py).
            from .schema import SCHEMA
            print(json.dumps({"schema": SCHEMA, "timestamp": timestamp, **results_clean}, indent=2, default=str))
        else:
            render(report, dns_server=args.dns_server)

        if outcsv_path:
            _append_csv(outcsv_path, [results_to_csv_row(report)])
            print(f"\n{c(GREEN, '✔')} Result written to {c(BOLD, outcsv_path)}", file=banner_to)

        # In single-domain mode --report writes one detailed .md at the
        # given path (or auto-named if the flag is bare); run_bulk() writes
        # its own.
        report_path = _resolve_report(args.report, report.original_domain)
        if report_path:
            try:
                audit_txt_report.write_md_report(report, report_path)
                print(f"{c(GREEN, '✔')} Report written to {c(BOLD, report_path)}", file=banner_to)
            except OSError as e:
                print(f"{c(RED, '✘')} Failed to write report: {e}", file=banner_to)
                exit_code = 1

    # ── Footer ───────────────────────────────────────────────────────────────
    # Printed after every real audit run (not after --version or
    # --sslregistration, which return early before the banner). 3.5.95:
    # with --json it goes to stderr like the banner, so stdout stays JSON.
    print(file=banner_to)
    print(c(GREY, "https://github.com/chrono1313/Vendor-Audit"), file=banner_to)
    if exit_code:
        sys.exit(exit_code)


if __name__ == "__main__":
    main()
