"""3.5.75: live progress of a web audit, for the waiting page.

The audit runs in a worker process. It notes when each check starts and
finishes in memory (a dict update under a lock, a microsecond or two), and a
background thread writes those notes to a small JSON file four times a
second, only when they changed. The checks never wait on the file. The web
process reads the file to answer the waiting page's status requests.

Nothing here can slow the report down or make it fail: every write is best
effort, and a progress object that can't write simply stops writing.
"""
from __future__ import annotations

import json
import os
import threading
import time

WRITE_EVERY_S = 0.25


class Progress:
    """Notes for one audit, written to `path` while it runs."""

    def __init__(self, path: str):
        self.path = path
        self.t0 = time.monotonic()
        self._lock = threading.Lock()
        self._checks: dict = {}         # key -> [started_s, finished_s or None]
        self._planned: list = []
        self._phase = "starting"
        self._dirty = True
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._writer, name="audit-progress", daemon=True)
        self._thread.start()

    def _now(self) -> float:
        return round(time.monotonic() - self.t0, 2)

    def plan(self, keys, phase: str | None = None) -> None:
        """Checks the audit will run; a phase, when given, is the stage it
        is in (3.5.81: checks can be added without changing it)."""
        with self._lock:
            self._planned += [k for k in keys if k not in self._planned]
            if phase:
                self._phase = phase
            self._dirty = True

    def start(self, key: str) -> None:
        with self._lock:
            self._checks[key] = [self._now(), None]
            self._dirty = True

    def done(self, key: str) -> None:
        with self._lock:
            entry = self._checks.setdefault(key, [self._now(), None])
            entry[1] = self._now()
            self._dirty = True

    def snapshot(self) -> dict:
        with self._lock:
            self._dirty = False
            # written_at: the file is written only when something changed, so
            # readers add the time since then to "elapsed".
            return {"elapsed": self._now(), "written_at": time.time(), "phase": self._phase,
                    "planned": list(self._planned),
                    "checks": {k: list(v) for k, v in self._checks.items()}}

    def _write(self) -> None:
        data = self.snapshot()
        tmp = f"{self.path}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, separators=(",", ":"))
        os.replace(tmp, self.path)

    def _writer(self) -> None:
        while not self._stop.wait(WRITE_EVERY_S):
            if self._dirty:
                try:
                    self._write()
                except OSError:
                    return

    def close(self) -> None:
        """Stop writing, and mark the audit as finished."""
        self._stop.set()
        with self._lock:
            self._phase = "finishing"
        try:
            self._write()
        except OSError:
            pass


class _Null:
    """Stands in when no one is watching (the CLI, tests, cached results)."""

    def plan(self, keys, phase=None):
        pass

    def start(self, key):
        pass

    def done(self, key):
        pass

    def close(self):
        pass


NULL = _Null()


# ── What the waiting page shows ──────────────────────────────────────────────
# Each line groups checks. Lines name the domain or no owner: the visitor
# typed a name in, and may not run it.
# (label, check keys, what a slow check is waiting on)
LINES = [
    ("Fetching {domain}'s home page", ("redirect",), "{domain}'s web server"),
    ("Email records: SPF, DMARC, DKIM, MX, MTA-STS",
     ("spf", "dmarc", "mx", "mta_sts", "tls_rpt", "bimi", "dkim", "mail_srv", "ms_setup", "mta_sts_policy",
      "redirect_target_spf", "redirect_target_dmarc", "redirect_target_mx", "redirect_target_mta_sts",
      "redirect_target_tls_rpt", "redirect_target_dkim", "redirect_target_ms_setup", "redirect_target_mta_sts_policy"),
     "the email records' DNS servers"),
    ("Nameservers, DNSSEC and CAA",
     ("ns_soa", "ns_health", "dnssec", "caa", "dangling_cname", "wildcard_dns", "private_addrs", "https_rr", "site_names",
      "redirect_target_ns_health", "unregistered_domains"),
     "the domain's nameservers"),
    ("Network routes (RPKI) and IPv6", ("ip_routing", "infra_routing", "redirect_target_infra_routing"),
     "RIPEstat routing data"),
    ("TLS certificate, versions and ciphers", ("tls", "tls_legacy", "cert_variant", "redirecting_cert"), "{domain}'s web server"),
    ("HTTP headers and redirects",
     ("http_version", "hsts", "http_redirect", "http_redirect_other", "http_redirect_typed", "server_header", "www_apex_unified",
      "error_page", "cors", "csp_nonce"),
     "{domain}'s web server"),
    ("security.txt and other well-known files", ("security_txt", "change_password", "gpc"),
     "{domain}'s web server"),
    ("Page scripts and libraries", ("versioned_libs", "page_signals", "page_contents", "script_domains", "site_files", "source_maps"), "the other sites it uses"),
    ("Mail servers: STARTTLS and DANE", ("starttls_mx", "dane", "redirect_target_dane", "redirect_target_starttls_mx",
                                         "mx_weak_tls", "mail_web"),
     "the mail servers"),
]
SLOW_AFTER_S = 4
# Checks that may be added after the others are planned: the follow-ups
# once the home page is in, and (3.5.81) the mail-server checks once MX is.
_POST = {"mta_sts_policy", "redirect_target_mta_sts_policy", "versioned_libs", "page_signals", "page_contents",
         "script_domains", "starttls_mx", "dane", "redirect_target_dane", "redirect_target_starttls_mx",
         "unregistered_domains", "site_files", "source_maps", "mx_weak_tls", "mail_web"}         # 3.5.90
# Lines shown only for a deep scan, by their first check. 3.5.87: not the
# page scripts line, whose library versions run on every scan.
_DEEP_ONLY = {"starttls_mx"}


def elapsed_now(snapshot: dict | None) -> float:
    """Seconds since the audit started, as of now."""
    snap = snapshot or {}
    since = max(0.0, time.time() - snap["written_at"]) if snap.get("written_at") else 0.0
    return round((snap.get("elapsed") or 0) + since, 1)


def lines(snapshot: dict | None, domain: str, deep: bool) -> list:
    """The waiting page's lines for a progress snapshot: label, state
    ("pending", "running" or "done") and, for a line slower than
    SLOW_AFTER_S, what it is waiting on."""
    snap = snapshot or {}
    checks = snap.get("checks") or {}
    planned = set(snap.get("planned") or [])
    phase = snap.get("phase") or "starting"
    now = elapsed_now(snap)
    past_post = phase in ("post", "finishing")
    out = []
    for label, keys, waits in LINES:
        if not deep and keys[0] in _DEEP_ONLY:
            continue
        mine = [k for k in keys if k in checks or k in planned]
        if not mine and (past_post or (phase == "pool" and keys[0] not in _POST)):
            continue                    # nothing of this kind runs for this domain
        running = [k for k in mine if k in checks and checks[k][1] is None]
        finished = [k for k in mine if k in checks and checks[k][1] is not None]
        # A line whose checks all finished is done; one of its later checks
        # (the MTA-STS policy, say) turns it back to running if it starts.
        if running:
            state = "running"
        elif mine and len(finished) == len(mine):
            state = "done"
        else:
            state = "pending"
        note = None
        if running:
            longest = max(now - checks[k][0] for k in running)
            if longest >= SLOW_AFTER_S:
                note = f"waiting on {waits.format(domain=domain)} · {int(longest)} s"
        out.append({"label": label.format(domain=domain), "state": state, "note": note})
    if phase == "finishing":
        out.append({"label": "Writing the report", "state": "running", "note": None})
    return out
