"""vendor_audit.web.counter — how many audits have been run (4.1.55).

One small file holds one number:

    {"audits": 928}

No domain, address or time of an audit is in it. It is the only thing the web
service keeps on disk. The file is in the folder systemd gives the service
(StateDirectory= in deploy/vendor-audit.service); without a folder, nothing is
counted and the front page has no line about it.
"""
from __future__ import annotations

import json
import logging
import os
import threading

log = logging.getLogger("vendor_audit.web")
NAME = "audit-count.json"
_lock = threading.Lock()


def path():
    """Where the count is kept, or None. systemd can list several folders."""
    folder = (os.environ.get("STATE_DIRECTORY") or "").split(":")[0]
    return os.path.join(folder, NAME) if folder else None


def read(where=None):
    """The number of audits, or None when there is no file or it can't be read."""
    where = where or path()
    if not where:
        return None
    try:
        with open(where, encoding="utf-8") as f:
            audits = json.load(f)["audits"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return audits if type(audits) is int and audits >= 0 else None


def write(where, audits):
    """Replaces the file in one step, so a crash leaves the old count or the new one."""
    new = where + ".new"
    with open(new, "w", encoding="utf-8") as f:
        json.dump({"audits": audits}, f)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(new, where)


def add(where=None):
    """One more audit. Never raises: an audit's result matters more than its count."""
    where = where or path()
    if not where:
        return
    with _lock:
        try:
            now = read(where)
            if now is None and os.path.exists(where):
                log.warning("the audit count in %s can't be read, so this audit isn't counted", where)
                return
            write(where, (now or 0) + 1)
        except OSError as exc:
            log.warning("the audit count couldn't be saved: %s", exc)


def line():
    """("928", "audits run") for the front page, or None."""
    audits = read()
    return (f"{audits:,}", "audit run" if audits == 1 else "audits run") if audits else None
