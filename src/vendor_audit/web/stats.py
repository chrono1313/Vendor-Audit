"""vendor_audit.web.stats — the statistics (4.1.80).

One SQLite file, stats.sqlite, in the folder systemd gives the service
(StateDirectory= in deploy/vendor-audit.service). One row for each domain and
month:

    code      HMAC-SHA256 of the domain's name with a secret key, in 16 bytes
    month     "2027-01"
    ending    ".gov", or "other" for one that few organizations share
    main      1 for an organization's own name, 0 for a name under it
    deep      1 when a Deep audit is in the row
    version   the Vendor Audit version
    data      stats_facts.row(): results and facts from fixed lists, as JSON,
              compressed (zlib) to about 2 KB

No domain name, IP address or time of an audit is in it, and rows lie in the
order of their codes, so they can't be lined up with the audit log. The key is
in a file of its own that only systemd reads and hands over (LoadCredential=).
Without a key, or a folder, nothing is saved. Rows are deleted after a year.

Nothing here can slow a visitor down. An audit's result only goes in a queue in
memory; one thread takes it out 30 seconds later, when its page has long been
sent, and waits while other audits run. Whatever goes wrong is logged and costs
one row.

deploy/vendor-audit-stats answers questions from the file. The public page,
/statistics (stats_page.py, 4.1.81), is drawn from a snapshot in memory that the
same thread makes: once MIN domains are there, and then each Monday (UTC). The
snapshot is kept in the file's meta table, so a restart shows the same numbers.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import queue
import re
import sqlite3
import threading
import time
import zlib
from datetime import date, datetime, timedelta, timezone

from .. import __version__

log = logging.getLogger("vendor_audit.web")

NAME = "stats.sqlite"
KEY_NAME = "stats.key"                  # the credential's name in the unit file
KEY_RE = re.compile(r"vendor-audit-stats-key:([0-9a-f]{64})")
MONTHS = 12                             # this month and the 11 before it
WAIT_S = 30                             # from an audit's end to its row
BUSY_S = 600                            # the longest a row waits for a quiet moment
WAITING = 200                           # results in the queue; more are dropped
CLEAN_S = 3600                          # how often to look for a new day

_TABLES = """
CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS results (
    code BLOB NOT NULL, month TEXT NOT NULL, ending TEXT NOT NULL, main INTEGER NOT NULL, deep INTEGER NOT NULL,
    version TEXT NOT NULL, data BLOB NOT NULL, PRIMARY KEY (code, month)) WITHOUT ROWID;
"""


def path():
    """Where the statistics are kept, or None."""
    folder = (os.environ.get("STATE_DIRECTORY") or "").split(":")[0]
    return os.path.join(folder, NAME) if folder else None


def read_key():
    """The key systemd handed over, as bytes, or None. Never logged."""
    folder = os.environ.get("CREDENTIALS_DIRECTORY")
    if not folder:
        return None
    try:
        with open(os.path.join(folder, KEY_NAME), encoding="ascii", errors="replace") as f:
            m = KEY_RE.fullmatch(f.read(1000).strip())
    except OSError:
        return None
    return bytes.fromhex(m[1]) if m else None


def month_of(when=None):
    return (when or datetime.now(timezone.utc)).strftime("%Y-%m")


def oldest_month(month):
    """The first month to keep."""
    n = int(month[:4]) * 12 + int(month[5:7]) - 1 - (MONTHS - 1)
    return f"{n // 12:04d}-{n % 12 + 1:02d}"


def plain_name(domain):
    """The name a domain is counted by: www.example.com and example.com are one."""
    name = domain.strip().rstrip(".").lower()
    return name[4:] if name.startswith("www.") and name.count(".") > 1 else name


def code_of(key, domain):
    return hmac.new(key, plain_name(domain).encode(), hashlib.sha256).digest()[:16]


def pack(data):
    return zlib.compress(json.dumps(data, separators=(",", ":"), sort_keys=True).encode())


def unpack(blob):
    return json.loads(zlib.decompress(blob))


def monday(day):
    """The Monday of a date's week."""
    return day - timedelta(days=day.weekday())


class KeyChanged(Exception):
    """The file was written with another key: its codes and new ones never match."""


class Store:
    """The file. Used by one thread."""

    def __init__(self, where, key):
        self.key = key
        self.db = sqlite3.connect(where, timeout=5, isolation_level=None)
        self.db.execute("PRAGMA page_size=1024")            # a new file's: rows are about 2 KB
        self.db.execute("PRAGMA secure_delete=ON")          # a deleted row is overwritten
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(_TABLES)
        mark = hmac.new(key, b"which key is this", hashlib.sha256).hexdigest()[:16]
        self.db.execute("INSERT OR IGNORE INTO meta VALUES ('key', ?)", (mark,))
        if self.db.execute("SELECT value FROM meta WHERE name='key'").fetchone()[0] != mark:
            self.db.close()
            raise KeyChanged
        # What each fact is, for deploy/vendor-audit-stats, which can't import this package.
        from .stats_facts import FACTS
        self.db.execute("INSERT OR REPLACE INTO meta VALUES ('facts', ?)", (json.dumps({n: [x[0], x[1]] for n, x in FACTS.items()}),))

    def save(self, domain, results, audit_domain=None, month=None):
        from . import stats_facts as sf
        from ..audit_checks import _org_domain
        name, month = plain_name(domain), month or month_of()
        new = sf.row(name, results, audit_domain)
        deep = bool((results.get("_scan") or {}).get("deep"))
        code = code_of(self.key, name)
        # One write lock for the read and the write, then done.
        self.db.execute("BEGIN IMMEDIATE")
        try:
            old = self.db.execute("SELECT data FROM results WHERE code=? AND month=? AND deep=1", (code, month)).fetchone()
            if old and not deep:                            # keep what only a Deep audit reads
                old = unpack(old[0])
                for part, only in (("checks", sf.DEEP_CHECKS), ("facts", sf.DEEP_FACTS)):
                    new[part] = {**{k: v for k, v in old[part].items() if k in only}, **new[part]}
            self.db.execute("INSERT OR REPLACE INTO results VALUES (?,?,?,?,?,?,?)", (
                code, month, sf.ending(name), int(_org_domain(name) == name), int(deep or bool(old)), __version__, pack(new)))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def clean(self, month=None):
        """Deletes the rows that are over a year old."""
        return self.db.execute("DELETE FROM results WHERE month < ?", (oldest_month(month or month_of()),)).rowcount

    def domains(self, month=None):
        """How many organizations' own names there are."""
        return self.db.execute("SELECT count(DISTINCT code) FROM results WHERE main=1 AND month >= ?",
                               (oldest_month(month or month_of()),)).fetchone()[0]

    def load_page(self):
        """The public page's last snapshot, or None: there is none, or its questions have changed since."""
        from . import stats_page
        got = self.db.execute("SELECT value FROM meta WHERE name='page'").fetchone()
        got = json.loads(got[0]) if got else {}
        return stats_page.Snapshot(date.fromisoformat(got["made"]), got["lines"]) if got.get("shape") == stats_page.SHAPE else None

    def make_page(self, today):
        """A new snapshot, from each domain's latest month."""
        from . import stats_page
        rows = self.db.execute("SELECT ending, data, max(month) FROM results WHERE main=1 AND month >= ? GROUP BY code",
                               (oldest_month(today.strftime("%Y-%m")),)).fetchall()
        lines = []
        for i, (ending, data, _month) in enumerate(rows):
            lines.append(stats_page.answers(unpack(data), ending))
            if i % 20 == 19:
                time.sleep(0.002)                           # lets a page being made go first
        self.db.execute("INSERT OR REPLACE INTO meta VALUES ('page', ?)", (
            json.dumps({"made": today.isoformat(), "shape": stats_page.SHAPE, "lines": lines}, separators=(",", ":")),))
        return stats_page.Snapshot(today, lines)

    def close(self):
        self.db.close()


class Writer:
    """The queue and the one thread that empties it."""

    def __init__(self, where, key, busy=lambda: False, wait=None):
        self.where, self.key, self.busy = where, key, busy
        self.wait = WAIT_S if wait is None else wait
        self.queue = queue.Queue(maxsize=WAITING)
        self.closing = threading.Event()
        self.dropped = 0
        self.off = False
        self.store = None
        self.page = None                                    # the public page's snapshot
        self.thread = threading.Thread(target=self._run, name="statistics", daemon=True)

    def offer(self, domain, results, audit_domain=None):
        """Called when an audit ends. Takes microseconds, and never raises or waits."""
        if self.off:
            return
        try:
            self.queue.put_nowait((time.monotonic() + self.wait, domain, results, audit_domain))
        except queue.Full:
            self.dropped += 1
            if self.dropped == 1 or self.dropped % 1000 == 0:
                log.warning("statistics: too many results waiting, %d not saved so far", self.dropped)

    def _pause(self, due):
        """Until the row is due and no audit is running, or the service stops."""
        while not self.closing.is_set():
            now = time.monotonic()
            if now >= due and (now >= due + BUSY_S or not self.busy()):
                return
            self.closing.wait(max(0.05, min(due - now, 1.0)))

    def _run(self):
        day = None
        self._try(self._load_page)
        self._try(self._new_page)
        while not (self.closing.is_set() and self.queue.empty()):
            try:
                item = self.queue.get(timeout=CLEAN_S)      # None: the service is stopping
            except queue.Empty:
                item = None
            if item:
                due, *audit = item
                self._pause(due)
                self._try(self._save, *audit)
                item = audit = None                         # a result is large: don't hold it for an hour
            today = datetime.now(timezone.utc).date()
            if today != day and not self.closing.is_set():
                day = today
                self._try(self._clean)
            if not self.closing.is_set():
                self._try(self._new_page)
        if self.store:
            self.store.close()

    def _save(self, domain, results, audit_domain):
        self._store().save(domain, results, audit_domain)

    def _clean(self):
        self._store().clean()

    def _load_page(self):
        self.page = self._store().load_page()

    def _new_page(self, today=None):
        """Makes the public page's snapshot when one is due: none fits, there are enough
        domains to start, or a new week (from Monday) has begun."""
        from . import stats_page
        today = today or datetime.now(timezone.utc).date()
        page = self.page
        if page and page.open and monday(page.made) == monday(today):
            return
        if page and not page.open and self._store().domains() < stats_page.MIN:
            return
        self._pause(time.monotonic())
        if self.closing.is_set():
            return
        self.page = self._store().make_page(today)
        if self.page.open:
            log.info("statistics: the public page is updated")

    def _store(self):
        if self.store is None:
            self.store = Store(self.where, self.key)
        return self.store

    def _try(self, do, *args):
        if self.off:
            return
        try:
            do(*args)
        except KeyChanged:
            self.off = True
            log.warning("statistics: off. The key isn't the one %s was started with; see deploy/INSTALL.md, \"Statistics\"", self.where)
        except Exception as exc:                            # a statistic is never worth an error
            log.warning("statistics: %s: %s: %s", "a row wasn't saved" if do == self._save else "the file couldn't be read or changed",
                        type(exc).__name__, exc)
            if isinstance(exc, sqlite3.Error) and self.store:
                store, self.store = self.store, None        # opened again next time
                try:
                    store.close()
                except sqlite3.Error:
                    pass

    def stop(self, limit=3.0):
        """Saves what is waiting, for up to `limit` seconds."""
        self.closing.set()
        try:
            self.queue.put_nowait(None)                     # wakes the thread
        except queue.Full:
            pass
        self.thread.join(limit)


_writer = None


def start(busy=lambda: False):
    """Called once, as the web service starts."""
    global _writer
    where, key = path(), read_key()
    if not where or not key:
        log.info("statistics: off (%s)", "no folder to keep them in" if not where else "no key")
        return
    _writer = Writer(where, key, busy)
    _writer.thread.start()
    log.info("statistics: on")


def stop():
    global _writer
    writer, _writer = _writer, None
    if writer:
        writer.stop()


def on():
    """Whether statistics are kept here."""
    writer = _writer
    return bool(writer and not writer.off)


def page():
    """The public page's snapshot (stats_page.Snapshot), or None: off, or not read from the file yet."""
    writer = _writer
    return writer.page if writer and not writer.off else None


def public():
    """Whether the public page has numbers on it, so that other pages can link to it."""
    got = page()
    return bool(got and got.open)


def offer(domain, results, audit_domain=None):
    """An audit's result, for the statistics. Does nothing when they are off."""
    if _writer:
        _writer.offer(domain, results, audit_domain)
