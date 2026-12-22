"""What an audit asked, and exactly what came back (4.1.21).

Every DNS lookup, web request and TLS probe of an audit is noted here as it
happens, so each check in a report can show the answer it was rated on and a
reader can repeat the question. The checks themselves don't read it.

One audit runs at a time in a process, so there is one transcript: start()
empties it, take() closes it and returns

    {"domain", "site",
     "dns":  [{"name", "type", "answers", "error", "server", "alias", "note", "cached_at"}],
     "http": [{"url", "status", "version", "sent", "headers", "body", "error"}],
     "tls":  [{"host", "offered", "reply"}],
     "cut":  True when the limits below left something out}

The text belongs to the site being audited, so everything has a limit, and
cookie values, which could sign someone in, are left out. So are IP addresses
in what web and mail servers say: they often repeat the address that asked,
which is this server's.
"""
from __future__ import annotations

import ipaddress
import json
import re
import threading

MAX_TOTAL = 120_000          # characters in one transcript
MAX_RECORDS = 30             # DNS records kept of one answer
MAX_RECORD = 2_000           # characters of one DNS record
MAX_HEADERS = 60             # headers kept of one response
MAX_HEADER = 1_500           # characters of one header's value
MAX_BODY_TEXT = 1_500        # characters of a small text file (security.txt, a policy)
MAX_BODY_HTML = 600          # characters of a web page
# Answers the report already gives with their source, too long to repeat.
_SKIP_HOSTS = ("stat.ripe.net", "api.ssllabs.com")

_lock = threading.Lock()
_log: dict | None = None


def start():
    global _log
    with _lock:
        _log = {"dns": {}, "http": [], "tls": [], "size": 0, "cut": False}


def current():
    """The transcript being written, for a call to pass back to the writers
    below: an answer to an earlier audit's question isn't noted in this one."""
    return _log


def _room(log, n):
    """Count `n` characters, or note that the transcript is full."""
    if log["size"] + n > MAX_TOTAL:
        log["cut"] = True
        return False
    log["size"] += n
    return True


def clean(text):
    """`text` on one line, without characters that don't print: a record or
    a header can hold line breaks and terminal codes."""
    return "".join(c if c.isprintable() else " " for c in str(text))


def _cut(text, limit):
    text = clean(text)
    return text if len(text) <= limit else f"{text[:limit]}… ({len(text):,} characters in all)"


_ADDRESS = re.compile(r"(?<![\w.:-])(?:\d{1,3}([.-])\d{1,3}\1\d{1,3}\1\d{1,3}|"
                      r"[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![\w:]|\.\d)")


def without_addresses(text):
    """`text` with each IP address replaced."""
    def swap(m):
        try:
            ipaddress.ip_address(m[0].replace("-", ".") if m[1] else m[0])
        except ValueError:
            return m[0]
        return "(IP address left out)"
    return _ADDRESS.sub(swap, text or "")


# Headers whose value is an address or a policy of the site's own, or a version.
_AS_SENT = {"location", "content-security-policy", "content-security-policy-report-only", "link", "server",
            "x-owa-version", "x-feserver", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "date", "expires"}


def _header(name, value):
    low = name.lower()
    if low == "set-cookie":
        value = _cookie(value)
    elif low not in _AS_SENT:
        value = without_addresses(value)
    return [name, _cut(value, MAX_HEADER)]


def note_dns(log, name, rtype, answers=None, error=None, server=None, alias=None, note=None, cached_at=None):
    """One DNS question. `answers`: the records as text. `server`: the
    nameserver asked directly, when it wasn't the resolver."""
    if log is None:
        return
    name = str(name).rstrip(".").lower()
    entry = {"name": name, "type": str(rtype), "answers": [_cut(a, MAX_RECORD) for a in (answers or [])[:MAX_RECORDS]]}
    if len(answers or []) > MAX_RECORDS:
        note = "; ".join(filter(None, (note, f"{len(answers)} records, the first {MAX_RECORDS} shown")))
    for key, value in (("error", error), ("server", server), ("note", note), ("cached_at", cached_at),
                       ("alias", alias if alias and alias != name else None)):
        if value:
            entry[key] = value
    key = (name, entry["type"], server or "")
    with _lock:
        if log is not _log:
            return
        old = log["dns"].get(key)
        if old is not None and (error or not old.get("error")):
            return                                   # asked before; a failure doesn't replace an answer
        if _room(log, len(name) + 60 + sum(map(len, entry["answers"]))):
            log["dns"][key] = entry


def note_answer(log, name, rtype, answer):
    """note_dns for dnspython's own answer object."""
    try:
        note_dns(log, name, rtype, [r.to_text() for r in answer.rrset or []])
    except Exception:                    # noqa: BLE001 — a note is a bonus, never the check's problem
        pass


def _cookie(value):
    """A Set-Cookie header without the cookie's value."""
    name, eq, rest = value.partition("=")
    if not eq:
        return value
    _value, semi, attributes = rest.partition(";")
    return f"{name}=(value left out){semi}{attributes}"


def note_http(log, request, response=None, error=None):
    """One web request and its answer, as sent and received: before the HTTP
    client follows a redirect."""
    if log is None or request.url.host in _SKIP_HOSTS:
        return
    entry = {"url": str(request.url), "method": request.method}
    origin = request.headers.get("origin")
    if origin:
        entry["sent"] = {"Origin": origin}
    if error is not None:
        entry["error"] = str(error) or type(error).__name__
    else:
        version = response.extensions.get("http_version") or b""
        entry["status"] = response.status_code
        entry["version"] = version.decode("ascii", "replace") if isinstance(version, bytes) else str(version)
        entry["headers"] = [_header(*h) for h in response.headers.multi_items()[:MAX_HEADERS]]
    with _lock:
        if log is not _log:
            return
        size = len(entry["url"]) + 80 + sum(len(n) + len(v) for n, v in entry.get("headers", ()))
        # The home page is asked for more than once; one copy of the same
        # headers is enough, and the later answers keep their status.
        if entry.get("headers") and any(e["url"] == entry["url"] and e.get("status") == entry["status"]
                                        and e.get("headers") for e in log["http"]) and not origin:
            entry["headers"] = [h for h in entry["headers"] if h[0].lower() in ("location", "content-security-policy")]
            size = len(entry["url"]) + 80 + sum(len(n) + len(v) for n, v in entry["headers"])
        if _room(log, size):
            log["http"].append(entry)
            if response is not None:
                response.extensions["transcript"] = (log, entry)


def note_body(response, body):
    """The start of a response's body: a small text file whole, and the first
    lines of a page that answered over plain HTTP or with an error."""
    log, entry = (getattr(response, "extensions", None) or {}).get("transcript") or (None, None)
    if entry is None or not body:
        return
    kind = (response.headers.get("content-type") or "").lower()
    head = body[:4 * MAX_BODY_TEXT].decode("utf-8", "replace")
    page = "html" in kind or head.lstrip()[:15].lower().startswith(("<!doctype html", "<html"))
    if page and response.status_code < 400 and entry["url"].startswith("https://"):
        return
    if not page and kind and not kind.startswith(("text/", "application/json")):
        return
    text = without_addresses("".join(c for c in head if c in "\n\t" or c.isprintable()).strip())
    limit = MAX_BODY_HTML if page else MAX_BODY_TEXT
    text = text[:limit] + ("…" if len(text) > limit or len(body) > len(head.encode("utf-8", "replace")) else "")
    with _lock:
        if log is _log and _room(log, len(text)):
            entry["body"] = text


def note_tls(log, host, offered, reply):
    """One TLS probe: what the hello offered, and how the server answered."""
    if log is None:
        return
    with _lock:
        if log is _log and _room(log, len(host) + len(offered) + len(reply) + 40):
            log["tls"].append({"host": host, "offered": offered, "reply": reply})


def _about(name, server, text):
    """Whether `name` (or the server asked) has to do with this audit: the
    results in `text` mention it. A lookup left running by an earlier audit
    in this process is not this one's to report."""
    if server:
        name = server.split(" ")[0].rstrip(".")
    if name.endswith((".in-addr.arpa", ".ip6.arpa")) or "." not in name:
        return True
    labels = [x for x in name.lower().split(".")]
    return any(".".join(labels[i:]) in text for i in range(len(labels) - 1))


def take(domain, site, results=None):
    """The finished transcript; later answers are dropped. With `results`,
    only what they have to do with."""
    global _log
    with _lock:
        log, _log = _log, None
    if log is None:
        return None
    dns, http, tls = list(log["dns"].values()), log["http"], log["tls"]
    if results is not None:
        text = json.dumps([domain, site, results], default=str).lower()
        dns = [e for e in dns if _about(e["name"], e.get("server"), text)]
        http = [e for e in http if _about(e["url"].split("/")[2].split(":")[0], None, text)
                or e["url"].startswith("https://hstspreload.org/")]
        tls = [e for e in tls if _about(e["host"].split(":")[0], None, text)]
    out = {"domain": domain, "site": site, "dns": dns, "http": http, "tls": tls}
    if log["cut"]:
        out["cut"] = True
    return out
