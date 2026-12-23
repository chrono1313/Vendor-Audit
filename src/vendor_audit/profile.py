"""vendor_audit.profile — the report's Full details: everything one audit learned
about a domain, arranged by subject instead of by check (4.1.35).

build(report) returns a Profile, which the results page and the text report
both draw. It asks nothing and rates no check: every fact comes from the
audit's results, and a rating shown beside one is the report's own, by the
check's label. It also carries maturity.py's result, which the overview shows. A fact the audit doesn't have is left out, never filled in.
Text from the audited site is plain text here; the renderers escape it.

A table cell is a string or a Cell, or a list of them, shown one after
another. Notes and captions are one short sentence.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import audit_checks as ac
from . import audit_txt_report as _t
from . import maturity, services

MAX_ROWS = 40                # rows of one table that a site can make long
MAX_RAW = 200                # lines of the raw DNS answers
MAX_LINE = 400               # characters of one raw line


@dataclass(frozen=True)
class Cell:
    """text: what to show. code: in the fixed-width font. check: the label of
    the check that rates it, which the page links to. good: this value is
    fine even when the check found another at fault."""
    text: str
    code: bool = False
    check: str | None = None
    good: bool = False


@dataclass(frozen=True)
class Table:
    heads: tuple
    rows: list
    caption: str = ""
    id: str = ""


@dataclass(frozen=True)
class Raw:
    """Text as it came back. in_text: whether the text report shows it too;
    its own Questions and answers section already has the raw answers."""
    text: str
    caption: str = ""
    in_text: bool = True


@dataclass
class Section:
    id: str
    title: str
    note: str
    parts: list = field(default_factory=list)


@dataclass
class Profile:
    providers: Table | None
    services: Table | None
    sections: list
    facts: int
    maturity: maturity.Maturity


# ── Small helpers ────────────────────────────────────────────────────────────

def _code(text):
    return Cell(str(text), code=True) if text not in (None, "") else None


def _codes(items, sep=", "):
    out = []
    for i in items:
        out += [sep, _code(i)] if out else [_code(i)]
    return out or None


def _facts(*rows, caption=""):
    """A two-column table of the rows that have a value."""
    rows = [r for r in rows if r and r[1] not in (None, "", [])]
    return Table(("Item", "What we found"), rows, caption) if rows else None


def _yn(value, yes="Yes", no="No"):
    return None if value is None else yes if value else no


def _date(day):
    """"2027-02-18" -> "February 18, 2027"."""
    from datetime import date
    try:
        d = date.fromisoformat(str(day)[:10])
    except ValueError:
        return str(day) if day else None
    return f"{d:%B} {d.day}, {d.year}"


def _span(seconds):
    """7200 -> "2 hours"."""
    for size, word in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size and seconds % size == 0:
            n = seconds // size
            return f"{n:,} {word}" + ("" if n == 1 else "s")
    return f"{seconds:,} seconds"


def _count(n, word, many=None):
    return f"{n:,} {word if n == 1 else many or word + 's'}"


def _host(url):
    m = re.match(r"(?:https?:)?//([^/:?#]+)", url or "", re.I)
    return m[1].lower() if m else ""


def _cut(text, limit=MAX_LINE):
    return text if len(text) <= limit else text[:limit] + "…"


def _org(host):
    host = (host or "").rstrip(".").lower()
    return ac._org_domain(host) or ".".join(host.split(".")[-2:])


def _pairs(digest, size, sep):
    text = re.sub(r"[^0-9A-Fa-f]", "", digest or "").upper()
    return sep.join(text[i:i + size] for i in range(0, len(text), size))


def _unique(items):
    return list(dict.fromkeys(i for i in items if i))


class _Facts:
    """What the sections read."""

    def __init__(self, report):
        self.report = report
        self.r = report.results
        self.domain = report.original_domain
        self.site = report.audit_domain or report.original_domain
        self.titles = {rec["label"]: rec["title"] for rec in report.records}
        self.outcomes = {rec["label"]: rec["outcome"] for rec in report.records}
        self.severities = {rec["label"]: rec["severity"] for rec in report.records}
        t = self.get("transcript")
        self.dns, self.http, self.tls = t.get("dns") or [], t.get("http") or [], t.get("tls") or []
        # A bot check answered instead of the site: its page and headers say
        # nothing about the site.
        self.web = self.get("server_header")
        self.refused = ac.home_page_refused(self.r)             # 4.1.50
        self.challenged = bool(self.web.get("bot_challenge") or self.refused)

    def get(self, key):
        return self.r.get(key) or {}

    def rated(self, text, label, good=False, code=False):
        return Cell(str(text), code=code, check=label if label in self.titles else None, good=good)

    def finding(self, label):
        """A check's own sentence, linked to it; None when it didn't run."""
        return Cell(self.titles[label], check=label) if label in self.titles else None

    def answers(self, rtype, name):
        name = (name or "").rstrip(".").lower()
        return next((e for e in self.dns if e["type"] == rtype and e["name"] == name and not e.get("server")), None)


# ── Who runs what ────────────────────────────────────────────────────────────

def _spf_includes(tree):
    """The names an SPF record hands sending to, its own terms only."""
    out = []
    for node in tree or []:
        m = re.match(r"\+?(?:include:|redirect=)(\S+)", str(node.get("term") or ""), re.I)
        if m:
            out.append((m[1].rstrip(".").lower(), node))
    return out


def _sender(f, host):
    """Whose service an SPF name is: a provider, the vendor itself, or the name's domain."""
    known = services.by_suffix(host, services.SENDERS)
    return known or ("The vendor itself" if _org(host) == _org(f.domain) else _org(host))


def _selector_owner(f, selector):
    alias = (f.answers("TXT", f"{selector}._domainkey.{f.domain}") or {}).get("alias")
    owner = services.by_suffix(alias, services.SENDERS) if alias else None
    if owner:
        return owner
    provider, selectors = ac.dkim_provider(f.get("mx"))
    return provider if selector in selectors else services.SELECTORS.get(selector)


def _report_readers(dmarc):
    """Host names the DMARC reports go to."""
    return _unique(str(u).split("!")[0].rpartition("@")[2].strip().lower() for u in dmarc.get("rua") or []
                   if str(u).lower().startswith("mailto:") and "@" in str(u))


def _providers(f):
    rows = []

    def row(role, names, how):
        names = _unique(names)
        if names:
            rows.append((role, ", ".join(names), how))

    v = f.get("ip_routing")
    route = next((x for x in (v.get("v4") or {}, v.get("v6") or {}) if x.get("asn")), {})
    cdn = f.web.get("cdn")
    if route:
        owner = services.NETWORKS.get(route["asn"]) or route.get("asn_name") or f'AS{route["asn"]}'
        row("Website", [owner], f'{route.get("address")} belongs to AS{route["asn"]}')
    alias = next(((n, c) for n, x in sorted((f.get("dangling_cname").get("names") or {}).items()) for c in x.get("chain") or []
                  if services.by_suffix(c, services.HOSTING)), None)
    if alias:                                                                                   # 4.1.49
        row("Website hosting", [services.by_suffix(alias[1], services.HOSTING)],
            [_code(alias[0]), " is an alias of ", _code(alias[1])])
    elif str(f.web.get("x_powered_by") or "").strip().lower() == "wp engine":
        row("Website hosting", ["WP Engine"], "The X-Powered-By header")
    if cdn:
        row("Content delivery (CDN)", [str(cdn)], "The home page's response headers")
    mx = f.get("mx")
    hosts = [str(e.get("host") or "").rstrip(".").lower() for e in mx.get("entries") or []]
    if hosts and not mx.get("null_mx"):
        names = [services.by_suffix(h, services.MX) or
                 ("The vendor itself" if _org(h) == _org(f.domain) else _org(h)) for h in hosts]
        row("Receives email", names, ["MX record: ", _code(hosts[0])]
            + ([f" and {len(hosts) - 1} more"] if len(hosts) > 1 else []))
    spf, dkim = f.get("spf"), f.get("dkim")
    includes = _spf_includes(spf.get("lookup_tree"))
    owners = {s: _selector_owner(f, s) for s in dkim.get("found") or []}
    names = [_sender(f, h) for h, _n in includes] + [o for o in owners.values() if o]
    how = []
    if includes:
        how += ["SPF names ", *_codes([h for h, _n in includes][:4])]
    if any(owners.values()):
        how += ["; DKIM keys at " if how else "DKIM keys at ", *_codes([s for s, o in owners.items() if o][:6])]
    row("Can send email", names, how)
    readers = _report_readers(f.get("dmarc"))
    row("Reads DMARC reports",
        [services.by_suffix(h, services.REPORTS) or
         ("The vendor itself" if _org(h) == _org(f.domain) else _org(h)) for h in readers],
        ["Addresses at ", *(_codes(readers[:4]) or [])])
    ns = f.get("ns_health").get("ns_list") or f.get("ns_soa").get("nameservers") or []
    row("DNS", [services.nameserver(n) or ac.claimable_provider(n) or ("The vendor itself" if _org(n) == _org(f.domain) else _org(n)) for n in ns],
        [_count(len(ns), "nameserver") + ", such as ", _code(ns[0])] if ns else "")
    tls = f.get("tls")
    if tls.get("cert_issuer"):
        row("Certificates", [_issuer(tls)], "The issuer named in the website's certificate")
    return Table(("Role", "Provider", "How we know"), rows) if rows else None


def _issuer(tls):
    text = str(_t._expand_cert_issuer(tls.get("cert_issuer")))
    m = re.search(r"\(([^()]+)\)$", text)
    return m[1] if m else text


def _services(f):
    """Services with a verification record, and how many records name none."""
    found, unknown = {}, 0
    for record in f.get("spf").get("txt_records") or []:
        name, use = services.txt_service(record)
        if name is None:
            continue
        if not name:
            unknown += 1
            continue
        row = found.setdefault((name, use), [])
        row.append(re.split(r"(?<=[=:])", str(record).strip('"'), maxsplit=1)[0][:80])
    rows = [(name, use or "Not known", [_code(starts[0] + "…"), f" ({len(starts)} records)" if len(starts) > 1 else ""])
            for (name, use), starts in sorted(found.items(), key=lambda kv: kv[0][0].lower())][:MAX_ROWS]
    if unknown:
        rows.append(("Not recognized", "Not known", _count(unknown, "record") + " that Vendor Audit can't match to a service, "
                     "listed under DNS"))
    return Table(("Service", "Used for", "Record found"), rows) if rows else None


# ── Technical details ────────────────────────────────────────────────────────

def _website(f):
    w, red, ep, clock = f.web, f.get("redirect"), f.get("error_page"), f.get("clock")
    parts = []
    ms, skew = red.get("elapsed_ms"), clock.get("skew_seconds")
    size = w.get("body_bytes")
    if size and red.get("body_truncated"):
        page = f"More than {size // 1024:,} KB"
    else:
        page = f"{size:,} bytes" if size else None
    software = " ".join(str(x) for x in (ep.get("detected"), ep.get("version")) if x)
    version = f.get("http_version").get("version")
    parts.append(_facts(
        ("Home page", _code(w.get("final_url") or red.get("final_url"))),
        ("Answered in", f"{ms:,.0f} ms, with DNS, encryption and any redirects" if ms else None),
        ("Answer", f'HTTP {w["status_code"]}' + (f", over HTTP/1.1. Over HTTP/2, the site refused the audit (HTTP {red['http2_refused']})"
                                                  if red.get("http2_refused") else "") if w.get("status_code") else None),
        ("Content type", _code(w.get("content_type"))),
        ("Page size", page),
        ("Compression", f.rated(w.get("content_encoding") or "None", "Compression") if w.get("status_code") else None),
        ("HTTP version", f.rated(version, "HTTP version") if version else None),
        ("HTTP/3", _yn(ac.http3_offered(f.r), "Offered", "Not offered")),
        ("Server clock", f.rated(f"{abs(skew):,.1f} seconds {'behind' if skew > 0 else 'ahead of'} UTC",
                                 "Server clock accuracy") if skew is not None else None),
        ("CDN", w.get("cdn")),
        ("Page and headers", f"Not shown: the site refused the audit's request ({f.refused})" if f.refused else None),
        ("Bot protection", "A bot check answered instead of the site, so its page and headers aren't shown"
         if f.challenged and not f.refused else None),
        ("Pages that don't exist", [f'Return HTTP {ep["status"]}', f", and name {software}" if software else ""]
         if ep.get("status") else None),
        ("Reads from other sites (CORS)", f.finding("CORS configuration")),
        ("Cached copy", f'{w["age"]} seconds old' if w.get("age") else None),
    ))
    rows = []
    for key in ("http_redirect", "http_redirect_other"):
        h = f.get(key)
        host = h.get("start_host")
        if not host or h.get("error"):
            continue
        codes = h.get("redirect_codes") or []
        if codes:
            rows.append((_code(f"http://{host}"), str(codes[0]), _code(h.get("first_hop_url") or h.get("final_url")), ""))
        elif h.get("status") in ("unreachable", "no_answer"):                                   # 4.1.39
            rows.append((_code(f"http://{host}"), "No answer", "", ""))
        elif h.get("status_code"):
            what = {"http_available": "Answers without encryption", "challenge": "A bot check"}.get(h.get("status"), "An error")
            rows.append((_code(f"http://{host}"), str(h["status_code"]), what, ""))
    u = f.get("www_apex_unified")
    for side in ("apex", "www"):
        host, final = u.get(f"{side}_host"), u.get(f"{side}_final")
        if not host:
            continue
        if u.get(f"{side}_resolves") is False:
            rows.append((_code(f"https://{host}"), "No address", "", ""))
        elif final:
            where = "Stays here" if final == host else _code(f"https://{final}")
            sent = u.get(f"{side}_first_hsts")
            does = "Redirects" if final != host else "Refused the audit" if f.refused else "Answers"
            rows.append((_code(f"https://{host}"), does, where,
                         _code(sent) or "Not sent"))
    if rows:
        parts.append(Table(("Address", "Answer", "Goes to", "HSTS"), rows, "Every way in"))
    return Section("website", "Website", "How the home page answered, and every address that leads to it.", parts)


_SEEN_IN = {"x_powered_by": "X-Powered-By header", "server_header": "Server header",
            "server_header_iis": "Server header", "error_page": "Error page",
            "error_banner": "Error page", "x_aspnet_version": "X-AspNet-Version header",
            "x_aspnetmvc_version": "X-AspNetMvc-Version header", "server": "Server header"}


def _software(f):
    rows, named = [], set()

    def add(name, version, item, label, where):
        last = item.get("eol_last_release")
        if item.get("eol_status") == "eol":
            support = f"Ended {_date(last)}" if re.match(r"\d{4}-\d\d-\d\d$", str(last or "")) else "Ended"
        elif item.get("eol_status") == "ok":
            support = "Supported"
        else:
            support = "Can't tell"
        named.add(name.lower())
        rows.append((name, version or "Not shown", f.rated(support, label) if support != "Can't tell" else support,
                     item.get("eol_last_version") or "", where))

    for t in f.get("tech_eol").get("techs") or []:
        source = str(t.get("source") or "")
        add(t.get("name") or t.get("tech") or "?", t.get("version"), t,
            f'EOL tech: {t.get("tech")} {t.get("version") or ""}'.rstrip(),
            _SEEN_IN.get(source) or source.replace("_", " ").capitalize())
    for o in f.get("os_eol").get("os_findings") or []:
        source = str(o.get("source") or "")
        label = f'EOL OS: {o.get("os")} {o.get("version") or ""}'.rstrip()
        add(o.get("name") or o.get("os") or "?", o.get("version"), o, label if label in f.titles else f'EOL OS: {o.get("os")}',
            _SEEN_IN.get(source) or source.replace("_", " ").capitalize())
    libs = f.get("versioned_libs")
    flawed = {(x.get("library"), x.get("version")) for x in (libs.get("vulnerable") or {}).get("libraries") or []}
    for x in libs.get("libraries") or []:
        key = x.get("library") or "?"
        add(x.get("name") or _t._LIB_DISPLAY_NAMES.get(key) or key, x.get("version"), x,
            f'EOL library: {x.get("library")} {x.get("version")}',
            ["The home page's code", *([", ", Cell("known flaws", check="Known-vulnerable libraries")]
                                       if (x.get("library"), x.get("version")) in flawed else [])])
    if not f.challenged:
        for name in f.web.get("stack") or []:
            # 4.1.49: "ASP.NET 4.0.30319" is the ASP.NET already listed.
            if re.sub(r"^generator: | v?\d[\w.]*$", "", str(name).lower()) not in named:
                rows.append((str(name), "Not shown", "Can't tell without a version", "", "The home page's code or headers"))
    if not rows:
        return None
    return Section("software", "Software and versions", "Read from response headers, the error page and the home page's code.",
                   [Table(("Software", "Version", "Support", "Last in its line", "Where we saw it"), rows[:MAX_ROWS])])


_HEADER_CHECKS = (
    ("Strict-Transport-Security", "HSTS"), ("Content-Security-Policy", "CSP script-src safety"),
    ("X-Frame-Options", "Clickjacking protection"), ("X-Content-Type-Options", "X-Content-Type-Options"),
    ("Referrer-Policy", "Referrer-Policy"), ("Permissions-Policy", "Permissions-Policy"),
    ("Cross-Origin-Opener-Policy", "Cross-Origin-Opener-Policy"),
    ("Cross-Origin-Resource-Policy", "Cross-Origin-Resource-Policy"), ("Integrity-Policy", "Integrity-Policy"),
    ("X-XSS-Protection", "X-XSS-Protection deprecated"), ("Public-Key-Pins", "HPKP absent"), ("Expect-CT", "Expect-CT absent"),
)


def _headers(f):
    if f.challenged:
        return None
    parts = []
    home = f.web.get("final_url") or f.get("redirect").get("final_url") or ""
    entry = next((e for e in f.http if e["url"].rstrip("/") == home.rstrip("/") and e.get("status")
                  and not e.get("sent") and e.get("headers")), None)
    if entry:
        lines = [f'{entry.get("version") or "HTTP"} {entry["status"]}']
        lines += [_cut(f"{n}: {v}") for n, v in entry["headers"]]
        parts.append(Raw("\n".join(lines), "The home page's response headers", in_text=False))
    rows = [(name, f.finding(label)) for name, label in _HEADER_CHECKS if label in f.titles]
    if rows:
        parts.append(Table(("Header", "What it means here"), rows, "Security headers"))
    rows = []
    for c in f.web.get("cookies") or []:
        issues = c.get("issues") or []

        def flag(on, issue, label, issues=issues):
            return "Yes" if on else f.rated("No", label) if issue in issues else "No"
        site = c.get("samesite") or ("Not set" if "missing_samesite" not in issues else f.rated("Not set", "Cookie SameSite"))
        rows.append((str(c.get("name")), flag(c.get("secure"), "missing_secure", "Cookie Secure"),
                     flag(c.get("httponly"), "missing_httponly", "Cookie HttpOnly"), site,
                     f'{c["domain"]} and its subdomains' if c.get("domain") else _host(home) or f.site,
                     _code(c.get("path") or "/")))
    if rows:
        parts.append(Table(("Cookie", "Secure", "HttpOnly", "SameSite", "Sent to", "Path"), rows[:MAX_ROWS], "Cookies"))
    return Section("headers", "Headers and cookies", "What the home page's response tells browsers to do.", parts)


def _page(f):
    p = f.get("page_signals") if f.get("page_signals").get("parsed") else f.get("page_contents")
    if not p.get("parsed") or f.challenged:
        return None
    a, red = p.get("a11y") or {}, f.get("redirect")

    def part(total, bad, what, label):
        if not total:
            return "None"
        return [f"{total:,}", *([", ", f.rated(f"{bad:,} {what}", label)] if bad else [])]
    cap = red.get("body_cap_used")
    forms = p.get("forms_total")
    unsafe = len(p.get("forms_http_action") or [])
    parts = [_facts(
        ("How it's built", "By JavaScript, which Vendor Audit doesn't run. These are from the almost empty page the site sends"
         if p.get("js_shell") else None),                                                    # 4.1.51
        ("Read", f"The first {cap // 1024:,} KB of the page" if red.get("body_truncated") and cap else None),
        ("Title", f.rated(a["title"], "Page title") if a.get("title") else f.rated("None", "Page title")),
        ("Language", _code(a.get("html_lang")) or f.rated("Not declared", "Page language declared")),
        ("Main headings (h1)", str(a["h1_count"]) if a.get("h1_count") is not None else None),
        ("Links", part(a.get("links_total"), a.get("empty_links"), "without a name", "Link names")),
        ("Buttons", part(a.get("buttons_total"), a.get("empty_buttons"), "without a name", "Button names")),
        ("Images", part(a.get("images_total"), a.get("images_missing_alt"), "without alt text", "Image alt text")),
        ("Form fields", part(a.get("inputs_total"), a.get("inputs_unlabeled"), "without a label", "Form labels")),
        ("Forms", part(forms, unsafe, "sent without encryption", "Forms submit over HTTPS")),
        ("Password fields", part(a.get("password_fields"), 0, "", "")),
        ("Frames", part(a.get("iframes_shown"), a.get("iframes_untitled"), "without a title", "Frame titles")),
        ("Zoom on phones", f.rated("Blocked", "Page zoom allowed") if a.get("viewport_blocks_zoom") else "Allowed"),
        ("Privacy policy", _code(a.get("privacy_link")) or f.rated("No link found", "Privacy policy link")),
        ("Scripts", f'{p.get("scripts_total") or 0:,}'),
        ("Style sheets", f'{p.get("stylesheets_total") or 0:,}'),
        ("Files loaded without encryption", f.rated(str(p["mixed_active_count"]), "Mixed content (in-page)")
         if p.get("mixed_active_count") else "None"),
    )]
    rows = []
    for x in p.get("external") or []:
        ok = x.get("integrity")
        rows.append((_code(_cut(x["url"], 160)), services.by_suffix(_host(x["url"]), services.WEB) or _org(_host(x["url"])),
                     x["kind"].capitalize(),
                     "Doesn't apply" if ok is None else "Set" if ok else f.rated("None", "Subresource Integrity")))
    if rows:
        parts.append(Table(("Address", "Company", "Type", "Integrity hash"), rows, "Loaded from other sites"))
    return Section("page", "Page contents", "Read from the home page's HTML.", parts)


# (what was offered, the key in tls_legacy, the check that rates it, whether
# accepting it is good)
_PROBES = (
    ("TLS 1.2 with current (AEAD) ciphers", "reneg", None, True),
    ("TLS 1.2 with older CBC ciphers", "cbc", "TLS 1.2 CBC ciphers", False),
    ("TLS 1.1", "tls1_1", "Legacy TLS disabled", False), ("TLS 1.0", "tls1_0", "Legacy TLS disabled", False),
    ("Post-quantum key exchange", "pq", "Post-quantum key exchange", True),
    ("DHE key exchange", "dhe", "DHE key exchange", False),
    ("Static RSA key exchange", "static_rsa", "Forward secrecy", False),
    ("Static ECDH key exchange", "static_ecdh", "Forward secrecy", False),
    ("SHA-1 and MD5 signatures", "sha1_sig", "TLS 1.2 SHA-1 signatures", False),
    ("3DES ciphers", "des3", "Obsolete ciphers", False), ("RC4 ciphers", "rc4", "Obsolete ciphers", False),
    ("No encryption (NULL ciphers)", "null_cipher", "Forward secrecy", False),
)
# Where tls_legacy keeps what the server chose, for an audit without a transcript.
_CHOSE = {"cbc": "cbc_suite", "rc4": "rc4_suite", "des3": "des3_suite", "dhe": "dhe_suite", "static_ecdh": "static_ecdh_suite",
          "pq": "pq_group", "sha1_sig": "sha1_sig_alg"}
_ACCEPTED = {"accepted", "offered", "chosen", "secure", "insecure"}
_REFUSED = {"refused", "not_offered"}


def _encryption(f):
    t, old = f.get("tls"), f.get("tls_legacy")
    if t.get("error") or not t.get("version"):
        return None
    host = t.get("host") or f"{f.site}:443"
    replies = {e["offered"]: e["reply"] for e in f.tls if e["host"] == host}
    rows = []
    for what, key, label, wanted in _PROBES:
        state = old.get(key)
        if state not in _ACCEPTED | _REFUSED:
            continue
        took = state in _ACCEPTED
        text = "Accepted" if took else "Refused"
        rows.append((what, f.rated(text, label, good=took == wanted) if label else text,
                     replies.get(ac.TLS_OFFERS.get(key)) or old.get(_CHOSE.get(key, "error")) or ""))
    name, _colon, port = host.rpartition(":")
    parts = [_facts(
        ("Server", [_code(name), f" port {port}", *([" at ", _code(t["address"])] if t.get("address") else [])]),
        ("Negotiated", [f.rated(t["version"].replace("TLSv", "TLS "), "TLS 1.3"), *([", ", _code(t["cipher"])] if t.get("cipher") else [])]),
        ("Preferred key exchange", old.get("classic_group")),
        ("Secure renegotiation", f.finding("Secure renegotiation")),
        ("Extended master secret", f.finding("Extended master secret")),
        ("Forward secrecy", f.finding("Forward secrecy")),
        ("SSL Labs grade", f.rated(f.get("ssl_labs").get("worst_grade"), "SSL Labs grade")
         if f.get("ssl_labs").get("worst_grade") else None),
    )]
    if rows:
        parts.append(Table(("Offered", "Answer", "What came back"), rows, "What the server accepts"))
    return Section("tls", "Encryption", "What the web server said to each kind of connection.", parts)


def _certificate(f):
    t = f.get("tls")
    if not t.get("cert_expires"):
        return None
    names = t.get("cert_san_names") or []
    left = t.get("cert_remaining_seconds")
    days = left // 86400 if left is not None else None
    life = t.get("cert_lifetime_days")
    key = " ".join(str(x) for x in (t.get("cert_key_type"), f'{t["cert_key_bits"]}-bit' if t.get("cert_key_bits") else None,
                                    f'({t["cert_key_curve"]})' if t.get("cert_key_curve") else None) if x)
    sct = str(t.get("cert_earliest_sct") or "")
    logs = t.get("cert_sct_logs")
    parts = [_facts(
        ("Names covered", (_codes(names[:12]) or []) + ([f" and {len(names) - 12} more"] if len(names) > 12 else [])),
        ("Issued by", _t._expand_cert_issuer(t.get("cert_issuer"))),
        ("Valid from", _date(t.get("cert_issued"))),
        ("Valid until", _date(t.get("cert_expires"))),
        ("Time left", f.rated(f"{days:,} of {life:,} days" if life else _count(days, "day"), "Certificate renewal")
         if days is not None and days >= 0 else None),
        ("Public key", f.rated(key, "Certificate key size") if key else None),
        ("Signature", f.rated(t["cert_sig_alg"], "Certificate signature", code=True) if t.get("cert_sig_alg") else None),
        ("First publicly logged", [f"{_date(sct)}, {sct[11:19]} UTC", f", in {_count(logs, 'log')}" if logs else ""]
         if len(sct) >= 19 else None),
        ("Allowed by the domain's CAA records", f.finding("CAA allows current CA")),
        ("Trusted by browsers", f.finding("Certificate in browser root store")),
        ("Serial number", _code(_pairs(t.get("cert_serial"), 2, ":"))),
        ("SHA-256 fingerprint", _code(_pairs(t.get("cert_sha256"), 4, " "))),
    )]
    keys = {k.get("name"): k.get("key") for k in t.get("ca_keys") or []}
    chain = t.get("chain_verified") or t.get("chain_sent") or []
    sent, rows = set(t.get("chain_sent") or []), []
    for i, line in enumerate(chain[:10]):
        name, _by, issuer = str(line).rpartition(", issued by ")
        root = name == issuer
        rows.append((name, "Itself" if root else issuer, key if i == 0 else keys.get(name) or "",
                     "Yes" if line in sent else "No, browsers already have it" if root else
                     f.rated("No", "Cert chain completeness")))
    if rows:
        parts.append(Table(("Certificate", "Issued by", "Key", "Sent by the server"), rows, "Chain of trust"))
    return Section("certificate", "Certificate", "The one the website sent.", parts)


def _by_name(spf):
    """4.1.50: whether an SPF record, or one it includes, lets in servers by
    name (a, mx) as well as by address. Those addresses aren't in the count."""
    nodes = list(spf.get("lookup_tree") or [])
    while nodes:
        n = nodes.pop()
        if re.match(r"\+?(?:a|mx)(?:[:/]|$)", str(n.get("term")), re.I):
            return True
        nodes += n.get("children") or []
    return False


def _spf_tree(f, spf):
    lines = []

    def walk(nodes, lead):
        for i, n in enumerate(nodes):
            last = i == len(nodes) - 1
            term = str(n.get("term"))
            m = re.match(r"[+?~-]?(?:include:|redirect=)(\S+)", term, re.I)
            facts = [services.by_suffix(m[1], services.SENDERS) if m else None,
                     _count(n["ipv4"], "address", "addresses") if n.get("ipv4") else None, n.get("note")]
            lines.append((f"{lead}{'└─' if last else '├─'} {term}", ", ".join(x for x in facts if x)))
            walk(n.get("children") or [], lead + ("   " if last else "│  "))
    walk(spf.get("lookup_tree") or [], "")
    if not lines:
        return None
    width = min(max(len(a) for a, _b in lines), 60)
    return "\n".join(_cut(f"{a:<{width}}  {b}".rstrip()) for a, b in lines[:60])


def _email(f):
    d, parts = f.domain, []
    mx, spf, dkim, dm = f.get("mx"), f.get("spf"), f.get("dkim"), f.get("dmarc")
    routes = {x.get("address"): x for x in (f.get("infra_routing").get("mx") or {}).get("lookups") or []}
    if mx.get("null_mx"):
        parts.append(_facts(("Receives email", "No. The domain says so with a null MX record"), caption="Mail servers"))
    else:
        rows = []
        for e in (mx.get("entries") or [])[:MAX_ROWS]:
            host = str(e.get("host") or "").rstrip(".")
            info = (mx.get("mx_hosts") or {}).get(e.get("host")) or {}
            addresses = (info.get("v4") or []) + (info.get("v6") or [])
            back = _unique(p.get("name") for p in info.get("ptr") or [])
            asn = next((routes[a]["asn"] for a in addresses if (routes.get(a) or {}).get("asn")), None)
            rows.append((_code(host), str(e.get("priority")), _codes(addresses[:4]) or "No address",
                         _codes(back[:2]) or "None", f"AS{asn}" if asn else ""))
        if rows:
            parts.append(Table(("Host", "Priority", "Addresses", "Reverse DNS", "Network"), rows, "Mail servers"))
        elif mx and not mx.get("error"):
            parts.append(_facts(("Receives email", "No MX record"), caption="Mail servers"))
    old, rows = f.get("mx_weak_tls").get("results") or {}, []
    for host, s in (f.get("starttls_mx").get("results") or {}).items():
        s = s or {}
        if s.get("error"):
            rows.append((_code(host), "No answer", "", "", ""))
            continue
        legacy = (old.get(host) or {}).get("legacy")
        rows.append((_code(host), str(s.get("tls_version") or "None").replace("TLSv", "TLS "),
                     _t._expand_cert_issuer(s.get("cert_issuer")) or "", _date(s.get("cert_expires")) or "",
                     f.rated("Accepted", "Mail server legacy TLS") if legacy == "accepted" else
                     "Refused" if legacy == "refused" else ""))
    if rows:
        parts.append(Table(("Host", "Encryption", "Certificate from", "Valid until", "TLS 1.0 and 1.1"), rows[:MAX_ROWS],
                           "Encryption on the mail servers"))
    if spf.get("record"):
        tree = _spf_tree(f, spf)
        parts.append(Raw(_cut(spf["record"], 2000) + (f"\n\n{tree}" if tree else ""), "Who may send email (SPF)"))
        many = spf.get("ipv4_addresses")
        parts.append(_facts(
            ("Email from anyone else", f.finding("SPF policy")),
            ("IPv4 addresses that may send", f"{many:,}" + (", plus any its a and mx entries name" if _by_name(spf) else "")
             if many else None),
            ("DNS lookups needed", f.rated(f'{spf["lookup_count"]} of the 10 allowed', "SPF lookup count")
             if spf.get("lookup_count") is not None else None),
            ("Lookups that find nothing", f'{spf["void_lookups"]} of the 2 allowed' if spf.get("void_lookups") is not None else None),
        ))
    elif spf and not spf.get("error"):
        parts.append(_facts(("SPF record", f.finding("SPF policy") or "None published"), caption="Who may send email (SPF)"))
    rows = []
    for s in dkim.get("found") or []:
        k = (dkim.get("keys") or {}).get(s) or {}
        kind = " ".join(x for x in (str(k.get("algorithm") or "").upper(), f'{k["bits"]}-bit' if k.get("bits") else "") if x)
        text = (f.answers("TXT", f"{s}._domainkey.{d}") or {}).get("answers") or [""]
        m = re.search(r"\bp=([A-Za-z0-9+/=]+)", " ".join(text).replace('" "', "").replace('"', ""))
        rows.append((_code(s), _selector_owner(f, s) or "Not known",
                     f.rated(kind, "DKIM key strength", good=k.get("strength") == "good") if kind else "",
                     ", ".join(k["hashes"]) if k.get("hashes") else "Any", _yn(k.get("testing"), "On", "Off") or "",
                     _code(m[1][:20] + "…") if m else ""))
    if rows:
        parts.append(Table(("Selector", "Service", "Key", "Hashes allowed", "Test mode", "Public key"), rows, "Signing keys (DKIM)"))
    elif dkim and not dkim.get("error"):
        parts.append(_facts(("Keys", "None at the selector names mail providers commonly use"), caption="Signing keys (DKIM)"))
    if dm.get("present"):
        parts.append(Raw(_cut(dm.get("record") or "", 2000), "What happens to fake email (DMARC)"))
        does = {"none": "Fake email is delivered", "quarantine": "Fake email goes to spam", "reject": "Fake email is refused"}
        p = dm.get("policy")

        def follows(tag):
            v = dm.get(tag)
            return (_code(f"{tag}={v}"), does.get(v, "")) if v else ("Not set", ["Follows ", _code("p=" + str(p))])

        def aligned(tag, what):
            v = dm.get(tag) or "r"
            return _code(f"{tag}={v}"), (f"Only {what} for the exact domain counts" if v == "s"
                                         else f"{what.capitalize()} for a subdomain counts too")
        readers = _report_readers(dm)
        parts.append(Table(("Setting", "Value", "What it means"), [
            ("Policy", f.rated(f"p={p}", "DMARC policy", code=True), does.get(p, "")),
            *([("Applies to", f'{dm["pct"]}% of fake email', "The rest gets the next weaker treatment")]
              if isinstance(dm.get("pct"), int) and dm["pct"] < 100 else []),
            *([("Test mode", _code("t=y"), "The policy is only being tried out")] if dm.get("testing") else []),
            ("Subdomains", *follows("sp")),
            ("Names that don't exist", *(follows("np") if dm.get("np") else ("Not set", "Follows the setting for subdomains"))),
            ("DKIM alignment", *aligned("adkim", "a signature")),
            ("SPF alignment", *aligned("aspf", "a sender")),
            ("Reports", _codes([str(x).removeprefix("mailto:") for x in dm.get("rua") or []][:4])
             or f.rated("Not set", "DMARC rua reporting"),
             ", ".join(_unique(services.by_suffix(h, services.REPORTS) or
                               ("The vendor itself" if _org(h) == _org(d) else _org(h)) for h in readers))),
        ]))
    elif dm and not dm.get("error"):
        parts.append(_facts(("DMARC record", f.finding("DMARC policy") or "None published"),
                            caption="What happens to fake email (DMARC)"))
    sts, pol, rpt, bimi, dane = f.get("mta_sts"), f.get("mta_sts_policy"), f.get("tls_rpt"), f.get("bimi"), f.get("dane")
    modes = {"enforce": "Required", "testing": "Tested, not required yet", "none": "Turned off"}

    def published(x, record):
        return None if not x or x.get("error") or x.get("present") is None else _code(record) or "Published" if x["present"] else "None published"
    parts.append(_facts(
        ("MTA-STS record", published(sts, sts.get("record"))),
        ("MTA-STS policy", [modes.get(pol.get("mode"), str(pol.get("mode"))),
                            f', remembered for {_span(pol["max_age"])}' if pol.get("max_age") else "",
                            *([", for ", *_codes(pol["mx"][:6])] if pol.get("mx") else [])] if pol.get("mode") else None),
        ("TLS reports (TLS-RPT)", published(rpt, rpt.get("record"))),
        ("DANE", None if not dane or dane.get("error") or not dane.get("mx_count") else
         f'Published for {len(dane.get("with_tlsa") or [])} of {_count(dane["mx_count"], "mail server")}'
         if dane.get("with_tlsa") else "None published"),
        ("Logo in the inbox (BIMI)", published(bimi, bimi.get("record"))),
        ("Mail app settings", [x for label, recs in (f.get("mail_srv").get("services") or {}).items()
                               if recs for x in (_code(f'{label} → {recs[0]["target"]}:{recs[0]["port"]}'), "; ")][:-1]
         or (None if f.get("mail_srv").get("error") or not f.get("mail_srv") else "None published")),
        caption="Encryption between mail servers, and extras"))
    return Section("email", "Email", "Who receives it, who may send it, and what happens to fakes.", parts)


def _dns(f):
    h, soa, sec, caa, w = f.get("ns_health"), f.get("ns_soa"), f.get("dnssec"), f.get("caa"), f.get("wildcard_dns")
    parts, rows = [], []
    hosts = (f.get("infra_routing").get("ns") or {}).get("hosts") or {}
    names = h.get("ns_list") or soa.get("nameservers") or []
    opened, lame = h.get("open_resolver_ns") or [], h.get("lame_ns") or []
    skipped = {x[0] if isinstance(x, (list, tuple)) else x for x in h.get("unprobed") or []}
    for n in names[:MAX_ROWS]:
        a = hosts.get(n) or {}
        tcp, edns = (h.get("tcp") or {}).get(n), (h.get("edns") or {}).get(n)
        rows.append((_code(n), _codes((a.get("v4") or []) + (a.get("v6") or [])) or "",
                     str((h.get("serials") or {}).get(n) or ""),
                     "" if tcp is None else "Yes" if tcp else f.rated("No", "Nameservers over TCP"),
                     "" if edns is None else "Yes" if edns == "ok" else f.rated("No", "Nameserver EDNS"),
                     "" if n in skipped or not h.get("probed") else
                     f.rated("Yes", "NS not open resolver") if n in opened else "No"))
    if rows:
        parts.append(Table(("Nameserver", "Addresses", "Serial", "TCP", "EDNS", "Open to anyone"), rows))
    s, tld, dom = soa.get("soa") or {}, sec.get("tld") or {}, sec.get("domain") or {}
    parent, serials = h.get("parent") or {}, set((h.get("serials") or {}).values())
    timers = [(word, s.get(key)) for word, key in (("refresh", "refresh"), ("retry", "retry"), ("expire", "expire"),
                                                   ("remember missing names", "minimum"))]
    un, https = f.get("unregistered_domains"), f.get("https_rr")
    signed = None
    if sec and not dom.get("error"):
        on = bool(dom.get("dnskey") or dom.get("ad_flag"))
        signed = ["On" if on else "Off", f' here, {"on" if tld.get("signed") else "off"} for ' if tld.get("tld") else "",
                  *([_code("." + tld["tld"])] if tld.get("tld") else [])]
    shown = _unique(x for x in un.get("checked") or [])
    parts.append(_facts(
        ("Zone", _code(soa.get("zone") or soa.get("name"))),
        ("Listed at the parent zone", None if not parent.get("ns") else
         f.rated("The same nameservers", "Nameserver delegation match", good=True)
         if {x.rstrip(".").lower() for x in parent["ns"]} == {x.rstrip(".").lower() for x in names} else
         f.finding("Nameserver delegation match") or _codes(parent["ns"][:8])),
        ("In step with each other", None if len(serials) == 0 or len(h.get("serials") or {}) < 2 else
         f.rated("No, they serve different versions", "Nameserver SOA serials") if len(serials) > 1 else
         "Yes, both serve the same version" if len(h["serials"]) == 2 else
         f"Yes, all {len(h['serials'])} serve the same version"),
        ("Not serving the zone", _codes(lame) if lame else None),
        ("Software version", (_codes(_unique(str(v) for v in h["versions"].values())[:4])) if h.get("versions") else
         "Hidden" if h.get("probed") else None),
        ("DNSSEC", signed),
        ("Certificates allowed from (CAA)", None if caa.get("error") or not caa else
         _codes((caa.get("records") or [])[:8]) if caa.get("present") else f.finding("CAA records") or "Anyone, no record published"),
        ("Primary and contact (SOA)", [_code(s["primary"]), ", ", _code(s.get("admin"))] if s.get("primary") and s.get("admin") else None),
        ("Timers (SOA)", ", ".join(f"{word} {_span(v)}" for word, v in timers if isinstance(v, int)).capitalize() or None),
        ("Names that don't exist", None if w.get("wildcard") is None else
         "Resolve anyway, through a wildcard record" if w["wildcard"] else "Don't resolve"),
        ("Private addresses", _codes((f.get("private_addrs").get("private") or [])[:8]) or
         ("None" if f.get("private_addrs").get("names") else None)),
        ("HTTPS record", None if https.get("present") is None else _codes(https.get("records") or []) or "None published"),
        ("Domains its records rely on", [_count(len(shown), "domain") + ": ", ", ".join(shown[:20]),
                                         ". " if un.get("missing") or not un.get("unknown") else "",
                                         f.finding("Unregistered domains in records") or ""] if shown else None),
    ))
    records = f.get("spf").get("txt_records") or []
    if records:
        rows = []
        for x in records:
            name, _use = services.txt_service(x)
            kind = "SPF" if str(x).lower().startswith("v=spf1") else "Not a service" if name is None else name or "Not recognized"
            rows.append((kind, _code(_cut(str(x), 500))))
        size = f.get("spf").get("txt_size")
        parts.append(Table(("Service", "Record"), rows, f'Text records at {f.domain} ({len(rows)}'
                           + (f", {size:,} bytes" if size else "") + ")", id="txt"))
    return Section("dns", "DNS", "What the domain's nameservers say, and how they behave.", parts)


def _network(f):
    v, infra, rows = f.get("ip_routing"), f.get("infra_routing"), []
    words = {"valid": "Valid", "invalid": "Invalid", "not-found": "Not signed"}

    def row(what, x, label):
        if x.get("address"):
            status = x.get("rpki_status")
            rows.append((what, _code(x["address"]), _code(x.get("prefix")) or "Not found", f'AS{x["asn"]}' if x.get("asn") else "",
                         f.rated(words.get(status, status), label, good=status == "valid") if status else "Couldn't check"))
    v4, v6 = v.get("v4") or {}, v.get("v6") or {}
    row("Website", v4, "IPv4 RPKI")
    row("Website", v6, "IPv6 RPKI")
    for kind, label in (("mx", "Mail server RPKI"), ("ns", "Nameserver RPKI")):
        for x in (infra.get(kind) or {}).get("lookups") or []:
            row(_code(x.get("host")) or "", x, label)
    if not rows:
        return None
    networks = {r[3] for r in rows if r[3]}
    roas = v4.get("roas") or []
    parts = [Table(("Server", "Address", "Announced as", "Network", "Route signed (RPKI)"), rows[:MAX_ROWS]), _facts(
        ("Website's network", [f'AS{v4["asn"]}', f', {v4["asn_name"]}' if v4.get("asn_name") else ""] if v4.get("asn") else None),
        ("Signed route", _codes([f'{x.get("prefix")} from AS{str(x.get("origin")).removeprefix("AS")}, longest /{x.get("max_length")}'
                                 for x in roas[:6]], "; ")),
        ("Seen by route collectors", _yn(v4.get("irr_in_ris"))),
        ("Website on IPv6", "Yes" if v6.get("address") else f.finding("IPv6") or "No" if v and not v6.get("error") else None),
        ("Networks in total", str(len(networks)) if networks else None),
    )]
    return Section("network", "Network", "Where each server's address is announced, from RIPEstat's public routing data.", parts)


def _files(f):
    s, cp, gpc = f.get("security_txt"), f.get("change_password"), f.get("gpc")
    parts = []
    body = next((e.get("body") for e in f.http if e["url"] == s.get("found_at") and e.get("body")), None) or s.get("excerpt")
    if s.get("present") and s.get("found_at"):
        parts.append(Raw(s["found_at"] + (f"\n\n{body}" if body else ""), "security.txt"))
    parts.append(_facts(
        ("security.txt", f.finding("security.txt")),
        ("Security contact", _codes((s.get("contact") or [])[:5])),
        ("security.txt expires", _date(s.get("expires"))),
        ("Disclosure policy", _code(s.get("policy"))),
        ("Change-password address", f.finding("Change-password URL") if cp else None),
        ("Global Privacy Control", f.finding("Global Privacy Control") if gpc else None),
    ))
    return Section("files", "Published files", "Files a site can publish at standard addresses.", parts)


def _raw_dns(f):
    """The resolver's answers. Left out: questions about names that turned out
    to have nothing (DKIM guesses, the made-up name), and the domain's text
    records, which have their own table."""
    lines = []
    made_up = f.get("wildcard_dns").get("name")
    for e in f.dns:
        if e.get("server") or "," in e["type"] or (e["type"] == "TXT" and e["name"] == f.domain) or e["name"] == made_up:
            continue
        got = e.get("answers") or []
        if not got and ("._domainkey." in e["name"] or e["type"] in ("CNAME", "TLSA", "SRV") or e.get("error")):
            continue
        if e.get("alias"):
            lines.append((e["name"], "CNAME", e["alias"]))
        lines += [(e.get("alias") or e["name"], e["type"], a) for a in got] or [(e["name"], e["type"], "(none)")]
    lines = list(dict.fromkeys(lines))
    if not lines:
        return None
    width = min(max(len(n) for n, _t, _a in lines), 50)
    text = [_cut(f"{n:<{width}}  {t:<6}  {a}") for n, t, a in lines[:MAX_RAW]]
    if len(lines) > MAX_RAW:
        text.append(f"… and {len(lines) - MAX_RAW:,} more")
    return Section("raw", "DNS answers", "The records behind this page, as they came back. The domain's own text records are under DNS.",
                   [Raw("\n".join(text), in_text=False)])


_SECTIONS = (_website, _software, _headers, _page, _encryption, _certificate, _email, _dns, _network, _files, _raw_dns)


def _filled(cell):
    return any(_filled(c) for c in cell) if isinstance(cell, list) else bool(cell.text if isinstance(cell, Cell) else cell)


def count_facts(tables):
    """How many facts the tables hold: every filled cell beside a row's name.
    Raw answers aren't counted, since the tables are made from them."""
    return sum(1 for t in tables if t for row in t.rows for cell in row[1:] if cell and _filled(cell))


def build(report):
    """The Profile of one audit's Report."""
    f = _Facts(report)
    sections = []
    for make in _SECTIONS:
        s = make(f)
        if s:
            s.parts = [p for p in s.parts if p]
            if s.parts:
                sections.append(s)
    providers, found = _providers(f), _services(f)
    tables = [providers, found, *(p for s in sections for p in s.parts if isinstance(p, Table))]
    return Profile(providers, found, sections, count_facts(tables), maturity.build(f))
