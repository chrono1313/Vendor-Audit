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

import base64
import binascii
import copy
import re
from dataclasses import dataclass, field, replace
from datetime import date, datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin

from . import audit_checks as ac
from . import audit_txt_report as _t
from . import broken_keys, explain, maturity, services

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
    fold: bool = False          # 4.1.52: closed on the page until it's opened
    repeats: bool = False       # 4.1.58: the checks' own sentences: not counted as facts, and the page shows only the findings


@dataclass(frozen=True)
class Raw:
    """Text as it came back. in_text: whether the text report shows it too.
    4.1.53: that report is the one to send a vendor, and a long list of raw
    answers there can look like a list of problems, so it has none."""
    text: str
    caption: str = ""
    in_text: bool = True
    fold: bool = False          # 4.1.58: closed on the page until it's opened


@dataclass
class Section:
    id: str
    title: str
    note: str
    parts: list = field(default_factory=list)
    summary: str = ""           # 4.1.58: the line that stands for it on the page until it's opened


@dataclass
class Profile:
    providers: Table | None
    services: Table | None
    sections: list
    facts: int
    maturity: maturity.Maturity
    stands_out: list = field(default_factory=list)      # 4.1.58: a few lines, each a cell
    services_summary: str = ""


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
    if re.fullmatch(r"[\d.]+|[0-9a-f:]*:[0-9a-f:.]*", host):          # 4.1.58: an IP address has no domain
        return host
    return ac._org_domain(host) or ".".join(host.split(".")[-2:])


def _pairs(digest, size, sep):
    text = re.sub(r"[^0-9A-Fa-f]", "", digest or "").upper()
    return sep.join(text[i:i + size] for i in range(0, len(text), size))


def _unique(items):
    return list(dict.fromkeys(i for i in items if i))


def _say(*parts):
    """4.1.58: a section's summary: the parts that have something to say."""
    return ". ".join(p for p in parts if p)


def _and(items):
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def _some(items, limit):
    """The first few, and how many more there are."""
    return ", ".join(items) if len(items) <= limit else ", ".join(items[:limit]) + f" and {len(items) - limit:,} more"


def _long(heads, rows, caption, limit=8):
    """A table that opens on a click when it has more than `limit` rows."""
    return Table(heads, rows, f"{caption} ({len(rows)})" if len(rows) > limit else caption, fold=len(rows) > limit) if rows else None


def _as(asn):
    """4.1.59: "AS13335, Cloudflare": a network's number, and its company when we know it."""
    if not asn:
        return ""
    who = services.NETWORKS.get(int(asn)) if str(asn).isdigit() else None
    return f"AS{asn}" + (f", {services.company(who)}" if who else "")


def _company(f, host):
    """Whose site a host is: a company, the vendor itself, or "" when the name says it already."""
    host = host.removeprefix("*.")
    if _org(host) in (_org(f.domain), _org(f.site)):
        return "The vendor itself"
    return services.by_suffix(host, services.WEB) or services.by_suffix(host, services.CLOUDS) or ""


# 4.1.54: when a domain redirects to another organization's, these results
# are about the name that was typed (the other name's start with
# "redirect_target_"), and those are about the name it leads to.
_BOTH_KEYS = {"spf", "dmarc", "mx", "mta_sts", "mta_sts_policy", "tls_rpt", "dkim", "dane", "starttls_mx", "ns_health", "infra_routing",
              "ms_setup"}
_TYPED_ONLY_KEYS = {"bimi", "mail_srv", "mx_weak_tls", "private_addrs", "dangling_cname", "wildcard_dns", "unregistered_domains"}
_SITE_DNS_KEYS = {"dnssec", "caa", "ns_soa", "https_rr"}
_SITE_DNS_CHECKS = {"CAA records"}


class _Facts:
    """What the sections read."""
    side = ""                   # "typed" or "target", in one of names()

    def __init__(self, report):
        self.report = report
        self.r = report.results
        self.domain = self.typed = report.original_domain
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
        self.roles = {}                     # 4.1.56: job -> the companies that do it, filled in by _providers
        self.ended = []                     # 4.1.58: software without support, filled in by _software

    def get(self, key):
        if (self.side == "target" and key in _TYPED_ONLY_KEYS) or (self.side == "typed" and key in _SITE_DNS_KEYS):
            return {}
        if self.side == "target" and key in _BOTH_KEYS:
            key = "redirect_target_" + key
        return self.r.get(key) or {}

    def own(self, host):
        """Whether a host is the vendor's: under this name or, 4.1.57, under
        the other of the two when the domain redirects."""
        return _org(host) in {_org(self.domain), _org(self.site), _org(self.typed)}

    def names(self):
        """4.1.54: this audit's domain or, when it redirects to another
        organization's, the two of them: each a _Facts that reads only what
        was found about its own name."""
        if self.side or not self.r.get("redirect_target_ns_health"):
            return [self]
        typed, target = copy.copy(self), copy.copy(self)
        typed.side, target.side, target.domain = "typed", "target", self.site
        return [typed, target]

    def _label(self, label):
        """The name a check's result goes by, or None when it has none here."""
        if self.side == "target" and label not in _SITE_DNS_CHECKS:
            label = "redirect target: " + label
        elif self.side == "typed" and label in _SITE_DNS_CHECKS:
            return None
        return label if label in self.titles else None

    def rated(self, text, label, good=False, code=False):
        return Cell(str(text), code=code, check=self._label(label), good=good)

    def finding(self, label):
        """A check's own sentence, linked to it; None when it didn't run."""
        label = self._label(label)
        return Cell(self.titles[label], check=label) if label else None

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


def _spf_hosts(f):
    """4.1.53: every name the domain's SPF hands sending to, looking inside the
    vendor's own records (include:_spf.example.com) but not inside a
    provider's. "The vendor itself" says nothing about who is listed there."""
    out, todo = [], list(f.get("spf").get("lookup_tree") or [])
    while todo:
        node = todo.pop(0)
        m = re.match(r"\+?(?:include:|redirect=|a:|mx:|exists:)(\S+)", str(node.get("term") or ""), re.I)
        # exists:%{i}._spf.example.net: the name after the last macro says whose it is.
        host = re.split(r"[/]", m[1].rpartition("}")[2])[0].strip(".").lower() if m else ""
        if "." not in host:
            continue
        out.append(host)
        if _org(host) == _org(f.domain):
            todo += node.get("children") or []
    return _unique(out)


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


def _not_agreed(dm):
    """4.1.57: said of report addresses at a domain that hasn't agreed to receive them (RFC 9990 §4)."""
    no = _unique(e.get("domain") for e in dm.get("rua_external") or [] if e.get("authorized") is False)
    return f". No reports are sent to {', '.join(no)}, which hasn't agreed to receive them" if no else ""


def _failure_reports(f, dm):
    """4.1.56: who gets a report on each email that fails, as a row of the DMARC settings."""
    to = [str(x).removeprefix("mailto:") for x in dm.get("ruf") or []]
    if not to:
        return []
    who = _unique(services.by_suffix(h, services.REPORTS) or ("The vendor itself" if _org(h) == _org(f.domain) else _org(h))
                  for h in (x.split("!")[0].rpartition("@")[2].strip().lower() for x in to) if h)
    return [("Failure reports", _codes(to[:4]), (", ".join(who) + ". " if who else "") + "These can include parts of real emails")]


def _providers(f):
    rows = []

    def row(role, names, how):
        names = _unique(names)
        if names:
            rows.append((role, ", ".join(names), how))
            f.roles.setdefault(role, names)

    v = f.get("ip_routing")
    route = next((x for x in (v.get("v4") or {}, v.get("v6") or {}) if x.get("asn")), {})
    cdn = f.web.get("cdn")
    if route:
        owner = services.NETWORKS.get(route["asn"]) or route.get("asn_name") or f'AS{route["asn"]}'
        row("Website", [owner], f'{route.get("address")} belongs to AS{route["asn"]}')
    named = _host_header(f)
    # The aliases are the typed name's, so they say nothing about a site it leads to (4.1.54).
    aliases = f.get("dangling_cname").get("names") or {} if len(f.names()) == 1 else {}
    alias = next(((n, c) for n, x in sorted(aliases.items()) for c in x.get("chain") or []
                  if services.by_suffix(c, services.HOSTING)), None)
    if alias:                                                                                   # 4.1.49
        row("Website hosting", [services.by_suffix(alias[1], services.HOSTING)],
            [_code(alias[0]), " is an alias of ", _code(alias[1])])
    elif str(f.web.get("x_powered_by") or "").strip().lower() == "wp engine":
        row("Website hosting", ["WP Engine"], "The X-Powered-By header")
    elif named and services.by_suffix(named, services.HOSTING):                                 # 4.1.54
        row("Website hosting", [services.by_suffix(named, services.HOSTING) + (" (shared hosting)" if named.startswith("shared.") else "")],
            ["The ", _code("host-header"), " response header, which says ", _code(named), " in Base64"])
    else:                                                                                       # 4.1.56
        back = next((x for x in f.get("site_names").get("names") or [] if services.by_suffix(x.get("name"), services.SERVERS)), None)
        owner = services.by_suffix(back["name"], services.SERVERS) if back else None
        if owner and services.company(owner) not in {services.company(n) for n in f.roles.get("Website") or []}:
            row("Website hosting", [owner], [_code(back["address"]), " goes by ", _code(back["name"]), " in reverse DNS"])
    built = (_page_data(f).get("seen") or {}).get("built_by")
    if built and not f.challenged:                                                              # 4.1.54
        row("Website platform", [built[0]], ["A credit link on the home page, to ", _code(built[1])])
    if cdn:
        row("Content delivery (CDN)", [str(cdn)], "The home page's response headers")
    for one in f.names():
        _email_and_dns_providers(one, row)
    tls = f.get("tls")
    if tls.get("cert_issuer"):
        row("Certificates", [_issuer(tls)], "The issuer named in the website's certificate")
    return Table(("Role", "Provider", "How we know"), rows) if rows else None


def _host_header(f):
    """4.1.54: what a hosting company's host-header response header says, which it writes in Base64."""
    home = (f.web.get("final_url") or "").rstrip("/")
    said = next((v for e in f.http if e["url"].rstrip("/") == home for n, v in e.get("headers") or [] if n.lower() == "host-header"), "")
    try:
        name = base64.b64decode(said, validate=True).decode("ascii").strip().lower()
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return ""
    return name if re.fullmatch(r"[a-z0-9.-]{4,100}", name) else ""


def _email_and_dns_providers(f, add):
    """The rows about one name's email and DNS."""
    def row(role, names, how):
        add(role + (f" for {f.domain}" if f.side else ""), names, how)
        if f.side != "typed" and names:                 # the website is the other domain's
            f.roles[role] = _unique(names)
    mx = f.get("mx")
    hosts = [str(e.get("host") or "").rstrip(".").lower() for e in mx.get("entries") or []]
    if hosts and not mx.get("null_mx"):
        names = [services.by_suffix(h, services.MX) or
                 ("The vendor itself" if _org(h) == _org(f.domain) else _org(h)) for h in hosts]
        row("Receives email", names, ["MX record: ", _code(hosts[0])]
            + ([f" and {len(hosts) - 1} more"] if len(hosts) > 1 else []))
    spf, dkim = f.get("spf"), f.get("dkim")
    senders = _spf_hosts(f)
    senders = [h for h in senders if _org(h) != _org(f.domain)] or senders
    owners = {s: _selector_owner(f, s) for s in dkim.get("found") or []}
    names = [_sender(f, h) for h in senders] + [o for o in owners.values() if o]
    if any(_org(h) == _org(f.domain) for h, _n in _spf_includes(spf.get("lookup_tree"))):
        names.append("The vendor itself")
    how = []
    if senders:
        how += ["SPF names ", *_codes(senders[:4]), f" and {len(senders) - 4} more" if len(senders) > 4 else ""]
    if any(owners.values()):
        how += ["; DKIM keys at " if how else "DKIM keys at ", *_codes([s for s, o in owners.items() if o][:6])]
    row("Can send email", names, how)
    readers = _report_readers(f.get("dmarc"))
    row("Reads DMARC reports",
        [services.by_suffix(h, services.REPORTS) or
         ("The vendor itself" if f.own(h) else _org(h)) for h in readers],
        ["Addresses at ", *(_codes(readers[:4]) or []), _not_agreed(f.get("dmarc"))])
    ns = f.get("ns_health").get("ns_list") or f.get("ns_soa").get("nameservers") or []
    row("DNS", [services.nameserver(n) or ac.claimable_provider(n) or ("The vendor itself" if _org(n) == _org(f.domain) else _org(n)) for n in ns],
        [_count(len(ns), "nameserver") + ", such as ", _code(ns[0])] if ns else "")


def _issuer(tls):
    text = str(_t._expand_cert_issuer(tls.get("cert_issuer")))
    m = re.search(r"\(([^()]+)\)$", text)
    return m[1] if m else text


SERVICES_NOTE = ("These companies may hold some of the vendor's data, or yours. Each is named in the vendor's DNS records. A record can "
                 "stay behind after a service is dropped, so this doesn't show that every one is still used.")


def _services(f):
    """The companies the domain's DNS records name, what each is there for and
    the records. 4.1.53: from the email records, the nameservers and the
    website's aliases too, not only from verification records. 4.1.54: from
    both names, when the domain redirects to another organization's."""
    found, unknown = {}, 0
    for one in f.names():
        unknown += _named_by(one, found)
    return _services_table(f, found, unknown)


def _named_by(f, found):
    """Adds the companies one name's records point to, and returns how many records say nothing."""
    unknown = 0
    at = f" at {f.domain}" if f.side else ""

    def add(name, use, kind, what):
        if name and name != "The vendor itself":
            uses, how = found.setdefault(name, ([], {}))
            if use and use not in uses:
                uses.append(use)
            if what not in how.setdefault((kind, at), []):
                how[kind, at].append(what)

    def whose(host, *tables):
        if f.own(host):
            return None
        return next((n for t in tables if (n := services.by_suffix(host, t))), None) or _org(host)

    records = f.get("spf").get("txt_records") or []
    for i, record in enumerate(records):
        name, use = services.txt_service(record)
        if name:
            add(name, use, "TXT", (i, re.split(r"(?<=[=:])", str(record).strip('"'), maxsplit=1)[0][:80] + "…"))
        elif name == "":
            unknown += 1
    mx = f.get("mx")
    if not mx.get("null_mx"):
        for e in mx.get("entries") or []:
            host = str(e.get("host") or "").rstrip(".").lower()
            if host:
                add(whose(host, services.MX), "Receiving email", "MX", host)
    for host in _spf_hosts(f):
        add(_sender(f, host), "Sending email", "SPF", host)
    for s in f.get("dkim").get("found") or []:
        add(_selector_owner(f, s), "Sending email", "DKIM key", s)
    for label, kind, _target, service, use in f.get("ms_setup").get("names") or []:             # 4.1.56
        add(service, use, kind, label)
    for kind, use, addresses in (
            ("DMARC", "Reading DMARC reports", _report_readers(f.get("dmarc"))),
            ("TLS-RPT", "Reading TLS reports", _unique(re.findall(r"mailto:[^@\s,;]+@([\w.-]+)", str(f.get("tls_rpt").get("record") or "").lower())))):
        for host in addresses:
            add(whose(host, services.REPORTS), use, kind, host)
    for n in f.get("ns_health").get("ns_list") or f.get("ns_soa").get("nameservers") or []:
        host = str(n).rstrip(".").lower()
        if not f.own(host):
            add(services.nameserver(host) or ac.claimable_provider(host) or _org(host), "DNS", "NS", host)
    for x in (f.get("dangling_cname").get("names") or {}).values():
        for host in x.get("chain") or []:
            add(whose(str(host).rstrip(".").lower(), services.HOSTING, services.CLOUDS, services.WEB), "Website", "CNAME", str(host).rstrip(".").lower())
    return unknown


def _services_table(f, found, unknown):
    # "Probably Salesforce", from a record that doesn't say so itself, joins Salesforce.
    for name in [n for n in found if n.startswith("Probably ") and n.removeprefix("Probably ") in found]:
        uses, how = found.pop(name)
        kept = found[name.removeprefix("Probably ")]
        kept[0].extend(u for u in uses if u not in kept[0])
        for kind, what in how.items():
            kept[1].setdefault(kind, []).extend(what)

    def shown(how):
        cell = []
        for (kind, at), what in how.items():
            if kind == "TXT":
                starts = _unique(text for _i, text in what)
                more = f" ({len(what)} records)" if len(what) > 1 else ""
                what, extra = starts[:2], ""
            else:
                more, extra = "", f" and {len(what) - 3} more" if len(what) > 3 else ""
                what = what[:3]
            cell += ["; " if cell else "", f"{kind}{at}: ", *_codes(what), extra or more]
        return cell
    rows = [(name, "; ".join(uses) or "Not known", shown(how))
            for name, (uses, how) in sorted(found.items(), key=lambda kv: kv[0].lower())][:MAX_ROWS]
    if unknown:
        rows.append(("Not recognized", "Not known", _count(unknown, "record") + " that Vendor Audit can't match to a service, "
                     "listed under DNS"))
    return Table(("Service", "Used for", "Records that name it"), rows) if rows else None


# ── How it fits together (4.1.56) ────────────────────────────────────────────

_STOPS = {
    ("website", "email", "DNS"): "The website, incoming email and DNS can all stop together",
    ("website", "DNS"): "The website and DNS can stop together, and without DNS no email arrives either",
    ("email", "DNS"): "Incoming email and DNS can stop together, and without DNS nobody can reach the website either",
    ("website", "email"): "The website and incoming email can stop together",
}


def _stops(f, company, jobs):
    """What stops with one company. 4.1.57: a company can keep its nameservers
    on another's network, and then they don't stop with its web servers."""
    text = _STOPS[tuple(jobs)]
    if not {"website", "DNS"} <= set(jobs):
        return text
    v = f.get("ip_routing")
    web = {(v.get(k) or {}).get("asn") for k in ("v4", "v6")} - {None}
    lookups = (f.names()[-1].get("infra_routing").get("ns") or {}).get("lookups") or []
    dns = {x.get("asn") for x in lookups}
    if not web or not dns or None in dns or web & dns or not dns <= set(services.NETWORKS):
        return text                             # not known whose network it is: it can be the company's own
    whose = _unique(services.company(services.NETWORKS[a]) for a in sorted(dns))
    if len(whose) > 1 or whose[0] == company:
        return text
    return (f"Its nameservers are on {whose[0]}'s network, so a problem with its web servers alone shouldn't stop DNS. "
            "A problem with the company or the account could still stop both")


def _runs(f):
    """Company -> which of the website, incoming email and DNS it runs."""
    runs = {}
    for job, roles in (("website", ("Website", "Website hosting", "Content delivery (CDN)")), ("email", ("Receives email",)), ("DNS", ("DNS",))):
        for name in _unique(services.company(n) for r in roles for n in f.roles.get(r) or []):
            runs.setdefault(name, []).append(job)
    return runs


def _shared_companies(f):
    """What one company's outage would take down: the companies that run more
    than one of the website, incoming email and DNS."""
    runs = _runs(f)
    words = {"website": "Website", "email": "Incoming email", "DNS": "DNS"}
    rows = [(name, ", ".join(words[j] for j in jobs), _stops(f, name, jobs)) for name, jobs in runs.items() if len(jobs) > 1]
    if rows:
        return Table(("Company", "Runs", "If it has an outage"), rows, "One company, several jobs")
    if {j for jobs in runs.values() for j in jobs} == set(words):
        return _facts(("The website, incoming email and DNS", "Each with a different company, so one outage shouldn't stop all three"),
                      caption="One company, several jobs")
    return None


MAX_OTHER_DOMAINS = 10      # on one certificate: with more, it's a hosting company's, shared by strangers


def _connected(f):
    """Other domains that this one's records and certificate name, with what
    each link is. A redirect's target gets the links that lead back, too."""
    typed, site, found = _org(f.domain), _org(f.site), {}

    def add(org, how):
        if how not in found.setdefault(org, []):
            found[org].append(how)

    def link(holder, host, there, back):
        """`holder`'s record names `host`. there: said of host. back: said of holder, when host is the domain typed in."""
        host = str(host or "").strip().rstrip(".").lower().removeprefix("*.")
        org = _org(host)
        if "." not in host or org == holder or re.fullmatch(r"[\d.:]+", host):
            return
        if org == typed:
            add(holder, back)
        elif not services.is_a_providers(host):
            add(org, there)
    if site != typed:
        add(site, "Visitors to this domain are sent there")
        both = [_ms_account(one) for one in f.names()]
        if len(both) == 2 and both[0] and both[0] == both[1]:                                  # 4.1.57
            add(site, f"Both use the same Microsoft 365 account, {both[0]}")
    names = f.get("tls").get("cert_san_names") or []
    if len({_org(n.removeprefix("*.")) for n in names if not services.is_a_providers(n.removeprefix("*."))} - {site, typed}) <= MAX_OTHER_DOMAINS:
        for n in names:
            link(site, n, "The website's certificate covers it too", f"Its certificate covers {typed} too")
    for one in f.names():
        holder, at = _org(one.domain), f" from {one.domain}" if one.side else ""
        dm = one.get("dmarc")
        for what, hosts in (
                ("DMARC reports", _report_readers(dm)),
                ("DMARC failure reports", [str(u).split("!")[0].rpartition("@")[2] for u in dm.get("ruf") or []]),
                ("TLS reports", re.findall(r"mailto:[^@\s,;]+@([\w.-]+)", str(one.get("tls_rpt").get("record") or "").lower()))):
            for h in hosts:
                link(holder, h, f"{what}{at} are set to go to it", f"Its {what} are set to go to {typed}")
    for c in f.get("security_txt").get("contact") or []:
        link(site, str(c).rpartition("@")[2] if "@" in str(c) else _host(str(c)),
             "security.txt gives it as the contact", f"Its security.txt gives {typed} as the contact")
    if not f.challenged:
        link(site, _host(str((_page_data(f).get("a11y") or {}).get("privacy_link") or "")),
             "The home page's privacy link leads to it", f"Its privacy link leads to {typed}")
    rows = [(_code(org), "; ".join(how)) for org, how in sorted(found.items(), key=lambda kv: (-len(kv[1]), kv[0]))][:MAX_ROWS]
    return Table(("Domain", "What connects them"), rows, "Other domains that look connected to this one") if rows else None


def _together(f):
    """4.1.56: what the facts say when they're read side by side."""
    shared, connected = _shared_companies(f), _connected(f)
    both = [f"{name} runs the {_and(jobs)}" for name, jobs in _runs(f).items() if len(jobs) > 1]
    n = len(connected.rows) if connected else 0
    return Section("together", "How it fits together", "Worked out from the rest of this page. A connected domain may be the same "
                   "organization's, or belong to a company that works for it.", [shared, connected],
                   _say(*(both or ["The website, incoming email and DNS are each with a different company"] if shared else []),
                        f"{_count(n, 'other domain')} {'looks' if n == 1 else 'look'} connected" if n else ""))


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
        ("Answer", f'HTTP {w["status_code"]}' + (f", over HTTP/1.1. Over HTTP/2, the site refused the audit ({f'HTTP {red["http2_refused"]}' if isinstance(red['http2_refused'], int) else red['http2_refused']})"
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
    for key in ("http_redirect_typed", "http_redirect", "http_redirect_other"):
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
    parts += [_redirect_steps(f), _software_by_address(f)]
    plain = [h for h in map(f.get, ("http_redirect_typed", "http_redirect", "http_redirect_other")) if h.get("start_host") and not h.get("error")]
    final = u.get("apex_final")
    known = {u.get("apex_host"), u.get("www_host"), final}
    one = (final and final == u.get("www_final") and u.get("apex_final_https") and u.get("www_final_https") and not f.challenged and
           all(h.get("status") in ("unreachable", "no_answer") or h.get("status") == "https_only" and _host(h.get("final_url")) in known for h in plain))
    return Section("website", "Website", "How the home page answered, and every address that leads to it.", parts, _say(
        f"The site refused the audit's request ({f.refused})" if f.refused else "A bot check answered instead of the site" if f.challenged else
        ", ".join(x for x in (version, f"answered in {ms:,.0f} ms" if ms else "") if x),
        "Answers without encryption too" if any(h.get("status") == "http_available" for h in plain) else
        "Every way in leads to one secure address" if one else ""))


def _of_the_site(f):
    """4.1.52: the audit's own requests to the vendor's hosts, without the made-up addresses."""
    ours = {_org(f.domain), _org(f.site)}
    return [e for e in f.http if _org(_host(e["url"])) in ours and "vendor-audit" not in e["url"] and not e.get("sent")]


def _redirect_steps(f):
    """4.1.52: every redirect that was followed, one step at a time. 4.1.54:
    only those on the way to the home page, not those of other files."""
    steps = []
    for e in _of_the_site(f):
        to = next((v for n, v in e.get("headers") or [] if n.lower() == "location"), None)
        if to and e.get("status") in (301, 302, 303, 307, 308):
            steps.append((e["url"], str(e["status"]), to))
    on_the_way, before = {u for u, _s, _t in steps if re.fullmatch(r"https?://[^/?#]+/?", u, re.I)}, -1
    while len(on_the_way) != before:
        before = len(on_the_way)
        on_the_way |= {urljoin(u, to) for u, _s, to in steps if u in on_the_way}
    rows = [(_code(_cut(u, 160)), s, _code(_cut(to, 160))) for u, s, to in steps if u in on_the_way]
    return _long(("Address", "Answer", "Sends visitors to"), _unique(rows), "Redirects, step by step")


def _software_by_address(f):
    """4.1.52: the software each address names, when they don't all say the same."""
    seen = {}
    for e in _of_the_site(f):
        said = {n.lower(): v for n, v in e.get("headers") or []}
        if said:
            m = re.match(r"https?://[^/:?#]+", e["url"], re.I)
            seen.setdefault(m[0].lower() if m else e["url"], tuple(said.get(k, "") for k in ("server", "x-powered-by", "via")))
    if len(set(seen.values())) < 2:
        return None
    rows = [(_code(where), *(_code(_cut(x, 80)) or "Not sent" for x in said)) for where, said in seen.items()]
    return _long(("Address", "Server", "X-Powered-By", "Via"), rows, "Software each address names")


_SEEN_IN = {"x_powered_by": "X-Powered-By header", "server_header": "Server header",
            "server_header_iis": "Server header", "error_page": "Error page",
            "error_banner": "Error page", "x_aspnet_version": "X-AspNet-Version header",
            "x_aspnetmvc_version": "X-AspNetMvc-Version header", "server": "Server header", "mail_web": "The mail server's web page",
            "smtp_banner": "The mail server's greeting", "version_bind": "The nameserver's version answer"}


def _iis_note(f):
    """4.1.70: what IIS 10.0 says about its Windows Server release, "" for any other."""
    iis = next((o for o in f.get("os_eol").get("os_findings") or [] if o.get("os") == "iis" and o.get("eol_status") == "varies"), None)
    if not iis:
        return ""
    text = f' Microsoft IIS {iis["version"]} comes with Windows Server 2016, 2019, 2022 and 2025'
    if "(TLS 1.3 negotiated)" in str(iis.get("underlying_os")):
        return text + ". The TLS 1.3 on this server points to 2022 or 2025, but not to whether updates are installed."
    ends = ac.OS_EOL["windows-server"]["releases"]["2016"]["eol"]
    return text + f", so Vendor Audit can't tell which one this is. Support for 2016 {'ended' if ends < ac._eol_today() else 'ends'} {_date(ends)}."


def _software(f):
    rows, named = [], set()
    updates = {(x.get("name"), x.get("version")): x for x in f.get("software_updates").get("items") or []}            # 4.1.62

    def newest(name, version, item):
        """Its release line's newest version, or for an ended line, the last."""
        x = updates.get((name, version))
        if not x:
            return item.get("eol_last_version") or ""
        text = f'{x["newest"]} ({_date(x["newest_on"])})'
        return f.rated(text, "Software updates") if x["status"] == "behind" else text

    def add(name, version, item, label, where):
        last = item.get("eol_last_release")
        if item.get("eol_status") == "eol":
            support = f"Ended {_date(last)}" if re.match(r"\d{4}-\d\d-\d\d$", str(last or "")) else "Ended"
        elif item.get("eol_status") == "ok":
            support = "Supported"
        else:
            support = "Can't tell"
        named.add(name.lower())
        if item.get("eol_status") == "eol":
            f.ended.append((f"{name} {version or ''}".strip(), label, support.removeprefix("Ended").strip()))
        rows.append((name, version or "Not shown", f.rated(support, label) if support != "Can't tell" else support,
                     newest(name, version, item), where))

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
            [*(["Inside ", _code(_cut(x["file"], 160))] if x.get("file") else ["The home page's code"]),                    # 4.1.70
             *([", ", Cell("known flaws", check="Known-vulnerable libraries")]
               if (ac._retire_name(key, x.get("version")), x.get("version")) in flawed else [])])
    if not f.challenged:
        for said in f.web.get("stack") or []:
            # 4.1.54: with the version it gives. 4.1.49: "ASP.NET 4.0.30319" is the ASP.NET already listed.
            name, version = _name_and_version(re.sub(r"^(?:Generator|Comment): ", "", str(said)))
            if name.lower() not in named and not (name.lower() == "concrete5" and "concrete cms" in named):
                named.add(name.lower())
                rows.append((name, version or "Not shown", "Can't tell" if version else "Can't tell without a version", "",
                             "The home page's generator tag" if str(said).startswith("Generator: ") else
                             "A comment in the home page's code" if str(said).startswith("Comment: ") else "The home page's code or headers"))
    addons = [] if f.challenged else (_page_data(f).get("seen") or {}).get("wordpress") or []
    if not rows and not addons:
        return None
    ended = _unique(name for name, _label, _day in f.ended)
    rest = [x for x in _unique(f"{r[0]} {r[1] if r[1] != 'Not shown' else ''}".strip() for r in rows) if x not in ended]
    return Section("software", "Software and versions", "Read from response headers, the error page and the home page's code"
                   + (", and from inside the site's own scripts and style sheets" if f.get("site_files").get("files") else "") + "." + _iis_note(f),
                   [Table(("Software", "Version", "Support", "Newest in its line", "Where we saw it"), rows[:MAX_ROWS]) if rows else None,
                    _long(("Folder", "What it is", "Version in its files' addresses"),
                          [(_code(folder), kind.capitalize(), _code(version) or "Not shown") for kind, folder, version in addons],
                          "WordPress themes and plugins the home page loads")],
                   _say(f"No longer supported: {_some(ended, 3)}" if ended else "", _some(rest, 4),
                        _count(len(addons), "WordPress theme or plugin", "WordPress themes and plugins") if addons else ""))


def _name_and_version(text):
    """4.1.54: "Powered by Slider Revolution 6.6.20 - responsive…" -> ("Slider
    Revolution", "6.6.20"): a generator tag's name and version, "" for none."""
    text = re.sub(r"^powered by ", "", " ".join(text.split()), flags=re.I)
    m = re.match(r"(.{2,80}?)(?:[\s:/(]+(?:v|ver|version)?[\s.:]*)(\d{1,4}(?:\.\d{1,6}){1,4}|\d{1,4}(?=$|[\s;,)]))", text, re.I)
    # 4.1.57: "WPBakery Page Builder - drag and drop page builder…" is a name and a slogan.
    return (m[1].rstrip(" -(,;"), m[2]) if m else (_cut(re.split(r"(?<=\w[\w!.®™])\s[-–—|]\s", text, maxsplit=1)[0], 100), "")


_HEADER_CHECKS = (
    ("Strict-Transport-Security", "HSTS"), ("Content-Security-Policy", "CSP script-src safety"),
    ("X-Frame-Options", "Clickjacking protection"), ("X-Content-Type-Options", "X-Content-Type-Options"),
    ("Referrer-Policy", "Referrer-Policy"), ("Permissions-Policy", "Permissions-Policy"),
    ("Cross-Origin-Opener-Policy", "Cross-Origin-Opener-Policy"),
    ("Cross-Origin-Resource-Policy", "Cross-Origin-Resource-Policy"), ("Integrity-Policy", "Integrity-Policy"),
    ("X-XSS-Protection", "X-XSS-Protection deprecated"), ("Public-Key-Pins", "HPKP absent"), ("Expect-CT", "Expect-CT absent"),
)


# What a CSP directive lets a listed site do, in a few words (CSP Level 3).
_CSP_FOR = {"script-src": "Scripts", "script-src-elem": "Scripts", "style-src": "Styles", "style-src-elem": "Styles",
            "img-src": "Images", "font-src": "Fonts", "connect-src": "Data requests", "frame-src": "Frames",
            "child-src": "Frames", "media-src": "Video and audio", "form-action": "Receiving forms", "object-src": "Plugins",
            "worker-src": "Workers", "manifest-src": "App manifest", "default-src": "Anything not listed",
            "frame-ancestors": "Framing this site"}
_CSP_HOST = re.compile(r"(?:(?:https?|wss?)://)?((?:\*\.)?[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.[a-z][a-z0-9-]+)(?::[\d*]+)?(?:/\S*)?$", re.I)


def _policy_sites(f):
    """4.1.52: the sites the Content-Security-Policy names, and who gets the browser's error reports."""
    sites, enforced = {}, bool(f.web.get("csp"))
    for policy in str(f.web.get("csp") or f.web.get("csp_report_only") or "").split(","):
        for directive, values in ac._parse_csp_header(policy).items():
            for v in values:
                m = _CSP_HOST.match(v) if directive in _CSP_FOR else None
                if m:
                    sites.setdefault(m[1].lower(), []).append(_CSP_FOR[directive])
    rows = [(_code(h), _company(f, h), ", ".join(_unique(uses))) for h, uses in sorted(sites.items(), key=lambda x: (_org(x[0]), x[0]))]
    said = " ".join(str(f.web.get(k) or "") for k in ("report_to", "reporting_endpoints"))
    said += " " + " ".join(re.findall(r"(?i)report-uri\s+([^;,]+)", str(f.web.get("csp") or "") + "," + str(f.web.get("csp_report_only") or "")))
    readers = _unique(_host(u) for u in re.findall(r"https?://[^\s\"',;>]+", said, re.I))
    told = []
    for h in readers[:8]:
        who = _reader(f, h)
        told += [", " if told else "", _code(h), f" ({who})" if who else ""]
    return [_long(("Site", "Company", "Allowed for"), rows[:MAX_ROWS * 2],
                  "Sites the security policy (CSP) allows" if enforced else "Sites the security policy (CSP) names, not enforced yet"),
            _facts(("Browser error reports go to", told))]


def _policy_rules(f):
    """4.1.56: the Content-Security-Policy, one rule at a time, in words."""
    header = f.web.get("csp") or f.web.get("csp_report_only")
    title = "The security policy (CSP), rule by rule" if f.web.get("csp") else "The security policy (CSP), rule by rule, not enforced yet"
    policies = [x for p in str(header or "").split(",") if (x := explain.csp_rules(p))]
    return [_long(("Rule", "Covers", "Allows"), [(_code(name), covers, _cut(allows, 220)) for name, covers, allows in rules][:MAX_ROWS],
                  title + (f", part {i} of {len(policies)}" if len(policies) > 1 else "")) for i, rules in enumerate(policies[:3], 1)]


def _headers_in_words(f):
    """4.1.56: what HSTS, Permissions-Policy, Referrer-Policy and Cache-Control come to."""
    h, w = f.get("hsts"), f.web
    on = h.get("present") and h.get("max_age")
    listed = None if h.get("preload_error") or h.get("preloaded") is None else "Yes" if h["preloaded"] else "No"
    if listed == "Yes" and h.get("preloaded_via") and h["preloaded_via"] != f.site:
        listed = f'Yes, through {h["preloaded_via"]}'
    browser, shared = explain.caching(w.get("cache_control"), _span) if w.get("status_code") else (None, None)
    return _facts(
        ("HTTPS required (HSTS)", ["For ", _span(h["max_age"]), ", subdomains too" if h.get("includes_subdomains") else ", for this name only"] if on
         else "Not on" if h and not h.get("error") else None),
        ("On browsers' built-in HTTPS list", listed),
        ("What a link tells other sites", explain.referrer(w.get("referrer_policy"))),
        *((who, names) for who, names in explain.permissions(ac.parse_permissions_policy(w.get("permissions_policy") or ""))),
        ("Visitors' browsers may keep the page", browser),
        ("A CDN may keep the page", shared),
        caption="What the headers come to")


def _telling_headers(f, entry):
    """4.1.56: the software other headers give away, when the page's CDN line doesn't say it already."""
    names = [n for n, _v in (entry or {}).get("headers") or []]
    rows = [(_code(h), who, what) for h, who, what in explain.software_headers(names)
            if not f.web.get("cdn") or services.company(who) != services.company(str(f.web["cdn"]))]
    if "x-cp-cache" in {n.lower() for n in names} and "CivicPlus" in f.roles.get("Website platform", []):
        rows.append((_code("x-cp-cache"), "CivicPlus, probably", "The website platform's own cache"))
    return Table(("Header", "Sent by", "What that is"), rows, "What other headers give away") if rows else None


# Headers that differ on every answer and say nothing about the server, and
# two that the page shows elsewhere or that only describe the answer.
_PASSING = {"location", "content-type", "date", "age", "expires", "last-modified", "etag", "content-length", "vary", "connection", "keep-alive", "accept-ranges", "nel",
            "report-to", "cf-ray", "x-request-id", "x-amz-cf-id", "x-amz-request-id", "x-amz-id-2", "x-timer", "server-timing"}


def _other_answers(f, home, entry):
    """4.1.59: what the site's other answers (redirects, a page that doesn't
    exist) say that the home page's headers don't."""
    ours, seen, blocks = {_org(f.domain), _org(f.site)}, {(n.lower(), v) for n, v in (entry or {}).get("headers") or []}, []
    for e in f.http:
        if _org(_host(e["url"])) not in ours or e.get("sent") or not e.get("status") or e["url"].rstrip("/") == home.rstrip("/"):
            continue
        lines = [f"  {_cut(f'{n}: {v}', 200)}" for n, v in e.get("headers") or [] if n.lower() not in _PASSING and (n.lower(), v) not in seen]
        if lines:
            made_up = "   (an address that doesn't exist)" if "vendor-audit" in e["url"] else ""
            blocks.append("\n".join([f"{_cut(e['url'], 160)}{made_up}", f"  {e.get('version') or 'HTTP'} {e['status']}", *lines[:25]]))
    return Raw("\n\n".join(_unique(blocks)[:8]), "What the site's other answers add to those headers", in_text=False, fold=True) if blocks else None


def _reader(f, host):
    return services.by_suffix(host, services.BROWSER_REPORTS) or _company(f, host)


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
        parts.append(Raw("\n".join(lines), "The home page's response headers", in_text=False, fold=True))
    parts.append(_other_answers(f, home, entry))
    rows = [(name, f.finding(label)) for name, label in _HEADER_CHECKS if label in f.titles]
    if rows:
        parts.append(Table(("Header", "What it means here"), rows, "Security headers", repeats=True))
    parts += [_headers_in_words(f), *_policy_rules(f), *_policy_sites(f), _telling_headers(f, entry)]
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
    hsts, seen = f.get("hsts"), bool(f.web.get("status_code"))
    return Section("headers", "Headers and cookies", "What the home page's response tells browsers to do.", parts, _say(
        f"HTTPS required for {_span(hsts['max_age'])}" if hsts.get("present") and hsts.get("max_age") else "HSTS isn't on" if hsts and not hsts.get("error") else "",
        "A security policy (CSP)" if f.web.get("csp") or _page_data(f).get("meta_csp") else "A security policy (CSP), not enforced yet" if f.web.get("csp_report_only") else
        "No security policy (CSP)" if seen else "",
        "" if not seen else _count(len(f.web["cookies"]), "cookie") if f.web.get("cookies") else "No cookies"))


def _page_data(f):
    return f.get("page_signals") if f.get("page_signals").get("parsed") else f.get("page_contents")


def _page(f):
    p = _page_data(f)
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
        ("Language", f.rated(str(a["html_lang"])[:40], "Page language declared") if a.get("html_lang") and a.get("html_lang_valid") is False
         else _code(a.get("html_lang")) or f.rated("Not declared", "Page language declared")),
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
        ("Accessibility page", _code(a.get("accessibility_link"))),                          # 4.1.74: no standard asks most sites for one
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
    parts += _page_seen(f, p.get("seen") or {}, str(a.get("html_lang") or ""))
    n, inline = len(p.get("external") or []), [x[0] for x in (p.get("seen") or {}).get("inline_services") or []]
    return Section("page", "Page contents", "Read from the home page's HTML.", parts, _say(
        "Built by JavaScript, so there is little to read" if p.get("js_shell") else "",
        ", ".join(x for x in (_count(a["links_total"], "link") if a.get("links_total") else "", _count(p.get("scripts_total") or 0, "script"),
                              _count(n, "file from another site", "files from other sites") if n else "", _some(_unique(inline), 2)) if x)))


def _page_seen(f, seen, own_lang=""):
    """4.1.52: what page_seen.read sorted out of the home page."""
    mine = re.split(r"[-_]", own_lang.strip().lower())[0]
    langs = [x for x in seen.get("languages") or [] if not mine or re.split(r"[-_]", x)[0] != mine]             # 4.1.54
    year = seen.get("copyright_year")
    own = [(_code(h), _count(n, "link")) for h, n in seen.get("own_sites") or []]
    other = [(_code(h), _company(f, h), _count(n, "link")) for h, n in seen.get("other_sites") or []]
    more = (seen.get("other_sites_total") or 0) - len(other)
    if more > 0:
        other.append((_count(more, "more site"), "", ""))
    loads = {_host(x["url"]) for x in _page_data(f).get("external") or []} | {h for h, _n in seen.get("image_sites") or []}     # 4.1.59
    forms = [(_code(_cut(host + path, 140)), _company(f, host) or _org(host), how, "Yes" if password else "No", str(n))
             for host, path, how, password, n in seen.get("forms") or []]
    return [
        _facts(("Site name", seen.get("site_name")), ("Organization", seen.get("organization")),
               ("Description", seen.get("description")),
               ("Other languages", f"{len(langs)}: {', '.join(langs[:30])}" + (" and more" if len(langs) > 30 else "") if langs else None),
               ("News feeds", str(seen["feeds"]) if seen.get("feeds") else None),
               ("Copyright year", str(year) if year else None), caption="What the page says about itself"),
        _long(("Service", "Used for", "Its ID here"),
              [(name, use, _codes(ids) or "") for name, use, ids in seen.get("inline_services") or []],
              "Services started by code inside the page"),
        _long(("Service", "Used for", "Tag"), [(who, use, _code(name)) for who, use, name in seen.get("tags") or []],
              "Accounts and apps the page's tags name"),
        _long(("Site", "Company", "What the page loads from it"),
              [(_code(h), _company(f, h), "A file or an image" if h in loads else "Nothing in the HTML. A script or style sheet may use it") for h in seen.get("early_sites") or []],
              "Sites the page tells browsers to get ready for"),
        _long(("Site", "Company", "On this page"), [(_code(h), _company(f, h), _count(n, "image")) for h, n in seen.get("image_sites") or []],
              "Images from other sites"),
        _long(("Goes to", "Whose site", "Method", "Asks for a password", "Forms"), forms, "Where forms send"),
        _long(("Site", "On this page"), own, "The vendor's other sites this page links to"),
        _long(("Site", "Account or app"), [(name, _code(where)) for name, where in seen.get("profiles") or []], "Social media and apps"),
        _long(("Site", "Company", "On this page"), other, "Other sites this page links to"),
    ]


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
# 4.1.58: what the summary calls the ones a check finds fault with.
_SHORT = {"cbc": "CBC ciphers", "tls1_1": "TLS 1.1", "tls1_0": "TLS 1.0", "dhe": "DHE key exchange", "static_rsa": "static RSA",
          "static_ecdh": "static ECDH", "sha1_sig": "SHA-1 signatures", "des3": "3DES", "rc4": "RC4", "null_cipher": "unencrypted connections"}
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
        ("SSL Labs grade for each address", _labs_grades(f)),                                  # 4.1.56
    )]
    if rows:
        parts.append(Table(("Offered", "Answer", "What came back"), rows, "What the server accepts"))
    weak = [_SHORT[key] for _what, key, label, wanted in _PROBES
            if not wanted and old.get(key) in _ACCEPTED and f.severities.get(label) in ac.ISSUE_SEVERITIES]
    return Section("tls", "Encryption", "What the web server said to each kind of connection.", parts, _say(
        t["version"].replace("TLSv", "TLS ") + (" with post-quantum key exchange" if old.get("pq") in _ACCEPTED else ""),
        f"Still accepts {_and(weak)}" if weak else ""))


def _labs_grades(f):
    x = f.get("ssl_labs")
    grades, at = [str(g) for g in x.get("grades") or []], x.get("test_time_ms")
    if len(grades) < 2 and not (grades and at):
        return None
    return ", ".join(grades) + (f", tested {_date(datetime.fromtimestamp(at / 1000, tz=timezone.utc).date().isoformat())}" if at else "")


_CERT_CHECKED = {"DV": "Control of the domain only (DV)", "OV": "Control of the domain, and the organization's identity (OV)",
                 "IV": "Control of the domain, and a person's identity (IV)",
                 "EV": "Control of the domain, and the organization's identity in depth (EV)"}
_CERT_USES = {"server": "websites", "client": "signing in as a client"}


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
        ("Organization named in it", t.get("cert_org")),                                        # 4.1.52
        ("How the owner was checked", _CERT_CHECKED.get(t.get("cert_checked"))),
        ("What it's for", ", ".join(_CERT_USES.get(x, f"other ({x})") for x in t.get("cert_uses") or []).capitalize() or None),
        ("Revocation list at", _codes(t.get("cert_crl") or [])),
        ("Live revocation answers (OCSP) at", _codes(t.get("cert_ocsp") or [])),
        ("Valid from", _date(t.get("cert_issued"))),
        ("Valid until", _date(t.get("cert_expires"))),
        ("Time left", f.rated(f"{days:,} of {life:,} days" if life else _count(days, "day"), "Certificate renewal")
         if days is not None and days >= 0 else None),
        ("Public key", f.rated(key, "Certificate key size") if key else None),
        ("Known faults in the key", _key_faults(f, "web")),                                      # 4.1.60
        ("Signature", f.rated(t["cert_sig_alg"], "Certificate signature", code=True) if t.get("cert_sig_alg") else None),
        ("First publicly logged", [f"{_date(sct)}, {sct[11:19]} UTC", f", in {_count(logs, 'log')}" if logs else ""]
         if len(sct) >= 19 else None),
        ("Allowed by the domain's CAA records", f.finding("CAA allows current CA")),
        ("Trusted by browsers", f.finding("Certificate in browser root store")),
        ("Serial number", _code(_pairs(t.get("cert_serial"), 2, ":"))),
        ("SHA-256 fingerprint", _code(_pairs(t.get("cert_sha256"), 4, " "))),
        ("Also used by", [*_codes(same[:4]), f" and {len(same) - 4} more" if len(same) > 4 else "", ", which needs the same private key"]
         if (same := _same_certificate(f)) else None),                                          # 4.1.59
    )]
    if len(names) > 12:                                                                         # 4.1.52
        by_org = {}
        for n in names:
            by_org.setdefault(_org(n.removeprefix("*.")), []).append(n)
        parts.append(Table(("Domain", "Names"), [(_code(o), _codes(x)) for o, x in sorted(by_org.items())],
                           f"Every name it covers ({len(names)})", fold=True))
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
    parts.append(_other_certificates(f))
    return Section("certificate", "Certificate", "The one the website sent.", parts,
                   _say(_issuer(t) if t.get("cert_issuer") else "", f"{'Ends' if days is None or days >= 0 else 'Ended'} {_date(t.get('cert_expires'))}"))


def _key_faults(f, place):
    """4.1.60: what the tests for broken keys found in the keys of one place, or None."""
    found = [x for where, _name, x in broken_keys.tested(f.r) if where == place]
    bad = [x for x in found if x != "none"]
    return f.rated(broken_keys.FAULTS[bad[0]], "Known-broken keys") if bad else "None found" if found else None


def _same_certificate(f):
    """4.1.59: the mail servers that show the website's own certificate."""
    mine = f.get("tls").get("cert_sha256")
    return _unique(h for one in f.names() for h, s in (one.get("starttls_mx").get("results") or {}).items()
                   if mine and (s or {}).get("cert_sha256") == mine)


def _other_certificates(f):
    """4.1.59: the certificates on the vendor's other addresses: the name with
    or without www, and the domain that redirects here."""
    mine, rows = f.get("tls").get("cert_sha256"), []
    bad = {"expired": "Expired", "untrusted": "Not trusted", "no_https": "No HTTPS here", "missing_variant": "Doesn't cover this name",
           "no_match": "Doesn't cover this name"}
    for key, label in (("cert_variant", "Cert covers www variant"), ("redirecting_cert", "Redirecting domain certificate")):
        v = f.get(key)
        if not v.get("host") or not v.get("outcome"):
            continue
        same, names = mine and v.get("sha256") == mine, v.get("names") or []
        rows.append((_code(v["host"]), f.rated(bad[v["outcome"]], label) if v["outcome"] in bad else "The website's own" if same else
                     "One of its own" if mine and v.get("sha256") else "Covers this name",
                     _t._expand_cert_issuer(v.get("issuer")) or "", _date(v.get("not_after")) or "",
                     [*_codes(names[:3]), f" and {len(names) - 3} more" if len(names) > 3 else ""] if names else ""))
    return Table(("Address", "Certificate", "Issued by", "Valid until", "Names it covers"), rows,
                 "Certificates on the vendor's other addresses") if rows else None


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


def _shared_part(f, spf):
    """4.1.56: how much of what SPF allows is a service's addresses, which its
    other customers send from too: the percentage, in words, and whose."""
    total, sizes, todo = spf.get("ipv4_addresses") or 0, {}, list(spf.get("lookup_tree") or [])
    while todo:
        n = todo.pop(0)
        m = re.match(r"\+?(?:include:|redirect=)(\S+)", str(n.get("term") or ""), re.I)
        host = m[1].rstrip(".").lower() if m else ""
        if host in services.SHARED_SENDERS:
            who = services.by_suffix(host, services.SENDERS)
            sizes[who] = sizes.get(who, 0) + (n.get("ipv4") or 0)
        elif host and _org(host) == _org(f.domain):
            todo += n.get("children") or []
    shared, names = sum(sizes.values()), sorted(sizes, key=lambda who: -sizes[who])             # 4.1.57: largest first
    if not shared or not total:
        return None
    part = min(shared / total, 1) * 100
    much = "All" if part == 100 else f"{int(part * 10) / 10:g}%" if part >= 0.1 else "Under 0.1%"
    return part, much, names


def _shared_senders(f, spf):
    got = _shared_part(f, spf)
    return got and (f"{got[1]} of them belong to {_and(got[2])}, whose other customers send from them too. Passing SPF alone doesn't prove an email "
            "is from this domain")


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


# Mail server features (EHLO keywords) and what they let a sender do.
_MAIL_CAN = {"SMTPUTF8": "international addresses", "CHUNKING": "sending in chunks", "BINARYMIME": "binary content",
             "DSN": "delivery receipts", "REQUIRETLS": "mail that must stay encrypted", "PIPELINING": "several commands at once",
             "8BITMIME": "8-bit text", "ENHANCEDSTATUSCODES": "detailed error codes", "STARTTLS": "encryption"}


def _mail_features(f):
    """4.1.52: what each mail server said it supports, before encryption (RFC 5321 §4.1.1.1)."""
    rows = []
    for host, s in (f.get("starttls_mx").get("results") or {}).items():
        line = next((x for x in (s or {}).get("session") or [] if x.startswith("server: 250 ")), "")
        said = [x.strip() for x in line.split(" | ")[1:] if x.strip()]
        if not said:
            continue
        size = next((m[1] for x in said if (m := re.match(r"SIZE (\d{1,15})$", x, re.I))), None)
        words = [x.split()[0].upper() for x in said]
        rows.append((_code(host), "Not said" if size is None else "No set limit" if int(size) == 0 else f"{int(size) / 1048576:,.0f} MB",
                     ", ".join(_MAIL_CAN[w] for w in words if w in _MAIL_CAN).capitalize(),
                     _codes([w for w in words if w not in _MAIL_CAN and w != "SIZE"]) or "",
                     _code(explain.greeting((s or {}).get("banner"))) or ""))
    return Table(("Host", "Largest message", "Supports", "Also names", "Calls itself"), rows[:MAX_ROWS], "What the mail servers say they support") if rows else None


def _mail_encryption(f):
    """How each mail server encrypts, and, 4.1.59, the certificate it shows."""
    old, rows, certs = f.get("mx_weak_tls").get("results") or {}, [], []
    why = {"expired": "expired", "not_yet_valid": "not valid yet", "self_signed": "self-signed", "untrusted": "issuer not trusted"}
    for host, s in (f.get("starttls_mx").get("results") or {}).items():
        s = s or {}
        login = s.get("auth_before_tls")
        asks = "" if login is None else "None" if not login else f.rated(", ".join(login), "Mail server password login") \
            if ac._PLAINTEXT_AUTH & set(login) else ", ".join(login)
        if s.get("error"):
            # 4.1.59: a server that answers and offers no encryption did answer.
            rows.append((_code(host), f.rated("Not offered", "STARTTLS-MX") if "does not advertise STARTTLS" in str(s["error"]) else "No answer",
                         "", "", "", asks))
            continue
        legacy = (old.get(host) or {}).get("legacy")
        pq = (old.get(host) or {}).get("pq")                    # 4.1.61
        done = next((x for x in s.get("session") or [] if x.startswith("TLS handshake completed: ")), "").rpartition(", ")[2]
        rows.append((_code(host), str(s.get("tls_version") or "None").replace("TLSv", "TLS "), _code(done),
                     f.rated("Accepted", "Mail server legacy TLS") if legacy == "accepted" else
                     "Refused" if legacy == "refused" else "",
                     (old[host].get("pq_group") or "Offered") if pq == "offered" else
                     f.rated("Not offered", "Mail server post-quantum key exchange") if pq == "not_offered" else "", asks))
        names = s.get("cert_names") or [x for x in (s.get("cert_subject"),) if x]
        if not s.get("cert_issuer") and not names:
            continue
        key = " ".join(str(x) for x in (s.get("cert_key_type"), f'{s["cert_key_bits"]}-bit' if s.get("cert_key_bits") else None) if x)
        ok = s.get("cert_verified")
        trusted = "Yes" if ok else "No, " + why.get(s.get("cert_verify_reason"), "it didn't validate")
        certs.append((_code(host), _t._expand_cert_issuer(s.get("cert_issuer")) or "",
                      [*_codes(names[:2]), f" and {len(names) - 2} more" if len(names) > 2 else ""] if names else "",
                      "" if ok is None else f.rated(trusted, "Mail server certificates", good=ok),
                      (_date(s.get("cert_expires")) or "") + (f' ({_count(s["cert_lifetime_days"], "day")} in all)' if s.get("cert_lifetime_days") else ""),
                      [key, _code(", " + s["cert_sig_alg"]) if key else _code(s["cert_sig_alg"])] if s.get("cert_sig_alg") else key))
    return [Table(("Host", "Encryption", "Cipher", "TLS 1.0 and 1.1", "Post-quantum", "Login before encryption"), rows[:MAX_ROWS],
                  "Encryption on the mail servers") if rows else None,
            Table(("Host", "Issued by", "Names it covers", "Trusted", "Valid until", "Key and signature"), certs[:MAX_ROWS],
                  "Certificates on the mail servers") if certs else None]


def _named(key, title, f):
    """A section's address and title: with the domain's name when there are two (4.1.54)."""
    return (key if f.side != "target" else f"{key}-target"), title + (f" at {f.domain}" if f.side else "")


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
            v4, v6 = info.get("v4") or [], info.get("v6") or []
            addresses, shown = v4 + v6, v4[:4] + v6[:4]                                        # 4.1.54: some of each
            back = _unique(p.get("name") for p in info.get("ptr") or [])
            asn = next((routes[a]["asn"] for a in addresses if (routes.get(a) or {}).get("asn")), None)
            rows.append((_code(host), str(e.get("priority")), [*_codes(shown), f" and {len(addresses) - len(shown)} more" if len(addresses) > len(shown) else ""] if shown else "No address",
                         _codes(back[:2]) or "None", _as(asn)))
        if rows:
            parts.append(Table(("Host", "Priority", "Addresses", "Reverse DNS", "Network"), rows, "Mail servers"))
        elif mx and not mx.get("error"):
            parts.append(_facts(("Receives email", "No MX record"), caption="Mail servers"))
    parts += _mail_encryption(f)
    parts.append(_mail_features(f))
    if spf.get("record"):
        tree = _spf_tree(f, spf)
        parts.append(Raw(_cut(spf["record"], 2000) + (f"\n\n{tree}" if tree else ""), "Who may send email (SPF)"))
        many = spf.get("ipv4_addresses")
        parts.append(_facts(
            ("Email from anyone else", f.finding("SPF policy")),
            ("IPv4 addresses that may send", f"{many:,}" + (", plus any its a and mx entries name" if _by_name(spf) else "")
             if many else None),
            ("Shared with other senders", _shared_senders(f, spf)),                            # 4.1.56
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
        p, (tag0, applied) = dm.get("policy"), ac.dmarc_applied(dm)          # 4.1.65

        def follows(tag):
            v = dm.get(tag)
            return (_code(f"{tag}={v}"), does.get(v, "")) if v else ("Not set", ["Follows ", _code("p=" + str(p))])

        def aligned(tag, what):
            v = dm.get(tag) or "r"
            return _code(f"{tag}={v}"), (f"Only {what} for the exact domain counts" if v == "s"
                                         else f"{what.capitalize()} for a subdomain counts too")
        readers = _report_readers(dm)
        parts.append(Table(("Setting", "Value", "What it means"), [
            *([("Record found at", _code(dm["inherited_from"]), "A parent domain's record covers this name too")]      # 4.1.59
              if dm.get("inherited_from") else []),
            *([("Policy for this name", f.rated(f"sp={applied}", "DMARC policy", code=True), does.get(applied, "")),
               ("Policy", _code(f"p={p}"), "For the parent domain itself")] if tag0 == "sp" else
              [("Policy", f.rated(f"p={p}", "DMARC policy", code=True), does.get(p, ""))]),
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
                               ("The vendor itself" if _org(h) == _org(d) else _org(h)) for h in readers)) + _not_agreed(dm)),
            *_failure_reports(f, dm),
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
    return Section(*_named("email", "Email", f), "Who receives it, who may send it, and what happens to fakes.", parts, _email_in_short(f))


def _email_in_short(f):
    """4.1.58: who receives it, what happens to fakes and whether encryption between servers is required."""
    mx, spf, dm, sts = f.get("mx"), f.get("spf"), f.get("dmarc"), f.get("mta_sts")
    hosts = [str(e.get("host") or "").rstrip(".").lower() for e in mx.get("entries") or []]
    receives = bool(hosts) and not mx.get("null_mx")
    names = _unique(services.by_suffix(h, services.MX) or ("Its own mail servers" if f.own(h) else _org(h)) for h in hosts if h)
    tag, p = ac.dmarc_applied(dm)                                            # 4.1.65
    does = {"none": "Fake email is delivered (DMARC)", "quarantine": "Fake email goes to spam (DMARC)", "reject": "Fake email is refused (DMARC)"}
    if p != "none" and dm.get("testing"):
        does = {p: f"DMARC is {tag}={p}, in test mode"}
    elif p != "none" and isinstance(dm.get("pct"), int) and dm["pct"] < 100:
        does = {p: f"DMARC is {tag}={p} for {dm['pct']}% of fake email"}
    return _say(_some(names, 2) if receives else "Doesn't receive email" if mx and not mx.get("error") else "",
                "No SPF record" if spf and not spf.get("error") and not spf.get("record") else "",
                does.get(p, "") if dm.get("present") else
                "DMARC record ignored" if dm.get("not_first") or dm.get("wrong_version") else "No DMARC record" if dm and not dm.get("error") else "",
                "" if not receives or not sts or sts.get("error") or sts.get("present") is None else
                "No MTA-STS" if not sts["present"] else "Encryption between servers required (MTA-STS)" if f.get("mta_sts_policy").get("mode") == "enforce" else "")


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
    if s and (saved := ac.negative_ttl(s, h)) is not None:
        timers[-1] = (timers[-1][0], saved)                                  # 4.1.77: RFC 2308 §5
    un, https = f.get("unregistered_domains"), f.get("https_rr")
    signed = None
    if sec and not dom.get("error"):
        on = bool(dom.get("dnskey") or dom.get("ad_flag"))
        signed = ["On" if on else "Off", f' here, {"on" if tld.get("signed") else "off"} for ' if tld.get("tld") else "",
                  *([_code("." + tld["tld"])] if tld.get("tld") else [])]
    shown = _unique(x for x in un.get("checked") or [])
    parts.append(_facts(
        ("Zone", _code(soa.get("zone") or soa.get("name") or (f.get("infra_routing").get("ns") or {}).get("zone"))),
        ("Listed at the parent zone", None if not parent.get("ns") else
         f.rated("The same nameservers", "Nameserver delegation match", good=True)
         if {x.rstrip(".").lower() for x in parent["ns"]} == {x.rstrip(".").lower() for x in names} else
         f.finding("Nameserver delegation match") or _codes(parent["ns"][:8])),
        ("In step with each other", None if len(serials) == 0 or len(h.get("serials") or {}) < 2 else
         "Can't be compared: they name different primary servers" if ac.ns_serial_outcome(h) == "separate" else
         f.rated("No, they serve different versions", "Nameserver SOA serials") if len(serials) > 1 else
         "Yes, both serve the same version" if len(h["serials"]) == 2 else
         f"Yes, all {len(h['serials'])} serve the same version"),
        ("Not serving the zone", _codes(lame) if lame else None),
        ("Software version", (_codes(_unique(str(v) for v in h["versions"].values())[:4])) if h.get("versions") else
         "Hidden" if h.get("probed") else None),
        ("DNSSEC", signed),
        ("Certificates allowed from (CAA)", None if caa.get("error") or not caa else
         _codes((caa.get("records") or [])[:8]) if caa.get("present") else f.finding("CAA records") or "Anyone, no record published"),
        *_caa_in_words(caa),
        ("Microsoft 365 account", [_code(account), ", the name its DKIM records lead to"] if (account := _ms_account(f)) else None),
        ("Primary and contact (SOA)", [_code(s["primary"]), ", ", _code(s.get("admin"))] if s.get("primary") and s.get("admin") else None),
        ("Timers (SOA)", ", ".join(f"{word} {_span(v)}" for word, v in timers if isinstance(v, int)).capitalize() or None),
        ("Answers may be saved for (TTL)", _ttls(h.get("ttls"))),
        ("Names that don't exist", None if w.get("wildcard") is None else
         "Resolve anyway, through a wildcard record" if w["wildcard"] else "Don't resolve"),
        ("Private addresses", _codes((f.get("private_addrs").get("private") or [])[:8]) or
         ("None" if f.get("private_addrs").get("names") else None)),
        ("HTTPS record", None if https.get("present") is None else _codes(https.get("records") or []) or "None published"),
        ("Domains its records rely on", [_count(len(shown), "domain") + ": ", ", ".join(shown[:20]),
                                         ". " if un.get("missing") or not un.get("unknown") else "",
                                         f.finding("Unregistered domains in records") or ""] if shown else None),
    ))
    parts.append(_ms_names(f))
    parts.append(_zone_keys(f, soa.get("zone") or dom.get("zone") or f.domain))
    records = f.get("spf").get("txt_records") or []
    if records:
        rows = []
        for x in records:
            name, _use = services.txt_service(x)
            kind = "SPF" if str(x).lower().startswith("v=spf1") else "Not a service" if name is None else name or "Not recognized"
            rows.append((kind, _code(_cut(str(x), 500))))
        size = f.get("spf").get("txt_size")
        parts.append(Table(("Service", "Record"), rows, f'Text records at {f.domain} ({len(rows)}'
                           + (f", {size:,} bytes" if size else "") + ")", id=_named("txt", "", f)[0]))
    who = _unique(services.nameserver(n) or ac.claimable_provider(n) or ("Its own nameservers" if f.own(n) else _org(n)) for n in names)
    return Section(*_named("dns", "DNS", f), "What the domain's nameservers say, and how they behave.", parts, _say(
        _some(who, 2), f"DNSSEC is {signed[0].lower()}" if signed else "",
        "" if not caa or caa.get("error") else "CAA records limit who may issue certificates" if caa.get("issue") or caa.get("issue_wild") else "" if caa.get("present") else "No CAA records",
        _count(len(records), "text record") if records else ""))


def _ttls(records):
    """4.1.77: the website's and mail servers' TTLs, by length: "5 minutes:
    example.com A, www.example.com A"."""
    by = {}
    for x in records or []:
        by.setdefault(x["ttl"], []).append(f'{x["name"]} {x["type"]}')
    out = []
    for ttl in sorted(by):
        out += ["; " if out else "", f"{_span(ttl)}: ", _code(", ".join(by[ttl][:8]))]
    return out or None


def _caa_in_words(caa):
    """4.1.56: what the CAA records come to (RFC 8659 §4)."""
    if not caa.get("present") or caa.get("error"):
        return []

    def who(values):
        names = _unique(v.split(";")[0].strip() for v in values)
        return _codes(names) or "No one"
    wild = caa.get("issue_wild") or []
    return [("Wildcard certificates from", who(wild) if wild else "The same companies" if caa.get("issue") else None),
            ("Told when a request is refused", _codes([str(x).removeprefix("mailto:") for x in caa.get("iodef") or []][:4]) or "No one"),
            ("CAA records come from", _code(caa.get("inherited_from")))]


# Where Microsoft has its customers' DKIM records lead: the domain with dashes,
# then the account's own name, in the older form and the current one
# (learn.microsoft.com/defender-office-365/email-authentication-dkim-configure).
_MS_ACCOUNT = re.compile(r"\._domainkey\.([a-z0-9-]{1,63})\.(?:onmicrosoft\.(?:com|us)|[a-z0-9]-v1\.dkim\.mail\.microsoft)$")


def _ms_account(f):
    """4.1.57: the vendor's name for its Microsoft 365 account, from where its DKIM records lead, or None."""
    for s in ("selector1", "selector2"):
        m = _MS_ACCOUNT.search(str((f.answers("TXT", f"{s}._domainkey.{f.domain}") or {}).get("alias") or "").rstrip(".").lower())
        if m:
            return m[1]
    return None


def _ms_names(f):
    """4.1.56: the names the domain has set up for Microsoft's services."""
    rows = [(_code(label), service, use, _code(target)) for label, _kind, target, service, use in f.get("ms_setup").get("names") or []]
    return Table(("Name", "Service", "What it's for", "Leads to"), rows, "Set up for Microsoft's services") if rows else None


# DNSSEC algorithm numbers (IANA's registry) and, where it's fixed, the key's size in bits.
_KEY_ALGS = {5: ("RSA with SHA-1", None), 7: ("RSA with SHA-1", None), 8: ("RSA with SHA-256", None), 10: ("RSA with SHA-512", None),
             13: ("ECDSA P-256", 256), 14: ("ECDSA P-384", 384), 15: ("Ed25519", 256), 16: ("Ed448", 456)}


def _key_tag(flags, protocol, alg, key):
    """RFC 4034, appendix B: the number a DS record knows a key by."""
    data = flags.to_bytes(2, "big") + bytes((protocol, alg)) + key
    total = sum(b if i & 1 else b << 8 for i, b in enumerate(data))
    return (total + (total >> 16)) & 0xFFFF


def _zone_keys(f, zone):
    """4.1.52: each DNSSEC key, from the DNSKEY and DS answers."""
    listed = {x.split()[0] for x in (f.answers("DS", zone) or {}).get("answers") or [] if x.split()}
    keys = []
    for record in (f.answers("DNSKEY", zone) or {}).get("answers") or []:
        parts = record.split()
        try:
            flags, protocol, alg = (int(x) for x in parts[:3])
            tag = _key_tag(flags, protocol, alg, base64.b64decode("".join(parts[3:]), validate=True))
        except ValueError:                      # cut short, or not a key
            continue
        name, bits = _KEY_ALGS.get(alg, (f"Algorithm {alg}", None))
        keys.append((flags, tag, name, bits or ac._rsa_dnskey_bits("".join(parts[3:]))))
    rows = [(str(tag), "Revoked" if flags & 0x80 else "Both" if len(keys) == 1 else "Signs the keys" if flags & 1 else "Signs the records",
             name, f"{bits:,} bits" if bits else "",
             # 4.1.54: the parent lists the key that signs the keys; the others are vouched for by it (RFC 4034 §5).
             "Yes" if str(tag) in listed else "No" if flags & 1 or len(keys) == 1 or flags & 0x80 else "Not needed") for flags, tag, name, bits in sorted(keys, reverse=True)]
    return Table(("Key", "Role", "Algorithm", "Size", "Listed at the parent zone"), rows[:MAX_ROWS], "DNSSEC keys") if rows else None


def _dates(f):
    """4.1.52: the dates the vendor's own records and certificates give, in order."""
    today, rows = _day(f.report.timestamp), []
    if today is None:
        return None

    def add(day, what, where):
        if day:
            rows.append((day, what, where))
    t, other, s = f.get("tls"), f.get("cert_variant"), f.get("security_txt")
    add(_day(t.get("cert_issued")), "Website certificate issued", "The certificate")
    add(_day(t.get("cert_expires")), "Website certificate ends", "The certificate")
    due = explain.renewal_day(_day(t.get("cert_issued")), _day(t.get("cert_expires")))         # 4.1.56
    if due and _day(t.get("cert_expires")) >= today:
        add(due, "Next website certificate probably due" if due > today else "Next website certificate was probably due",
            f"It lasts {t.get('cert_lifetime_days')} days, and tools that renew by themselves usually do it with a third left"
            if (t.get("cert_lifetime_days") or 0) >= 10 else "A certificate this short is usually renewed halfway")
    for v in (other, f.get("redirecting_cert")):                                                # 4.1.59: both, unless it's the website's own
        if v.get("not_after") and v.get("host") and not (v.get("sha256") and v["sha256"] == t.get("cert_sha256")):
            add(_day(v["not_after"]), ["Certificate on ", _code(v["host"]), " ends"], "The certificate")
    mail = sorted((d, h) for one in f.names() for h, x in (one.get("starttls_mx").get("results") or {}).items() if (d := _day((x or {}).get("cert_expires"))))
    if mail:
        first = _unique(h for d, h in mail if d == mail[0][0])                                 # 4.1.57: all that end that day
        add(mail[0][0], ["Mail server certificates end" if len(first) > 1 else "Mail server certificate ends",
                         " first, on " if len({h for _d, h in mail}) > len(first) else ", on ", *_codes(first[:3]),
                         f" and {len(first) - 3} more" if len(first) > 3 else ""], "The certificate")
    add(_day(s.get("expires")), "security.txt expires", "Its Expires line")
    ends = [v[1] for v in (f.get("ns_health").get("soa_sigs") or {}).values() if isinstance(v, (list, tuple)) and len(v) == 2 and v[1]]
    if ends:
        add(datetime.fromtimestamp(min(ends), tz=timezone.utc).date(), "DNSSEC signature ends, unless renewed first", "The signature on the SOA record")
    for one in f.names():
        stamp = str(one.get("mta_sts").get("id") or "")                                         # 4.1.59
        m = re.match(r"(20\d\d)-?(\d\d)-?(\d\d)", stamp)
        day = _day("-".join(m.groups())) if m else None
        if day and date(2018, 1, 1) <= day <= today + timedelta(days=1):
            add(day, "MTA-STS policy last changed" + (f" at {one.domain}" if one.side else "") + ", probably",
                ["Its ID, ", _code(stamp), ", looks like a date"])
        for serial in _unique(str(x) for x in (one.get("ns_health").get("serials") or {}).values())[:1]:
            day, how = _serial_day(serial, one.get("ns_health").get("ns_list") or [])
            if day and day <= today + timedelta(days=1):
                add(day, "Last DNS change" + (f" at {one.domain}" if one.side else "") + ", probably",
                    ["The zone's serial number, ", _code(serial), how])
    if not f.challenged:
        home = (f.web.get("final_url") or "").rstrip("/")
        sent = next(({n.lower(): v for n, v in e["headers"]} for e in f.http if e.get("headers") and e.get("status") == 200
                     and e["url"].rstrip("/") == home), {})
        try:
            changed, now = (parsedate_to_datetime(sent[k]) for k in ("last-modified", "date"))
            if (now - changed).total_seconds() > 3600:          # otherwise the page is made afresh for each visitor
                add(changed.date(), "Home page last changed", "Its Last-Modified header")
        except (KeyError, ValueError, TypeError):
            pass
    shown = [(_date(day.isoformat()), "Same day" if day == today else
              f"{_apart(abs((day - today).days))} {'after' if day > today else 'before'}", what, where)
             for day, what, where in sorted(rows, key=lambda r: r[0])]
    # A DNSSEC signature is always about to end: the nameservers renew it every few days.
    ahead = next(((day, what if isinstance(what, str) else what[0] if not what[0].endswith(" ") else
                   "".join(x.text if isinstance(x, Cell) else x for x in what))
                  for day, what, _where in sorted(rows, key=lambda r: r[0]) if day > today and "DNSSEC" not in what), None)
    return Section("dates", "Dates", "What the domain's own records and certificates say happened, or will.",
                   [Table(("Date", "From this audit", "What", "Where we saw it"), shown)],
                   f"Coming up: {ahead[1][0].lower()}{ahead[1][1:]}, {_date(ahead[0].isoformat())}" if ahead else
                   _count(len(rows), "date") + ", none ahead") if shown else None


def _apart(days):
    """4.1.54: in years when it's two or more, since "2,937 days" says little."""
    return _count(days, "day") if days < 730 else f"About {round(days / 365.25)} years"


def _serial_day(serial, nameservers):
    """The day a zone's serial number gives, and how it says so: 2026102701, or
    4.1.54 126102713 at Bluehost, whose years count from 1900."""
    if m := re.fullmatch(r"(20\d\d)(\d\d)(\d\d)\d\d", serial):
        return _day("-".join(m.groups())), ", looks like a date"
    m = re.fullmatch(r"(1\d\d)(\d\d)(\d\d)\d\d", serial)
    if m and any(services.nameserver(n) == "Bluehost" for n in nameservers):
        return _day(f"{1900 + int(m[1])}-{m[2]}-{m[3]}"), ", looks like a date with its years counted from 1900"
    return None, ""


def _day(text):
    try:
        return date.fromisoformat(str(text)[:10]) if text else None
    except ValueError:
        return None


def _reverse_names(f):
    got = f.get("site_names").get("names")
    if not got:
        return None
    names = _unique(x.get("name") for x in got)
    return _codes(names) or ("None" if all(x.get("confirmed") is False for x in got) else None)


def _network(f):
    v, rows = f.get("ip_routing"), []
    words = {"valid": "Valid", "invalid": "Invalid", "not-found": "Not signed"}

    def row(what, x, label, f=f):
        if x.get("address"):
            status = x.get("rpki_status")
            # 4.1.54: a lookup that failed found nothing out; that isn't the same as finding no route.
            failed = x.get("error") and x["error"] != ac.NOT_ANNOUNCED and not x.get("prefix")
            rows.append((what, _code(x["address"]), _code(x.get("prefix")) or ("Lookup failed" if failed else "Not found"),
                         _as(x.get("asn")),
                         f.rated(words.get(status, status), label, good=status == "valid") if status else "Couldn't check"))
    v4, v6 = v.get("v4") or {}, v.get("v6") or {}
    row("Website", v4, "IPv4 RPKI")
    row("Website", v6, "IPv6 RPKI")
    for kind, label in (("mx", "Mail server RPKI"), ("ns", "Nameserver RPKI")):
        for one in f.names():
            for x in (one.get("infra_routing").get(kind) or {}).get("lookups") or []:
                row(_code(x.get("host")) or "", x, label, one)
    rows = list({(r[0].text if isinstance(r[0], Cell) else r[0], r[1].text): r for r in rows}.values())
    if not rows:
        return None
    networks = {int(m[1]) for r in rows if (m := re.match(r"AS(\d+)", r[3]))}
    roas = v4.get("roas") or []
    parts = [Table(("Server", "Address", "Announced as", "Network", "Route signed (RPKI)"), rows[:MAX_ROWS]), _facts(
        ("Website's network", [f'AS{v4["asn"]}', f', {v4["asn_name"]}' if v4.get("asn_name") else ""] if v4.get("asn") else None),
        ("Website's reverse DNS name", _reverse_names(f)),                                     # 4.1.56
        ("Signed route", _codes([f'{x.get("prefix")} from AS{str(x.get("origin")).removeprefix("AS")}, longest /{x.get("max_length")}'
                                 for x in roas[:6]], "; ")),
        ("Seen by route collectors", _yn(v4.get("irr_in_ris"))),
        ("Website on IPv6", "Yes" if v6.get("address") else f.finding("IPv6") or "No" if v and not v6.get("error") else None),
        ("Networks in total", str(len(networks)) if networks else None),
    )]
    said = [r[4].text if isinstance(r[4], Cell) else "" for r in rows]
    good, bad, unknown = said.count("Valid"), said.count("Invalid"), said.count("")
    owners = _unique(services.company(services.NETWORKS[n]) for n in sorted(networks) if n in services.NETWORKS)
    return Section("network", "Network", "Where each server's address is announced, from RIPEstat's public routing data.", parts, _say(
        _some(owners, 3) if owners and all(n in services.NETWORKS for n in networks) else _count(len(networks), "network") if networks else "",
        "Every address has a signed route" if good == len(rows) else
        f"{good} of {_count(len(rows), 'address', 'addresses')} {'has' if good == 1 else 'have'} a signed route" if good or not unknown else "",
        f"{_count(bad, 'route')} {'is' if bad == 1 else 'are'} invalid" if bad else "",
        f"{unknown} couldn't be checked" if unknown else ""))


def _files(f):
    s, cp, gpc = f.get("security_txt"), f.get("change_password"), f.get("gpc")
    parts = []
    # 4.1.57: the file itself, when a redirect led to it on the vendor's other name.
    where = re.sub(r"^https?://[^/]+", "", str(s.get("found_at") or "")) or "/"
    same = [e for e in f.http if e.get("body") and e.get("status") == 200 and f.own(_host(e["url"])) and
            re.sub(r"^https?://[^/]+", "", e["url"]) == where]
    body = next((e["body"] for e in sorted(same, key=lambda e: e["url"] != s.get("found_at"))), None) or s.get("excerpt")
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
    ends, today = _day(s.get("expires")), _day(f.report.timestamp)
    return Section("files", "Published files", "Files a site can publish at standard addresses.", parts, _say(
        "" if not s or s.get("error") or s.get("present") is None else "No security.txt" if not s["present"] else
        "security.txt" + (f", which {'expired' if today and ends < today else 'expires'} {_date(s['expires'])}" if ends else "")))


def _raw_dns(f):
    """The resolver's answers. Left out: questions about names that turned out
    to have nothing (DKIM guesses, the made-up name), and the domain's text
    records, which have their own table."""
    lines = []
    made_up = f.get("wildcard_dns").get("name")
    for e in f.dns:
        if e.get("server") or "," in e["type"] or (e["type"] == "TXT" and e["name"] in {one.domain for one in f.names()}) or e["name"] == made_up:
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
                   [Raw("\n".join(text), in_text=False)], _count(len(lines), "answer") + ", as they came back")


_SECTIONS = (_together, _website, _software, _headers, _page, _encryption, _certificate, _email, _dns, _network, _files, _dates, _raw_dns)


def _filled(cell):
    return any(_filled(c) for c in cell) if isinstance(cell, list) else bool(cell.text if isinstance(cell, Cell) else cell)


def count_facts(tables):
    """How many facts the tables hold: every filled cell beside a row's name.
    Raw answers aren't counted, since the tables are made from them, nor,
    4.1.58, a table of the checks' own sentences."""
    return sum(1 for t in tables if t and not t.repeats for row in t.rows for cell in row[1:] if cell and _filled(cell))


def _trim(table):
    """4.1.54: a table without the columns that nothing fills."""
    if not isinstance(table, Table) or len(table.heads) < 3:
        return table
    keep = [i for i in range(len(table.heads)) if i == 0 or any(row[i] and _filled(row[i]) for row in table.rows)]
    return replace(table, heads=tuple(table.heads[i] for i in keep), rows=[tuple(row[i] for i in keep) for row in table.rows])


def _stands_out(f):
    """4.1.58: what's worth knowing before opening anything. Each line is
    also in a section, with its evidence."""
    out, two = [], len(f.names()) == 2
    if f.refused or f.challenged:
        out.append(f"The site refused the audit's request ({f.refused}), so its page and headers aren't shown" if f.refused else
                   "A bot check answered instead of the site, so its page and headers aren't shown")
    if _org(f.site) != _org(f.domain):
        out.append(["Visitors are sent to ", _code(f.site)])
    runs = _runs(f)
    for name, jobs in runs.items():
        if len(jobs) > 1:
            out.append(f"{name} runs the {_and(jobs)}" + (", so they can stop together" if _stops(f, name, jobs) == _STOPS[tuple(jobs)] else ""))
    if f.ended:
        ended = list({name: (name, label, day) for name, label, day in f.ended}.values())
        line = ["No longer supported: "]
        for name, label, day in ended[:3]:
            line += [", " if len(line) > 1 else "", f.rated(name, label), f" (ended {day})" if day else ""]
        out.append(line + ([f" and {len(ended) - 3} more"] if len(ended) > 3 else []))
    for one in f.names():
        part, much, _names = _shared_part(one, one.get("spf")) or (0, "", [])
        if part >= 50:
            out.append(f"{much} of the IPv4 addresses allowed to send email from {one.domain if two else 'this domain'} are shared with its email "
                       "services' other customers")
    if same := _same_certificate(f):                                                            # 4.1.59
        out.append(["The website and ", _code(same[0]) if len(same) == 1 else _count(len(same), "mail server"),
                    " use the same certificate, so a stolen key would let someone pose as both"])
    linked = [r[0] for r in (_connected(f) or Table((), [])).rows if r[0].text != _org(f.site)]
    if linked:
        out.append([_count(len(linked), "other domain") + (" looks" if len(linked) == 1 else " look") + " connected: ", *_codes([c.text for c in linked[:3]]),
                    f" and {len(linked) - 3} more" if len(linked) > 3 else ""])
    if any(service == "Microsoft Intune" for one in f.names() for _label, _kind, _to, service, _use in one.get("ms_setup").get("names") or []):
        out.append("Set up to manage staff devices with Microsoft Intune")
    t, today = f.get("tls"), _day(f.report.timestamp)
    issued, ends = _day(t.get("cert_issued")), _day(t.get("cert_expires"))
    due = explain.renewal_day(issued, ends)
    if today and ends and ends < today:
        out.append(f"The website's certificate ended {_date(t['cert_expires'])}")
    elif today and due:
        out.append(f"The next website certificate {'is' if due > today else 'was'} probably due {_date(due.isoformat())}")
    return out


def build(report):
    """The Profile of one audit's Report."""
    f = _Facts(report)
    providers, found = _trim(_providers(f)), _trim(_services(f))        # first: _together reads who does what
    sections = []
    for make in _SECTIONS:
        for s in map(make, f.names() if make in (_email, _dns) else [f]):
            if not s:
                continue
            s.parts = [_trim(p) for p in s.parts if p]
            if s.parts:
                sections.append(s)
    tables = [providers, found, *(p for s in sections for p in s.parts if isinstance(p, Table))]
    named = [r[0] for r in found.rows if r[0] != "Not recognized"] if found else []
    return Profile(providers, found, sections, count_facts(tables), maturity.build(f), _stands_out(f),
                   _some(named, 5) or "Only records that Vendor Audit can't match to a service")
