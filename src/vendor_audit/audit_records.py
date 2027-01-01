"""vendor_audit.audit_records — one structured record per check.

A record is everything a report needs to show one check:

    id         stable slug, used as the anchor ("dmarc-policy")
    label      the check's name in rubric.json
    title      the finding sentence
    severity   critical | high | medium | low | info | pass
    category   Email | DNS | Routing | TLS | HTTP | Website
    outcome    the outcome code the check resolved to
    standard   the document the practice comes from ("RFC 9989")
    topic      key into audit_txt_report.EXPLANATIONS
    what, why, fix   one sentence each, from EXPLANATIONS
    evidence   what was observed, as a list of items:
                 ("kv",   [(name, value), ...])
                 ("code", caption, text)
                 ("list", caption, [text, ...])
                 ("note", text)

Records are built from the findings (audit_checks.assess_results) and the
raw results dict. Nothing here decides a severity or runs a check; it only
gathers what the checks already found into one shape, so a renderer never
has to parse another renderer's output.

The evidence builders read the results dict defensively. A builder that
meets an unexpected shape yields no evidence rather than an error.
"""
from __future__ import annotations

import logging
import re

from . import audit_txt_report as _t
from . import checks as _checks

log = logging.getLogger(__name__)

SEVERITY_ORDER = _t.SEVERITY_ORDER
ISSUE_SEVERITIES = _t.ISSUE_SEVERITIES

_REDIRECT_PREFIX = "redirect target: "


# ── Label → explanation topic, and standard ──────────────────────────────────
# 3.6.5: from the check declarations (checks/).

_TOPIC = _checks.topics()
_STANDARD = _checks.standards()

# Short display names for topics, used to title the background reading.
TOPIC_TITLES = {
    "kev": "Known exploited vulnerabilities", "broken_keys": "Known-broken keys",
    "spf": "SPF", "dmarc": "DMARC", "dkim": "DKIM", "mta_sts": "MTA-STS",
    "tls_rpt": "TLS-RPT", "bimi": "BIMI", "mx": "MX records",
    "mail_transport": "Mail transport security", "dnssec": "DNSSEC", "caa": "CAA",
    "nameservers": "Nameservers", "tls": "TLS and certificates", "hsts": "HSTS",
    "http_redirect": "HTTP to HTTPS redirect", "http": "HTTP transport",
    "http_version": "HTTP versions", "server_disclosure": "Server disclosure",
    "csp": "Content Security Policy", "security_headers": "Browser security headers",
    "cookies": "Cookies", "well_known": "Well-known addresses",
    "eol_os": "End-of-life operating systems", "eol_libraries": "End-of-life libraries",
    "eol_tech": "End-of-life server software", "eol_mail": "End-of-life mail server software",
    "eol_dns": "End-of-life DNS server software",
    "error_page": "Default error pages",
    "cors": "CORS", "rpki": "RPKI", "routing": "Routing", "ipv6": "IPv6",
    "page_analysis": "Page analysis",
    "dangling_dns": "Dangling DNS records", "us_locality": "US .gov and locality domains", "infra_routing": "Nameserver and mail server addresses",
}


# ── Per-check explanation ────────────────────────────────────────────────────
# EXPLANATIONS is written per topic, and a topic often spans several checks
# ("TLS" covers protocol versions and five certificate checks). Where the
# topic text would not describe a check, the check gets its own three
# sentences in its declaration: what it is, why it matters, how to fix it.

_CHECK_TEXT = _checks.check_texts()


# Outcomes whose cause differs from the check's usual subject have text of
# their own, in their declaration. A failed certificate is not a TLS-version
# problem, so it should not be explained as one.
_OUTCOME_TEXT = _checks.outcome_texts()

_CERT_BLOCKED = ("Browsers show a full-page warning and most visitors cannot continue. Visitors who click "
                 "through, and apps and scripts that skip the check, lose the protection a certificate gives "
                 "against someone on the network impersonating the site.")


def check_explanation(label):
    """3.5.23: (what, why, fix) written for this check, or None when it uses
    its topic's text."""
    return _own_text(_base_label(label))


# 4.1.62: Exchange has its own text. The end-of-life topic's is about web servers.
_EXCHANGE_TEXT = (
    "Your mail server runs a release of Exchange Server that Microsoft no longer supports.",
    "New flaws in it stay open, and it holds your email on a server anyone on the Internet can reach. Attackers look for such "
    "servers: Exchange flaws are on CISA's list of the ones they use. Microsoft's paid extended updates for Exchange 2016 and "
    "2019 ended November 1, 2026.",
    "Upgrade to Exchange Server Subscription Edition, or move to Exchange Online.")


# 4.1.71: rated Low, unlike the other libraries: it's icons, not code with known flaws.
_ICONS_TEXT = (
    "Font Awesome is a set of icons, usually loaded as a style sheet and fonts. Its maker has ended this version and plans no more "
    "releases of it.",
    "Vendor Audit knows of no flaw in it that attackers could use, so it's rated Low. It still shows that the site loads "
    "software its maker no longer maintains, so it counts under IT maturity.",
    "Upgrade to Font Awesome 7, or to 6, which still gets critical fixes. Remove it if nothing uses it.")


def _own_text(base):
    if base.startswith("EOL library: font-awesome "):
        return _ICONS_TEXT
    return _EXCHANGE_TEXT if base.startswith("EOL tech: exchange ") else _CHECK_TEXT.get(base)


def outcome_explanation(label, outcome):
    """3.5.23: (what, why, fix) written for one result of a check, or None
    when the result uses the check's own text. The report panel and the
    learn pages both go through this and explanation_for()."""
    return _OUTCOME_TEXT.get((_base_label(label), outcome))


def explanation_for(label, outcome=None):
    """(what, why, fix) for a check: text for its outcome where that has its
    own, else the check's own text, else its topic's. With an outcome, why
    ends with who had to fix it by when, where the check has such deadlines
    (4.1.24, checks/deadlines.py)."""
    what, why, fix = _explanation(label, outcome)
    deadline = _checks.deadline_for(_base_label(label), outcome)
    return what, f"{why} {deadline}".strip() if deadline else why, fix


def _explanation(label, outcome):
    by_outcome = _OUTCOME_TEXT.get((_base_label(label), outcome))
    if by_outcome:
        return by_outcome
    own = _own_text(_base_label(label))
    if own:
        return own
    expl = _t.EXPLANATIONS.get(topic_for(label)) or {}
    return expl.get("what", ""), expl.get("why", ""), expl.get("fix", "")


def _base_label(label):
    return label[len(_REDIRECT_PREFIX):] if label.startswith(_REDIRECT_PREFIX) else label


def topic_for(label):
    base = _base_label(label)
    if base.startswith("EOL OS"):
        return "eol_os"
    if base.startswith("EOL library"):
        return "eol_libraries"
    if base.startswith("EOL tech: exim "):
        return "eol_mail"
    if base.startswith("EOL tech: bind "):
        return "eol_dns"
    if base.startswith("EOL "):
        return "eol_tech"
    return _TOPIC.get(base)


def standard_for(label):
    base = _base_label(label)
    if base.startswith("EOL library: font-awesome "):
        return "Font Awesome README"
    if base.startswith("EOL "):
        return "endoflife.date"
    return _STANDARD.get(base, "")


def slug(label):
    """'DMARC policy' → 'dmarc-policy'; 'HTTP→HTTPS redirect' → 'http-https-redirect'."""
    return re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")


# ── Evidence builders ────────────────────────────────────────────────────────
# Each takes G, a getter for result blocks (G("spf") → dict), and returns a
# list of evidence items. For a redirect-target email check, G reads the
# redirect_target_* blocks instead.

def _yn(value):
    return "yes" if value else "no"


def _kv(*pairs):
    """A kv item holding only the pairs that have a value."""
    rows = [(k, str(v)) for k, v in pairs if v not in (None, "", [], {})]
    return [("kv", rows)] if rows else []


def _code(caption, text):
    return [("code", caption, str(text))] if text else []


def _list(caption, items):
    items = [str(i) for i in (items or []) if i not in (None, "")]
    return [("list", caption, items)] if items else []


_SPF_ENDING = {
    "hardfail": "-all (hard fail)", "null_sender": "-all (the domain sends no mail)",
    "hardfail_with_dmarc": "-all (hard fail)", "softfail_no_mail": "~all (soft fail)",
    "softfail_no_dmarc": "~all (soft fail)",
    "softfail": "~all (soft fail)", "neutral": "?all (neutral)",
    "pass_all_DANGEROUS": "+all (anyone may send)", "error": "not read", "missing": "no SPF record",
    "no_all_mechanism": "no 'all' mechanism", "redirect_no_all": "redirect with no 'all'",
    "redirect_target_no_spf": "redirect to a domain with no SPF record",
}


def _ev_spf(G):
    spf = G("spf")
    mx = G("mx")
    # 3.4.6: a domain with no SPF and no MX most likely sends no mail at all.
    no_mail = ("no MX records, so the domain appears to send no mail: v=spf1 -all is all it needs"
               if spf.get("status") == "missing" and not spf.get("record") and "entries" in mx
               and not mx["entries"] and not mx.get("null_mx") and not mx.get("error") else None)
    # 3.4.10: a subdomain covered by an enforcing DMARC policy.
    from .audit_checks import _spf_covered_by_dmarc, dmarc_applied
    covered = _spf_covered_by_dmarc(spf, G("dmarc"), mx)
    from .audit_checks import spf_policy_outcome
    backed = spf_policy_outcome(spf, G("dmarc"), G("dkim")) == "missing_dkim_dmarc" and not covered     # 4.1.14
    covered_by = f"{covered[0]}'s DMARC policy ({covered[1]})" if covered else None
    if covered:
        no_mail = None
    return (_kv(("Ends with", _SPF_ENDING.get(spf.get("status"), spf.get("status"))),
                ("DNS lookups", None if spf.get("lookup_count") is None
                 else f'{spf["lookup_count"]} of 10 allowed'),
                ("Redirects to", spf.get("redirect_target")),
                ("Includes a record ending in +all", " → ".join(spf.get("include_pass_all") or [])),    # 4.1.13
                ("Lookups that failed", ", ".join(spf.get("failed_lookups") or [])),
                ("Lookup error", spf.get("error")),
                ("Mail", no_mail),
                ("Spoofing covered by", covered_by),
                ("Still protecting your domain", f"DKIM key at {', '.join(G('dkim').get('found') or [])}, and DMARC "
                 f"at {dmarc_applied(G('dmarc'))[1]}"
                 if backed else None))
            + _code("SPF record published", spf.get("record"))
            # 3.5.8: each term with the lookups it costs, nested ones indented.
            + _code("DNS lookups by term", "\n".join(_t.spf_lookup_lines(spf.get("lookup_tree")))))


def _ev_dmarc(G):
    from .audit_checks import NO_MAIL_DMARC, dmarc_start_problem, sends_and_receives_no_mail
    d = G("dmarc")
    # 3.5.34: what a domain that sends and receives no mail should publish.
    note = ([("note", f"This domain sends and receives no mail (SPF is v=spf1 -all, no DKIM key, no mail servers): "
                      f"publish {NO_MAIL_DMARC}")]
            if d.get("policy") != "reject" and sends_and_receives_no_mail(G("spf"), G("dkim"), G("mx")) else [])
    if d.get("not_first"):
        # 4.1.76: quoted, so that stray text such as "Value:" is seen to be in the record.
        return note + _kv(("DMARC record", "Published, but email systems ignore it"),
                          ("What's wrong", dmarc_start_problem(d["not_first"])),
                          ("Record found", f'"{d["not_first"]}"'))
    if not d.get("present"):
        return note + _kv(("DMARC record", None if d.get("error") else d.get("wrong_version") or "none published"),
                          ("Lookup error", d.get("error")),
                          *_outside_row(d)) + _code("Record found there", (d.get("outside") or {}).get("record"))
    return note + (_kv(("Policy", f'p={d.get("policy")}' if d.get("policy") else None),
                ("Subdomain policy", f'sp={d["sp"]}' if d.get("sp") else "not set (subdomains follow p=)"),
                ("Policy for subdomains that don't exist",
                 f'np={d["np"]}' if d.get("np") else "not set (they follow sp=, or p=)"),
                ("pct= (obsolete)", None if d.get("pct") is None else f'pct={d["pct"]}'),
                ("Test mode", "t=y" if d.get("testing") else None),           # 3.5.87
                ("Aggregate reports", ", ".join(d.get("rua") or []) or "no rua= address"),
                ("Failure reports", ", ".join(d.get("ruf") or [])),
                ("Inherited from", d.get("inherited_from")),
                # 3.5.87: RFC 9989 §4.10's DNS Tree Walk, when it went past the domain itself.
                ("Names queried (DNS Tree Walk)",
                 " → ".join(f"_dmarc.{n}" for n in d["walked"]) if len(d.get("walked") or []) > 1 else None))
            + _code("DMARC record published", d.get("record")))


def _ev_mx(G):
    mx = G("mx")
    if mx.get("null_mx"):
        return [("note", "Null MX published (RFC 7505): the domain accepts no mail.")]
    hosts = [f'{e.get("priority")}  {e.get("host")}' for e in (mx.get("entries") or [])]
    return (_list("MX records (priority, host)", hosts)
            + _list("MX targets that are IP addresses", mx.get("mx_targets_ip"))
            + _list("MX targets that are CNAMEs", mx.get("mx_targets_cname"))
            + _kv(("Lookup error", mx.get("error"))))


def _ev_mta_sts(G):
    rec, pol = G("mta_sts"), G("mta_sts_policy")
    if rec.get("error"):
        return _kv(("Lookup error", rec["error"]))               # 4.1.13
    out = _kv(("TXT record at _mta-sts", rec.get("record") or "none published"),
              ("Policy id", rec.get("id")), ("Not valid", rec.get("invalid")))
    if pol.get("fetched"):
        out += _kv(("Policy mode", pol.get("mode")), ("Policy max_age", pol.get("max_age")),
                   ("Problems", "; ".join(pol.get("problems") or []) or None))
        out += _list("MX hosts named in the policy", pol.get("mx"))
    elif rec.get("present"):
        out += _kv(("Policy file", f'could not be fetched ({pol.get("error")})'
                    if pol.get("error") else "not fetched"))
    return out


def _ev_tls_rpt(G):
    t = G("tls_rpt")
    if t.get("error"):
        return _kv(("Lookup error", t["error"]))                 # 4.1.13
    if not t.get("present"):
        return _kv(("TXT record at _smtp._tls", "none published"))
    from .audit_checks import tls_rpt_addresses
    rua, bad = tls_rpt_addresses(t)          # 3.5.86
    return (_kv(("Records found", t["record_count"] if (t.get("record_count") or 1) > 1 else None),
                ("Reports go to", ", ".join(rua) or "no rua= address"),
                ("Not a mailto: or https: address", ", ".join(bad) or None))
            + _code("TLS-RPT record published", t.get("record")))


def _ev_dane(G):
    d = G("dane")
    # 3.5.74: how many MX hosts were checked, even when there were none.
    count = d.get("mx_count")
    return (_kv(("MX hosts checked", "none (the domain has no MX records)" if count == 0 else count))
            + _list("MX hosts with TLSA records", d.get("with_tlsa"))
            + _list("MX hosts without TLSA records", d.get("without_tlsa"))
            + _list("MX hosts whose lookup failed", d.get("failed")) + _kv(("Lookup error", d.get("error"))))


def _ev_dane_match(G):
    """4.1.13: each MX host's TLSA records, and how they compare."""
    from .audit_checks import dane_match_hosts
    d = G("dane")
    word = {"match": "matches the certificate the server presented",
            "mismatch": "doesn't match the certificate the server presented",
            "unsigned": "not used: the zone isn't validated by DNSSEC",
            "unusable": "not used: not a kind sending servers use"}
    out = []
    for host, state in dane_match_hosts(d, G("starttls_mx")).items():
        out += _kv((host, word[state])) + _list(f"TLSA records at _25._tcp.{host}", (d.get("records") or {}).get(host))
    return out


def _ev_mta_sts_names(G):
    """4.1.13: the names in each mail server's certificate."""
    from .audit_checks import mail_cert_name_hosts
    res = G("starttls_mx").get("results") or {}
    rows = []
    for host, ok in mail_cert_name_hosts(G("starttls_mx")).items():
        names = res[host].get("cert_names") or []
        rows.append((host, ("named" if ok else "not named") + " by its certificate: "
                     + (", ".join(names[:10]) + (", …" if len(names) > 10 else "") if names else "it lists no host names")))
    return ([("kv", rows)] if rows else []) + _kv(("MTA-STS mode", G("mta_sts_policy").get("mode")))


def _ev_starttls(G):
    s = G("starttls_mx")
    rows = []
    for host, r in (s.get("results") or {}).items():
        r = r or {}
        from .audit_checks import cached_text
        cached = cached_text(r["cached_at"], "probed") if r.get("cached_at") else None   # 3.5.80
        if r.get("error"):
            rows.append((host, f'not tested ({r["error"]})' + (f" · {cached}" if cached else "")))
        else:
            bits = [r.get("tls_version"), _t._expand_cert_issuer(r.get("cert_issuer")),
                    f'certificate expires {r["cert_expires"]}' if r.get("cert_expires") else None, cached]
            rows.append((host, " · ".join(b for b in bits if b)))
    out = [("kv", rows)] if rows else []
    if not rows:
        out.append(("note", "Mail servers are probed on port 25 only with the Deep option. "
                            "Many networks block outbound port 25, so an empty result is common."))
    return out


def _ev_hsts_other_form(G):
    """3.5.86: the HSTS headers of the home page and of the domain's other form."""
    from .audit_checks import hsts_host, hsts_other_form
    other, header = hsts_other_form(G("__all__"))
    h = G("hsts")
    host = hsts_host(G("__all__")) or "this name"
    return _kv((f"{host} sends", h.get("header") or "no header"),
               (f"{other} sends" if other else None, (header or "no header") if other else None))


def _ev_mail_srv(G):
    """3.5.86: the mail client SRV records found."""
    from .audit_checks import MAIL_SRV_IMPLICIT
    rows = []
    for label, recs in (G("mail_srv").get("services") or {}).items():
        kind = "encrypted from the start" if label in MAIL_SRV_IMPLICIT else "starts unencrypted"
        rows.append((label, ", ".join(f'{r["target"]}:{r["port"]}' for r in recs) + f" ({kind})"))
    return [("kv", rows)] if rows else []


def _ev_mail_login(G):
    """3.5.86: the login methods each mail server offered before STARTTLS."""
    rows = []
    for host, r in (G("starttls_mx").get("results") or {}).items():
        mechs = (r or {}).get("auth_before_tls")
        if mechs is None:
            continue
        rows.append((host, ", ".join(mechs) if mechs else "no login offered"))
    if not rows:
        return []
    return [("kv", [(f"{h}, before STARTTLS", v) for h, v in rows]),
            ("note", "PLAIN and LOGIN send the password itself; methods such as CRAM-MD5, NTLM or XOAUTH2 don't.")]


def _ev_dkim(G):
    d = G("dkim")
    keys = d.get("keys") or {}
    strengths = [(sel, f'{str(k.get("algorithm", "")).upper()}-{k.get("bits")}'
                  if k.get("bits") else str(k.get("algorithm", "")).upper())
                 for sel, k in keys.items()]
    out = _kv(("Selectors checked", ", ".join(d.get("checked") or [])),
              ("Keys found at", ", ".join(d.get("found") or []) or "none of them"),
              ("Lookups that failed", ", ".join(d.get("failed") or [])), ("Lookup error", d.get("error")))    # 4.1.13
    if strengths:
        out.append(("kv", [(f"Key at {sel}", val) for sel, val in strengths]))
    if not d.get("found"):
        out.append(("note", "A selector is a name the mail provider chooses, so a domain can sign "
                            "mail with a key this probe never looks for."))
    return out


def _ev_bimi(G):
    b = G("bimi")
    if b.get("error"):
        return _kv(("Lookup error", b["error"]))                 # 4.1.13
    if not b.get("present"):
        return _kv(("TXT record at default._bimi", "none published"))
    return (_kv(("Logo", b.get("logo_url")), ("Mark certificate", b.get("vmc_url") or "none"))
            + _code("BIMI record published", b.get("record")))


def _outside_row(result):
    """4.1.29: the name above the domain, outside its owner's control, that has the records."""
    name = (result.get("outside") or {}).get("name")
    return [("In use from a name above yours", name)] if name else []


def _zone_row(name, zone):
    """3.5.74: ("Zone checked", ...) when the audited name is inside a zone."""
    if zone and name and zone != name:
        return ("Zone checked", f"{zone} ({name} is a name inside this zone)")
    return ("Zone checked", None)


def _ev_dnssec(G):
    d = G("dnssec")
    tld, dom = d.get("tld") or {}, d.get("domain") or {}
    return _kv(_zone_row(d.get("name"), dom.get("zone")),
               ("Parent zone", f'.{tld.get("tld")} is {"signed" if tld.get("signed") else "not signed"}'
                if tld.get("tld") else None),
               ("DNSKEY published", None if dom.get("error") else _yn(dom.get("dnskey"))),
               ("Answers validate (AD flag)", None if dom.get("error") else _yn(dom.get("ad_flag"))),
               ("Lookup error", dom.get("error") or tld.get("error") or d.get("error")))


def _ev_caa(G):
    c = G("caa")
    if not c.get("present"):
        return (_kv(("CAA records", None if c.get("error") else "none published"), ("Lookup error", c.get("error")),
                    *_outside_row(c)) + _list("Records found there", (c.get("outside") or {}).get("records")))
    return (_kv(("Inherited from", c.get("inherited_from")),
                ("Violation reports go to", ", ".join(c.get("iodef") or [])))
            + _list("CAA records published", c.get("records")))


def _ev_nameservers(G):
    n = G("ns_soa")
    soa = n.get("soa") or {}
    # 3.5.74: the zone, and how many were found, always; then the names.
    return (_kv(_zone_row(n.get("name"), n.get("zone")),
                ("Nameservers found", n.get("ns_count") if "ns_count" in n else None))
            + _list("Authoritative nameservers", n.get("nameservers"))
            + _kv(("SOA primary", soa.get("primary")), ("SOA serial", soa.get("serial")),
                  ("Lookup error", n.get("ns_error") or n.get("error"))))


def _ev_ns_health(G):
    h = G("ns_health")
    return (_kv(("Nameservers probed", h.get("probed")), ("Lookup error", h.get("error")))
            + _list("Not answering authoritatively (lame)", h.get("lame_ns"))
            + _list("Answering recursive queries from anyone", h.get("open_resolver_ns"))
            + _list("Could not be probed", h.get("unprobed")))


def _ns_by_host(kind):
    """3.5.68: each nameserver and its own result."""
    def build(G):
        h = G("ns_health")
        lame, opened, unprobed = (set(h.get(k) or []) for k in ("lame_ns", "open_resolver_ns", "unprobed"))
        rows = []
        for ns in h.get("ns_list") or []:
            if ns in unprobed:
                rows.append(f"{ns}: could not be probed")
            elif kind == "auth":
                from .audit_checks import claimable_provider
                prov = claimable_provider(ns) if ns in lame else None
                rows.append(f"{ns}: {'not authoritative (lame)' if ns in lame else 'answers authoritatively'}"
                            + (f" — at {prov}, where anyone can create the zone" if prov else ""))
            else:
                rows.append(f"{ns}: {'answers recursive queries from anyone' if ns in opened else 'refuses recursive queries'}"
                            + _cached_suffix(h, ns))
        # 3.5.90: nameservers under a domain that doesn't exist.
        missing = ((G("unregistered_domains").get("missing") or {}).get("ns") or []) if kind == "auth" else []
        return (_list("By nameserver", rows) + _list("Under a domain that doesn't exist", missing)
                + _kv(("Lookup error", h.get("error")))) or _ev_ns_health(G)
    return build


def _ev_family(family):
    def build(G):
        af = (G("ip_routing").get(family) or {})
        if not af.get("address"):
            return _kv(("Address", af.get("error") or "none"))
        asn = f'AS{af.get("asn")}' + (f' ({af.get("asn_name")})' if af.get("asn_name") else "") \
            if af.get("asn") else None
        extra = [a for a in (af.get("all_addresses") or []) if a != af.get("address")]
        if af.get("error") == "no BGP prefix announced for this IP":
            return _kv(("Address", af.get("address")),
                       ("Routing", "not announced in BGP — no route to this address on the internet"))
        from .audit_checks import ripe_source_text
        ipr = G("ip_routing")
        rpki = af.get("rpki_status")
        if rpki and af.get("rpki_detail"):          # 3.5.78: why it's invalid
            rpki = f'{rpki}: {af["rpki_detail"]}'
        return _kv(("Address", af.get("address")), ("Other addresses", ", ".join(extra)),
                   ("Announced prefix", af.get("prefix")), ("Origin network", asn),
                   ("RPKI status", rpki),
                   ("Seen in the RIS routing table", "lookup failed" if af.get("prefix") and af.get("irr_in_ris") is None
                    else _yn(af.get("irr_in_ris"))),
                   ("Routing data", ripe_source_text(ipr.get("ripe_cached_at"), ipr.get("ripe_fresh"))
                    if af.get("prefix") else None),
                   ("Lookup error", af.get("error")))
    return build


_CERT_REASON_WORDS = {
    "expired": "the certificate has expired",
    "chain_expired": "a certificate in the chain above the site's own has expired",
    "not_yet_valid": "the certificate is not valid yet",
    "self_signed": "the certificate is self-signed", "untrusted": "the issuer is not trusted (missing intermediate or private CA)",
}


def _days_from_now(iso):
    from datetime import datetime, timezone
    try:
        when = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except (TypeError, ValueError, AttributeError):
        return None
    if when.tzinfo is None:                 # 3.5.74: a date without a zone is UTC
        when = when.replace(tzinfo=timezone.utc)
    return (when - datetime.now(timezone.utc)).days


# 3.5.68: what common handshake errors usually mean, by the OpenSSL text in them.
_TLS_ERROR_WORDS = (
    ("TLSV1_ALERT_INTERNAL_ERROR", "The server ended the handshake with an \"internal error\" alert. This often "
                                   "means it has no certificate set up for this name."),
    ("TLSV1_UNRECOGNIZED_NAME", "The server doesn't recognize this name. It has no site set up for it."),
    ("UNRECOGNIZED_NAME", "The server doesn't recognize this name. It has no site set up for it."),
    ("SSLV3_ALERT_HANDSHAKE_FAILURE", "The server refused the handshake. It may share no TLS version or cipher with "
                                      "current browsers, or have no certificate for this name."),
    ("TLSV1_ALERT_PROTOCOL_VERSION", "The server accepts none of the TLS versions current browsers offer."),
    ("WRONG_VERSION_NUMBER", "Something answered on port 443 that doesn't speak TLS, often a plain HTTP server."),
    ("UNEXPECTED_EOF", "The server closed the connection during the handshake."),
    ("EOF occurred", "The server closed the connection during the handshake."),
    ("reset by peer", "The connection was reset during the handshake, by the server or a network in between."),
    ("timed out", "No answer within the time limit."),
    ("Connection refused", "Nothing accepts connections on port 443."),
    ("Temporary failure in name resolution", "The DNS lookup for this name failed or timed out."),
    ("Name or service not known", "The name doesn't resolve to an address."),
    ("No address associated", "The name doesn't resolve to an address."),
    ("Network is unreachable", "The address can't be reached from the audit server."),
)


def _tls_error_words(err):
    for needle, words in _TLS_ERROR_WORDS:
        if needle.lower() in (err or "").lower():
            return words
    return None


_PORT_WORDS = {"accepted": "accepted the connection, then sent nothing", "refused": "refused the connection",
               "ignored": "no response to the connection"}


def _ports(tls, http):
    """What each port did, when HTTPS failed and http:// gave no page."""
    if not tls.get("error") or tls.get("tls_cert_error") or http.get("status") not in ("unreachable", "no_answer"):
        return []
    plain = http.get("port") or ("accepted" if http.get("status") == "no_answer" else None)
    return [("https:// (port 443)", _PORT_WORDS.get(tls.get("port")) if "[SSL" not in str(tls["error"]) else None),
            ("http:// (port 80)", _PORT_WORDS.get(plain))]


def _ev_tls(G):
    t = G("tls")
    # 3.5.68: where it connected, what the error means, and how the other
    # form of the name (www, or the bare domain) fared.
    other = None
    # 3.5.88: another request that got through to this name.
    from .audit_checks import https_got_through
    got = https_got_through(G("__all__")) if t.get("error") and not t.get("tls_cert_error") else None
    if t.get("error") and not t.get("tls_cert_error"):
        w = G("www_apex_unified")
        host = (t.get("host") or "").rsplit(":", 1)[0].lower()
        for side in ("www", "apex"):
            name = w.get(f"{side}_host")
            if name and name.lower() != host:
                final, err = w.get(f"{side}_final"), w.get(f"{side}_error")
                other = (name, f"works (ends at {final})" if final else (f"fails too ({err})" if err else None))
        # 4.1.67: the www check's page may not have come, but its certificate check connected.
        v = G("cert_variant")
        if v.get("host") and not v.get("error") and v.get("outcome") == "covers" and not (other and "works" in str(other[1])):
            other = (v["host"], "answers over HTTPS, with a certificate that covers it")
    host = t.get("host")
    if host and t.get("address"):
        host = f'{host} ({t["address"]})'
    out = _kv(("Negotiated", t.get("version")), ("ALPN protocol", t.get("alpn_protocol")),
              ("Why verification failed", _CERT_REASON_WORDS.get(t.get("cert_error_reason"))),
              ("Connection error", t.get("error")),
              ("What it means", _tls_error_words(t.get("error")) if not t.get("tls_cert_error") else None),
              ("Connected to" if t.get("version") else "Host tried", host),
              ("Tries", "2 (the first was reset or timed out)" if t.get("retried") else None),
              *_ports(t, G("http_redirect")),                           # 4.1.67
              other or (None, None),
              ("Got through over HTTPS", got))
    c = t.get("cert_failed_details") or {}
    if c:
        days = _days_from_now(c.get("not_after"))
        if days is not None and days < 0:
            ends = f'{c["not_after"][:10]} ({-days} day{"s" if days != -1 else ""} ago)'
        elif days is not None:
            ends = f'{c["not_after"][:10]} (in {days} day{"s" if days != 1 else ""})'
        else:
            ends = c.get("not_after")
        out += [("note", "Read from the certificate the server sent; it was not trusted.")]
        out += _kv(("Issued to", c.get("subject_cn")), ("Issued by", c.get("issuer_cn")),
                   ("Valid from", (c.get("not_before") or "")[:10]), ("Valid until", ends),
                   ("Key", f'{c["cert_key_type"]} {c["cert_key_bits"]}-bit' if c.get("cert_key_bits")
                    else c.get("cert_key_type")))
    return out


def _ev_cert(G):
    t = G("tls")
    left = None
    if t.get("cert_remaining_seconds") is not None:
        left = _t._humanize_seconds(t["cert_remaining_seconds"])
        if t.get("cert_remaining_pct") is not None:
            left += f' ({t["cert_remaining_pct"]:g}% of its lifetime)'
    return _kv(("Issuer", _t._expand_cert_issuer(t.get("cert_issuer"))),
               ("Issued", t.get("cert_issued")), ("Expires", t.get("cert_expires")),
               ("Lifetime", None if t.get("cert_lifetime_days") is None
                else f'{t["cert_lifetime_days"]} days'),
               ("Time left", left))


def _why_browser_fine(G, t, landing):
    from .audit_checks import cert_covers_other_form, _tls_host
    if t.get("cert_names_match") is False and cert_covers_other_form(
            _tls_host({"_audit_domain": G("_audit_domain") or None, "redirect": G("redirect")}),
            t.get("cert_san_names")):
        # 3.5.22: some browsers' www workaround.
        return ("Some browsers switch to the name the certificate covers without a warning; "
                "curl and other non-browser clients refuse the connection")
    if not landing or G("http_redirect").get("status") != "https_only":
        return None
    return ("typing the bare name usually starts on http://, which redirects to the site; "
            "links and bookmarks to the https:// bare name get the warning")


def _ev_cert_names(G):
    t = G("tls")
    # 3.4.6: a wrong certificate on the bare name of a site that lives on www.
    wau, landing = G("www_apex_unified"), None
    if t.get("cert_names_match") is False:
        for final in (wau.get("www_final"), wau.get("apex_final")):
            if final and wau.get("apex_host") and final.lower() != wau["apex_host"].lower():
                landing = final
                break
    return (_kv(("Name matches", None if t.get("cert_names_match") is None
                 else _yn(t.get("cert_names_match"))),
                ("Site lands on", landing),
                ("Why a browser may look fine", _why_browser_fine(G, t, landing)),
                ) + _list("Names on the certificate", t.get("cert_san_names")))


def _ev_cert_other_form(G):
    """4.1.23: the other form of the name, and the certificate it presents."""
    v = G("cert_variant")
    return _ev_other_cert(v, {"covers": "yes", "missing_variant": "no"}.get(v.get("outcome")))


def _ev_other_cert(v, covers):
    failed = v.get("outcome") in ("expired", "untrusted", "no_https")
    days = _days_from_now(v.get("not_after"))
    ends = None if days is None else f'{v["not_after"][:10]} ({abs(days)} day{"" if abs(days) == 1 else "s"} ' + (
        "ago)" if days < 0 else "from now)")
    return (_kv(("Connected to", f'{v["host"]}:443' if v.get("host") else None),
                ("Its certificate covers it", covers),
                ("Why it failed" if failed else "Not checked", v.get("error")),
                ("Issued by", v.get("issuer")), ("Valid until", ends))
            + _list("Names on that certificate", v.get("names")))


def _ev_redirecting_cert(G):
    """4.1.24: the domain that redirects, and the certificate it presents."""
    v = G("redirecting_cert")
    redirect = G("redirect")
    return _kv(("Redirects to", redirect.get("final") or G("_audit_domain") or None)) + _ev_other_cert(
        v, {"valid": "yes", "no_match": "no"}.get(v.get("outcome")))


def _ev_chain(G):
    t = G("tls")
    status = {"unsupported": "not checked (the certificate chain could not be read)"}.get(
        t.get("chain_status"), t.get("chain_status"))
    return _kv(("Chain status", status), ("Certificates sent", t.get("chain_sent_count")),
               ("Missing certificate", t.get("chain_missing")),                          # 4.1.24
               ("Certificates in the verified chain", t.get("chain_verified_count")))


def _ev_hsts(G):
    h = G("hsts")
    if not h.get("present"):
        a11y = G("page_signals").get("a11y") or {}
        return _kv(("Strict-Transport-Security header", "not sent"),
                   ("Password fields on the page", a11y.get("password_fields") or None),   # 3.5.90
                   ("Preload list", _preload_status(h) if h.get("preloaded") else None),
                   ("Covered by the list entry for", _preload_entry(h)))
    age = h.get("max_age")
    age_txt = f"{age} seconds ({age // 86400} days)" if age is not None else "none that browsers accept"
    return _kv(("Strict-Transport-Security header", h.get("header") if age is None else None),       # 4.1.22
               ("max-age", age_txt), ("includeSubDomains", _yn(h.get("includes_subdomains"))),
               ("preload directive", _yn(h.get("preload_directive"))),
               ("Browser preload list", _preload_status(h)),
               ("Covered by the list entry for", _preload_entry(h)))


def _preload_status(h):
    """3.5.80: the preload status, and when hstspreload.org gave it if
    cached. 4.1.62: from our copy of the list, that and the copy's date."""
    status = h.get("preload_status")
    if status and h.get("preload_list_date"):
        from .software_age import long_date
        return f"{'on it' if h.get('preloaded') else 'not on it'} (Chromium's list, {long_date(h['preload_list_date'])})"
    if status and h.get("preload_cached_at"):
        from .audit_checks import cached_text
        return f"{status} (hstspreload.org, {cached_text(h['preload_cached_at'], 'checked')})"
    return status


def _preload_entry(h):
    """3.5.68: the preload-list entry that covers the domain: itself, a
    parent with includeSubDomains, or a whole TLD (".dev")."""
    via = h.get("preloaded_via") if h.get("preloaded") else None
    if not via:
        return None
    return f"the .{via} top-level domain" if "." not in via else via


def _ev_ssl_labs(G):
    s = G("ssl_labs")
    return _kv(("Grades by endpoint", ", ".join(str(g) for g in (s.get("grades") or []))),
               ("Error", s.get("error")))


def _ev_http_version(G):
    v, sh, t, no = G("http_version"), G("server_header"), G("tls"), G("redirect").get("http2_refused")
    return _kv(("Negotiated", v.get("version")),
               ("The audit's own request over HTTP/2",                                      # 4.1.51
                f"refused ({f'HTTP {no}' if isinstance(no, int) else no}), and answered over HTTP/1.1" if no else None), ("ALPN protocol", t.get("alpn_protocol")),
               ("HTTP/3 advertised", _yn(sh.get("http3_advertised")) if sh else None),
               ("Alt-Svc header", sh.get("alt_svc")),
               ("HTTPS DNS record lists", ", ".join(G("https_rr").get("alpn") or [])), ("Error", v.get("error")))


def _ev_http_redirect(G):
    r, t = G("http_redirect"), G("http_redirect_typed")
    # 3.5.32: for a redirect to HTTPS, the first https:// address (the check
    # stops there); otherwise where http:// ends up.
    where = "Redirects to" if r.get("status") == "https_only" else "Final address"
    codes = r.get("redirect_codes") or []
    preloaded = r.get("status") == "http_available" and G("hsts").get("preload_status") == "preloaded"
    from .proof import http_redirect_items
    return _kv(("Result", r.get("detail")), (where, r.get("final_url")),
               ("First redirect status", codes[0] if codes else None),     # 3.5.68
               ("Final status", r.get("status_code")),
               ("Bot check", r.get("challenge")), ("Page title", r.get("page_title")),         # 3.5.94
               ("HSTS preload list", "yes — browsers that ship the list never ask for http://" if preloaded else None),
               # 4.1.54: the name that was typed, when it leads to another organization's domain.
               ("The redirecting domain", f'http://{t["start_host"]}' if t.get("start_host") else None),
               ("Its result", t.get("detail"))
               ) + (http_redirect_items(t) if t.get("status") == "http_available" and r.get("status") != "http_available"
                    else http_redirect_items(r, preloaded))


def _ev_http_redirect_other(G):
    """3.5.87: the other form of the name's plain-HTTP answer."""
    from .proof import http_redirect_items
    r = G("http_redirect_other")
    where = "Redirects to" if r.get("status") == "https_only" else "Final address"
    return _kv(("Asked for", f'http://{r.get("host")}' if r.get("host") else None), ("Result", r.get("detail")),
               (where, r.get("final_url")), ("Final status", r.get("status_code")),
               ("Bot check", r.get("challenge")), ("Page title", r.get("page_title"))           # 3.5.94
               ) + http_redirect_items(r)


def _ev_roa(G):
    """3.5.87: the ROAs behind the website's routes, and their maxLength."""
    from .audit_checks import roa_loose
    ipr, rows = G("ip_routing"), []
    for fam, name in (("v4", "IPv4"), ("v6", "IPv6")):
        a = ipr.get(fam) or {}
        if a.get("roas") is None:
            continue
        rows.append((f"{name} route announced", f'{a.get("prefix")} by AS{a.get("asn")}'))
        loose = roa_loose(a) or []
        for r in a["roas"]:
            rows.append((f"{name} ROA", f'{r.get("prefix")}, prefixes down to /{r.get("max_length")} '
                         f'(maxLength), AS{r.get("origin")}'
                         + (" — longer than the prefix announced" if r in loose else "")))
    return [("kv", rows)] if rows else []


def _ev_first_hop(G):
    # 3.5.36: the first redirect from http://.
    r = G("http_redirect")
    if not r.get("first_hop_url"):
        return [("note", "http:// answered without redirecting.")]
    from urllib.parse import urlparse
    first = urlparse(r["first_hop_url"])
    return _kv(("Asked for", f'http://{r.get("start_host")}' if r.get("start_host") else None),
               ("First redirect goes to", r.get("first_hop_url")),
               ("First hop uses HTTPS", _yn(first.scheme == "https")),
               ("First hop stays on the same host", _yn((first.hostname or "") == r.get("start_host")))
               if r.get("start_host") else (None, None))


def _ev_www_apex(G):
    w = G("www_apex_unified")
    def side(resolves, final, err):
        if not resolves:
            return f'does not resolve ({err})' if err else "does not resolve"
        return f"ends at {final}" if final else "resolves"
    return _kv((w.get("apex_host") or "apex", side(w.get("apex_resolves"), w.get("apex_final"), w.get("apex_error"))),
               (w.get("www_host") or "www", side(w.get("www_resolves"), w.get("www_final"), w.get("www_error"))),
               # 3.5.8: read only when both forms serve the site.
               ("Canonical on " + (w.get("apex_host") or "apex"), w.get("apex_canonical")),
               ("Canonical on " + (w.get("www_host") or "www"), w.get("www_canonical")),
               ("Source", "https://developer.mozilla.org/en-US/docs/Web/URI/Guides/Choosing_between_www_and_non-www_URLs"
                if w.get("outcome") in ("split", "canonical", "half_missing") else None))


def _header(name, key, absent="not sent"):
    def build(G):
        return _kv((f"{name} header", G("server_header").get(key) or absent))
    return build


def _ev_permissions_policy(G):
    """4.1.34: the header, and what browsers make of it."""
    from .audit_checks import parse_permissions_policy, permissions_policy_limits
    value = G("server_header").get("permissions_policy")
    if not value:
        return _kv(("Permissions-Policy header", "not sent"))
    policy = parse_permissions_policy(value)
    limits = permissions_policy_limits(policy)
    return _kv(("Permissions-Policy header", value),
               ("Browsers can read it", _yn(policy is not None)),
               ("Features limited", (", ".join(limits) or "none") if policy is not None else None))


def _ev_server(G):
    """3.5.66: the Server header, and the CDN other headers identify."""
    s = G("server_header")
    return _kv(("Server header", s.get("server") or "not sent"), ("CDN (from other headers)", s.get("cdn")))


def _ev_iis_front(G):
    """4.1.46: the Server header, and what showed the proxy, if anything did."""
    from .audit_checks import iis_front
    s = G("server_header")
    front = iis_front(s)
    return _kv(("Server header", s.get("server")), ("Seen in front of it", (front and front[1]) or "nothing"),
               ("Looked for", "a CDN's headers, a Via header, and the cookies load balancers and firewalls set"))


def _ev_powered_by(G):
    s = G("server_header")
    return _kv(("X-Powered-By header", s.get("x_powered_by") or "not sent"),
               ("X-AspNet-Version header", s.get("x_aspnet_version")),
               ("X-AspNetMvc-Version header", s.get("x_aspnetmvc_version")),
               ("SharePoint version header", s.get("sharepoint_version")),
               ("Exchange build", s.get("exchange_version")),
               ("X-Jenkins", s.get("jenkins_version")),
               ("Atlassian version", " ".join(filter(None, (s.get("atlassian_product"), s.get("atlassian_version"))))
                or None))


def _ev_clickjacking(G):
    s = G("server_header")
    return _kv(("X-Frame-Options header", s.get("x_frame_options") or "not sent"),
               ("CSP frame-ancestors", "set" if s.get("csp_frame_ancestors") else "not set"))


def _ev_cross_origin(G):
    s = G("server_header")
    return _kv(("Cross-Origin-Opener-Policy", s.get("coop") or "not sent"),
               ("Cross-Origin-Resource-Policy", s.get("corp") or "not sent"),
               ("Cross-Origin-Embedder-Policy", s.get("coep")))


def _ev_csp(G):
    s, a = G("server_header"), G("csp_analysis")
    if not s.get("csp") and not s.get("csp_report_only"):
        return _kv(("Content-Security-Policy header", "not sent"))
    out = _kv(("Policies", f'{a["policies"]}, each enforced (judged one by one)' if a.get("policies") else None),
              ("script-src", (a.get("script_src_outcome") or "").replace("_", " ")),
              ("object-src", (a.get("object_src_outcome") or "").replace("_", " ")),
              ("base-uri", (a.get("base_uri_outcome") or "").replace("_", " ")),
              ("form-action", (a.get("form_action_outcome") or "").replace("_", " ")),     # 3.5.90
              ("Trusted Types", {"set": "required", "missing": "not required"}.get(a.get("trusted_types_outcome"))),
              ("Mode", "report-only" if not s.get("csp") else "enforced"))
    out += _list("Policy notes", [f[1] if isinstance(f, (list, tuple)) and len(f) > 1 else f
                                  for f in (a.get("findings") or [])])
    out += _code("Content-Security-Policy", s.get("csp"))
    out += _code("Content-Security-Policy-Report-Only", s.get("csp_report_only"))
    return out


def _cookie_attr(which):
    """3.5.68: each cookie's value for one attribute, so each cookie check
    shows its own attribute first."""
    def word(c):
        if which == "secure":
            return "Secure" if c.get("secure") else "no Secure"
        if which == "httponly":
            from .audit_checks import csrf_cookie_software
            own = csrf_cookie_software(c.get("name"))                                       # 4.1.22
            return "HttpOnly" if c.get("httponly") else "no HttpOnly" + (
                f" · not counted: a CSRF cookie for your own scripts ({own}'s default name)" if own else "")
        if which == "samesite":
            return f'SameSite={c["samesite"]}' if c.get("samesite") else "no SameSite"
        name = c.get("name") or ""
        return ("__Host- prefix" if name.startswith("__Host-")
                else "__Secure- prefix" if name.startswith("__Secure-") else "no prefix")

    def build(G):
        cookies = G("server_header").get("cookies") or []
        if not cookies:
            return _ev_cookies(G)
        return [("kv", [(c.get("name") or "(unnamed)",
                         word(c) + (" · set by the CDN or firewall" if c.get("infra") else "")) for c in cookies])]
    return build


def _ev_cookies_rejected(G):
    """4.1.84: each cookie browsers don't store, and the rule it breaks."""
    from .audit_checks import COOKIE_MAX_BYTES
    own = [c for c in G("server_header").get("cookies") or [] if not c.get("infra")]
    why = {"size": lambda c: f"{c.get('size') or 0:,} bytes for its name and value; the most is {COOKIE_MAX_BYTES:,}",
           "domain": lambda c: f"Domain={c.get('domain')} isn't a domain this site can set cookies for",
           "samesite_none": lambda c: "SameSite=None without Secure"}
    bad = [(c.get("name"), "; ".join(why[r](c) for r in c["rejected"] if r in why)) for c in own if c.get("rejected")]
    return _kv(*bad) if bad else _kv(("Cookies browsers reject", f"none of {len(own)}" if own else None))


def _ev_cookies_repeated(G):
    own = [c for c in G("server_header").get("cookies") or [] if not c.get("infra")]
    bad = [(c.get("name"), "more than one " + " and ".join(c["repeated"])) for c in own if c.get("repeated")]
    return _kv(*bad) if bad else _kv(("Cookies that repeat an attribute", f"none of {len(own)}" if own else None))


def _ev_cookies(G):
    cookies = G("server_header").get("cookies") or []
    if not cookies:
        return [("note", "No cookies were set on the home page response. Cookies set after "
                         "sign-in or by scripts are not visible to this check.")]
    rows = []
    for c in cookies:
        flags = [("Secure" if c.get("secure") else "no Secure"),
                 ("HttpOnly" if c.get("httponly") else "no HttpOnly"),
                 (f'SameSite={c["samesite"]}' if c.get("samesite") else "no SameSite")]
        if c.get("infra"):
            flags.append("set by the CDN or firewall")
        rows.append((c.get("name") or "(unnamed)", ", ".join(flags)))
    return [("kv", rows)]


def _ev_security_txt(G):
    s = G("security_txt")
    if s.get("unformatted_at"):                                                  # 4.1.33
        return (_kv(("Found at", s["unformatted_at"]), ("Contact:, Expires: or Policy: lines", "none"))
                + _code("Start of the file", s.get("excerpt")))
    if not s.get("present"):
        return _kv(("/.well-known/security.txt", None if s.get("error") else "not found"),
                   ("Answered with another page, not a security.txt", s.get("other_answer")), ("Error", s.get("error")))
    return (_kv(("Found at", s.get("found_at")), ("Contact", ", ".join(s.get("contact") or [])),
                ("Expires", s.get("expires")), ("Policy", s.get("policy")))
            + _list("Canonical", s.get("canonical")))


def _ev_error_page(G):
    e = G("error_page")
    return _kv(("Address probed", e.get("probe_url")),        # 3.5.74
               ("Probe status", e.get("status")), ("Server software recognized", e.get("detected")),
               ("Version shown", e.get("version")), ("Banner", e.get("banner")),
               ("Error", e.get("error")))


def _ev_cors(G):
    c = G("cors")
    d = c.get("details") or {}
    return _kv(("Access-Control-Allow-Origin (same-origin request)", d.get("acao_same_origin_probe") or "not sent"),
               # 3.5.74: "not sent" too, when that request was made.
               ("Access-Control-Allow-Origin (foreign-origin request)",
                d.get("acao_attacker_probe") or ("not sent" if "acao_attacker_probe" in d else None)),
               ("Access-Control-Allow-Credentials", d.get("acac_attacker_probe") or d.get("acac_same_origin_probe")),
               ("Error", c.get("error")))


def _ev_clock(G):
    c = G("clock")
    skew = c.get("skew_seconds")
    return _kv(("Server time", c.get("server_time")),
               ("Time on the home page, a saved copy", c.get("home_page_time")),        # 4.1.82
               ("Difference from UTC", None if skew is None else f"{round(-skew):+d} seconds"))


def _ev_sri(G):
    p = G("page_signals")
    if not p.get("parsed"):
        return [("note", "The page body is read only with the Deep option.")]
    return (_kv(("External scripts", p.get("external_scripts")),
                ("External stylesheets", p.get("external_styles")),
                ("With an integrity attribute", f'{p.get("sri_protected", 0)} of {p.get("sri_external_total", 0)}'))
            + _list("Without an integrity attribute", p.get("sri_missing"))          # 3.5.68
            + _list("Third-party origins", p.get("third_party_origins")))


def _ev_kev(G):
    """3.5.70: each version that matched, with the CISA details, and what was checked."""
    from .audit_checks import kev_matches, KEV
    m = kev_matches(G("__all__")) or {}
    rows = [f'{h["product"]}: {h["cve"]}' + (f' — {h["name"]}' if h.get("name") else "")
            + f' (added {h["added"]}' + (", used in ransomware" if h.get("ransomware") else "") + ")"
            for h in m.get("hits") or []]
    return (_list("On CISA's Known Exploited Vulnerabilities list", rows)
            + _list("Versions checked", m.get("checked"))
            + _kv(("KEV catalog version", KEV.get("catalog_version"))))


def _ev_vulnerable_libs(G):
    from .audit_checks import exploit_chance
    v = G("versioned_libs").get("vulnerable") or {}
    out = []
    for lib in v.get("libraries") or []:
        rows = []
        for x in lib.get("vulnerabilities") or []:
            ids = ", ".join(x.get("cve") or []) or x.get("id") or "no identifier"
            chance = exploit_chance(x.get("cve"))                                                   # 4.1.60
            rows.append(f'{x["severity"].capitalize()}: {ids}' + (f' — {x["summary"]}' if x.get("summary") else "")
                        + (f" (chance of being exploited somewhere in the next 30 days: {chance})" if chance else ""))
        out += _kv((f'{lib["library"]} {lib["version"]} is inside', lib.get("file"))) + _list(f'{lib["library"]} {lib["version"]}', rows)
    if (G("redirect") or {}).get("body_truncated"):              # 4.1.13
        cap = G("redirect").get("body_cap_used")
        out += _kv(("Page", "longer than the audit read" + (f" (the first {cap // 1024:,} KB)" if cap else "")))
    mine = G("site_files")                                       # 4.1.70
    out += _list("The site's own files that were read", [f["file"] for f in mine.get("files") or []])
    out += _list("Not read", [f'{f["file"]} ({f["why"]})' for f in mine.get("not_read") or []])
    if not v.get("libraries") and not mine.get("files"):
        out.append(("note", "Versions are read from script addresses and the page itself. "
                            "A Deep audit also looks inside the site's own scripts and style sheets."))
    out.append(("note", "Vulnerability data: retire.js (github.com/RetireJS/retire.js)."))
    if v.get("libraries"):
        out.append(("note", "Chances: the Exploit Prediction Scoring System (EPSS) from FIRST (first.org/epss). They cover every "
                            "site on the internet, not this one, and don't change the rating."))
    return out


def _ev_third_party_scripts(G):
    p = G("page_signals")
    if not p.get("parsed"):
        return [("note", "The page body is read only with the Deep option.")]
    return (_kv(("Scripts on the page", p.get("scripts_total")), ("From other sites", p.get("external_scripts")))
            + _list("Sites the page runs scripts from", p.get("third_party_script_origins"))
            + _list("Loaded from other sites", p.get("external_urls")))              # 4.1.21


def _ev_spf_ranges(G):
    from .audit_checks import spf_wide_ranges
    spf = G("spf")
    return (_list("Very wide ranges", spf_wide_ranges(spf.get("record")) + (spf.get("include_wide") or []))
            + _code("SPF record published", spf.get("record")))


def _ev_dkim_flags(G):
    keys = G("dkim").get("keys") or {}
    rows = [(sel, ("testing (t=y)" if k.get("testing") else "not testing") + ", hashes: "
             + (":".join(k["hashes"]) if k.get("hashes") else "any (no h=)"))
            for sel, k in keys.items() if k.get("strength") != "revoked"]
    return _kv(*rows)


def _ev_nsec3(G):
    dom = G("dnssec").get("domain") or {}
    if "nsec3" not in dom:
        return []
    n = dom["nsec3"]
    if n is None:
        return _kv(("Denial of existence", "NSEC"))
    return _kv(("Denial of existence", "NSEC3"), ("Extra iterations", n.get("iterations")),
               ("Salt", n.get("salt") or "none"))


def _ev_forms(G):
    p = G("page_signals")
    return (_kv(("Forms on the page", p.get("forms_total")))
            + _list("Forms sending to http://", p.get("forms_http_action")))


def _ev_broken_keys(G):
    """4.1.60: each RSA key tested, the broken ones first."""
    from . import broken_keys
    rows = sorted(broken_keys.tested(G("__all__")), key=lambda x: x[2] == "none")
    return (_kv(*((name, broken_keys.FAULTS.get(found, found)) for _place, name, found in rows))
            + [("note", "Only RSA keys are tested. Each fault comes from the software or device that made the key.")])


def _ev_script_domains(G):
    sd = G("script_domains")
    # 4.1.60: how the page uses each one. An older audit read only the scripts.
    word = {"script": "scripts", "form": "a form", "frame": "a frame or style sheet", "csp": "security policy", "image": "images"}
    return (_list("Domains checked", [f"{o} ({word[(sd.get('uses') or {}).get(o, 'script')]})" for o in sd.get("checked") or []])
            + _list("Don't exist in DNS", sd.get("missing"))
            + _list("Known-untrusted CDNs", sd.get("untrusted"))
            + _list("Lookup failed", sd.get("unknown")))


def _ev_zoom(G):
    a = G("page_signals").get("a11y") or {}
    return _kv(("Viewport", a.get("viewport") or "not set"))


def _ev_title(G):
    a = G("page_signals").get("a11y") or {}
    return _kv(("Title", a.get("title") or "none"))




def _a11y_count(label, bad_key, total_key, example_key, example_caption):
    """3.5.68: one accessibility check's own count, and up to five of the
    elements it found, so the site owner can find them."""
    def build(G):
        a = G("page_signals").get("a11y") or {}
        bad, total = a.get(bad_key) or 0, a.get(total_key)
        return (_kv((label, f"{bad} of {total}" if total is not None else None if total_key else str(bad)))
                + (_list(example_caption, (a.get("examples") or {}).get(example_key)) if bad else []))
    return build


def _ev_cache_cookies(G):
    s = G("server_header")
    names = [c.get("name") for c in (s.get("cookies") or []) if not c.get("infra")]
    return _kv(("Cookies set", ", ".join(n for n in names if n)), ("Cache-Control", s.get("cache_control") or "not sent"),
               ("Expires", s.get("expires")))


def _ev_caa_issuer(G):
    from .audit_checks import ca_caa_names, _caa_issuer_names
    t, c = G("tls"), G("caa")
    names, how = ca_caa_names(t)
    sans = t.get("cert_san_names") or []
    wild = any(str(n).startswith("*.") for n in sans) and c.get("issue_wild")
    allowed = _caa_issuer_names(c.get("issue_wild") if wild else c.get("issue") or [])
    return _kv(("Certificate issued by", _t._expand_cert_issuer(t.get("cert_issuer"))),
               ("Matched by", {"key": "the certificate's Authority Key Identifier",
                               "name": "the issuer's name"}.get(how)),
               ("CAA names that CA uses", ", ".join(names or []) or "not in CCADB's list"),
               ("CAA records allow" + (" (issuewild, for a wildcard certificate)" if wild else ""),
                ", ".join(sorted(allowed)) or "no CA"),
               ("Records found at", c.get("inherited_from")))


def _ev_us_locality(G):
    from .audit_checks import _org_domain, us_government_name
    r = G("redirect")
    name = us_government_name({"redirect": r, "spf": G("spf")})
    return _kv(("Name audited", name), ("Main domain", _org_domain(name) if name else None),
               ("Redirects to", r.get("final") if r.get("redirected") else None))


def _ev_wildcard(G):
    w = G("wildcard_dns")
    return _kv(("Name looked up", w.get("name")),
               ("Answer", ", ".join(w.get("addresses") or []) or ("no such name" if w.get("wildcard") is False else None)))


def _ev_dmarc_alignment(G):
    d = G("dmarc")
    word = {"s": "strict", "r": "relaxed"}
    return _kv(("DKIM alignment (adkim)", word.get(d.get("adkim"))), ("SPF alignment (aspf)", word.get(d.get("aspf"))),
               ("Record", d.get("record")))


def _ev_mail_certs(G):
    s = G("starttls_mx")
    dane = set(G("dane").get("with_tlsa") or [])
    reason = {"expired": "expired", "not_yet_valid": "not valid yet", "self_signed": "self-signed",
              "untrusted": "issuer not trusted", "other": "did not validate"}
    rows = []
    for host, r in (s.get("results") or {}).items():
        r = r or {}
        if not r.get("tls_version"):
            continue
        state = ("valid" if r.get("cert_verified")
                 else reason.get(r.get("cert_verify_reason"), "did not validate")
                 + (" (DANE TLSA record published)" if host in dane else ""))
        from .audit_checks import cached_text
        bits = [state, _t._expand_cert_issuer(r.get("cert_issuer")),
                f'expires {r["cert_expires"]}' if r.get("cert_expires") else None,
                cached_text(r["cached_at"], "probed") if r.get("cached_at") else None]   # 3.5.80
        rows.append((host, " · ".join(b for b in bits if b)))
    return [("kv", rows)] if rows else [("note", "Mail servers are probed on port 25 only with the Deep option.")]


def _ev_mixed(G):
    p = G("page_signals")
    if not p.get("parsed"):
        return [("note", "The page body is read only with the Deep option.")]
    return (_kv(("HTTP resources on the HTTPS page", p.get("mixed_active_count", 0)))
            + _list("Loaded over plain HTTP", p.get("mixed_active")))


# ── Evidence for the checks added in 3.4 ─────────────────────────────────────

def _ev_spf_mechanisms(G):
    spf = G("spf")
    return (_kv(("SPF records published", spf.get("record_count")),
                ("Lookups that return nothing", None if "void_lookups" not in spf
                 else f'{spf["void_lookups"]} (2 allowed)'),
                ("Uses ptr", "yes" if spf.get("uses_ptr") else None),
                ("Lookups that failed", ", ".join(spf.get("failed_lookups") or [])))         # 4.1.13
            + _list("Included domains with no SPF record", spf.get("missing_includes"))
            + _code("SPF record published", spf.get("record")))


def _ev_dmarc_extra(G):
    d = G("dmarc")
    rows = [f'{e["domain"]}: ' + {True: "authorized", False: "not authorized", None: "lookup failed"}[e.get("authorized")]
            for e in d.get("rua_external") or []]
    return (_kv(("DMARC records published", d.get("record_count")))
            + _list("Report destinations at other domains", rows)
            + (sum((_code(f"DMARC record {i} published", rec) for i, rec in enumerate(d["records"], 1)), [])
               if d.get("records") else _code("DMARC record published", d.get("record"))))


def _ev_mx_hosts(G):
    mx = G("mx")
    rows, ptrs = [], []
    for host, info in (mx.get("mx_hosts") or {}).items():
        addrs = ", ".join((info.get("v4") or []) + (info.get("v6") or [])) or (
            "lookup failed" if info.get("resolves") is None else "no A or AAAA record")
        rows.append(f"{host}: {addrs}")
        for p in info.get("ptr") or []:
            state = {True: "maps back", False: "does not map back" if p.get("name") else "no PTR record",
                     None: "lookup failed"}[p.get("confirmed")]
            ptrs.append(f'{p["address"]} → {p.get("name") or "—"} ({state})')
    # 3.5.90: MX hosts under a domain that doesn't exist.
    missing = (G("unregistered_domains").get("missing") or {}).get("mx") or []
    return (_kv(("Lookup error", mx.get("error")))
            + _list("MX hosts and their addresses", rows) + _list("Under a domain that doesn't exist", missing)
            + _list("Reverse DNS", ptrs))


def _ev_null_mx(G):
    mx = G("mx")
    return _kv(("MX records", "null MX (0 .)" if mx.get("null_mx") else
                ("none" if not mx.get("entries") else f'{len(mx["entries"])} published')))


def _ev_mta_sts_mx(G):
    pol, mx = G("mta_sts_policy"), G("mx")
    return (_list("MX hosts", [e.get("host") for e in mx.get("entries") or []])
            + _list("mx lines in the policy", pol.get("mx"))
            + _kv(("Policy mode", pol.get("mode")), ("max_age",
                   None if pol.get("max_age") is None else f'{pol["max_age"]} s ({pol["max_age"] / 86400:.1f} days)')))


def _ev_dangling(G):
    d = G("dangling_cname")
    rows = []
    for name, info in (d.get("names") or {}).items():
        chain = " → ".join([name] + (info.get("chain") or []))
        rows.append(f'{chain}  ({ {"nxdomain": "target does not exist", "ok": "target exists", "none": "no CNAME", "absent": "name does not exist", "error": "lookup failed"}.get(info.get("end"), info.get("end")) })')
    return _list("CNAME chains checked", rows)


def _ev_dnssec_alg(G):
    algs = (G("dnssec").get("domain") or {}).get("algorithms") or []
    from .audit_txt_report import _DNSSEC_ALG_NAMES
    return _list("DNSKEY algorithms", [f"{a} ({_DNSSEC_ALG_NAMES.get(a, 'unknown')})" for a in algs])


def _ev_soa(G):
    soa = G("ns_soa").get("soa") or {}
    from .audit_checks import _soa_issues, negative_ttl, soa_ns_health
    h = soa_ns_health({k: G(k) for k in ("ns_soa", "ns_health", "redirect_target_ns_health")})
    own = list(dict.fromkeys((h.get("soa_ttls") or {}).values()))
    return (_kv(("Refresh", soa.get("refresh")), ("Retry", soa.get("retry")), ("Expire", soa.get("expire")),
                ("Minimum", soa.get("minimum")), ("The SOA record's own TTL", ", ".join(str(t) for t in own)),
                ("\"Does not exist\" is saved for", None if (n := negative_ttl(soa, h)) is None else ttl_words(n)))
            + _list("Outside guidance", _soa_issues(soa, h) if soa else []))


def ttl_words(seconds):
    """4.1.77: 300 -> "300 seconds (5 minutes)"."""
    for size, word in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size and seconds % size == 0:
            n = seconds // size
            return f"{seconds} seconds ({n:,} {word}{'' if n == 1 else 's'})"
    return f"{seconds} second{'' if seconds == 1 else 's'}"


def _ev_ttls(G):
    if G("ns_health").get("ttls_asked") and G("ns_health").get("ttls") is None:
        return _kv(("TTLs", "The nameservers asked didn't answer"))
    return _list("How long your nameservers let others save each answer",
                 [f'{x["name"]} {x["type"]}: {ttl_words(x["ttl"])}' for x in G("ns_health").get("ttls") or []])


def _ev_infra(kind):
    def build(G):
        block = (G("infra_routing").get(kind) or {})
        hosts = [f'{h}: ' + (", ".join((i.get("v4") or []) + (i.get("v6") or [])) or "no address")
                 for h, i in (block.get("hosts") or {}).items()]
        looks = [f'{l["host"]} {l["address"]}: ' + (f'AS{l["asn"]} {l["prefix"]}, RPKI {l.get("rpki_status") or "unknown"}'
                                                     + (f' ({l["rpki_detail"]})' if l.get("rpki_detail") else "")
                                                     if l.get("prefix") else (l.get("error") or "no data"))
                 for l in block.get("lookups") or []]
        # 3.4.5: say when the sample or the lookup cap left hosts out.
        n_hosts = len(block.get("hosts") or {})
        total = block.get("total") or 0
        sampled = (f"first {n_hosts} of {total}, by priority" if kind == "mx" else f"first {n_hosts} of {total}"
                   ) if total > n_hosts else None
        from .audit_checks import _INFRA_MAX_LOOKUPS
        cap = G("infra_routing").get("max_lookups") or _INFRA_MAX_LOOKUPS
        skipped = (f"{block['unchecked']} more not looked up (at most {cap} routing lookups per scan)"
                   if block.get("unchecked") else None)
        from .audit_checks import infra_cached_at, ripe_source_text
        source = ripe_source_text(infra_cached_at(G("infra_routing"))) if block.get("lookups") else None
        return (_kv(("Hosts checked", sampled), ("Addresses", skipped), ("Routing data", source))  # 3.5.78
                + _list("Hosts and addresses", hosts) + _list("Routing (RIPEstat)", looks))
    return build


def _ev_https_rr(G):
    h = G("https_rr")
    if h.get("error"):
        return _kv(("Lookup error", h["error"]))                 # 4.1.13
    return (_kv(("HTTPS record", "published" if h.get("present") else "none"),
                ("Protocols (alpn)", ", ".join(h.get("alpn") or [])),
                ("Encrypted ClientHello key", "yes" if h.get("ech") else None))
            + _list("Records", h.get("records")))


def _ev_tls_legacy(G):
    l = G("tls_legacy")
    word = {"accepted": "accepted", "refused": "refused", "unreachable": "no answer",
            "unprobed": "not tested (this OpenSSL cannot offer it)"}
    pq = {"offered": "offered", "not_offered": "not offered", "unreachable": "no answer"}
    def chose(key):
        w = word.get(l.get(key))
        return f'{w} ({l[key + "_suite"]})' if w and l.get(key + "_suite") else w
    return _kv(("TLS 1.0", word.get(l.get("tls1_0"))), ("TLS 1.1", word.get(l.get("tls1_1"))),
               ("Static RSA key exchange", word.get(l.get("static_rsa"))),
               ("Static ECDH key exchange", chose("static_ecdh")),                             # 4.1.30
               ("NULL ciphers", word.get(l.get("null_cipher"))),
               ("RC4 ciphers", chose("rc4")), ("3DES ciphers", chose("des3")),
               ("CBC ciphers in TLS 1.2", chose("cbc")),
               ("Post-quantum key exchange", (f'{pq.get(l.get("pq"))} ({l["pq_group"]})' if l.get("pq_group")
                                              else pq.get(l.get("pq")))),
               ("Classic group picked (P-384, X25519, P-256 offered)",
                l.get("classic_group") or {"refused": "none", "unreachable": "no answer"}.get(l.get("classic"))),
               ("DHE key exchange", (f'{chose("dhe")}, {l["dhe_bits"]}-bit group' if l.get("dhe_bits")
                                     else chose("dhe"))))                                       # 3.5.90


_LEGACY_ROWS = {          # 3.5.68: the rows each TLS probe check leads with
    "Legacy TLS disabled": ("TLS 1.0", "TLS 1.1"),
    "Forward secrecy": ("Static RSA key exchange", "Static ECDH key exchange", "NULL ciphers"),
    "Obsolete ciphers": ("RC4 ciphers", "3DES ciphers"),
    "TLS 1.2 CBC ciphers": ("CBC ciphers in TLS 1.2",),
    "Post-quantum key exchange": ("Post-quantum key exchange", "Classic group picked (P-384, X25519, P-256 offered)"),
    "DHE key exchange": ("DHE key exchange",),                                                 # 3.5.90
}


def _legacy_rows(label):
    def build(G):
        rows = dict(_ev_tls_legacy(G)[0][1]) if _ev_tls_legacy(G) else {}
        return _kv(*[(k, rows.get(k)) for k in _LEGACY_ROWS[label]])
    return build


def _ev_cert_key(G):
    t = G("tls")
    key = (f'{t.get("cert_key_type")} {t.get("cert_key_bits")}-bit' if t.get("cert_key_bits")
           else t.get("cert_key_type"))
    if t.get("cert_key_curve"):
        key = f'{key} ({t["cert_key_curve"]})'
    return _kv(("Key", key), ("Signature", t.get("cert_sig_alg")))


def _ev_ca_keys(G):
    """3.5.65: each CA certificate in the chain and its key. 4.1.45: with a
    P-256 one, the two dates that decide the rating."""
    t = G("tls")
    keys = t.get("ca_keys") or []
    from .audit_checks import P256_CA_BLOCKED
    dates = (("Your certificate expires", t.get("cert_expires")), ("Browsers block the chain from", P256_CA_BLOCKED))
    return (_list("CA certificates in the chain", [f'{k.get("name")}: {k.get("key")}' for k in keys])
            + (_kv(*dates) if any(k.get("curve") == "P-256" for k in keys) else []))


# ── 3.5.90 ───────────────────────────────────────────────────────────────────

def _ev_unregistered(G):
    u = G("unregistered_domains")
    m = u.get("missing") or {}
    return (_list("SPF names that don't exist", m.get("spf"))
            + _list("Report addresses at domains that don't exist", m.get("reports"))
            + _list("Domains checked", u.get("checked"))
            + _list("Lookup failed", u.get("unknown")))


def _ev_chrome_trust(G):
    from .audit_checks import chrome_trust
    t = G("tls")
    outcome, root, cutoff = chrome_trust(t)
    return _kv(("Chain ends at", t.get("chain_root_name")),
               ("Root used", root if outcome == "trusted" else None),
               ("Browsers trust that root for certificates issued up to", cutoff),
               ("Certificate's earliest SCT", t.get("cert_earliest_sct")),
               ("In the browser root store", "no" if outcome == "not_in_chrome" else None))


def _ev_ct(G):
    """4.1.13"""
    from .audit_checks import ct_logs_needed
    t = G("tls")
    n = t.get("cert_sct_logs")
    return _kv(("Logs with a timestamp in the certificate", None if n is None else f"{n} ({ct_logs_needed(t)} needed)"),
               ("Certificate lifetime", f'{t["cert_lifetime_days"]} days' if t.get("cert_lifetime_days") else None),
               ("Earliest timestamp", t.get("cert_earliest_sct")))


def _ev_ems(G):
    """4.1.13"""
    return _kv(("Extended master secret in TLS 1.2", {"yes": "confirmed in the ServerHello", "no": "not confirmed"}.get(
        G("tls_legacy").get("ems"))))


def _ev_sha1_sig(G):
    """4.1.13"""
    t = G("tls_legacy")
    return _kv(("Asked for a SHA-1 or MD5 signature in TLS 1.2", {
        "accepted": f'the server signed with {t.get("sha1_sig_alg") or "one"}', "refused": "the server didn't use one",
        "unreachable": "no answer"}.get(t.get("sha1_sig"))))


def _ev_csp_nonce(G):
    """4.1.13"""
    c = G("csp_nonce")
    return (_kv(("Page asked for twice", c.get("url")), ("Not compared", c.get("error")))
            + _list("Nonces in the first response", c.get("first")) + _list("Nonces in the second", c.get("second"))
            + _list("Sent twice", c.get("repeated")))


def _ev_integrity_policy(G):
    """4.1.13"""
    s = G("server_header")
    return _kv(("Integrity-Policy", s.get("integrity_policy") or "not sent"),
               ("Integrity-Policy-Report-Only", s.get("integrity_policy_report_only")))


def _ev_wildcard_cert(G):
    names = G("tls").get("cert_san_names") or []
    return _list("Names on the certificate", names[:20] + (["…"] if len(names) > 20 else []))


def _ev_mx_weak(G):
    word = {"accepted": "accepted", "refused": "refused", "unreachable": "no answer",
            "unprobed": "not tested (this OpenSSL cannot offer it)"}
    rows = []
    for host, r in (G("mx_weak_tls").get("results") or {}).items():
        legacy = word.get(r.get("legacy"), r.get("legacy"))
        if r.get("legacy_version"):
            legacy = f'{legacy} ({r["legacy_version"]})'
        old = word.get(r.get("obsolete"), r.get("obsolete"))
        if r.get("obsolete_suite"):
            old = f'{old} ({r["obsolete_suite"]})'
        rows += [(f"{host}, TLS 1.0 or 1.1", legacy), (f"{host}, RC4 or 3DES", old)]
    return [("kv", rows)] if rows else []


def _ev_mail_pq(G):
    """4.1.61"""
    word = {"offered": "offered", "not_offered": "not offered", "unreachable": "no answer"}
    return _kv(*((host, word.get(r.get("pq"), "not asked") + (f' ({r["pq_group"]})' if r.get("pq_group") else ""))
                 for host, r in (G("mx_weak_tls").get("results") or {}).items()))


def _ev_mail_cert_key(G):
    rows = []
    for host, r in (G("starttls_mx").get("results") or {}).items():
        if not (r or {}).get("cert_key_type"):
            continue
        key = f'{r["cert_key_type"]} {r["cert_key_bits"]}-bit' if r.get("cert_key_bits") else r["cert_key_type"]
        if r.get("cert_key_curve"):
            key = f'{key} ({r["cert_key_curve"]})'
        rows.append((host, f'{key}, signed {r.get("cert_sig_alg") or "?"}'))
    return [("kv", rows)] if rows else []


def _ev_software_updates(G):
    """4.1.62: each version and its release line's newest, then the ones that aren't rated."""
    from .software_age import long_date
    rows, shown = [], []
    for x in G("software_updates").get("items") or []:
        newest = f'newest {x["newest"]} ({long_date(x["newest_on"])})'
        if x["status"] == "shown":
            shown.append(f'{x["name"]} {x["version"]}, {newest}')
        elif x["status"] == "current":
            rows.append((f'{x["name"]} {x["version"]}', "the newest of its release line"))
        else:
            rows.append((f'{x["name"]} {x["version"]}', f'{newest}; missing an update since {long_date(x["since"])}'))
    return _kv(*rows) + _list("Not rated, because Linux distributions fix it without changing the number", shown)


def _ev_mail_greeting(G):
    from .audit_checks import mail_greeting_info
    st = G("starttls_mx")
    info = mail_greeting_info(st)
    rows = [(h, (r or {}).get("banner")) for h, r in (st.get("results") or {}).items() if (r or {}).get("banner")]
    # 4.1.62: what each Exchange server's own web page added.
    read = [(f"{h}, version on its web page", f'{r["exchange_version"]} ({r.get("url")})' if r.get("exchange_version") else f'not read: {r.get("error")}')
            for h, r in (G("mail_web").get("results") or {}).items()]
    return ([("kv", [(f"{h} greeting", b) for h, b in rows] + read)] if rows else []) + _list(
        "Exchange Server on your own servers", info["exchange"]) + _list(
        "Versions named", [f"{h}: {p} {v}" for h, p, v in info["versions"]])


def _ev_csp_meta(G):
    s, page = G("server_header"), G("page_signals")
    return _kv(("Content-Security-Policy header", s.get("csp") or "not sent"),
               ("<meta> CSP", page.get("meta_csp")))


def _ev_paste(G):
    a = G("page_signals").get("a11y") or {}
    return _kv(("Password fields", a.get("password_fields"))) + _list("Fields that block pasting",
                                                                      a.get("paste_blocked"))


def _page_read(G):
    """The page as read in this audit: the deep reading, or the normal one."""
    return G("page_signals") if G("page_signals").get("parsed") else G("page_contents")


def _ev_file_listing(G):
    p = _page_read(G)
    return _kv(("Page title", p.get("file_listing") or (p.get("a11y") or {}).get("title") or "none"))


def _ev_plugins(G):
    if not _page_read(G).get("plugins"):
        return _kv(("Flash, Silverlight or Java content", "none"))
    names = {"flash": "Flash", "silverlight": "Silverlight", "java": "Java applet"}
    return _list("Content that needs a plugin", [f"{names[kind]}: {desc}" for kind, desc in _page_read(G).get("plugins") or []])


def _ev_private_refs(G):
    p = _page_read(G)
    n, shown = p.get("private_refs_total") or 0, p.get("private_refs") or []
    return _kv(("Private addresses on the page", n)) + _list("Where", shown)


def _ev_glue(G):
    h = G("ns_health")
    parent, own, old = h.get("parent") or {}, h.get("glue_own") or {}, h.get("glue_old") or {}

    def text(by_type):
        return ", ".join(a for t in ("A", "AAAA") for a in by_type.get(t) or [])
    return (_kv(("Registry server asked", parent.get("server")))
            + _list("At the registry", [f"{n}: {text(by)}" for n, by in sorted((parent.get("glue") or {}).items())])
            + _list("In your own DNS", [f"{n}: {text(by)}" for n, by in sorted(own.items())])
            + _list("Only at the registry", [f"{n}: {', '.join(a)}" for n, a in sorted(old.items())]))


def _ev_source_maps(G):
    sm = G("source_maps")
    return (_list("Scripts that point to a source map", [f'{m["script"]} → {m["map"]}' for m in sm.get("maps") or []])
            + _list("Scripts read", sm.get("checked")) + _list("Scripts not read", sm.get("errors")))


def _ev_nsec(G):
    dom = G("dnssec").get("domain") or {}
    n = dom.get("nsec3")
    if "nsec3" not in dom:
        return []
    return _kv(("Denial of existence", "NSEC" if n is None else
                f'NSEC3, {n.get("iterations", 0)} iterations' + (", salted" if n.get("salt") else ", no salt")))


def _ev_caa_wild(G):
    c = G("caa")
    return _kv(("issue", ", ".join(c.get("issue") or []) or None),
               ("issuewild", ", ".join(c.get("issue_wild") or []) or "none"))


def _ev_session_cookie_name(G):
    """4.1.5: each cookie, and the framework whose default name it is."""
    from .audit_checks import session_cookie_software
    cookies = [c for c in (G("server_header").get("cookies") or []) if not c.get("infra")]
    if not cookies:
        return _ev_cookies(G)

    def word(c):
        sw = session_cookie_software(c.get("name"))
        return f"{sw}'s default session cookie name" if sw else "not a framework default"
    return [("kv", [(c.get("name") or "(unnamed)", word(c)) for c in cookies])]


def _ev_obsolete_csp(G):
    """4.1.5"""
    from .audit_checks import _OBSOLETE_CSP_HEADERS
    sent = G("server_header").get("obsolete_csp_headers") or {}
    return _kv(*((n, sent.get(n) or "not sent") for n in _OBSOLETE_CSP_HEADERS))


def _ev_deprecated_headers(G):
    s = G("server_header")
    return _kv(("Public-Key-Pins", s.get("public_key_pins") or "not sent"),
               ("Expect-CT", s.get("expect_ct") or "not sent"))


def _ev_ds(G):
    types = G("dnssec").get("domain", {}).get("ds_digest_types") or []
    return _kv(("DS digest types", ", ".join(f"{t} ({_t._DS_DIGEST_NAMES.get(t, 'unknown')})" for t in types)))


def _ev_delegation(G):
    from .audit_checks import delegation_diff
    h = G("ns_health")
    p = h.get("parent") or {}
    out = _kv(("Parent zone", p.get("zone")), ("Asked", p.get("server")),
              ("Delegated at the parent", ", ".join(p.get("ns") or [])))
    diff = delegation_diff(h)
    if diff:
        parent, zone, odd = diff
        out += _kv(("NS records in the zone", ", ".join(sorted(zone))),
                   ("Only at the parent", ", ".join(sorted(parent - zone)) or None),
                   ("Only in the zone", ", ".join(sorted(zone - parent)) or None))
        out += _list("Servers that list a different set", [f"{s}: {', '.join(sorted(v))}" for s, v in odd.items()])
    return out


def _ev_spf_syntax(G):
    # 3.5.68: a pass shows the record that was checked.
    s = G("spf")
    return _list("Invalid terms", s.get("syntax_errors")) + _code("SPF record checked", s.get("record"))


def _ev_dmarc_tags(G):
    d = G("dmarc")
    return _list("Ignored tags", d.get("bad_tags")) + _code("DMARC record checked", d.get("record"))


def _ev_ns_cname(G):
    h = G("ns_health")
    c = h.get("ns_cname") or {}
    return (_list("Nameserver names that are CNAMEs", [f"{n} → {t}" for n, t in c.items()])
            or _list("Nameserver names checked (none is a CNAME)", h.get("ns_list")))


def _ev_private(G):
    p = G("private_addrs")
    return (_list("Private or internal addresses", [f"{n}: {a}" for n, a in p.get("private") or []])
            + _list("Addresses", [f"{n}: {', '.join(v)}" for n, v in (p.get("names") or {}).items()])
            + _kv(("Lookup error", p.get("error"))))


def _ev_redirect_codes(G):
    r = G("http_redirect")
    codes = r.get("redirect_codes") or []
    # 3.5.68: each hop, so it's clear which address answered with which code.
    return (_list("Redirects (status: from → to)", r.get("redirect_hops"))
            or _kv(("Redirect status codes", ", ".join(str(c) for c in codes))))


def _ev_debug(G):
    from .audit_checks import _DEBUG_HEADERS
    h = G("server_header").get("debug_headers") or {}
    return (_list("Debugging headers", [f"{k}: {v}" for k, v in h.items()])
            or _kv(("Debugging headers sent", "none"), ("Looked for", ", ".join(_DEBUG_HEADERS))))


def _ev_charset(G):
    s = G("server_header")
    return _kv(("Encoding", s.get("charset") or "not declared"), ("Declared in", s.get("charset_source")),
               ("Content-Type", s.get("content_type")))


def _ev_cookie_domain(G):
    own = [c for c in G("server_header").get("cookies") or [] if not c.get("infra")]
    ck = [c for c in own if c.get("domain")]
    return (_list("Cookies with a Domain attribute", [f'{c["name"]}: Domain={c["domain"]}' for c in ck])
            or _kv(("Cookies with a Domain attribute", f"none of {len(own)}" if own else None)))


def _ev_spf_size(G):
    s = G("spf")
    # 4.1.21: every TXT record received; they travel in one answer.
    got = s.get("txt_records") or []
    text = sum(len(r.encode("utf-8")) for r in got)
    return (_kv(("TXT answer size", f'{s["txt_size"]} octets (fits in one packet up to 512)' if s.get("txt_size") else None),
                ("TXT records in the answer", len(got) or None),
                ("What the size is made of", f'{text} octets of text, and {s["txt_size"] - text} of DNS header, '
                 "names and lengths" if got and text < (s.get("txt_size") or 0) else None))
            + _list("Every TXT record received, with its size", [f"{len(r.encode('utf-8'))} octets: {r}" for r in got])
            + ([("note", "DNS sends all the TXT records at a name in one answer, so each of them counts toward the size, "
                         "not only the SPF record.")] if len(got) > 1 else []))


def _ev_ruf(G):
    d = G("dmarc")
    return _list("ruf= addresses", d.get("ruf")) + _list("Outside your organization", d.get("ruf_outside"))


def _ev_compression(G):
    s = G("server_header")
    return _kv(("Content-Encoding", s.get("content_encoding") or "none"),
               ("Content-Type", s.get("content_type")),
               ("Page size (uncompressed)", f'{s["body_bytes"]:,} bytes' if s.get("body_bytes") else None))


def _ev_reliability(G):
    """3.5.73: how many requests were answered, and each one dropped."""
    c = G("connection_reliability")
    if not c.get("requests"):
        return []
    rows = [("Answered", f'{c["requests"] - c["dropped"]} of {c["requests"]}')]
    rows += [(f["label"], f["text"]) for f in c.get("failed_by_label") or []]
    return _kv(*rows)


def _ev_privacy(G):
    a = G("page_signals").get("a11y") or {}
    return _kv(("Privacy policy link", a.get("privacy_link") or "none found on the home page"))


def _ev_reneg(G):
    """3.5.67"""
    words = {"secure": "confirmed (renegotiation_info in the ServerHello)", "insecure": "not confirmed",
             "refused": "TLS 1.2 refused", "unreachable": "no answer"}
    return _kv(("Secure renegotiation in TLS 1.2", words.get(G("tls_legacy").get("reneg"))))


def _ev_password_forms(G):
    """3.5.67"""
    forms = (G("page_signals").get("a11y") or {}).get("password_forms") or []
    return _list("Forms with a password field", [
        f'method={f.get("method") or "(none: GET)"}, action={f.get("action") or "(this page)"}'
        + (", a submit button posts it" if f.get("post_button") else "") for f in forms])


def _ev_gpc(G):
    """3.5.67"""
    g = G("gpc")
    return _kv(("/.well-known/gpc.json", g.get("status")), ("gpc", g.get("gpc")), ("Error", g.get("error")))




def _ev_change_password(G):
    c = G("change_password")
    # 4.0.1: url is where the answer came from, after redirects that only
    # move the same address to another host (the bare domain to www).
    return _kv(("Asked for", c.get("url")),
               ("Answer", _http_answer(c.get("status"), c.get("location"))),
               ("Made-up address, for comparison", _http_answer(c.get("control_status"), c.get("control_location"))))


def _http_answer(status, location):
    """4.0.3: "302, redirects to https://…", "404, not found", or the status alone."""
    if status is None:
        return None
    if location and 300 <= status < 400:
        return f"{status}, redirects to {location}"
    if status in (404, 410):
        return f"{status}, not found" if status == 404 else f"{status}, gone"
    return str(status)


def _cached_suffix(h, host):
    """3.5.80: ' (from cache (checked ...))' when this nameserver's
    behaviour came from the shared cache."""
    at = (h.get("behaviour_cached") or {}).get(host)
    if not at:
        return ""
    from .audit_checks import cached_text
    return f" ({cached_text(at, 'checked')})"


def _ev_ns_tcp(G):
    h = G("ns_health")
    tcp = h.get("tcp") or {}
    return _list("Answers over TCP, by nameserver",
                 [f"{ns}: {'yes' if ok else 'no'}{_cached_suffix(h, ns)}" for ns, ok in tcp.items()])


_EDNS_WORDS = {"ok": "correct", "no_answer": "no answer to an EDNS query", "no_edns": "answers without EDNS",
               "error": "error answer to an EDNS query", "version_ignored": "no BADVERS for an unknown EDNS version",
               "version_no_answer": "no answer to an unknown EDNS version"}


def _ev_ns_edns(G):
    h = G("ns_health")
    edns = h.get("edns") or {}
    return _list("EDNS, by nameserver", [f"{ns}: {_EDNS_WORDS.get(o, o)}{_cached_suffix(h, ns)}"
                                         for ns, o in edns.items()])


def _ev_dnssec_sigs(G):
    import datetime as _dt
    sigs = G("ns_health").get("soa_sigs") or {}
    fmt = lambda t: _dt.datetime.fromtimestamp(t, _dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return _list("SOA signature valid, by nameserver", [f"{h}: {fmt(i)} to {fmt(e)}" for h, (i, e) in sigs.items()])


def _ev_dnssec_rsa(G):
    bits = (G("dnssec").get("domain") or {}).get("rsa_bits") or []
    return _kv(("RSA key lengths", ", ".join(f"{b} bits" for b in bits)))


def _ev_cds(G):
    c = (G("dnssec").get("domain") or {}).get("cds")
    return _kv(("CDS/CDNSKEY", {"published": "published", "delete": "published, asking to remove DNSSEC",
                                "missing": "not published"}.get(c, c)))


def _ev_serials(G):
    serials, primaries = G("ns_health").get("serials") or {}, G("ns_health").get("primaries") or {}
    several = len({primaries.get(h) for h in serials}) > 1                      # 4.1.65
    return _list("SOA serial by nameserver", [f"{h}: {s}" + (f" (primary server: {primaries[h]})" if several and primaries.get(h) else "")
                                              for h, s in serials.items()])


def _ev_lang(G):
    a = G("page_signals").get("a11y") or {}
    return _kv(("<html lang>", a.get("html_lang") or "not set"))


_EVIDENCE = {
    "SPF policy": _ev_spf, "SPF lookup count": _ev_spf,
    "DMARC policy": _ev_dmarc, "DMARC sp": _ev_dmarc, "DMARC np": _ev_dmarc, "DMARC pct": _ev_dmarc,
    "DMARC testing mode": _ev_dmarc,                       # 3.5.87
    "DMARC rua reporting": _ev_dmarc,
    "MX targets not CNAMEs": _ev_mx, "MX targets are hostnames": _ev_mx,
    "MTA-STS": _ev_mta_sts, "TLS-RPT": _ev_tls_rpt,
    "DANE TLSA on MX": _ev_dane, "STARTTLS-MX": _ev_starttls,
    "DKIM (common selectors)": _ev_dkim, "DKIM key strength": _ev_dkim,
    "BIMI": _ev_bimi,
    "DNSSEC": _ev_dnssec, "DNSSEC TLD signed": _ev_dnssec,
    "CAA records": _ev_caa,
    "Nameserver count": _ev_nameservers,
    "Authoritative delegation": _ns_by_host("auth"), "NS not open resolver": _ns_by_host("open"),
    "IPv6": _ev_family("v6"),
    "IPv4 RPKI": _ev_family("v4"), "IPv4 IRR/RIS": _ev_family("v4"),
    "IPv6 RPKI": _ev_family("v6"), "IPv6 IRR/RIS": _ev_family("v6"),
    "TLS connection": _ev_tls, "TLS 1.3": _ev_tls,
    "Certificate lifetime": _ev_cert, "Certificate renewal": _ev_cert,
    "Certificate name match": _ev_cert_names, "Cert covers www variant": _ev_cert_other_form,
    "Redirecting domain certificate": _ev_redirecting_cert,
    "Cert chain completeness": _ev_chain,
    "HSTS": _ev_hsts, "HSTS max-age": _ev_hsts, "HSTS includeSubDomains": _ev_hsts,
    "HSTS preload": _ev_hsts,
    "HSTS on www and apex": _ev_hsts_other_form,           # 3.5.86
    "SSL Labs grade": _ev_ssl_labs,
    "HTTP version": _ev_http_version, "HTTP→HTTPS redirect": _ev_http_redirect,
    "HTTP→HTTPS on www and apex": _ev_http_redirect_other,  # 3.5.87
    "ROA maxLength": _ev_roa,                               # 3.5.87
    # 3.5.90
    "Unregistered domains in records": _ev_unregistered, "Certificate in browser root store": _ev_chrome_trust,
    "Wildcard certificate": _ev_wildcard_cert, "DHE key exchange": _legacy_rows("DHE key exchange"),
    "Software updates": _ev_software_updates, "Mail server post-quantum key exchange": _ev_mail_pq, "Mail server legacy TLS": _ev_mx_weak, "Mail server certificate key": _ev_mail_cert_key,
    "Mail server software": _ev_mail_greeting, "Mail server version shown": _ev_mail_greeting,
    "CSP form-action": _ev_csp, "CSP Trusted Types": _ev_csp, "CSP delivery": _ev_csp_meta, "Password paste allowed": _ev_paste,
    "Home page file listing": _ev_file_listing, "Retired browser plugins": _ev_plugins,
    "Internal addresses in the page": _ev_private_refs, "Nameserver addresses at the registry": _ev_glue,
    "Source maps": _ev_source_maps, "DNSSEC zone listing": _ev_nsec, "CAA wildcard rule": _ev_caa_wild,
    "Redirect first-hop hygiene": _ev_first_hop,
    "www and apex resolve": _ev_www_apex, "www and apex unified": _ev_www_apex,
    "Server header": _ev_server,
    "Proxy in front of IIS": _ev_iis_front,
    "X-Powered-By absent": _ev_powered_by,
    "Clickjacking protection": _ev_clickjacking,
    "X-Content-Type-Options": _header("X-Content-Type-Options", "x_content_type"),
    "Referrer-Policy": _header("Referrer-Policy", "referrer_policy"),
    "Permissions-Policy": _ev_permissions_policy,
    "Cross-Origin-Opener-Policy": _ev_cross_origin,
    "Cross-Origin-Resource-Policy": _ev_cross_origin,
    "X-XSS-Protection deprecated": _header("X-XSS-Protection", "x_xss_protection"),
    "CSP script-src safety": _ev_csp,
    "Cookie Secure": _cookie_attr("secure"), "Cookie HttpOnly": _cookie_attr("httponly"),
    "Cookie SameSite": _cookie_attr("samesite"), "Cookie name prefixes": _cookie_attr("prefix"),
    "security.txt": _ev_security_txt,
    "Default error page": _ev_error_page,
    "CORS configuration": _ev_cors,
    "Server clock accuracy": _ev_clock,
    "Subresource Integrity": _ev_sri, "Mixed content (in-page)": _ev_mixed,
    # 3.4
    "SPF single record": _ev_spf_mechanisms, "SPF mechanisms": _ev_spf_mechanisms,
    "DMARC single record": _ev_dmarc_extra, "DMARC external reports": _ev_dmarc_extra,
    "MX hosts resolve": _ev_mx_hosts, "MX reverse DNS": _ev_mx_hosts,
    "MX reverse DNS matches": _ev_mx_hosts,
    "Null MX on no-mail domain": _ev_null_mx,
    "MTA-STS policy MX match": _ev_mta_sts_mx, "MTA-STS max_age": _ev_mta_sts_mx,
    "Dangling CNAME": _ev_dangling, "DNSSEC algorithm": _ev_dnssec_alg, "SOA timers": _ev_soa, "DNS record TTLs": _ev_ttls,
    "DNSSEC DS digest": _ev_ds, "Nameserver delegation match": _ev_delegation,
    "Nameserver SOA serials": _ev_serials,
    "Nameservers over TCP": _ev_ns_tcp, "Nameserver EDNS": _ev_ns_edns,
    "SPF record size": _ev_spf_size, "DMARC failure reports": _ev_ruf, "Compression": _ev_compression,
    "SPF syntax": _ev_spf_syntax, "DMARC tags": _ev_dmarc_tags, "NS targets not CNAMEs": _ev_ns_cname,
    "Private addresses in DNS": _ev_private, "HTTPS redirect permanent": _ev_redirect_codes,
    "Debug headers": _ev_debug, "Character encoding": _ev_charset, "Cookie Domain scope": _ev_cookie_domain,
    "Cookies browsers reject": _ev_cookies_rejected, "Repeated cookie attributes": _ev_cookies_repeated,      # 4.1.84

    "Privacy policy link": _ev_privacy, "Change-password URL": _ev_change_password,
    "DNSSEC signature expiry": _ev_dnssec_sigs, "DNSSEC RSA key size": _ev_dnssec_rsa,
    "DNSSEC CDS/CDNSKEY": _ev_cds,
    "Nameservers on IPv6": _ev_infra("ns"), "Nameserver networks": _ev_infra("ns"),
    "Nameserver RPKI": _ev_infra("ns"),
    "Mail servers on IPv6": _ev_infra("mx"), "Mail server RPKI": _ev_infra("mx"),
    "HTTPS DNS record": _ev_https_rr,
    "Legacy TLS disabled": _legacy_rows("Legacy TLS disabled"), "Forward secrecy": _legacy_rows("Forward secrecy"),
    "Obsolete ciphers": _legacy_rows("Obsolete ciphers"), "TLS 1.2 CBC ciphers": _legacy_rows("TLS 1.2 CBC ciphers"),
    "Post-quantum key exchange": _legacy_rows("Post-quantum key exchange"),
    "Known-vulnerable libraries": _ev_vulnerable_libs, "Third-party scripts": _ev_third_party_scripts,
    "Known exploited vulnerabilities": _ev_kev, "Known-broken keys": _ev_broken_keys,
    "Image alt text": _a11y_count("Images without alt text", "images_missing_alt", "images_total",
                                  "images_no_alt", "Images without alt text (up to 5)"),
    "Form labels": _a11y_count("Form fields without a label", "inputs_unlabeled", "inputs_total",
                               "inputs_unlabeled", "Fields without a label (up to 5)"),
    # 3.5.35
    "SPF address ranges": _ev_spf_ranges, "DKIM testing mode": _ev_dkim_flags,
    "DKIM hash algorithm": _ev_dkim_flags, "NSEC3 parameters": _ev_nsec3,
    "Forms submit over HTTPS": _ev_forms, "Domains the page uses": _ev_script_domains,
    "Page zoom allowed": _ev_zoom, "Page title": _ev_title,
    "Cache-Control on cookie responses": _ev_cache_cookies, "Wildcard DNS": _ev_wildcard,
    "US .gov or locality domain": _ev_us_locality,
    "CAA allows current CA": _ev_caa_issuer,
    "DMARC alignment": _ev_dmarc_alignment, "Mail server certificates": _ev_mail_certs,
    "Mail server password login": _ev_mail_login,            # 3.5.86
    "Mail client settings": _ev_mail_srv,                      # 3.5.86
    "Certificate key size": _ev_cert_key, "Certificate signature": _ev_cert_key,
    "Certificate CA key": _ev_ca_keys,
    # 3.5.67
    "CAA account binding": _ev_caa, "Encrypted Client Hello": _ev_https_rr, "Secure renegotiation": _ev_reneg,
    "Password form method": _ev_password_forms, "Global Privacy Control": _ev_gpc,
    "Connection reliability": _ev_reliability,     # 3.5.73
    "Link names": _a11y_count("Links without a name", "empty_links", "links_total",
                              "links_unnamed", "Links without a name (up to 5)"),
    "Button names": _a11y_count("Buttons without a name", "empty_buttons", "buttons_total",
                                "buttons_unnamed", "Buttons without a name (up to 5)"),
    "Frame titles": _a11y_count("Frames without a title", "iframes_untitled", "iframes_shown",
                                "iframes_untitled", "Frames without a title (up to 5)"),
    "Page heading": lambda G: (lambda a: _kv(("<h1> headings", a.get("h1_count")),
                                             ("Main area (<main>)", {True: "yes", False: "no"}.get(a.get("main_shown"))),
                                             ("Skip link", {True: "yes", False: "no"}.get(a.get("skip_link")))))(
        G("page_signals").get("a11y") or {}),
    "Automatic refresh": lambda G: (lambda s: _kv(("Refresh after", f"{s} second{'' if s == 1 else 's'}" if s is not None else "no refresh tag")))(
        (G("page_signals").get("a11y") or {}).get("refresh_after")),
    "Screen reader labels": _a11y_count("Labels and roles that don't work", "aria_broken", None,
                                        "aria_broken", "What doesn't work (up to 5)"),
    "Form autofill": _a11y_count("Contact fields that don't say what they're for", "contact_fields_bare", "contact_fields",
                                 "contact_fields_bare", "Fields without a purpose (up to 5)"),
    "CSP object-src": _ev_csp, "CSP base-uri": _ev_csp,
    "security.txt location": _ev_security_txt, "security.txt Canonical": _ev_security_txt,
    "HPKP absent": _ev_deprecated_headers, "Expect-CT absent": _ev_deprecated_headers,
    "Page language declared": _ev_lang,
    "Session cookie name": _ev_session_cookie_name, "Obsolete CSP headers": _ev_obsolete_csp,   # 4.1.5
    # 4.1.13
    "MTA-STS certificate names": _ev_mta_sts_names, "DANE record match": _ev_dane_match,
    "Certificate Transparency": _ev_ct, "Extended master secret": _ev_ems, "TLS 1.2 SHA-1 signatures": _ev_sha1_sig,
    "CSP nonce reuse": _ev_csp_nonce, "Integrity-Policy": _ev_integrity_policy, "security.txt Policy": _ev_security_txt,
}


def _kev_eol_note(tech):
    """3.5.70: vendors don't assess versions past end of life, so a
    known-exploited flaw listed for newer versions may apply too."""
    from .audit_checks import KEV
    n = (KEV.get("counts") or {}).get(tech.get("tech")) or 0
    if not n or tech.get("eol_status") != "eol":
        return []
    name = tech.get("name") or tech.get("tech")
    return [("note", f"CISA lists {n} actively exploited vulnerabilit{'y' if n == 1 else 'ies'} in {name}. Versions "
                     "past end of life aren't assessed for them, so this one may be open to any of them.")]


def _ev_eol(label, results):
    """Evidence for a dynamic end-of-life label ('EOL OS: iis 8.0')."""
    def rows(entry, name, extra=()):
        return _kv(("Detected", name), *extra,
                   ("Status", entry.get("eol_message")),
                   ("End of life since", entry.get("eol_last_release")),
                   ("Source", entry.get("eol_source")))
    for f in ((results.get("os_eol") or {}).get("os_findings") or []):
        ver = f.get("version") or ""
        key = f'EOL OS: {f.get("os", "?")}' + (f" {ver}" if ver and ver != "?" else "")
        if key == label:
            return rows(f, f'{f.get("name") or f.get("os")} {ver}'.strip(),
                        (("Implies", f.get("underlying_os")),
                         ("Mail servers", f.get("detail") if f.get("source") == "smtp_banner" else None),       # 4.1.69
                         ("Nameservers", f.get("detail") if f.get("source") == "version_bind" else None),
                         ("Seen in", {"smtp_banner": "the mail server greeting", "version_bind": "the nameserver's version.bind answer"}.get(
                             f.get("source"), (f.get("source") or "").replace("_", " "))),
                         ("Note", " ".join(f.get("notes") or []) or None)))    # 3.5.87
    for lib in ((results.get("versioned_libs") or {}).get("libraries") or []):
        if label == f'EOL library: {lib.get("library")} {lib.get("version")}':
            return rows(lib, f'{lib.get("name") or lib.get("library")} {lib.get("version")}',
                        (("Last release in this line", lib.get("eol_last_version")), ("Found inside", lib.get("file"))))
    seen_in = {"owa_page": "the Outlook Web App sign-in page",
               "owa_header": "X-OWA-Version header",
               "jenkins_header": "X-Jenkins header",
               "atlassian_page": "the page's ajs-version-number tag",
               "smtp_banner": "the mail server greeting",
               "mail_web": "the mail server's own web page",
               "version_bind": "the nameserver's version.bind answer",
               "via_header": "the Via header",
               "kibana_header": "the kbn-version header",
               "grafana_page": "the Grafana sign-in page",
               "roundcube_page": "the Roundcube sign-in page"}
    for tech in ((results.get("tech_eol") or {}).get("techs") or []):
        if label.endswith(f'{tech.get("tech")} {tech.get("version")}'):
            src = tech.get("source") or ""
            return _kev_eol_note(tech) + rows(tech, f'{tech.get("name") or tech.get("tech")} {tech.get("version")}',
                        (("Build", tech.get("detail") if tech.get("tech") == "exchange" else None),
                         ("Mail servers", tech.get("detail") if src == "smtp_banner" else tech.get("host") if src == "mail_web" else None),
                         ("Nameservers", tech.get("detail") if src == "version_bind" else None),
                         ("Seen in", seen_in.get(src, src.replace("_", " ")))))
    return []


def clue_for(label, outcome, results):
    """4.1.24: what a finding suggests about the age of the software behind
    it (software_age.py), or None. Never raises."""
    try:
        from .software_age import clue
        if label.startswith(_REDIRECT_PREFIX):
            n = "redirect_target_"
            results = {k[len(n):]: v for k, v in results.items() if k.startswith(n)}
        return clue(_base_label(label), outcome, results)
    except Exception:                                   # noqa: BLE001
        log.exception("no clue for %s", label)
        return None


def evidence_for(label, results, outcome=None):
    """What Vendor Audit found for one check (facts_for), then the proof:
    what was asked and exactly what came back (4.1.21). Never raises."""
    base, G = _base_label(label), _getter(label, results)
    items = facts_for(label, results, outcome)
    try:
        from .proof import proof_for
        return items + proof_for(base, results, G, shown=str(items),
                                 redirect_target=label.startswith(_REDIRECT_PREFIX))
    except Exception:                                   # noqa: BLE001
        log.exception("no proof for %s", label)
        return items


def facts_for(label, results, outcome=None):
    """The facts behind one check's result, as evidence items. With the
    outcome, they include what it suggests about the software's age
    (4.1.24). The text report prints these; its proof is one list at the
    end. Never raises."""
    base, G = _base_label(label), _getter(label, results)
    try:
        if base.startswith("EOL "):
            items = _ev_eol(base, results)
        else:
            builder = _EVIDENCE.get(base)
            items = builder(G) if builder else []
            # 3.5.74: never an empty "What Vendor Audit found": when the
            # builder has nothing for this state, show the check's raw result.
            items = items or _raw_evidence(builder, G)
    except Exception:                                   # noqa: BLE001
        items = []
    note = clue_for(label, outcome, results)
    return items + [("note", note)] if note else items


def _getter(label, results):
    """The function an evidence builder reads a result with: the typed
    domain's, or the redirect target's for a label about it."""
    redirect_target = label.startswith(_REDIRECT_PREFIX)

    def G(key):
        if key == "__all__":                  # 3.5.70: builders that need several results
            return results
        if redirect_target:
            # 3.9.0: a check the redirect target doesn't get (BIMI) has nothing.
            from .schema import RESULTS
            k = f"redirect_target_{key}"
            return (results.get(k) or {}) if k in RESULTS else {}
        return results.get(key) or {}
    return G


_G_KEYS = re.compile(r'\bG\("([a-z0-9_]+)"\)')


def _raw_evidence(builder, G):
    """3.5.74: the plain fields of the results a builder reads, as a last
    resort when it found nothing to show for this state."""
    import inspect
    try:
        keys = list(dict.fromkeys(_G_KEYS.findall(inspect.getsource(builder)))) if builder else []
    except (OSError, TypeError):
        keys = []
    rows = []
    for key in keys:
        data = G(key)
        if not isinstance(data, dict):
            continue
        for field, value in data.items():
            if field.startswith("_") or value in (None, "", [], {}):
                continue
            if isinstance(value, bool):
                value = "yes" if value else "no"
            elif isinstance(value, (list, tuple)) and all(isinstance(v, (str, int, float)) for v in value):
                value = ", ".join(str(v) for v in value[:10]) + (" …" if len(value) > 10 else "")
            elif not isinstance(value, (str, int, float)):
                continue
            rows.append((field.replace("_", " ").capitalize(), value))
    if not rows:
        return []
    return [("note", "The check's raw result:")] + _kv(*rows[:20])


# ── Records ──────────────────────────────────────────────────────────────────

def build_records(data):
    """One record per finding row of a Report, in report order: issues
    from critical to low (each ranked by how much the practice matters),
    then informational, then passing."""
    sev_index = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    rows = sorted(
        data.finding_rows,
        key=lambda r: (sev_index.get(r["severity"], 99),
                       _t._criticality_rank(_base_label(r["label"])), r["label"]))
    records, seen = [], set()
    for r in rows:
        label = r["label"]
        rid = slug(label)
        while rid in seen:                              # two labels, one slug
            rid += "-2"
        seen.add(rid)
        topic = topic_for(label)
        what, why, fix = explanation_for(label, r.get("outcome"))
        records.append({
            "id":       rid,
            "label":    label,
            "title":    r["display"],
            "severity": r["severity"],
            "category": r["category"],
            "outcome":  r["outcome"],
            "standard": standard_for(label),
            "topic":    topic,
            "what":     what,
            "why":      why,
            "fix":      fix,
            "evidence": evidence_for(label, data.results, r["outcome"]),
        })
    return records
