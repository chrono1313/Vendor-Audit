"""The proof behind each check (4.1.21): what the audit asked, what came back,
and a command that asks the same.

Everything here is read from the results' transcript (transcript.py); a
report saved before 4.1.21 has none, and shows only what its checks kept.
audit_records.evidence_for puts these items after the check's own evidence.
"""
from __future__ import annotations

import re
import shlex

MAX_BLOCKS = 6                  # question-and-answer blocks for one check
MAX_ROWS = 40                   # rows in a list of questions
_LONG = 220                     # a header the check isn't about is cut here

# Checks answered by the home page's headers: the headers each is about.
_HEADERS = {
    "HSTS": ("strict-transport-security",), "HSTS max-age": ("strict-transport-security",),
    "HSTS includeSubDomains": ("strict-transport-security",), "HSTS preload": ("strict-transport-security",),
    "Server header": ("server", "via"), "X-Powered-By absent": ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"),
    "Debug headers": (), "Clickjacking protection": ("x-frame-options", "content-security-policy"),
    "X-Content-Type-Options": ("x-content-type-options",), "Character encoding": ("content-type",),
    "Referrer-Policy": ("referrer-policy",), "Permissions-Policy": ("permissions-policy",),
    "Cross-Origin-Opener-Policy": ("cross-origin-opener-policy",),
    "Cross-Origin-Resource-Policy": ("cross-origin-resource-policy",),
    "X-XSS-Protection deprecated": ("x-xss-protection",), "Compression": ("content-encoding", "vary"),
    "Server clock accuracy": ("date", "age"), "HPKP absent": ("public-key-pins",), "Expect-CT absent": ("expect-ct",),
    "Integrity-Policy": ("integrity-policy", "integrity-policy-report-only"),
    "Obsolete CSP headers": ("x-content-security-policy", "x-webkit-csp"),
    "Cache-Control on cookie responses": ("cache-control", "expires", "set-cookie"),
    "HTTP version": ("alt-svc",),
    **{c: ("set-cookie",) for c in ("Cookie Secure", "Cookie HttpOnly", "Cookie SameSite", "Cookie name prefixes",
                                    "Cookie Domain scope", "Session cookie name", "Cookies browsers reject",
                                    "Repeated cookie attributes")},
    **{c: ("content-security-policy", "content-security-policy-report-only")
       for c in ("CSP script-src safety", "CSP object-src", "CSP base-uri", "CSP form-action", "CSP Trusted Types",
                 "CSP delivery", "CSP nonce reuse")},
}

# Checks that read the home page itself.
_PAGE = {"Subresource Integrity", "Mixed content (in-page)", "Page language declared", "Known-vulnerable libraries",
         "Third-party scripts", "Image alt text", "Form labels", "Link names", "Button names", "Frame titles",
         "Forms submit over HTTPS", "Password form method", "Page zoom allowed", "Page title", "Page heading",
         "Automatic refresh", "Screen reader labels", "Form autofill",
         "Home page file listing", "Retired browser plugins", "Internal addresses in the page",
         "Privacy policy link", "Password paste allowed", "Source maps", "Domains the page uses"}

# Checks of the certificate the site presents.
_CERT = {"Certificate lifetime", "Certificate renewal", "Certificate name match",
         "Cert chain completeness", "Certificate key size", "Certificate signature", "Certificate CA key",
         "Certificate in browser root store", "Wildcard certificate", "Certificate Transparency",
         "CAA allows current CA"}

# Checks answered by one TLS probe each: its keys in audit_checks.TLS_OFFERS
# and the openssl option that offers the same.
_TLS_PROBES = {
    "Legacy TLS disabled": (("tls1_0", "tls1_1"), "-tls1 -cipher DEFAULT:@SECLEVEL=0"),
    "Forward secrecy": (("static_rsa", "static_ecdh", "null_cipher"), "-tls1_2 -cipher kRSA"),
    "Obsolete ciphers": (("rc4", "des3"), None), "TLS 1.2 CBC ciphers": (("cbc",), "-tls1_2 -cipher ECDHE-RSA-AES128-SHA:ECDHE-ECDSA-AES128-SHA"),
    "Post-quantum key exchange": (("pq", "classic"), "-tls1_3 -groups X25519MLKEM768"),
    "DHE key exchange": (("dhe",), "-tls1_2 -cipher DHE"), "Secure renegotiation": (("reneg",), "-tls1_2"),
    "Extended master secret": (("reneg",), "-tls1_2"), "TLS 1.2 SHA-1 signatures": (("sha1_sig",), "-tls1_2 -sigalgs RSA+SHA1:ECDSA+SHA1 -cipher DEFAULT@SECLEVEL=0"),
}


def _kv(*pairs):
    rows = [(k, str(v)) for k, v in pairs if v not in (None, "", [], {})]
    return [("kv", rows)] if rows else []


def _sh(*words):
    """A command line; every word that came from the site is quoted."""
    return " ".join(shlex.quote(str(w)) for w in words)


class _Transcript:
    """The transcript, with the lookups the checks need."""

    def __init__(self, results, redirect_target=False):
        t = results.get("transcript") or {}
        self.r, self.t = results, t
        self.site = t.get("site") or ""
        self.domain = (self.site if redirect_target else t.get("domain")) or ""
        self.dns_all, self.http_all, self.tls_all = t.get("dns") or [], t.get("http") or [], t.get("tls") or []

    def dns(self, rtype, name, direct=False):
        """The resolver's answer for one name (or direct questions to nameservers)."""
        name = (name or "").rstrip(".").lower()
        return [e for e in self.dns_all if e["type"] == rtype and e["name"] == name and bool(e.get("server")) == direct]

    def asked(self, note):
        """The questions sent straight to nameservers, by their note or type."""
        return [e for e in self.dns_all if e.get("server") and (e["type"] == note or e["type"].endswith(f", {note}"))]

    def http(self, *urls, prefix=None):
        """Requests by address. The bare domain and its "/" are one address."""
        want = {u.rstrip("/") for u in urls if u}
        return [e for e in self.http_all if e["url"].rstrip("/") in want or (prefix and e["url"].startswith(prefix))]

    def home(self):
        """The home page's response, the one the header checks read."""
        final = (self.r.get("server_header") or {}).get("final_url") or (self.r.get("redirect") or {}).get("final_url")
        got = [e for e in self.http(final) if e.get("status") and not e.get("sent")]
        return got[0] if got else None


def _question(e):
    """"SOA example.com, over TCP, sent to ns1.example.net (192.0.2.1)"."""
    kind, _comma, how = e["type"].partition(", ")
    return ", ".join(filter(None, (f'{kind} {e["name"]}', how, f'sent to {e["server"]}' if e.get("server") else None)))


def _answer(e):
    """The lines that came back."""
    lines = [e["note"]] if e.get("note") else []
    if e.get("alias"):
        lines.append(f'{e["name"]} is a CNAME for {e["alias"]}')
    lines += e.get("answers") or []
    if e.get("error") == "NXDOMAIN":
        lines.append("NXDOMAIN (the name doesn't exist)")
    elif e.get("error"):
        lines.append(f'No answer: {e["error"]}')
    elif not e.get("answers"):
        lines.append(f'No {e["type"].split(",")[0]} records')
    return lines


def dns_block(e):
    """One DNS question and its answer."""
    return ("code", f"DNS query: {_question(e)}", "\n".join(_answer(e)))


def dns_command(e):
    kind = e["type"].split(",")[0]
    words = ["dig"]
    if e.get("server"):
        words += [f'@{e["server"].split(" ")[0]}'] + ([] if "recursion" in e["type"] else ["+norecurse"])
        if "over TCP" in e["type"]:
            words.append("+tcp")
        if "EDNS version" in e["type"]:
            words.append(f'+edns={e["type"].rsplit(" ", 1)[1]}')
            words.append("+noednsneg")
    if "DNSSEC" in e["type"]:
        words.append("+dnssec")
    if "CHAOS" in kind:
        return _sh(*words, "CH", "TXT", e["name"])
    return _sh(*words, kind, e["name"])


def http_block(e, about=(), headers=True):
    """One web request and its answer. `about`: the headers shown in full;
    the others are cut, and with headers=False only those are shown."""
    title = f'Request: {e.get("method", "GET")} {e["url"]}'
    if e.get("sent"):
        title += " with " + ", ".join(f"{k}: {v}" for k, v in e["sent"].items())
    if e.get("error"):
        return ("code", title, f'No answer: {e["error"]}')
    lines = [f'{e.get("version") or "HTTP"} {e.get("status")}']
    for name, value in e.get("headers") or []:
        mine = name.lower() in about
        if mine or headers:
            lines.append(f"{name}: " + (value if mine or len(value) <= _LONG else value[:_LONG] + "…"))
    if e.get("body"):
        lines += ["", e["body"]]
    return ("code", title, "\n".join(lines))


def http_command(e, body=False):
    words = ["curl", "-s", "-i"] if body else ["curl", "-s", "-o", "/dev/null", "-D", "-"]
    for k, v in (e.get("sent") or {}).items():
        words += ["-H", f"{k}: {v}"]
    return _sh(*words, e["url"])


def _dns_proof(entries, shown):
    """Blocks for DNS questions; an answer the evidence already shows word for
    word isn't printed again, and many questions make one list."""
    entries = list({(e["type"], e["name"], e.get("server")): e for e in entries}.values())
    out = []
    if len(entries) > MAX_BLOCKS:
        rows = []
        for e in entries[:MAX_ROWS]:
            text = "; ".join(_answer(e))
            rows.append(f"{_question(e)}: " + (text if len(text) <= _LONG else text[:_LONG] + "…"))
        if len(entries) > MAX_ROWS:
            rows.append(f"… and {len(entries) - MAX_ROWS} more")
        return [("list", "DNS queries sent, and the answer to each", rows)] + _kv(("Check it yourself", dns_command(entries[0])))
    for e in entries:
        answers = e.get("answers") or []
        if len(answers) == 1 and not e.get("server") and not e.get("alias") and answers[0] in shown:
            out += _kv(("DNS query", f"{_question(e)}: one record, shown above"))
        else:
            out.append(dns_block(e))
    return out + (_kv(("Check it yourself", dns_command(entries[0]))) if entries else [])


def _http_proof(entries, about=(), headers=True, body=False):
    out = [http_block(e, about, headers) for e in entries[:MAX_BLOCKS]]
    return out + (_kv(("Check it yourself", http_command(entries[0], body))) if entries else [])


def _hops(T, result):
    """The plain-HTTP requests of one http:// check, in order."""
    host = result.get("start_host") or result.get("host") or ""
    urls = [f"http://{host}"] + [h.split(" → ", 1)[1] for h in result.get("redirect_hops") or [] if " → " in h]
    out = []
    for u in urls:
        if u.startswith("http://"):
            out += T.http(u)[:1]
    return out


def http_redirect_items(result, preloaded=False):
    """4.1.21: why a browser shows https:// for a site that answers http://."""
    if result.get("status") != "http_available":
        return []
    moves = result.get("page_moves") or {}
    items = []
    if moves:
        how = "a <meta> refresh tag" if moves["how"] == "meta" else "a script"
        items += _kv(("Page sends visitors on with", how))
        items.append(("code", "Found in the page", moves["text"]))
    items.append(("note", (
        "The server sent this page without encryption, and only the page itself moves the visitor on. A browser "
        "therefore ends on https://, but the first page has already crossed the network in the clear, and an "
        "attacker there can change it. Apps and scripts that don't run the page stay on http://."
        if moves else
        "Your browser may still show https:// for this address: current browsers try https:// first"
        + (", and this domain is on their preload list" if preloaded else "") +
        ". The answer below is what the server sends when it is asked over http://, as apps, scripts and older "
        "browsers do.")))
    return items


def _only_spf(e):
    """A TXT answer with SPF in it, cut to its SPF records; the SPF record
    size check lists them all."""
    answers = e.get("answers") or []
    spf = [a for a in answers if a.lower().startswith("v=spf1")]
    left = len(answers) - len(spf)
    if not spf or not left:
        return e
    return {**e, "answers": spf + [f"(and {left} other TXT record{'s' if left != 1 else ''})"]}


def _email(base, T, r, k):
    """The email checks' DNS questions."""
    d = T.domain
    if base.startswith("SPF"):
        spf = k("spf")
        names = [d]
        if base == "SPF record size" and spf.get("txt_records"):
            return []                                    # its evidence lists every record
        if base in ("SPF lookup count", "SPF mechanisms", "SPF address ranges"):
            def walk(tree):
                for t in tree or []:
                    m = re.match(r"[+?~-]?(?:include:|redirect=)(\S+)", str(t.get("term") or ""))
                    if m:
                        names.append(m[1])
                    walk(t.get("children"))
            walk(spf.get("lookup_tree"))
            names[1:1] = spf.get("missing_includes") or []
        elif spf.get("redirect_target"):
            names.append(spf["redirect_target"])
        return [_only_spf(e) for n in names for e in T.dns("TXT", n)]
    if base.startswith("DMARC"):
        dm = k("dmarc")
        if base == "DMARC external reports":
            # 4.1.76: the records that are missing come first, so "Check it yourself" shows one of those.
            agreed = {e.get("domain"): e.get("authorized") for e in dm.get("rua_external") or []}
            asked = [e for e in T.dns_all if e["type"] == "TXT" and "._report._dmarc." in e["name"]
                     and e["name"].startswith(f'{dm.get("inherited_from") or d}._report.')]
            asked.sort(key=lambda e: {False: 0, None: 1}.get(agreed.get(e["name"].partition("._report._dmarc.")[2]), 2))
            return asked or T.dns("TXT", f"_dmarc.{d}")
        return [e for n in dm.get("walked") or [d] for e in T.dns("TXT", f"_dmarc.{n}")]
    if base.startswith("DKIM"):
        dk = k("dkim")
        names = dk.get("found") or dk.get("checked") or []
        return [e for s in names for e in T.dns("TXT", f"{s}._domainkey.{d}")]
    if base in ("MTA-STS", "MTA-STS policy MX match", "MTA-STS max_age", "MTA-STS certificate names"):
        return T.dns("TXT", f"_mta-sts.{d}")
    if base == "TLS-RPT":
        return T.dns("TXT", f"_smtp._tls.{d}")
    if base == "BIMI":
        return T.dns("TXT", f"default._bimi.{d}")
    hosts = [e.get("host") for e in k("mx").get("entries") or []]
    if base in ("MX hosts resolve", "Mail servers on IPv6"):
        types = ("AAAA", "A") if base == "Mail servers on IPv6" else ("A", "AAAA")
        return [e for h in hosts for t in types for e in T.dns(t, h)]
    if base.startswith("MX reverse DNS"):
        import dns.reversename
        return [e for i in (k("mx").get("mx_hosts") or {}).values() for p in i.get("ptr") or [] if p.get("address")
                for e in T.dns("PTR", dns.reversename.from_address(p["address"]).to_text())]
    if base == "MX targets not CNAMEs":
        return T.dns("MX", d) + [e for h in k("mx").get("mx_targets_cname") or [] for e in T.dns("A", h)]
    if base in ("MX targets are hostnames", "Null MX on no-mail domain"):
        return T.dns("MX", d)
    if base in ("DANE TLSA on MX", "DANE record match"):
        return [e for h in hosts for e in T.dns("TLSA", f"_25._tcp.{h}")] or T.dns("MX", d)
    if base == "Mail client settings":
        return [e for s in k("mail_srv").get("services") or {} for e in T.dns("SRV", f"{s}.{d}")]
    return None


def _dns(base, T, r, k):
    """The DNS checks' questions."""
    dom = r.get("dnssec") or {}
    zone = (dom.get("domain") or {}).get("zone") or T.site
    nszone = (r.get("ns_soa") or {}).get("zone") or T.site
    if base.startswith("CAA"):
        labels = T.site.split(".")
        walked = [e for i in range(len(labels) - 1) for e in T.dns("CAA", ".".join(labels[i:]))]
        return walked
    if base == "DNSSEC":
        return T.dns("DNSKEY", zone) + T.dns("DS", zone) + T.dns("SOA, DNSSEC asked for", zone)
    if base == "DNSSEC TLD signed":
        return T.dns("DNSKEY, DNSSEC asked for", (dom.get("tld") or {}).get("tld"))
    if base in ("DNSSEC algorithm", "DNSSEC RSA key size"):
        return T.dns("DNSKEY", zone)
    if base == "DNSSEC DS digest":
        return T.dns("DS", zone)
    if base == "DNSSEC CDS/CDNSKEY":
        return T.dns("CDS", zone) + T.dns("CDNSKEY", zone)
    if base in ("NSEC3 parameters", "DNSSEC zone listing"):
        return T.dns("NSEC3PARAM", zone)
    if base in ("Nameserver count", "Nameserver networks", "Nameserver RPKI"):
        return T.dns("NS", nszone)
    if base == "SOA timers":
        return T.dns("SOA", nszone)
    if base == "DNS record TTLs":
        return T.asked("for its TTL")
    if base == "Nameservers on IPv6":
        return [e for h in k("ns_health").get("ns_list") or [] for e in T.dns("AAAA", h)]
    if base == "NS targets not CNAMEs":
        return [e for h in k("ns_health").get("ns_list") or [] for e in T.dns("CNAME", h)]
    if base == "Nameserver delegation match":
        parent = k("ns_health").get("parent") or {}
        return [e for e in T.asked("NS") if parent.get("server") and e["server"].startswith(parent["server"] + " ")]
    if base == "Nameserver addresses at the registry":
        parent = k("ns_health").get("parent") or {}
        return ([e for e in T.asked("NS") if parent.get("server") and e["server"].startswith(parent["server"] + " ")]
                + (T.asked("to compare with the registry's") or [e for h in parent.get("glue") or {} for e in T.dns("A", h)]))
    if base == "Authoritative delegation":
        hosts = tuple(f"{h} " for h in k("ns_health").get("ns_list") or [])
        return [e for e in T.asked("NS") if hosts and e["server"].startswith(hosts)]
    direct = {"Nameserver SOA serials": "DNSSEC asked for", "DNSSEC signature expiry": "DNSSEC asked for",
              "Nameservers over TCP": "over TCP", "NS not open resolver": "recursion asked for"}
    if base in direct:
        return T.asked(direct[base])
    if base == "Nameserver EDNS":
        return T.asked("EDNS version 0") + T.asked("EDNS version 1")
    if base in ("IPv4 RPKI", "IPv4 IRR/RIS"):
        return T.dns("A", T.site)
    if base in ("IPv6", "IPv6 RPKI", "IPv6 IRR/RIS"):
        return T.dns("AAAA", T.site)
    if base in ("HTTPS DNS record", "Encrypted Client Hello"):
        return T.dns("HTTPS", T.site)
    if base == "Wildcard DNS":
        name = (r.get("wildcard_dns") or {}).get("name")
        return T.dns("A", name) + T.dns("AAAA", name)
    if base == "Private addresses in DNS":
        return [e for n in (r.get("private_addrs") or {}).get("names") or {} for t in ("A", "AAAA") for e in T.dns(t, n)]
    if base == "Dangling CNAME":
        return [e for n, i in ((r.get("dangling_cname") or {}).get("names") or {}).items()
                for x in [n] + (i.get("chain") or []) for t in ("CNAME", "A") for e in T.dns(t, x)
                if t == "CNAME" or e.get("error")]
    if base == "Unregistered domains in records":
        u = r.get("unregistered_domains") or {}
        names = [n for v in (u.get("missing") or {}).values() for n in v] + (u.get("checked") or [])
        return [e for n in names for e in T.dns("NS", n)]
    return None


def _ripe_rows(entries):
    """RIPEstat's own page for each route, so its answer can be looked up."""
    from urllib.parse import quote
    out = []
    for a in entries:
        if a.get("prefix") and a.get("asn"):
            out.append(f'https://stat.ripe.net/data/rpki-validation/data.json?resource=AS{a["asn"]}'
                       f'&prefix={quote(str(a["prefix"]), safe="/:")}')
    return [("list", "RIPEstat queries", list(dict.fromkeys(out))[:10])] if out else []


def _tls_items(base, T, r):
    host = (r.get("tls") or {}).get("host") or f"{T.site}:443"
    name = host.rsplit(":", 1)[0]
    keys, option = _TLS_PROBES[base]
    from .audit_checks import TLS_OFFERS
    rows = [(f"Offered {TLS_OFFERS[key]}", e["reply"]) for key in keys for e in T.tls_all
            if e["offered"] == TLS_OFFERS[key] and e["host"] == host]
    if not rows:
        return []
    return ([("kv", [("Connected to", host)] + rows)]
            + (_kv(("Check it yourself", _sh("openssl", "s_client", "-connect", host, "-servername", name)
                    + f" {option} </dev/null")) if option else []))


def _cert_items(r, base):
    t = r.get("tls") or {}
    failed = t.get("cert_failed_details") or {}
    host = t.get("host")
    if not host or not (t.get("version") or failed):
        return []
    name = host.rsplit(":", 1)[0]
    items = _kv(("Connected to", f'{host}' + (f' ({t["address"]})' if t.get("address") else "")),
                ("Cipher suite", t.get("cipher")),
                ("Certificate serial number", t.get("cert_serial") or failed.get("cert_serial")),
                ("Certificate SHA-256 fingerprint", t.get("cert_sha256") or failed.get("cert_sha256")))
    if base in ("Cert chain completeness", "Certificate CA key", "Certificate in browser root store"):
        for title, names in (("Certificates the server sent", t.get("chain_sent")),
                             ("Chain verified, up to the trusted root", t.get("chain_verified"))):
            if names:
                items.append(("list", title, [str(n) for n in names]))
    if t.get("cert_serial") or failed.get("cert_serial"):
        items += _kv(("Check it yourself", _sh("openssl", "s_client", "-connect", host, "-servername", name, "-showcerts")
                      + " </dev/null"))
    return items


_MAIL_TLS = {"STARTTLS-MX", "Mail server certificates", "Mail server password login", "Mail server certificate key",
             "Mail server software", "Mail server version shown", "MTA-STS certificate names", "DANE record match"}


def _mail_items(base, T, st):
    items, first = [], None
    for host, h in list((st.get("results") or {}).items())[:MAX_BLOCKS]:
        h = h or {}
        if h.get("session"):
            first = first or host
            lines = list(h["session"])
            if h.get("cert_sha256"):
                lines.append(f'certificate: SHA-256 {h["cert_sha256"]}')
            if h.get("error"):
                lines.append(f'ended with: {h["error"]}')
            items.append(("code", f"Connection to {host}, port 25", "\n".join(lines)))
    if first:
        items += _kv(("Check it yourself", _sh("openssl", "s_client", "-starttls", "smtp", "-connect", f"{first}:25",
                                               "-servername", first) + " </dev/null"))
    return items


def _web(base, T, r, shown):
    """The website checks' requests."""
    home = T.home()
    if base == "HTTP→HTTPS redirect":                                                       # 4.1.54
        return _http_proof(_hops(T, r.get("http_redirect") or {}) + _hops(T, r.get("http_redirect_typed") or {}),
                           ("location",), body=True)
    if base in ("Redirect first-hop hygiene", "HTTPS redirect permanent"):
        return _http_proof(_hops(T, r.get("http_redirect") or {}), ("location",), body=True)
    if base == "HTTP→HTTPS on www and apex":
        return _http_proof(_hops(T, r.get("http_redirect_other") or {}), ("location",), body=True)
    if base in ("www and apex resolve", "www and apex unified"):
        w = r.get("www_apex_unified") or {}
        hosts = [w.get("apex_host"), w.get("www_host")]
        entries = [e for h in hosts if h for e in T.http(f"https://{h}")[:1]]
        return (_dns_proof([e for h in hosts if h for t in ("A", "AAAA") for e in T.dns(t, h)], "")[:4]
                if base == "www and apex resolve" else
                [http_block(e, ("location",), headers=False) for e in entries]
                + (_kv(("Check it yourself", http_command(entries[-1]))) if entries else []))
    if base == "HSTS on www and apex":
        w = r.get("www_apex_unified") or {}
        entries = [e for h in (w.get("apex_host"), w.get("www_host")) if h for e in T.http(f"https://{h}")[:1]]
        return _http_proof(entries, ("strict-transport-security", "location"), headers=False)
    if base.startswith("security.txt"):
        s = r.get("security_txt") or {}
        found = [e for e in T.http(s.get("found_at") or s.get("unformatted_at"), s.get("final_url")) if e.get("status") == 200]
        asked = found or [e for e in T.http_all if e["url"].endswith("/security.txt")]
        return _http_proof(asked[:4], ("location", "content-type"), headers=False, body=True)
    if base == "Default error page":
        return _http_proof(T.http((r.get("error_page") or {}).get("probe_url")), ("server", "content-type"),
                           headers=False, body=True)
    if base == "CORS configuration":
        return _http_proof([e for e in T.http_all if e.get("sent")], ("access-control-allow-origin",
                           "access-control-allow-credentials", "location", "vary"), headers=False)
    if base == "Change-password URL":
        c = r.get("change_password") or {}
        made_up = [e for e in T.http_all if "/.well-known/vendor-audit-no-such-resource" in e["url"]]
        return _http_proof(T.http(c.get("url"))[:1] + made_up[-1:], ("location",), headers=False)
    if base == "Global Privacy Control":
        return _http_proof([e for e in T.http_all if e["url"].endswith("/.well-known/gpc.json")],
                           ("location", "content-type"), headers=False, body=True)
    if base == "Connection reliability":
        rows = [f'{e.get("method", "GET")} {e["url"]}: ' + (f'no answer ({e["error"]})' if e.get("error") else str(e.get("status")))
                for e in T.http_all if e["url"].startswith("https://")
                and e["url"].split("/")[2].split(":")[0] in ((r.get("connection_reliability") or {}).get("hosts") or [])]
        return [("list", "Requests sent, and the answer to each", rows[:40])] if rows else []
    if base in _HEADERS:
        items = _http_proof([home], _HEADERS[base]) if home else []
        if base == "HTTP version" and "h3" in ((r.get("https_rr") or {}).get("alpn") or []):       # 4.1.34
            items = _dns_proof(T.dns("HTTPS", T.site), shown) + items
        if base == "HSTS preload":
            items += [http_block(e, headers=False) for e in T.http(prefix="https://hstspreload.org/")[:1]]
        return items
    if base in _PAGE and home:
        p, rd = r.get("page_signals") or r.get("page_contents") or {}, r.get("redirect") or {}
        size = p.get("body_bytes")
        domains = [e for n in (r.get("script_domains") or {}).get("missing") or [] for e in T.dns("NS", n)]
        return (_dns_proof(domains, shown) if base == "Domains the page uses" and domains else []) + _kv(
                   ("Page read", f'{home["url"]} ({home.get("version")} {home.get("status")}'
                    + (f", {size:,} characters" if size else "") + ")"),
                   ("Cut off", f'the audit reads the first {rd["body_cap_used"] // 1024:,} KB' if rd.get("body_truncated")
                    and rd.get("body_cap_used") else None),
                   ("Check it yourself", http_command(home, body=True)))
    return []


def _badkeys(results):
    """4.1.60: an independent program that tests the same keys."""
    from . import broken_keys
    domain, keys = (results.get("transcript") or {}).get("domain"), broken_keys.tested(results)
    names = [f"{name}.{domain}" for place, name, _found in keys if place == "dkim" and domain and name.endswith("._domainkey")]
    host = ((results.get("tls") or {}).get("host") or "").rsplit(":", 1)[0]
    web = host and any(place == "web" for place, _name, _found in keys)
    return _kv(("Check the DKIM key" + ("s" if len(names) > 1 else ""), names and _sh("badkeys", "--all", "--dkim-dns", *names)),
               ("Check the website's key", _sh("badkeys", "--all", "--tls", "--tls-ports", "443", host) if web else None))


def proof_for(base, results, k, shown="", redirect_target=False):
    """Evidence items for one check. `k(key)` reads a result block (the
    redirect target's for its checks); `shown` is the text of the evidence
    so far."""
    if base in _CERT:
        items = _cert_items(results, base)
    elif base in ("TLS connection", "TLS 1.3"):
        t = results.get("tls") or {}
        items = [i for i in _cert_items(results, base)]
        if items and items[0][0] == "kv":                # the check's own rows say where it connected
            items[0] = ("kv", [row for row in items[0][1] if row[0] != "Connected to"])
            items = [i for i in items if i[1]]
        if not items and t.get("host"):
            name = t["host"].rsplit(":", 1)[0]
            items = _kv(("Check it yourself", _sh("openssl", "s_client", "-connect", t["host"], "-servername", name)
                         + " </dev/null"))
    elif base == "Known-broken keys":
        items = _badkeys(results)
    elif not results.get("transcript"):
        items = []
        if base in _MAIL_TLS:
            items = _mail_items(base, None, k("starttls_mx"))
    else:
        T = _Transcript(results, redirect_target)
        items = _items(base, T, results, k, shown)
    if base in ("IPv4 RPKI", "IPv4 IRR/RIS", "IPv6 RPKI", "IPv6 IRR/RIS", "ROA maxLength"):
        ipr = results.get("ip_routing") or {}
        items += _ripe_rows([ipr.get(f) or {} for f in ("v4", "v6")
                             if base == "ROA maxLength" or base.startswith("IPv4" if f == "v4" else "IPv6")])
    elif base in ("Nameserver networks", "Nameserver RPKI", "Mail server RPKI"):
        kind = "mx" if base.startswith("Mail") else "ns"
        items += _ripe_rows((k("infra_routing").get(kind) or {}).get("lookups") or [])
    elif base == "SSL Labs grade":
        host = ((results.get("tls") or {}).get("host") or "").rsplit(":", 1)[0]
        items += _kv(("Source", f"https://www.ssllabs.com/ssltest/analyze.html?d={host}&hideResults=on" if host else None))
    return items


def _items(base, T, results, k, shown):
    if base in _TLS_PROBES:
        return _tls_items(base, T, results)
    if base in _MAIL_TLS:
        extra = _dns_proof(_email(base, T, results, k) or [], shown) if base in ("DANE record match", "MTA-STS certificate names") else []
        return extra + _mail_items(base, T, k("starttls_mx"))
    if base in ("Cert covers www variant", "Redirecting domain certificate"):
        host = (results.get("cert_variant" if base == "Cert covers www variant" else "redirecting_cert") or {}).get("host")
        rows = [(f'{e["host"]} offered {e["offered"]}', e["reply"]) for e in T.tls_all if e["host"] == f"{host}:443"]
        return ([("kv", rows)] + _kv(("Check it yourself", _sh("openssl", "s_client", "-connect", f"{host}:443",
                                                               "-servername", host) + " </dev/null"))) if rows else []
    if base in ("Mail server legacy TLS", "Mail server post-quantum key exchange"):
        pq = base != "Mail server legacy TLS"
        asked = [e for e in T.tls_all if e["host"].endswith(":25") and ("post-quantum" in e["offered"]) == pq]
        rows = [(f'{e["host"]} offered {e["offered"]}', e["reply"]) for e in asked]
        if rows and pq:
            rows.append(("Check it yourself", _sh("openssl", "s_client", "-starttls", "smtp", "-connect", asked[0]["host"],
                                                  "-tls1_3", "-groups", "X25519MLKEM768") + " </dev/null   (OpenSSL 3.5 or later)"))
        return [("kv", rows[:12])] if rows else []
    entries = _email(base, T, results, k)
    if entries is None:
        entries = _dns(base, T, results, k)
    if entries is not None:
        items = _dns_proof(entries, shown)
        if base == "SPF record size" and not items and T.domain:
            items = _kv(("Check it yourself", _sh("dig", "TXT", T.domain)))
        if base.startswith("MTA-STS"):
            items += _http_proof(T.http(f"https://mta-sts.{T.domain}/.well-known/mta-sts.txt"), ("location", "content-type"),
                                 headers=False, body=True)
        return items
    if base.startswith("EOL ") or base == "Known exploited vulnerabilities":
        # 4.1.62: Exchange's version came from the mail server's own web page.
        read = [t for t in (results.get("tech_eol") or {}).get("techs") or [] if t.get("source") == "mail_web"
                and base == f'EOL tech: {t["tech"]} {t["version"]}']
        if read:
            url = (((results.get("mail_web") or {}).get("results") or {}).get(read[0].get("host")) or {}).get("url")
            return [http_block(e, ("server", "x-owa-version", "x-powered-by")) for e in T.http(url)[:1]] + _kv(
                ("Check it yourself", _sh("curl", "-s", "-i", "-k", url) if url else None))
        home = T.home()
        return [http_block(home, ("server", "x-powered-by", "x-generator", "via"))] if home else []
    return _web(base, T, results, shown)
