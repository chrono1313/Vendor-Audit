"""vendor_audit.software_age — what a finding suggests about how old the
software behind it is (4.1.24).

Some behavior dates a server: OpenSSL has had the extended master secret
since 1.1.0, so a server without it probably runs something older. That is a
clue, not a finding: the server may use another TLS library, or have been set
up by hand. So it never affects a rating; it's one note in the evidence of
the check it comes from (audit_records.evidence_for).

Each version named carries its end-of-life date, read from tech_eol.json and
os_eol.json, so the daily data refresh keeps the dates right.

Where the versions come from: OpenSSL's CHANGES.md, and each default checked
by running this package's probes against OpenSSL built from source; Microsoft's
"Protocols in TLS/SSL (Schannel SSP)" and "TLS Cipher Suites" pages.
"""
from __future__ import annotations

from datetime import date

from . import audit_checks as _a
from . import services

# OpenSSL release cycles, oldest first, with their release dates (CHANGES.md).
_OPENSSL = {"0.9.8": "2005-07-05", "1.0.0": "2010-03-29", "1.0.1": "2012-03-14", "1.0.2": "2015-01-22",
            "1.1.0": "2016-08-25", "1.1.1": "2018-09-11", "3.0": "2021-09-07", "3.1": "2023-03-14",
            "3.2": "2023-11-23", "3.3": "2024-04-09", "3.4": "2024-10-22", "3.5": "2025-04-08"}
_ORDER = list(_OPENSSL)

# Server software that usually gets its TLS from OpenSSL, and software that
# never or seldom does (BoringSSL, Go, Java, .NET, an appliance's own).
_OPENSSL_SERVERS = ("nginx", "openresty", "tengine", "apache", "lighttpd")
_OTHER_TLS = ("litespeed", "envoy", "caddy", "jetty", "tomcat", "coyote", "kestrel", "bigip", "varnish", "squid",
              "google", "gws", "gse", "github.com")


def long_date(iso):
    """"2023-09-11" → "September 11, 2023"."""
    d = date.fromisoformat(iso)
    return f"{d:%B} {d.day}, {d.year}"


def _month(iso):
    return f"{date.fromisoformat(iso):%B %Y}"


def _life(entry, cycle):
    """"end of life September 11, 2023", "supported until …", or None."""
    eol = ((entry or {}).get("releases") or {}).get(cycle, {}).get("eol")
    return f"{'end of life' if eol < _a._eol_today() else 'supported until'} {long_date(eol)}" if eol else None


def openssl(version, released=False):
    """"OpenSSL 1.1.1 (end of life September 11, 2023)", with the month it
    came out first when `released`."""
    facts = [f"released {_month(_OPENSSL[version])}" if released else None, _life(_a.TECH_EOL.get("openssl"), version)]
    facts = ", ".join(x for x in facts if x)
    return f"OpenSSL {version} ({facts})" if facts else f"OpenSSL {version}"


def windows(version, cycle=None):
    life = _life(_a.OS_EOL.get("windows-server"), cycle or version)
    return f"Windows Server {version} ({life})" if life else f"Windows Server {version}"


def _oldest_openssl(results):
    """(cycle, why): the oldest OpenSSL that could do what this server was
    seen doing, with the words for what gave it away."""
    legacy, tls = results.get("tls_legacy") or {}, results.get("tls") or {}
    if legacy.get("pq") == "offered":
        return "3.5", "offers post-quantum key exchange"
    if tls.get("version") == "TLSv1.3":
        return "1.1.1", "supports TLS 1.3"
    if legacy.get("ems") == "yes":
        return "1.1.0", "supports the extended master secret"
    return None, None


# Versions past their end of life that someone still patches: Linux
# distributions with long support, and OpenSSL's own paid support.
_STILL_PATCHED = {"3.4": " Some Linux distributions still patch 3.0.", "1.1.1": " Some Linux distributions still patch 1.1.1.",
                  "1.0.2": " Paid support still patches 1.0.2."}


def _openssl_clue(newest, what, off, results=None, users="nginx and Apache", server="the server"):
    """newest: the last OpenSSL cycle that behaves this way by default. what:
    the thing the next one turned off (off=True) or added."""
    nxt = _ORDER[_ORDER.index(newest) + 1]
    change = f"{openssl(nxt, released=True)} {'turned off' if off else 'added'} {what}"
    oldest, seen = _oldest_openssl(results or {})
    if oldest and _ORDER.index(oldest) > _ORDER.index(newest):
        needs = f", which needs {openssl(oldest)} or newer" if oldest != nxt else ""
        return (f"{change}, and this server {seen}{needs}. So either someone turned {what} {'back on' if off else 'off'}, "
                f"or {server} doesn't use OpenSSL.")
    default = f"if {server} uses OpenSSL at its default settings, as {users} usually do"
    if oldest == newest:
        start = f"This server also {seen}, so it points to {openssl(newest)}, {default}."
    else:
        start = f"This points to {openssl(newest)} or older, {default}."
    return f"{start} {change}.{_STILL_PATCHED.get(newest, '')}"


def _web_clue(newest, what, off=False, win=None):
    """A clue about the web server's TLS software."""
    def build(results):
        low = _name(results).lower()
        front = _front(results)
        if front:
            return (f"{front} answers the connections to your site, so this is a setting there, and says nothing "
                    f"about the software on your own servers.")
        if any(p in low for p in _OTHER_TLS):
            return None
        if "iis" in low:
            return win() if win else None
        parts = [_openssl_clue(newest, what, off, results)]
        if win and not any(p in low for p in _OPENSSL_SERVERS):
            parts.append(win())
        return " ".join(parts)
    return build


def _same_server(results):
    """4.1.50: whether the home page came from the host the TLS checks
    connected to. example.com can be the vendor's own server and redirect to
    www.example.com at a CDN, whose headers say nothing about the first."""
    host = ((results.get("tls") or {}).get("host") or "").rsplit(":", 1)[0].lower()
    return _a.home_page_host(results) in ("", host)


def _name(results):
    """The web server software the TLS checks spoke to, or "" when it isn't known."""
    return ((results.get("server_header") or {}).get("server") or "").strip() if _same_server(results) else ""


def _front(results):
    """The CDN or hosting service that answers the connections the TLS checks
    made, or None."""
    srv, name = results.get("server_header") or {}, _name(results)
    if srv.get("cdn") and not _same_server(results):
        # 4.1.50: the other form is at a CDN; this one is too when it's on the CDN's network.
        ip = results.get("ip_routing") or {}
        nets = {services.NETWORKS.get((ip.get(k) or {}).get("asn")) for k in ("v4", "v6")}
        return srv["cdn"] if srv["cdn"] in nets else None
    return srv.get("cdn") or (name if _a.classify_server(name) == "good_proxy"
                              and not any(p in name.lower() for p in _a._SELF_RUN_PROXIES) else None)


def _no_reneg(results):
    if _front(results):
        return None
    return ("OpenSSL isn't the likely cause: it has had this fix since 0.9.8m (released February 2010, end of life "
            "December 31, 2015), before it supported TLS 1.2 at all. More likely a load balancer, firewall or other appliance with its own TLS software "
            "answers the connection, and hasn't been updated for years.")


def _mail_clue(newest, what, hosts, off=False, win=None):
    """The same for mail servers, from the greeting of the ones it applies to."""
    def build(results):
        greeted = (results.get("starttls_mx") or {}).get("results") or {}
        banners = " ".join(str((greeted.get(h) or {}).get("banner") or "") for h in hosts(results)).lower()
        if "microsoft esmtp" in banners:
            return win() if win else None
        if "postfix" not in banners and "sendmail" not in banners:
            return None
        return _openssl_clue(newest, what, off, users="Postfix and Sendmail", server="the mail server")
    return build


def _mail_weak(results):
    """Which kind was accepted says how old: RC4 and 3DES went before TLS 1.0 and 1.1."""
    old = any((x or {}).get("obsolete") == "accepted"
              for x in ((results.get("mx_weak_tls") or {}).get("results") or {}).values())
    build = _mail_clue(*(("1.0.2", "RC4 and 3DES") if old else ("1.1.1", "TLS 1.0 and 1.1")), _mx_weak, off=True)
    return build(results)


def _mx_with(*versions):
    return lambda r: [h for h, x in ((r.get("starttls_mx") or {}).get("results") or {}).items()
                      if str((x or {}).get("tls_version")) in versions]


def _mx_weak(r):
    return [h for h, x in ((r.get("mx_weak_tls") or {}).get("results") or {}).items()
            if "accepted" in ((x or {}).get("legacy"), (x or {}).get("obsolete"))]


def _win_no_tls13():
    return (f"On Windows, this means {windows('2019')} or older: TLS 1.3 came with "
            f"{windows('2022')}.")


def _win_no_tls12():
    return (f"On Windows, this means {windows('2008 R2', '2008-r2-sp1')} or older: TLS 1.2 has been on by "
            f"default since {windows('2012')}.")


def _win_3des():
    return f"{windows('2022')} and older accept 3DES by default."


def _win_old_tls():
    return f"Windows Server accepts TLS 1.0 and 1.1 by default in every version up to {windows('2025')}."


_SHA1_CERT = ("Public certificate authorities had to stop issuing certificates signed with SHA-1 on January 1, 2016 "
              "(CA/B Forum Baseline Requirements §7.1.3), so this one is older than that or came from a private CA.")

# (check, outcome) → a function of the results that gives the note, or None.
_CLUES = {
    ("TLS 1.3", "tls_1_2"): _web_clue("1.1.0", "TLS 1.3", win=_win_no_tls13),
    ("TLS 1.3", "older"): _web_clue("1.0.0", "TLS 1.2", win=_win_no_tls12),
    ("TLS connection", "old_tls_only"): _web_clue("1.0.0", "TLS 1.2", win=_win_no_tls12),
    ("Legacy TLS disabled", "tls1_0_accepted"): _web_clue("1.1.1", "TLS 1.0 and 1.1", off=True, win=_win_old_tls),
    ("Legacy TLS disabled", "tls1_1_accepted"): _web_clue("1.1.1", "TLS 1.0 and 1.1", off=True, win=_win_old_tls),
    ("Obsolete ciphers", "rc4"): _web_clue("1.0.2", "RC4", off=True),
    ("Obsolete ciphers", "3des"): _web_clue("1.0.2", "3DES", off=True, win=_win_3des),
    ("Secure renegotiation", "insecure"): _no_reneg,
    ("Extended master secret", "missing"): _web_clue("1.0.2", "the extended master secret"),
    ("TLS 1.2 SHA-1 signatures", "accepted"): _web_clue("1.1.1", "SHA-1 signatures", off=True),
    ("Post-quantum key exchange", "not_offered"): _web_clue("3.4", "post-quantum key exchange"),
    ("Post-quantum key exchange", "not_offered_p256"): _web_clue("3.4", "post-quantum key exchange"),
    ("Post-quantum key exchange", "not_offered_x25519"): _web_clue("3.4", "post-quantum key exchange"),
    ("HPKP absent", "hpkp"): lambda r: (
        "The last browser to support this header dropped it on January 7, 2020, so it was probably set "
        "up before then and not looked at since."),
    ("Certificate signature", "weak_signature"): lambda r: _SHA1_CERT,
    ("Mail server certificate key", "weak_signature"): lambda r: _SHA1_CERT,
    ("STARTTLS-MX", "tls_1_2"): _mail_clue("1.1.0", "TLS 1.3", _mx_with("TLSv1.2"), win=_win_no_tls13),
    ("STARTTLS-MX", "tls_legacy"): _mail_clue("1.0.0", "TLS 1.2", _mx_with("TLSv1", "TLSv1.0", "TLSv1.1"),
                                                win=_win_no_tls12),
    ("Mail server legacy TLS", "accepted"): _mail_weak,
}

CLUE_CHECKS = frozenset(label for label, _outcome in _CLUES)


def clue(label, outcome, results):
    """The note for one finding, or None."""
    build = _CLUES.get((label, outcome))
    return build(results) if build else None
