"""vendor_audit.web.example — the example report at /learn/example-report.

A made-up vendor, sample-vendor.example (RFC 2606 reserves .example, so it
can never be a real site), with a typical mix: mostly sound, a handful of
gaps, one end-of-life runtime.

WHY IT STAYS CURRENT
--------------------
This module holds only raw check results: the same dict a real audit
returns. Ratings, wording, explanations and layout are never stored here;
every request runs these results through assess_results(), the rubric and
the renderers, exactly as for a live audit. A change to the rubric or the
report text shows up here on the next page load.

Dates are worked out from the time of the request (certificate 30 days
into a 90-day life, security.txt expiring in 200 days), so nothing ages.
The end-of-life runtime is PHP 7.4, which will never return to support.

tests/test_example.py fails the build when a check in rubric.json is
neither rated from these results nor listed in NOT_RATED with a reason,
and when a check in NOT_RATED is in fact rated. Adding or reshaping a
check therefore means adding its data here, or saying why it can't apply.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .. import audit_checks as ac
from .. import audit_txt_report
from ..report import Report

DOMAIN = "sample-vendor.example"
PATH = "/learn/example-report"
FILENAME = "vendor-audit-example-report"

# Checks that only apply when something this vendor doesn't have is in
# place. Every other check in rubric.json must be rated from results().
NOT_RATED = {
    "Nameserver addresses at the registry": "its nameservers are a DNS provider's, not named under the domain",
    "Proxy in front of IIS": "only rated when the Server header names Microsoft IIS; this vendor's names nginx",
    "Redirecting domain certificate": "only rated when the domain redirects to another one; this vendor's doesn't",
    "DMARC failure reports": "only rated when ruf= is set; this vendor asks for aggregate reports only",
    "DNSSEC signature expiry": "only rated for a DNSSEC-signed zone; this vendor's isn't signed",
    "DNSSEC RSA key size": "only rated for a DNSSEC-signed zone with an RSA key; this vendor's isn't signed",
    "DNSSEC CDS/CDNSKEY": "only rated when DNSSEC validates; this vendor's isn't signed",
    "DMARC np": "only rated when the subdomain policy is quarantine or reject; this vendor has sp=none",
    "CSP base-uri": "only rated when a Content-Security-Policy is published; this vendor has none",
    "CSP object-src": "only rated when a Content-Security-Policy is published; this vendor has none",
    "DMARC external reports": "only rated when DMARC reports go to another organization's domain",
    "DNSSEC TLD signed": "only listed when the TLD is unsigned",
    "DNSSEC algorithm": "only rated when the domain is DNSSEC signed",
    "DNSSEC DS digest": "only rated when the domain is DNSSEC signed",
    "MTA-STS max_age": "only rated when MTA-STS is published",
    "NSEC3 parameters": "only rated when the domain is DNSSEC signed",
    "MTA-STS policy MX match": "only rated when MTA-STS is published",
    "Null MX on no-mail domain": "only rated for a domain that receives no mail",
    "SSL Labs grade": "only rated by the command line version, with --ssl",
    "Encrypted Client Hello": "only rated when an HTTPS DNS record is published; this vendor has none",
    # 3.5.90
    "CSP form-action": "only rated when a Content-Security-Policy is published; this vendor has none",
    "CSP delivery": "only rated when a Content-Security-Policy is published; this vendor has none",
    "CSP Trusted Types": "only rated when a Content-Security-Policy is published; this vendor has none",  # 3.5.93
    "DNSSEC zone listing": "only rated when the domain is DNSSEC signed",
    "US .gov or locality domain": "only rated for a .gov name or one under a US state's part of .us",        # 4.1.29
    # 4.1.13
    "CSP nonce reuse": "only rated when the Content-Security-Policy uses a nonce; this vendor has no policy",
    "MTA-STS certificate names": "only rated when MTA-STS is published",
    "DANE record match": "only rated when a mail server has TLSA records; this vendor's don't",
    "Software updates": "only rated when the site shows the full version of an application its own makers update; this "
                        "vendor's shows none",                                                           # 4.1.62
    "Mail server software": "only listed when a mail server greets as Exchange Server on the domain's own servers",
}

_MX = {"mx1.mailhost.example": ("198.51.100.25", "2001:db8:25::1"),
       "mx2.mailhost.example": ("198.51.100.26", "2001:db8:25::2")}
_NS = ["ns1.dnshost.example", "ns2.dnshost.example", "ns3.dnshost.example"]


_TXT = ["v=spf1 include:_spf.mailhost.example include:send.newsletter.example ~all",
        "google-site-verification=3fQ9example7Zk2Lw8", "MS=ms48210357"]


# 4.1.35: the six lookups of the SPF record, and what each name publishes.
_SPF_NAMES = {
    "_spf.mailhost.example": "v=spf1 include:_spf1.mailhost.example include:_spf2.mailhost.example include:_spf3.mailhost.example ~all",
    "_spf1.mailhost.example": "v=spf1 ip4:198.51.100.0/25 ~all", "_spf2.mailhost.example": "v=spf1 ip4:198.51.100.128/25 ~all",
    "_spf3.mailhost.example": "v=spf1 ip4:203.0.113.0/26 ~all",
    "send.newsletter.example": "v=spf1 include:_netblocks.newsletter.example ~all",
    "_netblocks.newsletter.example": "v=spf1 ip4:203.0.113.64/28 ~all"}


def _spf_node(name, lookups, ipv4, *children):
    return {"term": f"include:{name}", "lookups": lookups, "note": None, "children": list(children), "ipv4": ipv4}


_SPF_TREE = [
    _spf_node("_spf.mailhost.example", 4, 0, _spf_node("_spf1.mailhost.example", 1, 128),
              _spf_node("_spf2.mailhost.example", 1, 128), _spf_node("_spf3.mailhost.example", 1, 64)),
    _spf_node("send.newsletter.example", 2, 0, _spf_node("_netblocks.newsletter.example", 1, 16))]


def _day(dt):
    return dt.strftime("%Y-%m-%d")


def results(now: datetime | None = None) -> dict:
    """The raw audit results for the example vendor, dated relative to `now`."""
    now = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    d = DOMAIN
    issued, expires = now - timedelta(days=30), now + timedelta(days=60)
    serial = int((now - timedelta(days=12)).strftime("%Y%m%d") + "01")
    sh = {
        "server": "Apache", "x_powered_by": "PHP/7.4.33", "http3_advertised": False,
        "x_content_type": "nosniff", "x_frame_options": "SAMEORIGIN", "referrer_policy": None,
        "permissions_policy": None, "coop": None, "corp": None,
        "cookies": [{"name": "PHPSESSID", "secure": True, "httponly": True, "samesite": None, "path": "/",
                     "domain": None, "infra": False, "issues": ["missing_samesite"]},
                    {"name": "__Host-csrf", "secure": True, "httponly": True, "samesite": "Lax", "path": "/",
                     "domain": None, "infra": False, "issues": []}],
        "stack": ["PHP", "WordPress"], "csp": None, "csp_report_only": None, "csp_quality": "missing",
        "public_key_pins": None, "expect_ct": None,
        "cache_control": "no-store, no-cache, must-revalidate", "expires": "Thu, 19 Nov 1981 08:52:00 GMT",
        # 3.5.60
        "status_code": 200, "final_url": f"https://{DOMAIN}/", "content_type": "text/html; charset=UTF-8", "content_encoding": None, "body_bytes": 61234,
        # 3.5.62
        "debug_headers": {}, "obsolete_csp_headers": {}, "integrity_policy": None, "charset": "utf-8", "charset_source": "Content-Type header",
    }
    tls = {
        "error": None, "version": "TLSv1.3", "cert_names_match": True,
        "host": f"{DOMAIN}:443", "address": "192.0.2.80",                      # 3.5.68
        "cert_issued": _day(issued), "cert_expires": _day(expires), "cert_lifetime_days": 90,
        "cert_remaining_pct": 66.7, "cert_remaining_seconds": 60 * 86400, "chain_status": "complete",
        "cert_key_type": "EC", "cert_key_bits": 256, "cert_key_curve": "P-256", "cert_sig_alg": "ecdsa-with-SHA384",
        # 3.5.65
        "ca_keys": [{"name": "R12", "key": "RSA 2048-bit", "curve": None},
                    {"name": "ISRG Root X1", "key": "RSA 4096-bit", "curve": None}],
        "cert_checked": "DV", "cert_uses": ["server"], "cert_crl": ["r12.c.lencr.org"],       # 4.1.52
        "cert_issuer": "R12",
        "cert_aki": "00B529F22D8E6F31E89B4CAD783EFADCE90CD1D2",      # Let's Encrypt R12 (CCADB)
        # 3.5.90: the names, and the root for the Chrome Root Store check (ISRG Root X1).
        "cert_san_names": [d, f"www.{d}"],
        "chain_root_sha256": "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6",
        "chain_root_name": "ISRG Root X1", "chain_key_ids": [],
        # 4.1.21
        "cipher": "TLS_AES_128_GCM_SHA256", "cert_serial": "04A1B2C3D4E5F60718293A4B5C6D7E8F9012",
        "cert_sha256": "5E1D9C0B7A3F4826" * 4,
        "chain_sent": [f"{d}, issued by R12", "R12, issued by ISRG Root X1"], "chain_sent_count": 2,
        "chain_verified": [f"{d}, issued by R12", "R12, issued by ISRG Root X1", "ISRG Root X1, issued by ISRG Root X1"],
        "chain_verified_count": 3,
        "cert_earliest_sct": issued.strftime("%Y-%m-%dT%H:%M:%SZ"), "cert_sct_logs": 2,
    }
    # 3.5.74: the fields the real check returns, so the card shows them.
    error_page = {"outcome": "custom_404", "status": 404, "detected": None, "version": None, "banner": None,
                  "probe_url": f"https://{d}/vendor-audit-probe-3f9c2a71b0d44e1e", "error": None}
    today = _day(now)
    r = {
        # ── Email ──
        "spf": {"status": "softfail",
                "record": "v=spf1 include:_spf.mailhost.example include:send.newsletter.example ~all",
                "lookup_count": 6, "record_count": 1, "void_lookups": 0, "uses_ptr": False,
                "missing_includes": [], "syntax_errors": [],
                "lookup_tree": _SPF_TREE, "ipv4_addresses": 336,                         # 4.1.35
                # 4.1.21: every TXT record at the name, and the size of the answer they make.
                "txt_records": _TXT, "txt_size": ac.txt_answer_size(d, _TXT)},
        "dmarc": {"present": True, "policy": "quarantine", "pct": None, "sp": "none", "ruf": [],
                  "rua": [f"mailto:dmarc@{d}"], "record_count": 1, "inherited_from": None,
                  "bad_tags": [], "rua_valid": True,
                  "record": f"v=DMARC1; p=quarantine; sp=none; rua=mailto:dmarc@{d}", "rua_external": [],
                  "adkim": "r", "aspf": "r"},
        "dkim": {"checked": ["selector1", "selector2", "google", "default"], "found": ["selector1"],
                 "worst_strength": "good",
                 "keys": {"selector1": {"algorithm": "rsa", "bits": 2048, "strength": "good", "fault": "none",
                                        "testing": False, "hashes": None}}},
        "mx": {"entries": [{"priority": 10, "host": h} for h in _MX], "null_mx": False,
               "mx_targets_ip": [], "mx_targets_cname": [],
               "mx_hosts": {h: {"v4": [a4], "v6": [a6], "resolves": True,
                                "ptr": [{"address": a4, "name": h, "confirmed": True}]}
                            for h, (a4, a6) in _MX.items()}},
        "mta_sts": {"present": False},
        "tls_rpt": {"present": False},
        "bimi": {"present": False},
        "dane": {"mx_count": 2, "with_tlsa": []},
        "mail_srv": {"services": {
            "_submissions._tcp": [{"priority": 0, "weight": 1, "port": 465, "target": "smtp.mailhost.example"}],
            "_imaps._tcp": [{"priority": 0, "weight": 1, "port": 993, "target": "imap.mailhost.example"}]},
            "error": None},
        "starttls_mx": {"mx_count": 2, "results": {
            h: {"error": None, "tls_version": "TLSv1.3", "cert_subject": h, "cert_issuer": "Example CA R3",
                "cert_expires": _day(now + timedelta(days=41)), "cert_lifetime_days": 90,
                "cert_verified": True, "cert_verify_reason": None, "cert_remaining_pct": 45.6,
                "auth_before_tls": [],
                # 3.5.90
                "banner": f"220 {h} ESMTP Postfix",
                # 4.1.21
                "session": [f"server: 220 {h} ESMTP Postfix", "audit: EHLO",
                            f"server: 250 {h} | PIPELINING | SIZE 52428800 | STARTTLS | 8BITMIME", "audit: STARTTLS",
                            "TLS handshake completed: TLSv1.3, TLS_AES_256_GCM_SHA384"],
                "cert_key_type": "RSA", "cert_key_bits": 2048, "cert_key_fault": "none",
                "cert_sig_alg": "sha256WithRSAEncryption"}
            for h in _MX}},
        "mx_weak_tls": {"results": {h: {"legacy": "refused", "legacy_version": None, "obsolete": "refused",
                                        "obsolete_suite": None, "pq": "not_offered", "pq_group": None}  # 4.1.61
                                    for h in _MX}},                                      # 3.5.90
        "unregistered_domains": {"checked": ["mailhost.example", "dnshost.example"], "missing": {},
                                 "unknown": []},                                         # 3.5.90
        # ── DNS ──
        "dnssec": {"tld": {"signed": True, "tld": "example"}, "domain": {"dnskey": False, "ad_flag": False}},
        "caa": {"present": True, "records": ['0 issue "letsencrypt.org"'], "issue": ["letsencrypt.org"],
                "issue_wild": [], "iodef": []},
        "ns_soa": {"nameservers": _NS, "ns_count": 3,
                   "soa": {"primary": _NS[0], "admin": f"hostmaster.{d}", "serial": serial, "refresh": 7200,
                           "retry": 3600, "expire": 1209600, "minimum": 3600}},
        "ns_health": {"probed": 3, "lame_ns": [], "open_resolver_ns": [], "unprobed": [], "ns_list": _NS,
                      "versions": {}, "ns_sets": {h: _NS for h in _NS}, "serials": {h: serial for h in _NS},
                      "tcp": {h: True for h in _NS}, "edns": {h: "ok" for h in _NS}, "soa_sigs": {}, "ns_cname": {},
                      "soa_ttls": {h: 3600 for h in _NS}, "ttls_asked": True,
                      "ttls": [{"name": n, "type": t, "ttl": 3600} for n, t in
                               ((d, "A"), (d, "AAAA"), (d, "MX"), (f"www.{d}", "A"), (f"www.{d}", "AAAA"))],
                      "parent": {"zone": "example", "server": "a.nic.example", "ns": _NS}, "error": None},
        "dangling_cname": {"names": {d: {"chain": [], "end": "ok"}, f"www.{d}": {"chain": [], "end": "ok"}},
                           "dangling": []},
        "infra_routing": {
            "ns": {"hosts": {h: {"v4": [f"203.0.113.{i + 1}"], "v6": [f"2001:db8:53::{i + 1}"]}
                             for i, h in enumerate(_NS)},
                   "lookups": [{"host": h, "address": f"203.0.113.{i + 1}", "prefix": "203.0.113.0/24",
                                "asn": 64500 + i, "rpki_status": "valid", "error": None}
                               for i, h in enumerate(_NS)],
                   "error": None},
            "mx": {"hosts": {h: {"v4": [a4], "v6": [a6]} for h, (a4, a6) in _MX.items()},
                   "lookups": [{"host": h, "address": a4, "prefix": "198.51.100.0/24", "asn": 64510,
                                "rpki_status": "valid", "error": None} for h, (a4, _a6) in _MX.items()],
                   "error": None}},
        # ── Routing ──
        "ip_routing": {
            "v4": {"address": "192.0.2.80", "prefix": "192.0.2.0/24", "asn": 64496, "asn_name": "SAMPLE-HOSTING",
                   "rpki_status": "valid", "irr_in_ris": True, "error": None,
                   "roas": [{"prefix": "192.0.2.0/24", "max_length": 24, "origin": "64496"}]},     # 3.5.87
            "v6": {"address": "2001:db8:80::10", "prefix": "2001:db8::/32", "asn": 64496,
                   "asn_name": "SAMPLE-HOSTING", "rpki_status": "not-found", "irr_in_ris": True, "error": None}},
        # ── TLS ──
        "tls": tls,
        "tls_legacy": {"tls1_0": "refused", "tls1_1": "refused", "static_rsa": "refused", "static_ecdh": "refused",
                       "null_cipher": "refused",
                       "rc4": "refused", "des3": "refused", "cbc": "accepted",
                       "cbc_suite": "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "pq": "not_offered",
                       "classic": "chosen", "classic_group": "X25519", "reneg": "secure",
                       "dhe": "refused",                                                 # 3.5.90
                       "ems": "yes", "sha1_sig": "refused"},                              # 4.1.13
        "cert_variant": {"outcome": "covers", "host": f"www.{d}", "names": [d, f"www.{d}"], "missing": [],
                         "issuer": "R12", "not_after": f"{(now + timedelta(days=60)):%Y-%m-%d}T00:00:00Z",
                         "sha256": "5E1D9C0B7A3F48265E1D9C0B7A3F48265E1D9C0B7A3F48265E1D9C0B7A3F4826",   # 4.1.59
                         "error": None},                                                 # 4.1.23
        "hsts": {"present": True, "header": "max-age=31536000", "max_age": 31536000, "includes_subdomains": False,
                 "preload_directive": False, "preloaded": False, "preload_status": "unknown",
                 "preload_list_date": ac.HSTS_PRELOAD["_generated_on"]},
        # ── HTTP ──
        "http_redirect": {"status": "https_only", "start_host": d, "first_hop_url": f"https://{d}/",
                          "final_url": f"https://{d}/", "redirect_codes": [302],
                          "redirect_hops": [f"302: http://{d} → https://{d}/"]},
        # 3.5.87: the www form also redirects to HTTPS.
        "http_redirect_other": {"status": "https_only", "host": f"www.{d}", "resolves": True,
                                "start_host": f"www.{d}", "first_hop_url": f"https://www.{d}/",
                                "final_url": f"https://www.{d}/", "status_code": 301, "redirect_codes": [301],
                                "detail": f"http:// redirects to HTTPS (https://www.{d}/)"},
        "private_addrs": {"names": {d: ["198.51.100.20"], f"www.{d}": ["198.51.100.20"]}, "private": [], "error": None},
        "redirect": {"redirected": False, "original": d, "final": d, "first_hop_url": f"https://{d}/",
                     "elapsed_ms": 214.0},                                           # 4.1.35
        "www_apex_unified": {"outcome": "unified", "apex_host": d, "www_host": f"www.{d}",
                             "apex_resolves": True, "www_resolves": True,
                             # 3.5.86: www redirects to the apex, with its own HSTS header
                             "apex_final": d, "www_final": d, "apex_final_https": True, "www_final_https": True,
                             "apex_first_hsts": "max-age=31536000", "www_first_hsts": "max-age=31536000"},
        "http_version": {"version": "HTTP/2"},
        # 3.5.73
        "connection_reliability": {"requests": 14, "dropped": 0, "hosts": [d, f"www.{d}"], "failed": [],
                                   "failed_by_label": [], "status": "ok"},
        "https_rr": {"present": False, "records": [], "alpn": [], "ech": False, "error": None},
        "wildcard_dns": {"wildcard": False, "name": f"va-3f9c2a71b0d4.{d}", "addresses": [], "error": None},
        # ── Website ──
        "server_header": sh,
        "csp_analysis": {"present": False, "script_src_outcome": "missing", "frame_ancestors_outcome": "missing"},
        "security_txt": {"present": True, "contact": [f"mailto:security@{d}"], "policy": None, "error": None,
                         "expires": (now + timedelta(days=200)).strftime("%Y-%m-%dT00:00:00Z"), "expired": False,
                         "found_at": f"https://{d}/.well-known/security.txt",
                         "final_url": f"https://{d}/.well-known/security.txt",
                         "canonical": [f"https://{d}/.well-known/security.txt"]},
        "error_page": error_page,
        "change_password": {"outcome": "missing", "status": 404, "location": None,
                            "url": f"https://{d}/.well-known/change-password",
                            "control_status": 404, "control_location": None, "error": None},
        "gpc": {"outcome": "missing", "status": 404, "gpc": None, "error": None},          # 3.5.67
        "cors": {"outcome": "no_cors", "details": {"acao_same_origin_probe": None, "acao_attacker_probe": None,
                                                   "acac_same_origin_probe": None, "acac_attacker_probe": None}},
        "clock": {"outcome": "in_sync", "skew_seconds": 0.4, "server_time": now.strftime("%Y-%m-%d %H:%M:%S UTC")},
        "page_signals": {"parsed": True, "sri_outcome": "external_without_sri", "mixed_outcome": "none",
                         "plugins": [], "private_refs": [], "private_refs_total": 0, "file_listing": None,       # 4.1.79
                         # 4.1.35
                         "body_bytes": 61234, "scripts_total": 7, "stylesheets_total": 3, "iframe_count": 1,
                         "third_party_origins": ["cdn.jsdelivr.net", "www.googletagmanager.com", "www.youtube.com"],
                         "external": [
                             {"url": "https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js", "kind": "script",
                              "integrity": False},
                             {"url": "https://www.googletagmanager.com/gtag/js?id=G-EXAMPLE", "kind": "script", "integrity": False},
                             {"url": "https://www.youtube.com/embed/abc123", "kind": "frame", "integrity": None}],
                         # 3.5.68: the counts and URLs behind the SRI rating
                         "external_scripts": 2, "external_styles": 0, "sri_protected": 0, "sri_external_total": 2,
                         "sri_missing": ["https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js",
                                         "https://www.googletagmanager.com/gtag/js?id=G-EXAMPLE"],
                         "third_party_script_origins": ["cdn.jsdelivr.net", "www.googletagmanager.com"],
                         "external_urls": ["https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js",
                                           "https://www.googletagmanager.com/gtag/js?id=G-EXAMPLE"],      # 4.1.21
                         # 4.1.52
                         "seen": {"own_sites": [[f"app.{d}", 3], [f"status.{d}", 1]],
                                  "other_sites": [["www.example.org", 2], ["partner.example.net", 1]], "other_sites_total": 2,
                                  "profiles": [["LinkedIn", "linkedin.com/company/sample-vendor-example"]],
                                  "inline_services": [["Google Analytics or Ads", "Visitor statistics and ads", ["G-EXAMPLE"]]],
                                  "forms": [[d, "/login", "POST", True, 1]], "description": "Payroll for small teams.",
                                  "site_name": "Sample Vendor", "organization": "Sample Vendor, Inc.", "languages": [],
                                  "feeds": 1, "copyright_year": now.year,
                                  # 4.1.59
                                  "tags": [["Google", "Search Console and other Google tools", "google-site-verification"]],
                                  "early_sites": ["fonts.gstatic.com", "www.googletagmanager.com"],
                                  "image_sites": [["images.example.net", 3]]},
                         # 3.5.35
                         "forms_total": 1, "forms_https_page": True, "forms_http_action": [],
                         "a11y": {"html_lang_set": True, "html_lang": "en", "images_total": 12,
                                  "images_missing_alt": 2, "inputs_total": 3, "inputs_unlabeled": 0,
                                  "viewport": "width=device-width, initial-scale=1, maximum-scale=1",
                                  "viewport_blocks_zoom": True,
                                  "title_set": True, "title": "Sample Vendor — Payroll for small teams",
                                  "privacy_link": "/privacy-policy/",
                                  # 3.5.67
                                  "links_total": 34, "empty_links": 1, "buttons_total": 5, "empty_buttons": 0,
                                  "iframes_shown": 1, "iframes_untitled": 1, "h1_count": 1,
                                  "password_forms": [{"method": "post", "action": "/login", "post_button": False}],
                                  "password_fields": 1, "paste_blocked": [],           # 3.5.90
                                  # 4.1.74
                                  "html_lang_valid": True, "refresh_after": None, "aria_used": True, "aria_broken": 0,
                                  "contact_fields": 2, "contact_fields_bare": 1, "main_shown": True, "skip_link": True,
                                  "accessibility_link": None,
                                  # 3.5.68
                                  "examples": {"images_no_alt": ["/img/team-photo.jpg", "/img/office.jpg"],
                                               "inputs_unlabeled": [], "links_unnamed": ["https://twitter.com/samplevendor"],
                                               "buttons_unnamed": [], "aria_broken": [],
                                               "contact_fields_bare": ['<input type="email" name="email">'],
                                               "iframes_untitled": ["https://www.youtube.com/embed/abc123"]}}},
        "script_domains": {"checked": ["googletagmanager.com", "jsdelivr.net"], "untrusted": [],
                           "missing": [], "unknown": [],
                           "uses": {"googletagmanager.com": "script", "jsdelivr.net": "script"}},
        "site_files": {"files": [{"file": f"https://{d}/assets/app.min.js", "kind": "script", "map": None}],          # 4.1.70
                       "not_read": [], "libraries": []},
        "source_maps": {"checked": [f"https://{d}/assets/app.min.js"], "maps": [], "errors": []},   # 3.5.90
        # End-of-life: judged live against the bundled end-of-life data.
        "os_eol": ac.check_os_eol("Apache", tls, today=today),
        "tech_eol": ac.check_tech_eol(sh, error_page, today=today),
        "versioned_libs": ac.check_versioned_libraries(
            '<script src="/wp-includes/js/jquery/jquery-3.7.1.min.js"></script>'),
        "_scan": {"deep": True, "version": ac.__version__},
    }
    r["transcript"] = _transcript(r, now)
    return r


def _transcript(r, now):
    """4.1.21: what the audit asked and what came back, telling the same story
    as the results `r`."""
    d, www = DOMAIN, f"www.{DOMAIN}"
    date = now.strftime("%a, %d %b %Y %H:%M:%S GMT")
    nx = {"error": "NXDOMAIN"}

    def q(name, rtype, *answers, **more):
        return {"name": name, "type": rtype, "answers": list(answers), **more}

    soa = r["ns_soa"]["soa"]
    soa_text = (f'{soa["primary"]}. {soa["admin"]}. {soa["serial"]} {soa["refresh"]} {soa["retry"]} '
                f'{soa["expire"]} {soa["minimum"]}')
    v4, v6 = r["ip_routing"]["v4"]["address"], r["ip_routing"]["v6"]["address"]
    dns = [q(d, "TXT", *r["spf"]["txt_records"]),
           *(q(name, "TXT", record) for name, record in _SPF_NAMES.items()),
           q(f"_dmarc.{d}", "TXT", r["dmarc"]["record"]), q(d, "MX", *(f"10 {h}." for h in _MX)),
           q(f"_mta-sts.{d}", "TXT", **nx), q(f"_smtp._tls.{d}", "TXT", **nx), q(f"default._bimi.{d}", "TXT", **nx),
           q(f"selector1._domainkey.{d}", "TXT", "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAexample"),
           q(f"_submissions._tcp.{d}", "SRV", "0 1 465 smtp.mailhost.example."),
           q(f"_imaps._tcp.{d}", "SRV", "0 1 993 imap.mailhost.example."),
           q(d, "CAA", *r["caa"]["records"]), q(d, "NS", *(f"{h}." for h in _NS)), q(d, "SOA", soa_text),
           q(d, "A", v4), q(d, "AAAA", v6), q(www, "A", v4), q(www, "AAAA", v6), q(d, "HTTPS"),
           q(d, "CNAME"), q(www, "CNAME"), q(d, "DNSKEY"), q(d, "DS"),
           q("example", "DNSKEY, DNSSEC asked for", "status: NOERROR; flags: qr rd ra ad; EDNS version 0",
             "example DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ=="),
           q(d, "SOA, DNSSEC asked for", "status: NOERROR; flags: qr rd ra; EDNS version 0", f"{d} SOA {soa_text}"),
           q(r["wildcard_dns"]["name"], "A", **nx), q(r["wildcard_dns"]["name"], "AAAA", **nx)]
    dns += [q(n, "NS", *a) for n, a in (("mailhost.example", _NS[:2]), ("dnshost.example", _NS[:2]))]
    for h, (a4, a6) in _MX.items():
        dns += [q(h, "A", a4), q(h, "AAAA", a6), q(f"_25._tcp.{h}", "TLSA", **nx),
                q(".".join(reversed(a4.split("."))) + ".in-addr.arpa", "PTR", f"{h}.")]
    ns_lines = [f"{d} NS {h}." for h in _NS]
    dns.append(q(d, "NS", "status: NOERROR; flags: qr; no EDNS", *(f"authority: {x}" for x in ns_lines),
                 server="a.nic.example (192.0.2.53)"))
    for i, h in enumerate(_NS):
        server = f"{h} (203.0.113.{i + 1})"
        ok = "status: NOERROR; flags: qr aa; "
        dns += [q(h, "AAAA", f"2001:db8:53::{i + 1}"), q(h, "CNAME"),
                q(d, "NS", ok + "no EDNS", *ns_lines, server=server),
                q(d, "SOA, DNSSEC asked for", ok + "EDNS version 0", f"{d} SOA {soa_text}", server=server),
                q(d, "SOA, over TCP", ok + "no EDNS", f"{d} SOA {soa_text}", server=server),
                q(d, "SOA, EDNS version 0", ok + "EDNS version 0", f"{d} SOA {soa_text}", server=server),
                q(d, "SOA, EDNS version 1", "status: BADVERS; flags: qr; EDNS version 0", server=server),
                *([q(x["name"], f'{x["type"]}, {ac.TTL_NOTE}', ok + "no EDNS",
                     *(f'{x["name"]} {x["ttl"]} {x["type"]} {a}' for a in
                       ([f"10 {m}." for m in _MX] if x["type"] == "MX" else [v4 if x["type"] == "A" else v6])), server=server)
                   for x in r["ns_health"]["ttls"]] if i == 0 else []),
                q("cloudflare.com", "A, recursion asked for", "status: REFUSED; flags: qr rd; no EDNS", server=server)]

    def get(url, status, *headers, body=None, **more):
        e = {"url": url, "method": "GET", "status": status, "version": "HTTP/2" if url.startswith("https:") else "HTTP/1.1",
             "headers": [["date", date], ["server", "Apache"], *(list(h) for h in headers)], **more}
        return {**e, "body": body} if body else e

    sh, html = r["server_header"], ("content-type", "text/html; charset=UTF-8")
    not_found = "<!doctype html><html><head><title>Page not found</title></head>…"
    home = [("x-powered-by", sh["x_powered_by"]), ("x-content-type-options", "nosniff"),
            ("x-frame-options", "SAMEORIGIN"), ("strict-transport-security", r["hsts"]["header"]),
            ("cache-control", sh["cache_control"]), ("expires", sh["expires"]),
            ("set-cookie", "PHPSESSID=(value left out); path=/; secure; HttpOnly"),
            ("set-cookie", "__Host-csrf=(value left out); path=/; secure; HttpOnly; SameSite=Lax"), html]
    http = [get(f"https://{d}", 200, *home),
            get(f"http://{d}", 302, ("location", f"https://{d}/"), ("content-length", "0")),
            get(f"http://{www}", 301, ("location", f"https://{www}/"), ("content-length", "0")),
            get(f"https://{www}", 301, ("location", f"https://{d}/"), ("strict-transport-security", r["hsts"]["header"])),
            get(f"https://{d}/", 200, html, sent={"Origin": f"https://{d}"}),
            get(r["security_txt"]["found_at"], 200, ("content-type", "text/plain"),
                body="\n".join([f'Contact: {r["security_txt"]["contact"][0]}', f'Expires: {r["security_txt"]["expires"]}',
                                f'Canonical: {r["security_txt"]["canonical"][0]}'])),
            get(r["error_page"]["probe_url"], 404, html, body=not_found),
            get(r["change_password"]["url"], 404, html, body=not_found),
            get(f"https://{d}/.well-known/vendor-audit-no-such-resource-3f9c2a71", 404, html, body=not_found),
            get(f"https://{d}/.well-known/gpc.json", 404, html, body=not_found)]
    from ..audit_checks import TLS_OFFERS
    refused = "alert 40 (handshake_failure)"
    replies = {"tls1_0": "alert protocol version", "tls1_1": "alert protocol version", "static_rsa": refused, "static_ecdh": refused,
               "null_cipher": refused, "rc4": refused, "des3": refused, "dhe": refused, "sha1_sig": refused, "pq": refused,
               "cbc": "ServerHello: TLSv1.2, " + r["tls_legacy"]["cbc_suite"],
               "classic": "HelloRetryRequest: TLSv1.3, TLS_AES_128_GCM_SHA256, key exchange X25519",
               "reneg": "ServerHello: TLSv1.2, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, "
                        "with renegotiation_info and extended_master_secret"}
    tls = [{"host": f"{d}:443", "offered": TLS_OFFERS[k], "reply": v} for k, v in replies.items()]
    tls += [{"host": f"{h}:25", "offered": o, "reply": "handshake refused"} for h in _MX
            for o in ("TLS 1.0 and 1.1 only, after STARTTLS", "only RC4 and 3DES cipher suites, after STARTTLS")]
    tls += [{"host": f"{h}:25", "offered": "TLS 1.3 with only post-quantum key exchange, after STARTTLS",
             "reply": "alert 40 (handshake_failure)"} for h in _MX]                       # 4.1.61
    tls.append({"host": f"{www}:443", "offered": "TLS 1.2 and 1.3, as a browser does",
                "reply": f"TLSv1.3, a certificate for {d}, {www}"})
    return {"domain": d, "site": d, "dns": dns, "http": http, "tls": tls}


def envelope(now: datetime | None = None) -> dict:
    """The audit envelope render_html.render_result() takes."""
    now = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    return {"ok": True, "domain": DOMAIN, "audit_domain": DOMAIN, "results": results(now),
            "timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "duration_ms": 8240, "example": True}


MARKDOWN_NOTE = (f"> **Example report:** {DOMAIN} is a fictional vendor and these results are made up. "
                 "The ratings and wording are the live ones, produced by the same code as a real audit.")


def markdown(now: datetime | None = None) -> str:
    """The text report (.md) for the example, with a note under the title."""
    env = envelope(now)
    md = audit_txt_report.markdown_report(Report(DOMAIN, DOMAIN, env["results"], env["timestamp"]))
    head, sep, rest = md.partition("\n\n")
    first, sep2, rest2 = rest.partition("\n\n")
    return f"{head}{sep}{first}\n\n{MARKDOWN_NOTE}{sep2}{rest2}"
