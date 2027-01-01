"""3.5.74: results that produce each rated result in the rubric.

Each fixture starts from the example report's results (web/example.py, the
fullest hand-built set) or the test sample, and changes what that result
needs. tests/test_evidence.py rates every fixture and checks that the card
for the target result shows what the audit found.
"""
import copy
import time

from vendor_audit.web import example


def base():
    r = copy.deepcopy(example.results())
    del r["transcript"]            # 4.1.21: it tells the example's answers, not a fixture's
    return r


def _set(path, value):
    """A fixture that sets results[a][b]... = value."""
    def f(r):
        d = r
        for k in path[:-1]:
            d = d.setdefault(k, {})
        d[path[-1]] = value
        return r
    return f


def _merge(key, **fields):
    def f(r):
        r[key] = {**(r.get(key) or {}), **fields}
        return r
    return f


def _csp(header, **fields):
    """The CSP header in server_header, and csp_analysis's outcomes."""
    def f(r):
        # 3.7.1: csp_quality as check_server_header sets it for this header.
        quality = "present"
        for d in header.lower().split(";"):
            t = d.split()
            if t and t[0] == "default-src" and "*" in t[1:]:
                quality = "permissive"
        r["server_header"] = {**r.get("server_header", {}), "csp": header, "csp_quality": quality}
        r["csp_analysis"] = {**(r.get("csp_analysis") or {}), "present": True, **fields}
        return r
    return f


def _merge_mx(host, **fields):
    """3.5.90: fields of one mail server's STARTTLS result."""
    def f(r):
        res = r["starttls_mx"]["results"]
        res[host] = {**res.get(host, {}), **fields}
        return r
    return f


def _cookie(name, **fields):
    """3.5.96: one cookie as check_server_header reports it."""
    return {"name": name, "secure": True, "httponly": True, "samesite": "Lax", "path": "/",
            "domain": None, "infra": False, "issues": [], **fields}


def _all(*fns):
    def f(r):
        for fn in fns:
            r = fn(r)
        return r
    return f


def _real_csp(header):
    """4.1.13: a CSP header with the analysis the real code makes of it."""
    from vendor_audit.audit_checks import analyze_csp
    return _all(_csp(header), _set(("csp_analysis",), analyze_csp(header)))


def _sts_names(mode, name):
    """4.1.13: an MTA-STS policy, and mail server certificates for `name`."""
    return _all(_set(("mta_sts",), {"present": True, "record": "v=STSv1; id=1", "id": "1"}),
                _set(("mta_sts_policy",), {"fetched": True, "mode": mode, "max_age": 1209600, "problems": [],
                                           "mx": ["*.mailhost.example"]}),
                _merge_mx("mx1.mailhost.example", cert_names=[name]),
                _merge_mx("mx2.mailhost.example", cert_names=[name]))


def _dane(signed, key):
    """4.1.13: a 3 1 1 TLSA record on both MX hosts, holding `key`; the
    servers' public key hashes to "aa…"."""
    hosts = ["mx1.mailhost.example", "mx2.mailhost.example"]
    digests = [{"0": ["cc" * 32, "cc" * 64], "1": ["aa" * 32, "aa" * 64]}]
    return _all(_merge("dane", mx_count=2, with_tlsa=hosts, without_tlsa=[], failed=[],
                       secure={h: signed for h in hosts}, records={h: [f"3 1 1 {key * 32}"] for h in hosts}),
                *(_merge_mx(h, cert_digests=digests) for h in hosts))



def _ttl(rtype, seconds):
    return {"name": "sample-vendor.example", "type": rtype, "ttl": seconds}



def _glue(address, old):
    n = "ns1.sample-vendor.example"
    return _all(_set(("ns_health", "parent", "glue"), {n: {"A": [address]}}), _set(("ns_health", "glue_own"), {n: {"A": ["192.0.2.53"]}}),
                _set(("ns_health", "glue_old"), old))


FIXTURES = {
    # ── Email ───────────────────────────────────────────────────────────────
    ("SPF policy", "no_all_mechanism"): _merge("spf", status="no_all_mechanism",
                                               record="v=spf1 include:_spf.mailhost.example"),
    ("SPF policy", "redirect_no_all"): _merge("spf", status="redirect_no_all",
                                              record="v=spf1 redirect=_spf.other.example"),
    ("SPF policy", "redirect_target_no_spf"): _merge("spf", status="redirect_target_no_spf",
                                                     record="v=spf1 redirect=_spf.gone.example"),
    ("DMARC failure reports", "own"): _merge("dmarc", ruf=["mailto:ruf@sample-vendor.example"], ruf_outside=[]),
    ("DMARC external reports", "authorized"): _merge(
        "dmarc", rua=["mailto:r@reports.example"],
        rua_external=[{"address": "mailto:r@reports.example", "domain": "reports.example", "authorized": True}]),
    ("DANE TLSA on MX", "all_mx"): _merge("dane", mx_count=2, with_tlsa=["mx1.mailhost.example",
                                                                        "mx2.mailhost.example"],
                                          without_tlsa=[]),
    # ── DNS ─────────────────────────────────────────────────────────────────
    ("Authoritative delegation", "some_lame"): _merge("ns_health", lame_ns=["ns3.dnshost.example"]),
    ("NS not open resolver", "some_open"): _merge("ns_health", open_resolver_ns=["ns2.dnshost.example"]),
    ("NS targets not CNAMEs", "cname_target"): _merge(
        "ns_health", ns_cname={"ns1.dnshost.example": "edge.dnsprovider.example"}),
    ("CAA records", "with_iodef"): _merge("caa", iodef=["mailto:security@sample-vendor.example"]),
    ("CAA account binding", "bound"): _merge(
        "caa", records=['0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/1"'],
        issue=["letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/1"]),
    ("DNSSEC", "chain_incomplete"): _all(_set(("dnssec", "domain", "dnskey"), True),
                                         _set(("dnssec", "domain", "ad_flag"), False)),
    **{("DNSSEC CDS/CDNSKEY", v): _all(_set(("dnssec", "domain", "dnskey"), True),
                                       _set(("dnssec", "domain", "ad_flag"), True),
                                       _set(("dnssec", "domain", "algorithms"), [13]),
                                       _set(("dnssec", "domain", "cds"), v))
       for v in ("delete", "published")},
    # ── Routing ─────────────────────────────────────────────────────────────
    ("IPv4 RPKI", "invalid"): _set(("ip_routing", "v4", "rpki_status"), "invalid"),
    ("IPv4 IRR/RIS", "not_in_ris"): _set(("ip_routing", "v4", "irr_in_ris"), False),
    ("IPv6 RPKI", "invalid"): _set(("ip_routing", "v6", "rpki_status"), "invalid"),
    ("IPv6 IRR/RIS", "not_in_ris"): _set(("ip_routing", "v6", "irr_in_ris"), False),
    # ── TLS ─────────────────────────────────────────────────────────────────
    **{("TLS connection", f"cert_{why}"): _merge(
        "tls", error="[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed", version=None,
        tls_cert_error=True, cert_error_reason=why,
        cert_failed_details={"subject_cn": "sample-vendor.example", "issuer_cn": "Example CA",
                             "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z"})
       for why in ("expired", "not_yet_valid", "self_signed", "untrusted")},
    ("TLS connection", "cert_error"): _merge(
        "tls", error="[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer",
        version=None, tls_cert_error=True, cert_error_reason=None),
    ("Cert chain completeness", "incomplete"): _merge(
        "tls", chain_status="incomplete", chain_sent_count=1, chain_verified_count=None,
        chain_missing="Example Public CA R3"),
    ("Legacy TLS disabled", "tls1_1_accepted"): _merge("tls_legacy", tls1_0="refused", tls1_1="accepted"),
    ("Legacy TLS disabled", "unprobed"): _merge("tls_legacy", tls1_0="unprobed", tls1_1="unprobed"),
    ("Forward secrecy", "null_cipher"): _merge("tls_legacy", null_cipher="accepted"),
    ("Forward secrecy", "unprobed"): _merge("tls_legacy", null_cipher="unprobed", static_rsa="unprobed"),
    ("Encrypted Client Hello", "offered"): _merge("https_rr", present=True, ech=True),
    ("HTTP version", "http3"): _merge("server_header", http3_advertised=True),
    ("Compression", "compressed"): _merge("server_header", status_code=200, content_type="text/html",
                                          body_bytes=40000, content_encoding="br"),
    ("Connection reliability", "some_dropped"): _merge(
        "connection_reliability", requests=14, dropped=4, status="some_dropped",
        failed_by_label=[{"label": "https://sample-vendor.example/", "text": "reset (3 times)"},
                         {"label": "TLS connection to sample-vendor.example", "text": "no answer (once)"}]),
    ("Connection reliability", "too_few"): _merge("connection_reliability", requests=4, dropped=0,
                                                  status="too_few", failed_by_label=[]),

    # ── Email (2) ───────────────────────────────────────────────────────────
    ("BIMI", "present"): _all(_merge("bimi", present=True, record="v=BIMI1; l=https://sample-vendor.example/logo.svg",
                                     has_logo=True, logo_url="https://sample-vendor.example/logo.svg"),
                              _merge("dmarc", policy="reject", sp=None)),
    ("BIMI", "declined"): _all(_merge("bimi", present=True, has_logo=False, has_vmc=False, selfassert=True,
                                      record="v=BIMI1; l=; a=;"), _merge("dmarc", policy="reject", sp=None)),
    ("BIMI", "malformed"): _all(_merge("bimi", present=True, has_logo=False, record="v=BIMI1; x=1"),
                                _merge("dmarc", policy="reject", sp=None)),
    ("TLS-RPT", "present"): _merge("tls_rpt", present=True, record="v=TLSRPTv1; rua=mailto:tlsrpt@sample-vendor.example",
                                   rua="mailto:tlsrpt@sample-vendor.example"),
    **{("DKIM key strength", ws): _merge("dkim", worst_strength=ws,
                                         keys={"selector1": {"algorithm": "rsa", "bits": None, "strength": ws,
                                                             "record": "v=DKIM1; k=rsa; p=MIIB"}})
       for ws in ("broken", "unparseable")},
    ("STARTTLS-MX", "no_starttls"): _set(("starttls_mx", "results"), {
        "mx1.mailhost.example": {"error": "mx1.mailhost.example does not advertise STARTTLS", "tls_version": None},
        "mx2.mailhost.example": {"error": "mx2.mailhost.example does not advertise STARTTLS", "tls_version": None}}),
    ("STARTTLS-MX", "tls_legacy"): _set(("starttls_mx", "results"), {
        "mx1.mailhost.example": {"error": None, "tls_version": "TLSv1", "cert_verified": True,
                                 "cert_subject": "mx1.mailhost.example", "cert_issuer": "Example CA R3"}}),
    ("Mail server certificates", "invalid_unenforced"): _all(
        _set(("starttls_mx", "results"), {"mx1.mailhost.example": {
            "error": None, "tls_version": "TLSv1.3", "cert_verified": False, "cert_error": "self-signed certificate",
            "cert_subject": "mx1.mailhost.example", "cert_issuer": "mx1.mailhost.example"}}),
        _merge("mta_sts", present=False)),
    ("Mail server certificates", "renewal_overdue"): _set(("starttls_mx", "results"), {"mx1.mailhost.example": {
        "error": None, "tls_version": "TLSv1.3", "cert_verified": True, "cert_remaining_pct": 3.0,
        "cert_subject": "mx1.mailhost.example", "cert_issuer": "Example CA R3", "cert_expires": "2026-12-10"}}),
    # 3.5.86
    ("TLS-RPT", "bad_address"): _merge("tls_rpt", present=True, record="v=TLSRPTv1; rua=tlsrpt@sample-vendor.example",
                                       rua="tlsrpt@sample-vendor.example"),
    ("Mail client settings", "starttls_only"): _merge("mail_srv", services={
        "_submission._tcp": [{"priority": 0, "weight": 1, "port": 587, "target": "mail.sample-vendor.example"}],
        "_imap._tcp": [{"priority": 0, "weight": 1, "port": 143, "target": "mail.sample-vendor.example"}]}),
    ("HSTS on www and apex", "missing"): _set(("www_apex_unified", "www_first_hsts"), ""),
    ("HSTS on www and apex", "covered"): _all(_set(("www_apex_unified", "www_first_hsts"), ""),
                                              _merge("hsts", includes_subdomains=True,
                                                     header="max-age=31536000; includeSubDomains")),
    # 3.5.88: both TLS tries reset, but the home page fetch got through.
    ("TLS connection", "intermittent"): _all(
        _merge("tls", error="[Errno 104] Connection reset by peer", version=None, tls_cert_error=False,
               host="sample-vendor.example:443", address="192.0.2.80", retried=True),
        _merge("redirect", final_url="https://sample-vendor.example/", error=None)),
    # 3.5.87
    ("DMARC testing mode", "testing"): _merge("dmarc", testing=True,
                                              record="v=DMARC1; p=reject; t=y; rua=mailto:dmarc@sample-vendor.example"),
    ("HTTP→HTTPS on www and apex", "http_available"): _merge(
        "http_redirect_other", status="http_available", final_url="http://www.sample-vendor.example",
        status_code=200, redirect_codes=None, detail="Page is accessible over plain HTTP "
        "(final: http://www.sample-vendor.example)"),
    ("HTTP→HTTPS on www and apex", "http_error"): _merge(
        "http_redirect_other", status="http_error", final_url="http://www.sample-vendor.example",
        status_code=403, redirect_codes=None, detail="http:// (port 80) answered 403, with no redirect to HTTPS"),
    ("ROA maxLength", "loose"): _set(("ip_routing", "v4", "roas"),
                                     [{"prefix": "192.0.2.0/23", "max_length": 25, "origin": "64496"}]),
    ("security.txt", "expires_far"): _merge("security_txt", expires="2030-01-01T00:00:00Z", expires_far=True),
    ("Mail server password login", "before_tls"): _set(("starttls_mx", "results", "mx1.mailhost.example",
                                                        "auth_before_tls"), ["LOGIN", "NTLM", "PLAIN"]),
    ("Mail servers on IPv6", "partial"): _set(("infra_routing", "mx", "hosts"), {
        "mx1.mailhost.example": {"v4": ["198.51.100.25"], "v6": ["2001:db8:25::1"]},
        "mx2.mailhost.example": {"v4": ["198.51.100.26"], "v6": []}}),
    # 4.1.54: one address read, the other not.
    ("Mail server RPKI", "valid_so_far"): _set(("infra_routing", "mx", "lookups"), [
        {"host": "mx1.mailhost.example", "address": "198.51.100.25", "prefix": "198.51.100.0/24", "asn": 64501,
         "rpki_status": "valid", "error": None},
        {"host": "mx2.mailhost.example", "address": "198.51.100.26", "prefix": None, "asn": None, "rpki_status": None,
         "error": "prefix-overview: The read operation timed out"}]),
    ("Nameserver RPKI", "valid_so_far"): _set(("infra_routing", "ns", "lookups"), [
        {"host": "ns1.dnshost.example", "address": "203.0.113.1", "prefix": "203.0.113.0/24", "asn": 64500,
         "rpki_status": "valid", "error": None},
        {"host": "ns2.dnshost.example", "address": "203.0.113.2", "prefix": None, "asn": None, "rpki_status": None,
         "error": "RIPEstat did not answer in time"}]),
    ("HTTP→HTTPS redirect", "redirecting_available"): _set(("http_redirect_typed",), {
        "status": "http_available", "start_host": "old-vendor.example", "final_url": "http://old-vendor.example",
        "status_code": 200, "detail": "Page is accessible over plain HTTP (final: http://old-vendor.example)"}),
    ("Mail server RPKI", "lookup_failed"): _set(("infra_routing", "mx", "lookups"), [
        {"host": "mx1.mailhost.example", "address": "198.51.100.25", "rpki_status": None,
         "error": "RIPEstat timed out"}]),
    # ── DNS (2) ─────────────────────────────────────────────────────────────
    ("Nameserver RPKI", "invalid"): _set(("infra_routing", "ns", "lookups"), [
        {"host": "ns1.dnshost.example", "address": "203.0.113.1", "prefix": "203.0.113.0/24", "asn": 64500,
         "rpki_status": "invalid", "error": None}]),
    ("Nameserver RPKI", "lookup_failed"): _set(("infra_routing", "ns", "lookups"), [
        {"host": "ns1.dnshost.example", "address": "203.0.113.1", "rpki_status": None, "error": "RIPEstat timed out"}]),
    ("Nameservers over TCP", "none"): _merge("ns_health", tcp={"ns1.dnshost.example": False,
                                                               "ns2.dnshost.example": False,
                                                               "ns3.dnshost.example": False}),
    ("DNSSEC RSA key size", "ok"): _all(_set(("dnssec", "domain", "dnskey"), True),
                                        _set(("dnssec", "domain", "algorithms"), [8]),
                                        _set(("dnssec", "domain", "rsa_bits"), [2048])),
    **{("NSEC3 parameters", o): _all(_set(("dnssec", "domain", "dnskey"), True),
                                     _set(("dnssec", "domain", "nsec3"), n))
       for o, n in (("ok", None), ("salt", {"iterations": 0, "salt": "abcd"}),
                    ("iterations_servfail", {"iterations": 501, "salt": ""}))},
    **{("DNSSEC signature expiry", o): _all(_set(("dnssec", "domain", "dnskey"), True),
                                            _merge("ns_health", soa_sigs={"ns1.dnshost.example": [inc, exp]}))
       for o, inc, exp in (("expired", 1000000000, 1000086400), ("valid", 1700000000, 4102444800))},
    # ── Website ─────────────────────────────────────────────────────────────
    **{("CORS configuration", o): _merge("cors", outcome=o,
                                         details={"acao_same_origin_probe": acao, "acac_same_origin_probe": acac,
                                                  "acao_attacker_probe": acao, "acac_attacker_probe": acac})
       for o, acao, acac in (("allow_listed", "https://partner.example", None), ("public_wildcard", "*", None),
                             ("weak_null_origin", "null", "true"),
                             ("weak_wildcard_with_credentials", "*", "true"))},
    # 4.1.22
    ("CORS configuration", "null_no_credentials"): _merge("cors", outcome="weak_null_origin", details={
        "acao_same_origin_probe": "null", "acac_same_origin_probe": None}),
    ("CORS configuration", "reflective_no_credentials"): _merge("cors", outcome="weak_reflective", details={
        "acao_same_origin_probe": "https://sample-vendor.example", "acac_same_origin_probe": None,
        "acao_attacker_probe": "https://vendor-audit-cors-probe.example", "acac_attacker_probe": None}),
    ("CORS configuration", "error"): _merge("cors", outcome="error", error="timed out"),
    ("CSP base-uri", "set"): _csp("script-src 'self'; base-uri 'none'",
                                    base_uri_outcome="set", object_src_outcome="none", script_src_outcome="strict"),
    ("CSP object-src", "unrestricted"): _csp("script-src 'self'",
                                               object_src_outcome="unrestricted", base_uri_outcome="missing",
                                               script_src_outcome="strict"),
    **{("CSP script-src safety", o): _csp(h, script_src_outcome=o)
       for o, h in (("none", "default-src 'none'"), ("strict", "script-src 'nonce-abc' 'strict-dynamic'"),
                    ("unsafe_inline", "script-src 'self' 'unsafe-inline'"), ("wildcard_or_scheme", "script-src *"))},
    ("Cert covers www variant", "missing_variant"): _merge("cert_variant", outcome="missing_variant",
                                                           names=["sample-vendor.example"],
                                                           missing=["www.sample-vendor.example"]),
    # 4.1.24
    **{("Cert covers www variant", o): _merge("cert_variant", outcome=o, names=[], error=e, not_after=end,
                                              issuer="Example CA")
       for o, e, end in (("expired", "certificate has expired", "2026-01-01T00:00:00Z"),
                         ("untrusted", "self-signed certificate", "2036-01-01T00:00:00Z"))},
    **{("Redirecting domain certificate", o): _all(
        _merge("redirect", redirected=True, final="www.sample-vendor.example"),
        _merge("redirecting_cert", outcome=o, host="old-vendor.example", names=n, error=e, not_after=end))
       for o, n, e, end in (("valid", ["old-vendor.example"], None, None),
                            ("expired", [], "certificate has expired", "2026-01-01T00:00:00Z"),
                            ("untrusted", [], "self-signed certificate", "2036-01-01T00:00:00Z"),
                            ("no_match", ["forwarding-host.example"], None, None),
                            ("no_https", [], "connection refused", None))},
    ("Change-password URL", "present"): _merge("change_password", outcome="present", status=302,
                                               location="https://sample-vendor.example/account/password"),
    ("Global Privacy Control", "present"): _merge("gpc", outcome="present", status=200, gpc=True),
    ("Character encoding", "not_utf8"): _merge("server_header", status_code=200, content_type="text/html",
                                               charset="iso-8859-1", charset_source="header"),
    **{(f"Cookie {k}", o): _merge("server_header", cookies=[ck]) for k, o, ck in (
        ("Secure", "some_insecure", _cookie("sid", secure=False, issues=["missing_secure"])),
        ("HttpOnly", "some_not", _cookie("sid", httponly=False, issues=["missing_httponly"])),
        ("HttpOnly", "all_but_csrf", _cookie("XSRF-TOKEN", httponly=False)),                   # 4.1.22
        ("SameSite", "none_with_secure", _cookie("sid", samesite="None")))},
    ("Cookies browsers reject", "rejected"): _merge("server_header", cookies=[
        _cookie("cart", rejected=["size"], size=5012), _cookie("lang", rejected=["domain"], domain="another.example"),
        _cookie("embed", secure=False, samesite="None", issues=["missing_secure", "samesite_none_without_secure"], rejected=["samesite_none"])]),
    ("Repeated cookie attributes", "repeated"): _merge("server_header", cookies=[_cookie("sid", repeated=["Secure", "SameSite"])]),
    ("Cookie name prefixes", "invalid_prefix"): _merge("server_header", cookies=[
        _cookie("__Host-sid", path="/app", issues=["invalid_host_prefix"])]),
    ("Cross-Origin-Opener-Policy", "same_origin"): _merge("server_header", coop="same-origin"),
    ("Cross-Origin-Opener-Policy", "same_origin_allow_popups"): _merge("server_header", coop="same-origin-allow-popups"),
    ("Cross-Origin-Resource-Policy", "cross_origin"): _merge("server_header", corp="cross-origin"),
    ("Cross-Origin-Resource-Policy", "same_origin_or_site"): _merge("server_header", corp="same-origin"),
    ("Permissions-Policy", "invalid"): _merge("server_header", permissions_policy="camera 'none'; microphone 'none'"),
    ("Permissions-Policy", "limits_nothing"): _merge("server_header", permissions_policy="camera=*, microphone=*"),
    ("Permissions-Policy", "set"): _merge("server_header", permissions_policy="camera=(), microphone=()"),
    ("Referrer-Policy", "strong"): _merge("server_header", referrer_policy="strict-origin-when-cross-origin"),
    ("Referrer-Policy", "weak"): _merge("server_header", referrer_policy="unsafe-url"),
    ("X-XSS-Protection deprecated", "set_dangerous"): _merge("server_header", x_xss_protection="1; mode=block"),
    **{("Default error page", o): _merge("error_page", outcome=o, status=st, probe_url=u, detected=det,
                                         version=ver, banner=ban, error=err)
       for o, st, u, det, ver, ban, err in (
           ("default_with_version", 404, "https://sample-vendor.example/va-probe-1", "Apache", "2.4.41",
            "Apache/2.4.41 (Ubuntu) Server at sample-vendor.example Port 443", None),
           ("default_no_version", 404, "https://sample-vendor.example/va-probe-1", "nginx", None, "nginx", None),
           ("spa_or_2xx", 200, "https://sample-vendor.example/va-probe-1", None, None, None, None),
           ("blocked", 403, "https://sample-vendor.example/va-probe-1", None, None, None, None),
           ("error", None, "https://sample-vendor.example/va-probe-1", None, None, None, "timed out"))},
    ("Link names", "all"): _set(("page_signals", "a11y", "empty_links"), 0),
    ("Frame titles", "all"): _all(_set(("page_signals", "a11y", "iframes_shown"), 1),
                                  _set(("page_signals", "a11y", "iframes_untitled"), [])),
    ("Mixed content (in-page)", "passive_only"): _merge("page_signals", mixed_outcome="passive_only"),
    ("Subresource Integrity", "all_external_have_sri"): _merge("page_signals", sri_outcome="all_external_have_sri",
                                                               sri_protected=2, sri_external_total=2, sri_missing=[]),
    ("Subresource Integrity", "some_external_have_sri"): _merge("page_signals", sri_outcome="some_external_have_sri",
                                                                sri_protected=1, sri_external_total=2,
                                                                sri_missing=["https://cdn.example/a.js"]),
    # 4.1.60
    ("Known-broken keys", "none"): lambda r: r,
    ("Known-broken keys", "dkim"): _set(("dkim", "keys", "selector1", "fault"), "debian"),
    ("Known-broken keys", "web"): _set(("tls", "cert_key_fault"), "close_primes"),
    ("Known-broken keys", "mail"): _merge_mx("mx1.mailhost.example", cert_key_fault="shared_prime"),
    ("Known-broken keys", "roca"): _set(("tls", "cert_key_fault"), "roca"),
    ("Known-broken keys", "dnssec"): _set(("dnssec", "domain", "key_faults"), [[1024, "small_factor"], [2048, "none"]]),
    **{("Domains the page uses", f"missing_{use}"): _merge("script_domains", checked=["gone.example"], missing=["gone.example"],
                                                           untrusted=[], unknown=[], uses={"gone.example": use})
       for use in ("form", "frame", "csp", "image")},
    ("Domains the page uses", "missing"): _merge("script_domains", checked=["gone.example"], missing=["gone.example"],
                                                 untrusted=[], unknown=[]),
    ("Server clock accuracy", "minor_skew"): _merge("clock", outcome="minor_skew", skew_seconds=45.0),
    ("Server clock accuracy", "bad_skew"): _merge("clock", outcome="bad_skew", skew_seconds=900.0),
    **{("HSTS preload", o): _merge("hsts", max_age=63072000, includes_subdomains=True, preload_directive=True,
                                   preloaded=False, preload_status=ps)
       for o, ps in (("pending", "pending"), ("preload_directive", "unknown"))},
    ("www and apex resolve", "half_missing"): _merge("www_apex_unified", outcome="half_missing", missing_side=None,
                                                     apex_host="sample-vendor.example",
                                                     www_host="www.sample-vendor.example"),
    ("www and apex resolve", "half_missing_apex"): _merge("www_apex_unified", outcome="half_missing",
                                                          missing_side="apex", apex_host="sample-vendor.example",
                                                          www_host="www.sample-vendor.example"),
    **{("Known-vulnerable libraries", w): _set(("versioned_libs", "vulnerable"), {
        "worst": w, "libraries": [{"library": "jquery", "name": "jQuery", "version": "1.12.4", "worst": w,
                                   "vulnerabilities": [{"severity": w, "cve": ["CVE-2020-11022"],
                                                        "summary": "XSS in htmlPrefilter"}]}]})
       for w in ("high", "low")},
    **{("SSL Labs grade", g): _set(("ssl_labs",), {"worst_grade": g, "grades": [g], "findings": [],
                                                   "criteria_version": "2009q"})
       for g in ("A+", "A", "A-", "B", "C", "D", "E", "F", "M", "T")},

    # ── Batch 3: results the base or earlier fixtures don't reach ───────────
    # Email
    **{("SPF policy", st): _merge("spf", status=st, record=rec) for st, rec in (
        ("neutral", "v=spf1 include:_spf.mailhost.example ?all"),
        ("pass_all_DANGEROUS", "v=spf1 +all"))},
    ("SPF policy", "hardfail"): _all(_merge("spf", status="hardfail", record="v=spf1 include:_spf.mailhost.example -all"),
                                     _merge("dmarc", policy="none")),
    ("SPF policy", "null_sender"): _merge("spf", status="null_sender", record="v=spf1 -all"),
    ("SPF policy", "missing"): _all(_merge("spf", status="missing", record=None),
                                    _merge("dmarc", present=False, policy=None, record=None)),
    ("SPF policy", "missing_covered"): _all(_merge("spf", status="missing", record=None,
                                                   domain="mail.sample-vendor.example"),
                                            _merge("mx", entries=[], mx_hosts={}),
                                            _merge("dmarc", policy="reject", sp=None,
                                                   inherited_from="sample-vendor.example",
                                                   record="v=DMARC1; p=reject; rua=mailto:d@sample-vendor.example")),
    ("SPF policy", "hardfail_with_dmarc"): _all(_merge("spf", status="hardfail",
                                                       record="v=spf1 include:_spf.mailhost.example -all"),
                                                _merge("dmarc", policy="reject", sp=None)),
    ("SPF policy", "softfail_no_dmarc"): _merge("dmarc", present=False, policy=None, record=None),
    ("SPF policy", "softfail_no_mail"): _merge("spf", record="v=spf1 ~all"),
    ("SPF lookup count", "exceeds_limit"): _merge("spf", lookup_count=12),
    ("SPF single record", "multiple"): _merge("spf", record_count=2),
    ("SPF mechanisms", "missing_include"): _merge("spf", missing_includes=["gone.example"]),
    ("SPF mechanisms", "too_many_void"): _merge("spf", void_lookups=3),
    ("SPF mechanisms", "uses_ptr"): _merge("spf", uses_ptr=True, record="v=spf1 ptr ~all"),
    ("SPF address ranges", "wide"): _merge("spf", record="v=spf1 ip4:10.0.0.0/8 include:_spf.mailhost.example ~all"),
    ("SPF record size", "too_large"): _merge("spf", txt_size=700),
    ("SPF syntax", "invalid"): _merge("spf", syntax_errors=["inclde:_spf.mailhost.example"]),
    **{("DMARC policy", p): _merge("dmarc", policy=p, record=f"v=DMARC1; p={p}") for p in ("none",)},
    ("DMARC policy", "missing"): _merge("dmarc", present=False, policy=None, record=None),
    ("DMARC policy", "not_first"): _merge("dmarc", present=False, policy=None, not_first="p=reject; v=DMARC1",
                                          record="p=reject; v=DMARC1"),
    ("DMARC policy", "no_semicolon"): _merge("dmarc", present=False, policy=None, not_first="v=DMARC1 p=reject",
                                             record="v=DMARC1 p=reject"),
    ("DMARC policy", "wrong_version"): _merge("dmarc", present=False, policy=None, wrong_version="v=dmarc1; p=reject",
                                              record="v=dmarc1; p=reject"),
    ("DMARC policy", "invalid"): _merge("dmarc", policy_error="p=rejected", rua_valid=True,
                                        record="v=DMARC1; p=rejected; rua=mailto:d@sample-vendor.example"),
    ("DMARC policy", "invalid_ignored"): _merge("dmarc", policy_error="p=rejected", rua_valid=False, rua=[],
                                                record="v=DMARC1; p=rejected"),
    ("DMARC pct", "obsolete_100"): _merge("dmarc", pct=100),
    ("DMARC pct", "partial"): _merge("dmarc", pct=25),
    ("DMARC sp", "enforced"): _merge("dmarc", sp="reject"),
    ("DMARC failure reports", "external"): _merge("dmarc", ruf=["mailto:ruf@reports.example"],
                                                  ruf_outside=["reports.example"]),
    ("DMARC np", "set"): _merge("dmarc", np="reject", policy="reject", sp=None),
    ("DMARC np", "weaker"): _merge("dmarc", np="none", policy="reject", sp=None),
    ("DMARC rua reporting", "missing"): _merge("dmarc", rua=[]),
    ("DMARC rua reporting", "unusable"): _merge("dmarc", rua=["dmarc@sample-vendor.example"], rua_valid=False),
    ("DMARC tags", "ignored"): _merge("dmarc", bad_tags=["policy=reject"]),
    ("DMARC alignment", "strict"): _merge("dmarc", adkim="s", aspf="s"),
    ("DMARC alignment", "mixed"): _merge("dmarc", adkim="s", aspf="r"),
    ("DMARC single record", "multiple"): _merge("dmarc", record_count=2),
    ("DMARC external reports", "unauthorized"): _merge(
        "dmarc", rua=["mailto:dmarc@sample-vendor.example", "mailto:r@reports.example"],
        rua_external=[{"address": "mailto:r@reports.example", "domain": "reports.example", "authorized": False}]),
    ("DMARC external reports", "unauthorized_all"): _merge(
        "dmarc", rua=["mailto:r@reports.example"],
        rua_external=[{"address": "mailto:r@reports.example", "domain": "reports.example", "authorized": False}]),
    ("DKIM (common selectors)", "not_found"): _merge("dkim", found=[], keys={}, worst_strength=None),
    ("DKIM (common selectors)", "provider_missing"): _all(
        _merge("dkim", found=[], keys={}, worst_strength=None),
        _set(("mx", "entries"), [{"priority": 0, "host": "sample-vendor-example.mail.protection.outlook.com"}])),
    **{("DKIM key strength", ws): _merge("dkim", worst_strength=ws, keys={"selector1": {
        "algorithm": "rsa", "bits": 1024 if ws == "weak" else None, "strength": ws, "testing": False,
        "hashes": None}}) for ws in ("weak", "revoked")},
    ("DKIM key strength", "weak_rotation"): _merge("dkim", found=["selector1", "selector2"], worst_strength="weak",
                                                   keys={"selector1": {"algorithm": "rsa", "bits": 1024,
                                                                       "strength": "weak", "testing": False,
                                                                       "hashes": None},
                                                         "selector2": {"algorithm": "rsa", "bits": 2048,
                                                                       "strength": "good", "testing": False,
                                                                       "hashes": None}}),
    ("DKIM testing mode", "testing"): _set(("dkim", "keys", "selector1", "testing"), True),
    ("DKIM hash algorithm", "sha1_only"): _set(("dkim", "keys", "selector1", "hashes"), ["sha1"]),
    ("BIMI", "dmarc_weak"): _all(_merge("bimi", present=True, has_logo=True,
                                        record="v=BIMI1; l=https://sample-vendor.example/logo.svg"),
                                 _merge("dmarc", policy="none")),
    ("DANE TLSA on MX", "some_mx"): _merge("dane", mx_count=2, with_tlsa=["mx1.mailhost.example"],
                                           without_tlsa=["mx2.mailhost.example"]),
    **{("MTA-STS", m): _all(_merge("mta_sts", present=True, record="v=STSv1; id=20261101"),
                            _merge("mta_sts_policy", fetched=True, mode=m, mx=["*.mailhost.example"],
                                   max_age=604800))
       for m in ("enforce", "testing", "none")},
    ("MTA-STS", "published"): _all(_merge("mta_sts", present=True, record="v=STSv1; id=20261101"),
                                   _merge("mta_sts_policy", fetched=False, error="timed out")),
    ("MTA-STS", "record_invalid"): _merge("mta_sts", present=True, record="v=STSv1", invalid="no id= tag"),
    ("TLS-RPT", "multiple"): _merge("tls_rpt", present=True, record_count=2,
                                    record="v=TLSRPTv1; rua=mailto:tlsrpt@sample-vendor.example",
                                    rua="mailto:tlsrpt@sample-vendor.example"),
    ("BIMI", "dmarc_unchecked"): _all(_merge("bimi", present=True, has_logo=True,
                                             record="v=BIMI1; l=https://sample-vendor.example/logo.svg",
                                             logo_url="https://sample-vendor.example/logo.svg"),
                                      _set(("dmarc",), {"present": False, "policy": None, "error": "timeout"})),
    ("MTA-STS", "policy_broken"): _all(_merge("mta_sts", present=True, record="v=STSv1; id=20261101"),
                                       _merge("mta_sts_policy", fetched=True, mode="enforce",
                                              problems=["max_age is missing"], mx=["*.mailhost.example"])),
    **{("MTA-STS max_age", o): _all(_merge("mta_sts", present=True, record="v=STSv1; id=1"),
                                    _merge("mta_sts_policy", fetched=True, mode="enforce", mx=["*.mailhost.example"],
                                           max_age=age))
       for o, age in (("ok", 604800), ("short", 3600))},
    **{("MTA-STS policy MX match", o): _all(_merge("mta_sts", present=True, record="v=STSv1; id=1"),
                                            _merge("mta_sts_policy", fetched=True, mode=m, mx=pat, max_age=604800))
       for o, m, pat in (("all_covered", "enforce", ["*.mailhost.example"]),
                         ("uncovered_enforce", "enforce", ["mx.other.example"]),
                         ("uncovered_testing", "testing", ["mx.other.example"]))},
    ("MX targets not CNAMEs", "cname_target"): _merge("mx", mx_targets_cname=["mx1.mailhost.example"]),
    ("MX targets are hostnames", "ip_literal"): _merge("mx", mx_targets_ip=["198.51.100.25"]),
    ("MX targets are hostnames", "ip_literal_only"): _merge("mx", entries=[{"priority": 10, "host": "198.51.100.25"}],
                                                            mx_targets_ip=["198.51.100.25"]),
    ("MX hosts resolve", "some_missing"): _set(("mx", "mx_hosts", "mx2.mailhost.example", "resolves"), False),
    ("MX hosts resolve", "all_missing"): _all(_set(("mx", "mx_hosts", "mx1.mailhost.example", "resolves"), False),
                                              _set(("mx", "mx_hosts", "mx2.mailhost.example", "resolves"), False)),
    ("MX reverse DNS", "missing"): _set(("mx", "mx_hosts", "mx2.mailhost.example", "ptr"),
                                        [{"address": "198.51.100.26", "name": None, "confirmed": False}]),
    ("MX reverse DNS matches", "mismatch"): _set(("mx", "mx_hosts", "mx2.mailhost.example", "ptr"),
                                                 [{"address": "198.51.100.26", "name": "host26.isp.example",
                                                   "confirmed": False}]),
    **{("Null MX on no-mail domain", o): fn for o, fn in (
        ("published", _all(_merge("mx", entries=[], null_mx=True, mx_hosts={}),
                           _merge("spf", status="null_sender", record="v=spf1 -all"),
                           _merge("dkim", found=[], keys={}, worst_strength=None))),
        ("missing", _merge("mx", entries=[], null_mx=False, mx_hosts={})),
        ("missing_subdomain", _all(_merge("mx", entries=[], null_mx=False, mx_hosts={}),
                                   _merge("spf", domain="vpn.co.sample.or.us"))),
        ("sends_mail", _merge("mx", entries=[], null_mx=True, mx_hosts={})))},
    ("STARTTLS-MX", "tls_1_2"): _set(("starttls_mx", "results", "mx1.mailhost.example", "tls_version"), "TLSv1.2"),
    ("STARTTLS-MX", "unprobed"): _set(("starttls_mx", "results"), {
        "mx1.mailhost.example": {"error": "timed out", "tls_version": None},
        "mx2.mailhost.example": {"error": "timed out", "tls_version": None}}),
    ("Mail server certificates", "invalid"): _all(
        _set(("starttls_mx", "results", "mx1.mailhost.example", "cert_verified"), False),
        _set(("starttls_mx", "results", "mx1.mailhost.example", "cert_verify_reason"), "self-signed certificate"),
        _merge("mta_sts", present=True, record="v=STSv1; id=1"),
        _merge("mta_sts_policy", fetched=True, mode="enforce", mx=["*.mailhost.example"], max_age=604800)),
    ("Mail servers on IPv6", "none"): _set(("infra_routing", "mx", "hosts"), {
        "mx1.mailhost.example": {"v4": ["198.51.100.25"], "v6": []},
        "mx2.mailhost.example": {"v4": ["198.51.100.26"], "v6": []}}),
    **{("Mail server RPKI", st): _set(("infra_routing", "mx", "lookups"), [
        {"host": "mx1.mailhost.example", "address": "198.51.100.25", "prefix": "198.51.100.0/24", "asn": 64510,
         "rpki_status": st, "error": None}]) for st in ("invalid", "not-found")},

    # DNS
    ("CAA records", "missing"): _set(("caa",), {"present": False, "records": [], "issue": [], "issue_wild": [],
                                               "iodef": []}),
    ("CAA records", "no_issue"): _merge("caa", records=['0 iodef "mailto:security@sample-vendor.example"'],
                                        issue=[], issue_wild=[], iodef=["mailto:security@sample-vendor.example"]),
    ("CAA allows current CA", "not_allowed"): _all(_merge("caa", records=['0 issue "digicert.com"'],
                                                          issue=["digicert.com"]),
                                                   _merge("tls", cert_issuer="R12")),
    ("DNSSEC TLD signed", "unsigned"): _set(("dnssec", "tld", "signed"), False),
    **{("DNSSEC DS digest", o): _all(_set(("dnssec", "domain", "dnskey"), True),
                                     _set(("dnssec", "domain", "ds_digest_types"), t))
       for o, t in (("modern", [2]), ("sha1_extra", [1, 2]), ("sha1_only", [1]))},
    ("DNSSEC RSA key size", "small"): _all(_set(("dnssec", "domain", "dnskey"), True),
                                           _set(("dnssec", "domain", "algorithms"), [8]),
                                           _set(("dnssec", "domain", "rsa_bits"), [1024])),
    **{("DNSSEC algorithm", o): _all(_set(("dnssec", "domain", "dnskey"), True),
                                     _set(("dnssec", "domain", "algorithms"), a))
       for o, a in (("deprecated", [5]), ("not_recommended", [10]))},
    ("DNSSEC CDS/CDNSKEY", "missing"): _all(_set(("dnssec", "domain", "dnskey"), True),
                                            _set(("dnssec", "domain", "ad_flag"), True),
                                            _set(("dnssec", "domain", "algorithms"), [13]),
                                            _set(("dnssec", "domain", "cds"), "missing")),
    ("DNSSEC signature expiry", "overdue"): _all(_set(("dnssec", "domain", "dnskey"), True),
                                                 lambda r: _merge("ns_health", soa_sigs={"ns1.dnshost.example": [
                                                     int(time.time()) - 30 * 86400,
                                                     int(time.time()) + 86400]})(r)),
    **{("NSEC3 parameters", o): _all(_set(("dnssec", "domain", "dnskey"), True),
                                     _set(("dnssec", "domain", "nsec3"), {"iterations": it, "salt": ""}))
       for o, it in (("iterations", 5), ("iterations_insecure", 150))},
    ("Nameserver EDNS", "broken"): _set(("ns_health", "edns", "ns2.dnshost.example"), "no_edns"),
    ("Nameserver EDNS", "version_wrong"): _set(("ns_health", "edns", "ns2.dnshost.example"), "version_ignored"),
    ("Nameserver SOA serials", "separate"): _all(
        _set(("ns_health", "serials", "ns3.dnshost.example"), 7),
        _set(("ns_health", "primaries"), {"ns1.dnshost.example": "ns1.dnshost.example", "ns2.dnshost.example": "ns1.dnshost.example",
                                          "ns3.dnshost.example": "ns3.dnshost.example"})),
    ("Nameserver SOA serials", "differ"): _set(("ns_health", "serials", "ns3.dnshost.example"), 2026112400),
    ("Nameserver delegation match", "mismatch"): _set(("ns_health", "parent", "ns"),
                                                      ["ns1.dnshost.example", "ns9.old-dns.example"]),
    ("Nameservers over TCP", "some_fail"): _set(("ns_health", "tcp", "ns3.dnshost.example"), False),
    ("Nameservers on IPv6", "fewer_than_two"): _set(("infra_routing", "ns", "hosts"), {
        "ns1.dnshost.example": {"v4": ["203.0.113.1"], "v6": ["2001:db8:53::1"]},
        "ns2.dnshost.example": {"v4": ["203.0.113.2"], "v6": []},
        "ns3.dnshost.example": {"v4": ["203.0.113.3"], "v6": []}}),
    ("Nameserver RPKI", "not-found"): _set(("infra_routing", "ns", "lookups"), [
        {"host": "ns1.dnshost.example", "address": "203.0.113.1", "prefix": "203.0.113.0/24", "asn": 64500,
         "rpki_status": "not-found", "error": None}]),
    ("Nameserver count", "single"): _all(_merge("ns_soa", nameservers=["ns1.dnshost.example"], ns_count=1),
                                         _merge("ns_health", ns_list=["ns1.dnshost.example"])),
    ("SOA timers", "outside_guidance"): _set(("ns_soa", "soa", "expire"), 86400),
    ("Home page file listing", "listing"): _merge("page_signals", file_listing="Index of /"),
    ("Retired browser plugins", "flash"): _merge("page_signals", plugins=[["flash", '<embed src="intro.swf">']]),
    ("Retired browser plugins", "silverlight"): _merge("page_signals", plugins=[["silverlight", "<object>"]]),
    ("Retired browser plugins", "java"): _merge("page_signals", plugins=[["java", "<applet>"]]),
    ("Retired browser plugins", "several"): _merge("page_signals", plugins=[["java", "<applet>"], ["flash", '<embed src="intro.swf">']]),
    ("Internal addresses in the page", "found"): _merge("page_signals", private_refs=["link: http://192.168.1.5/"], private_refs_total=1),
    ("Nameserver addresses at the registry", "match"): _glue("192.0.2.53", {}),
    ("Nameserver addresses at the registry", "out_of_date"): _glue("192.0.2.99", {"ns1.sample-vendor.example": ["192.0.2.99"]}),
    ("DNS record TTLs", "zero"): _set(("ns_health", "ttls"), [_ttl("A", 0), _ttl("MX", 3600)]),
    ("DNS record TTLs", "short_signed"): _all(_set(("ns_health", "ttls"), [_ttl("A", 20), _ttl("MX", 3600)]),
                                              _set(("dnssec", "domain", "dnskey"), True)),
    ("DNS record TTLs", "long"): _set(("ns_health", "ttls"), [_ttl("A", 300), _ttl("MX", 604800)]),
    ("DNS record TTLs", "unchecked"): _set(("ns_health", "ttls"), None),
    ("Dangling CNAME", "dangling"): _merge("dangling_cname", names={
        "www.sample-vendor.example": {"chain": ["sample-vendor.azurewebsites.net"], "end": "nxdomain"}},
        dangling=["www.sample-vendor.example"]),
    # 4.1.29: US locality names.
    ("US .gov or locality domain", "gov"): _merge("redirect", original="sample.gov", final="sample.gov"),
    ("US .gov or locality domain", "in_use"): _merge("redirect", original="co.sample.or.us", final="co.sample.or.us"),
    ("US .gov or locality domain", "redirects"): _merge("redirect", original="co.sample.or.us", redirected=True,
                                                final="sample-vendor.example"),
    ("DNSSEC", "outside"): _all(_set(("dnssec", "domain", "outside"), True),
                                  _set(("dnssec", "domain", "zone"), "sample.or.us")),
    ("Nameserver count", "outside"): _merge("ns_soa", outside=True, name="co.sample.or.us", zone="sample.or.us"),
    ("DMARC policy", "outside"): _merge(
        "dmarc", present=False, policy=None, record=None, rua=[], record_count=0,
        walked=["co.sample.or.us", "sample.or.us"],
        outside={"name": "sample.or.us", "record": "v=DMARC1; p=reject", "covers": True}),
    ("CAA records", "outside"): _merge(
        "caa", present=False, issue=[], issue_wild=[], iodef=[], records=[],
        outside={"name": "sample.or.us", "records": ['0 issue "letsencrypt.org"'], "covers": True}),
    ("Wildcard DNS", "wildcard"): _merge("wildcard_dns", wildcard=True, addresses=["198.51.100.20"]),
    ("Private addresses in DNS", "private"): _merge("private_addrs", private=[["www.sample-vendor.example",
                                                                               "10.0.0.5"]]),
    # Routing
    ("IPv6", "missing"): _set(("ip_routing", "v6"), {"address": None, "error": None}),
    ("IPv6", "unrouted"): _merge("ip_routing", v6={"address": "2001:db8:80::10",
                                                   "error": "no BGP prefix announced for this IP",
                                                   "rpki_status": None}),
    ("IPv6", "present"): _merge("ip_routing", v6={"address": "2001:db8:80::10", "error": "RIPEstat timed out",
                                                  "rpki_status": None}),
    ("IPv6 RPKI", "valid"): _set(("ip_routing", "v6", "rpki_status"), "valid"),
    ("IPv4 RPKI", "not-found"): _set(("ip_routing", "v4", "rpki_status"), "not-found"),
    **{(f"IPv{v} {c}", "lookup_failed"): _merge("ip_routing", **{f"v{v}": {
        "address": "192.0.2.80" if v == 4 else "2001:db8:80::10", "rpki_status": None,
        "error": "RIPEstat timed out"}}) for v in (4, 6) for c in ("RPKI", "IRR/RIS")},
    # TLS
    # 3.5.86: with the www form failing too (the example's www works).
    **{("TLS connection", outcome): _all(
        _merge("tls", error=error, version=None, tls_cert_error=False, host="sample-vendor.example:443", port=https),
        _merge("www_apex_unified", www_final=None, www_final_https=None, www_error="Connection refused",
               apex_final=None, apex_final_https=None, apex_error="Connection refused"),
        _merge("redirect", final_url=None, error="unreachable"),
        _set(("http_redirect",), http))
       for outcome, error, https, http in (
           ("no_tls", "[Errno 111] Connection refused", "refused",
            {"status": "http_available", "status_code": 200, "start_host": "sample-vendor.example",
             "final_url": "http://sample-vendor.example", "detail": "Page is accessible over plain HTTP"}),
           ("no_tls_no_http", "[Errno 111] Connection refused", "refused",
            {"status": "https_only", "redirect_codes": [301], "start_host": "sample-vendor.example",
             "final_url": "https://sample-vendor.example/", "detail": "http:// redirects to HTTPS"}),
           # 4.1.67: neither address answered
           ("silent", "TLS connect timeout after 5s", "ignored",
            {"status": "no_answer", "port": "accepted", "start_host": "sample-vendor.example",
             "detail": "http://sample-vendor.example accepted the connection but did not answer in time"}),
           ("no_answer", "TLS connect timeout after 5s", "ignored",
            {"status": "unreachable", "port": "ignored", "start_host": "sample-vendor.example",
             "detail": "http:// (port 80) didn't respond"}),
           ("no_website", "[Errno 111] Connection refused", "refused",
            {"status": "unreachable", "port": "refused", "start_host": "sample-vendor.example",
             "detail": "http:// (port 80) refused the connection"}))},
    ("TLS connection", "unchecked"): _all(
        _merge("tls", error="[Errno -3] Temporary failure in name resolution", version=None,
               tls_cert_error=False, host="sample-vendor.example:443", address=None),
        _merge("www_apex_unified", www_final=None, www_final_https=None, www_error="the name did not resolve",
               apex_final=None, apex_final_https=None, apex_error="the name did not resolve"),
        _merge("redirect", final_url=None, error="unreachable")),
    ("TLS connection", "handshake_refused"): _all(
        _merge("tls", error="[SSL: TLSV1_ALERT_INTERNAL_ERROR] tlsv1 alert internal error", version=None,
               tls_cert_error=False, host="sample-vendor.example:443", address="192.0.2.80"),
        _merge("www_apex_unified", www_final=None, www_final_https=None, www_error="TLS error",
               apex_final=None, apex_final_https=None, apex_error="TLS error"),
        _merge("redirect", final_url=None, error="unreachable")),
    ("TLS connection", "old_tls_only"): _all(
        _merge("tls", error="[SSL: TLSV1_ALERT_PROTOCOL_VERSION] tlsv1 alert protocol version", version=None,
               tls_cert_error=False, host="sample-vendor.example:443", address="192.0.2.80"),
        _merge("tls_legacy", tls1_0="accepted", tls1_1="refused"),
        _merge("www_apex_unified", www_final=None, www_final_https=None, www_error="TLS error",
               apex_final=None, apex_final_https=None, apex_error="TLS error"),
        _merge("redirect", final_url=None, error="unreachable")),
    ("TLS connection", "other_form_works"): _all(
        _merge("tls", error="[SSL: TLSV1_ALERT_INTERNAL_ERROR] tlsv1 alert internal error", version=None,
               tls_cert_error=False, host="sample-vendor.example:443", address="192.0.2.80"),
        _merge("www_apex_unified", www_final="www.sample-vendor.example", www_final_https=True, apex_final=None,
               apex_error="TLS error")),
    ("TLS 1.3", "tls_1_2"): _merge("tls", version="TLSv1.2"),
    ("TLS 1.3", "older"): _merge("tls", version="TLSv1.1"),
    ("Legacy TLS disabled", "tls1_0_accepted"): _merge("tls_legacy", tls1_0="accepted"),
    ("Forward secrecy", "static_rsa"): _merge("tls_legacy", static_rsa="accepted"),
    ("Forward secrecy", "static_ecdh"): _merge("tls_legacy", static_ecdh="accepted",
                                               static_ecdh_suite="TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256"),
    ("Obsolete ciphers", "rc4"): _merge("tls_legacy", rc4="accepted", rc4_suite="TLS_RSA_WITH_RC4_128_SHA"),
    ("Obsolete ciphers", "3des"): _merge("tls_legacy", des3="accepted",
                                         des3_suite="TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    ("TLS 1.2 CBC ciphers", "aead_only"): _merge("tls_legacy", cbc="refused", cbc_suite=None),
    ("Post-quantum key exchange", "offered"): _merge("tls_legacy", pq="offered", pq_group="X25519MLKEM768"),
    ("Post-quantum key exchange", "not_offered"): _merge("tls_legacy", pq="not_offered", classic_group=None,
                                                         classic="refused"),
    ("Post-quantum key exchange", "not_offered_p256"): _merge("tls_legacy", pq="not_offered", classic_group="P-256"),
    ("Secure renegotiation", "insecure"): _merge("tls_legacy", reneg="insecure"),
    ("Certificate key size", "strong"): _merge("tls", cert_key_type="RSA", cert_key_bits=2048, cert_key_curve=None),
    ("Certificate key size", "weak_key"): _merge("tls", cert_key_type="RSA", cert_key_bits=1024, cert_key_curve=None),
    ("Certificate signature", "weak_signature"): _merge("tls", cert_sig_alg="sha1WithRSAEncryption"),
    ("Certificate CA key", "p256"): _merge("tls", ca_keys_read="2026-12-12", cert_expires="2027-02-10", ca_keys=[
        {"name": "E7", "key": "EC 256-bit", "curve": "P-256"},
        {"name": "ISRG Root X2", "key": "EC 384-bit", "curve": "P-384"}]),
    **{("Certificate CA key", o): _merge("tls", ca_keys_read=day, cert_expires="2027-07-03", ca_keys=[
        {"name": "E7", "key": "EC 256-bit", "curve": "P-256"}])
       for o, day in (("p256_outlives", "2027-02-13"), ("p256_blocked", "2027-03-15"))},         # 4.1.45
    ("Certificate lifetime", "long_lived"): _merge("tls", cert_lifetime_days=397, cert_issued="2026-06-01",
                                                   cert_expires="2027-07-03"),
    ("Certificate renewal", "overdue"): _merge("tls", cert_remaining_pct=4.0, cert_remaining_seconds=300000),
    ("Certificate name match", "no_match"): _merge("tls", cert_names_match=False,
                                                   cert_san_names=["other.example"]),
    ("Certificate name match", "other_form_only"): _merge("tls", cert_names_match=False,
                                                          cert_san_names=["www.sample-vendor.example"]),
    ("Encrypted Client Hello", "not_offered"): _merge("https_rr", present=True, ech=False,
                                                      records=['1 . alpn="h2,h3"'], alpn=["h2", "h3"]),
    ("Connection reliability", "stopped"): _merge(
        "connection_reliability", requests=10, dropped=7, status="stopped",
        failed_by_label=[{"label": "https://sample-vendor.example/security.txt", "text": "no answer (7 times)"}]),
    ("Connection reliability", "most_dropped"): _merge(
        "connection_reliability", requests=12, dropped=7, status="most_dropped",
        failed_by_label=[{"label": "https://sample-vendor.example/", "text": "no answer (3 times), reset (twice)"},
                         {"label": "TLS connection to sample-vendor.example", "text": "reset (twice)"}]),

    # HTTP and Website
    ("HTTP version", "http1"): _merge("http_version", version="HTTP/1.1"),
    ("HTTP→HTTPS redirect", "http_available"): _set(("http_redirect",), {
        "status": "http_available", "start_host": "sample-vendor.example", "final_url": "http://sample-vendor.example/",
        "status_code": 200, "detail": "Page is accessible over plain HTTP (final: http://sample-vendor.example/)"}),
    ("HTTP→HTTPS redirect", "http_error"): _set(("http_redirect",), {
        "status": "http_error", "start_host": "sample-vendor.example", "final_url": "http://sample-vendor.example/",
        "status_code": 403, "detail": "http:// (port 80) answered 403"}),
    ("HTTP→HTTPS redirect", "https_downgrade"): _set(("http_redirect",), {
        "status": "https_downgrade", "start_host": "sample-vendor.example",
        "final_url": "http://sample-vendor.example/home", "status_code": 200, "redirect_codes": [301, 302],
        "detail": "http:// reaches HTTPS, then redirects back to http://sample-vendor.example/home"}),
    ("HTTPS redirect permanent", "permanent"): _set(("http_redirect", "redirect_codes"), [301]),
    ("Redirect first-hop hygiene", "off_host_first"): _merge(
        "http_redirect", first_hop_url="https://www.sample-vendor.example/",
        redirect_hops=["301: http://sample-vendor.example → https://www.sample-vendor.example/"]),
    ("HSTS", "ok_preloaded"): _merge("hsts", max_age=63072000, includes_subdomains=True, preload_directive=True,
                                     preloaded=True, header="max-age=63072000; includeSubDomains; preload"),
    ("HSTS max-age", "short"): _merge("hsts", max_age=86400, header="max-age=86400"),
    ("HSTS max-age", "six_months"): _merge("hsts", max_age=15552000, header="max-age=15552000"),
    ("HSTS preload", "not_preloaded"): _merge("hsts", max_age=63072000, includes_subdomains=True,
                                              preload_directive=False, preloaded=False, preload_status="unknown",
                                              header="max-age=63072000; includeSubDomains"),
    ("Server header", "absent_or_proxy"): _merge("server_header", server=None),
    ("Proxy in front of IIS", "seen"): _merge("server_header", server="Microsoft-IIS/10.0", cdn="Cloudflare"),
    ("Proxy in front of IIS", "not_seen"): _merge("server_header", server="Microsoft-IIS/10.0", cdn=None, via=None, cookies=[]),
    ("Server header", "origin_with_version"): _merge("server_header", server="Apache/2.4.62 (Debian)"),
    ("X-Powered-By absent", "absent"): _merge("server_header", x_powered_by=None),
    ("X-Content-Type-Options", "missing"): _merge("server_header", x_content_type=None),
    ("Clickjacking protection", "missing"): _merge("server_header", x_frame_options=None),
    ("Debug headers", "exposed"): _merge("server_header", debug_headers={"X-Debug-Token": "a1b2c3"}),
    ("Character encoding", "missing"): _merge("server_header", charset=None, content_type="text/html"),
    ("Expect-CT absent", "expect_ct"): _merge("server_header", expect_ct="max-age=86400, enforce"),
    ("HPKP absent", "hpkp"): _merge("server_header", public_key_pins='pin-sha256="abc="; max-age=5184000'),
    ("Obsolete CSP headers", "present"): _merge("server_header", obsolete_csp_headers={
        "X-Content-Security-Policy": "default-src 'self'"}),
    ("Session cookie name", "default_name"): _merge("server_header", cookies=[
        {"name": "PHPSESSID", "secure": True, "httponly": True, "samesite": "Lax", "path": "/", "domain": None, "infra": False,
         "issues": []}]),
    ("Cache-Control on cookie responses", "shared_cacheable"): _merge("server_header", cache_control="public, max-age=600"),
    ("Cookie Domain scope", "domain_scoped"): _merge("server_header", cookies=[
        {"name": "sid", "secure": True, "httponly": True, "samesite": "Lax", "path": "/",
         "domain": ".sample-vendor.example", "infra": False, "issues": []}]),
    ("CORS configuration", "weak_reflective"): _merge("cors", outcome="weak_reflective",
                                                      details={"acao_same_origin_probe": None,
                                                               "acao_attacker_probe": "https://evil.example",
                                                               "acac_attacker_probe": "true"}),
    ("CSP object-src", "none_or_self"): _csp("script-src 'self'; object-src 'none'",
                                               object_src_outcome="none_or_self", base_uri_outcome="missing",
                                               script_src_outcome="host_allowlist"),
    **{("CSP script-src safety", o): _csp(h, script_src_outcome=o)
       for o, h in (("host_allowlist", "script-src 'self' https://cdn.example"),
                    ("nonce_or_hash", "script-src 'nonce-r4nd0m'"))},
    ("CSP script-src safety", "report_only"): _merge("csp_analysis", present=False, enforcement_outcome="report_only"),
    ("Mixed content (in-page)", "active"): _merge("page_signals", mixed_outcome="active", mixed_active_count=1,
                                                  mixed_active=["http://cdn.example/app.js"]),
    ("Subresource Integrity", "no_external_scripts"): _merge("page_signals", sri_outcome="no_external_scripts",
                                                             external_scripts=0, external_styles=0,
                                                             sri_external_total=0, sri_missing=[]),
    ("Third-party scripts", "none"): _merge("page_signals", third_party_script_origins=[]),
    ("Forms submit over HTTPS", "http"): _merge("page_signals", forms_http_action=["http://sample-vendor.example/login"]),
    ("Button names", "missing"): _set(("page_signals", "a11y", "empty_buttons"), 2),
    ("Form labels", "missing"): _set(("page_signals", "a11y", "inputs_unlabeled"), 2),
    ("Image alt text", "all"): _set(("page_signals", "a11y", "images_missing_alt"), 0),
    ("Page language declared", "missing"): _all(_set(("page_signals", "a11y", "html_lang_set"), False),
                                                _set(("page_signals", "a11y", "html_lang"), None)),
    ("Page title", "missing"): _all(_set(("page_signals", "a11y", "title_set"), False),
                                    _set(("page_signals", "a11y", "title"), None)),
    ("Page zoom allowed", "allowed"): _all(_set(("page_signals", "a11y", "viewport_blocks_zoom"), False),
                                           _set(("page_signals", "a11y", "viewport"),
                                                "width=device-width, initial-scale=1")),
    ("Privacy policy link", "missing"): _set(("page_signals", "a11y", "privacy_link"), None),
    ("Page heading", "missing"): _all(_set(("page_signals", "a11y", "h1_count"), 0), _set(("page_signals", "a11y", "main_shown"), False),
                                      _set(("page_signals", "a11y", "skip_link"), False)),
    ("Page heading", "other_way"): _set(("page_signals", "a11y", "h1_count"), 0),
    ("Page language declared", "invalid"): _all(_set(("page_signals", "a11y", "html_lang"), "english"),
                                                _set(("page_signals", "a11y", "html_lang_valid"), False)),
    ("Automatic refresh", "timed"): _set(("page_signals", "a11y", "refresh_after"), 300),
    ("Screen reader labels", "broken"): _all(_set(("page_signals", "a11y", "aria_broken"), 1), _set(
        ("page_signals", "a11y", "examples", "aria_broken"), ['aria-labeledby on <div id="menu">'])),
    ("Form autofill", "all"): _all(_set(("page_signals", "a11y", "contact_fields_bare"), 0),
                                   _set(("page_signals", "a11y", "examples", "contact_fields_bare"), [])),
    ("Password form method", "get"): _set(("page_signals", "a11y", "password_forms"),
                                          [{"method": "get", "action": "/login", "post_button": False}]),
    ("Domains the page uses", "untrusted_cdn"): _merge("script_domains", checked=["polyfill.io"],
                                                       untrusted=["polyfill.io"], missing=[], unknown=[]),
    ("Known-vulnerable libraries", "medium"): _set(("versioned_libs", "vulnerable"), {
        "worst": "medium", "libraries": [{"library": "jquery", "name": "jQuery", "version": "3.4.1", "worst": "medium",
                                          "vulnerabilities": [{"severity": "medium", "cve": ["CVE-2020-11023"],
                                                               "summary": "XSS in htmlPrefilter"}]}]}),
    ("Known exploited vulnerabilities", "library"): _all(
        _set(("versioned_libs", "libraries"), [{"library": "jquery", "version": "3.4.1", "name": "jQuery"}]),
        _set(("versioned_libs", "vulnerable"), {
            "worst": "medium", "libraries": [{"library": "jquery", "version": "3.4.1", "worst": "medium",
                                              "vulnerabilities": [{"severity": "medium", "cve": ["CVE-2020-11023"],
                                                                   "summary": "XSS"}]}]})),
    ("Known exploited vulnerabilities", "server"): _set(("tech_eol", "techs"), [
        {"tech": "confluence", "name": "Confluence", "version": "6.6.0", "eol_status": "eol",
         "source": "atlassian_page"}]),
    ("security.txt", "missing"): _set(("security_txt",), {"present": False, "error": None}),
    ("security.txt", "not_rfc9116"): _set(("security_txt",), {                                 # 4.1.33
        "present": False, "contact": [], "error": None,
        "unformatted_at": "https://sample-vendor.example/.well-known/security.txt",
        "final_url": "https://sample-vendor.example/.well-known/security.txt",
        "excerpt": "Vulnerability Reporting\nPlease report issues to: security@sample-vendor.example"}),
    ("security.txt", "expired"): _merge("security_txt", expires="2025-01-01T00:00:00Z", expired=True),
    ("security.txt", "present_no_expiry"): _merge("security_txt", expires=None, expired=None),
    ("security.txt Canonical", "mismatch"): _merge("security_txt",
                                                   canonical=["https://other.example/.well-known/security.txt"]),
    ("security.txt location", "legacy_path"): _merge("security_txt", found_at="https://sample-vendor.example/security.txt",
                                                     final_url="https://sample-vendor.example/security.txt"),
    # ── 3.5.90 ──────────────────────────────────────────────────────────────
    ("Authoritative delegation", "unregistered"): _merge(
        "unregistered_domains", checked=["mailhost.example", "dnshost.example", "lapsed-dns.example"],
        missing={"ns": ["ns4.lapsed-dns.example"]}, unknown=[]),
    ("Authoritative delegation", "claimable"): _all(
        _merge("ns_health", lame_ns=["ns1.digitalocean.com"],
               ns_list=["ns1.dnshost.example", "ns2.dnshost.example", "ns1.digitalocean.com"])),
    ("MX hosts resolve", "unregistered"): _merge(
        "unregistered_domains", checked=["mailhost.example", "dnshost.example", "lapsed-mail.example"],
        missing={"mx": ["mx3.lapsed-mail.example"]}, unknown=[]),
    ("Unregistered domains in records", "spf"): _merge(
        "unregistered_domains", checked=["mailhost.example", "newsletter.example", "old-sender.example"],
        missing={"spf": ["_spf.old-sender.example"]}, unknown=[]),
    ("Unregistered domains in records", "reports"): _merge(
        "unregistered_domains", checked=["mailhost.example", "old-reports.example"],
        missing={"reports": ["old-reports.example"]}, unknown=[]),
    ("CAA wildcard rule", "set"): _merge("caa", issue_wild=["letsencrypt.org"]),
    ("CSP form-action", "set"): _csp("script-src 'self'; form-action 'self'", form_action_outcome="set",
                                     script_src_outcome="strict", base_uri_outcome="missing",
                                     object_src_outcome="missing"),
    ("CSP form-action", "missing"): _csp("script-src 'self'", form_action_outcome="missing",
                                         script_src_outcome="strict", base_uri_outcome="missing",
                                         object_src_outcome="missing"),
    # 3.5.94: a bot check on port 80 (2026-12-12).
    ("HTTP→HTTPS redirect", "refused"): _all(
        _merge("server_header", status_code=403),
        _set(("http_redirect",), {"status": "http_error", "status_code": 403, "final_url": "http://sample-vendor.example",
                                  "detail": "http:// (port 80) answered 403, with no redirect to HTTPS "
                                            "(final: http://sample-vendor.example)"})),
    ("HTTP→HTTPS on www and apex", "refused"): _all(
        _merge("server_header", status_code=403),
        _set(("http_redirect_other",), {"status": "http_error", "status_code": 403, "start_host": "www.sample-vendor.example",
                                        "final_url": "http://www.sample-vendor.example",
                                        "detail": "http:// (port 80) answered 403, with no redirect to HTTPS "
                                                  "(final: http://www.sample-vendor.example)"})),
    ("HTTP→HTTPS redirect", "challenge"): _set(("http_redirect",), {
        "status": "challenge", "challenge": "Google reCAPTCHA", "status_code": 200,
        "final_url": "http://sample-vendor.example", "page_title": "Checking your browser - reCAPTCHA",
        "detail": "http:// (port 80) answered with a bot check (Google reCAPTCHA), not the site"}),
    ("HTTP→HTTPS on www and apex", "challenge"): _set(("http_redirect_other",), {
        "status": "challenge", "challenge": "Cloudflare", "status_code": 200, "host": "www.sample-vendor.example",
        "resolves": True, "final_url": "http://www.sample-vendor.example", "page_title": "Just a moment...",
        "detail": "http:// (port 80) answered with a bot check (Cloudflare), not the site"}),
    # 3.5.93
    ("CSP Trusted Types", "set"): _csp("require-trusted-types-for 'script', script-src 'nonce-abc'",
                                       trusted_types_outcome="set", script_src_outcome="nonce_or_hash",
                                       base_uri_outcome="missing", object_src_outcome="missing", policies=2),
    ("CSP Trusted Types", "missing"): _csp("script-src 'nonce-abc'", trusted_types_outcome="missing",
                                           script_src_outcome="nonce_or_hash", base_uri_outcome="missing",
                                           object_src_outcome="missing"),
    ("CSP delivery", "meta_only"): _all(_merge("server_header", csp=None),
                                        _merge("page_signals", meta_csp="script-src 'self'")),
    ("Certificate in browser root store", "distrusted"): _merge(
        "tls", chain_root_sha256="e793c9b02fd8aa13e21c31228accb08119643b749c898964b1746d46c3d4cbd2",
        chain_root_name="USERTrust RSA Certification Authority", chain_key_ids=[],
        cert_earliest_sct="2026-10-20T08:00:00Z"),
    ("Certificate in browser root store", "not_in_chrome"): _merge(
        "tls", chain_root_sha256="0" * 64, chain_root_name="Entrust Root Certification Authority - G2",
        chain_key_ids=[]),
    ("Wildcard certificate", "wildcard"): _merge("tls", cert_san_names=["*.sample-vendor.example",
                                                                         "sample-vendor.example"]),
    **{("DHE key exchange", o): _merge("tls_legacy", dhe="accepted", dhe_bits=bits,
                                       dhe_suite="TLS_DHE_RSA_WITH_AES_128_GCM_SHA256")
       for o, bits in (("strong", 2048), ("weak", 1536), ("very_weak", 1024))},
    ("HSTS", "missing"): _all(_set(("hsts",), {"present": False, "header": None}),
                              _set(("page_signals", "a11y", "password_forms"), []),
                              _set(("page_signals", "a11y", "password_fields"), 0)),
    ("HSTS", "missing_preloaded"): _set(("hsts",), {"present": False, "header": None, "preloaded": True,
                                                    "preload_status": "preloaded", "preload_list_date": "2026-12-24"}),
    ("HSTS", "missing_login"): _set(("hsts",), {"present": False, "header": None}),
    # 4.1.22
    ("HSTS", "no_max_age"): _all(_set(("hsts",), {"present": True, "header": "includeSubDomains", "max_age": None,
                                                  "includes_subdomains": True, "preload_directive": False}),
                                 _set(("page_signals", "a11y", "password_forms"), []),
                                 _set(("page_signals", "a11y", "password_fields"), 0)),
    ("HSTS", "no_max_age_login"): _set(("hsts",), {"present": True, "header": "max-age=\u201c31536000\u201d", "max_age": None,
                                                   "includes_subdomains": False, "preload_directive": False}),
    ("Mail server certificate key", "weak_key"): _merge_mx("mx1.mailhost.example", cert_key_bits=1024),
    ("Mail server certificate key", "weak_signature"): _merge_mx("mx2.mailhost.example",
                                                                 cert_sig_alg="sha1WithRSAEncryption"),
    # 4.1.61
    ("Mail server post-quantum key exchange", "not_offered"): lambda r: r,
    ("Mail server post-quantum key exchange", "offered"): _set(("mx_weak_tls", "results"), {
        "mx1.mailhost.example": {"legacy": "refused", "obsolete": "refused", "pq": "offered", "pq_group": "X25519MLKEM768"}}),
    ("Mail server legacy TLS", "accepted"): _set(("mx_weak_tls", "results", "mx2.mailhost.example"),
                                                 {"legacy": "accepted", "legacy_version": "TLSv1",
                                                  "obsolete": "accepted",
                                                  "obsolete_suite": "TLS_RSA_WITH_3DES_EDE_CBC_SHA"}),
    ("Mail server software", "exchange_onprem"): _merge_mx(
        "mx1.mailhost.example", banner="220 mx1.mailhost.example Microsoft ESMTP MAIL Service ready at "
                                       "Wed, 9 Dec 2026 10:00:00 -0800"),
    # 4.1.62
    ("Mail server software", "exchange_supported"): lambda r: _set(("mail_web",), {"results": {"mx1.mailhost.example": {
        "exchange_version": "15.2.2956.6", "exchange_version_source": "owa_header", "url": "https://mx1.mailhost.example/owa/"}}})(
        _merge_mx("mx1.mailhost.example", banner="220 mx1.mailhost.example Microsoft ESMTP MAIL Service ready at "
                                                 "Wed, 9 Dec 2026 10:00:00 -0800")(r)),
    **{("Software updates", outcome): _set(("software_updates",), {"items": [
        {"key": "wordpress", "name": "WordPress", "version": version, "newest": "7.1.5", "newest_on": "2026-11-18", "missed": missed,
         "since": since, "status": outcome},
        {"key": "php", "name": "PHP", "version": "8.4.11", "newest": "8.4.29", "newest_on": "2026-12-17", "missed": 14,
         "since": "2025-08-28", "status": "shown"}]})
       for outcome, version, missed, since in (("current", "7.1.5", 0, None), ("behind", "7.1.2", 3, "2026-10-06"))},
    ("Mail server version shown", "shown"): _merge_mx(
        "mx2.mailhost.example", banner="220 mx2.mailhost.example ESMTP Exim 4.98 Wed, 09 Dec 2026 18:00:00 +0000"),
    ("Password paste allowed", "blocked"): _set(("page_signals", "a11y", "paste_blocked"),
                                                ['<input type="password" name="password">']),
    ("Source maps", "referenced"): _merge("source_maps", maps=[{
        "script": "https://sample-vendor.example/assets/app.min.js",
        "map": "app.min.js.map"}]),
    ("www and apex resolve", "half_missing_www"): _merge("www_apex_unified", outcome="half_missing",
                                                         missing_side="www", www_resolves=False),
    ("www and apex unified", "canonical"): _merge("www_apex_unified", outcome="canonical",
                                                  apex_final="sample-vendor.example",
                                                  www_final="www.sample-vendor.example"),
    ("www and apex unified", "split"): _merge("www_apex_unified", outcome="split",
                                              apex_final="sample-vendor.example",
                                              www_final="www.sample-vendor.example"),
    # ── 4.1.13 ──────────────────────────────────────────────────────────────
    # A lookup that failed is reported as that, never as a pass or a missing record.
    ("SPF policy", "include_pass_all"): _merge("spf", include_pass_all=["_spf.mailhost.example", "open.example"]),
    ("SPF policy", "unchecked"): _set(("spf",), {"status": "error", "error": "timeout", "record": None,
                                                 "lookup_count": None}),
    ("SPF lookup count", "unchecked"): _merge("spf", failed_lookups=["_spf.mailhost.example"]),
    ("SPF mechanisms", "unchecked"): _merge("spf", failed_lookups=["_spf.mailhost.example"]),
    ("DMARC policy", "unchecked"): _set(("dmarc",), {"present": False, "policy": None, "record": None,
                                                     "error": "timeout", "inherited_from": None}),
    ("DMARC external reports", "unchecked"): _merge(
        "dmarc", rua=["mailto:r@reports.example"],
        rua_external=[{"address": "mailto:r@reports.example", "domain": "reports.example", "authorized": None}]),
    ("MX hosts resolve", "unchecked"): _set(("mx", "mx_hosts", "mx2.mailhost.example"),
                                            {"v4": [], "v6": [], "resolves": None, "ptr": []}),
    ("MX reverse DNS", "unchecked"): _set(("mx", "mx_hosts", "mx2.mailhost.example", "ptr"),
                                          [{"address": "198.51.100.26", "name": None, "confirmed": None}]),
    ("MX reverse DNS matches", "unchecked"): _set(("mx", "mx_hosts", "mx2.mailhost.example", "ptr"), [
        {"address": "198.51.100.26", "name": "mx2.mailhost.example", "confirmed": None}]),
    ("DKIM (common selectors)", "unchecked"): _merge("dkim", found=[], keys={}, worst_strength=None,
                                                     failed=["selector1", "google"]),
    ("BIMI", "unchecked"): _set(("bimi",), {"present": False, "error": "timeout"}),
    ("MTA-STS", "unchecked"): _set(("mta_sts",), {"present": False, "error": "timeout"}),
    ("TLS-RPT", "unchecked"): _set(("tls_rpt",), {"present": False, "error": "timeout"}),
    ("DANE TLSA on MX", "unchecked"): _merge("dane", without_tlsa=["mx1.mailhost.example"],
                                             failed=["mx2.mailhost.example"]),
    ("DNSSEC", "unchecked"): _set(("dnssec", "domain"), {"dnskey": False, "ad_flag": False, "error": "timeout"}),
    ("CAA records", "unchecked"): _set(("caa",), {"present": False, "issue": [], "issue_wild": [], "iodef": [],
                                                  "records": [], "error": "timeout"}),
    ("Nameserver count", "unchecked"): _set(("ns_soa",), {"nameservers": [], "ns_count": 0, "ns_error": "timeout",
                                                          "soa": None, "soa_error": "timeout"}),
    ("Authoritative delegation", "unprobed"): _merge("ns_health", probed=0, unprobed=[
        "ns1.dnshost.example", "ns2.dnshost.example", "ns3.dnshost.example"]),
    ("Nameservers on IPv6", "unchecked"): _set(("infra_routing", "ns", "hosts"), {
        "ns1.dnshost.example": {"v4": ["203.0.113.1"], "v6": ["2001:db8:53::1"]},
        "ns2.dnshost.example": {"v4": ["203.0.113.2"], "v6": [], "v6_failed": True}}),
    ("Mail servers on IPv6", "unchecked"): _set(("infra_routing", "mx", "hosts", "mx2.mailhost.example"),
                                                {"v4": ["198.51.100.26"], "v6": [], "v6_failed": True}),
    ("Dangling CNAME", "unchecked"): _set(("dangling_cname", "names", "www.sample-vendor.example"),
                                          {"chain": [], "end": "error"}),
    ("Unregistered domains in records", "unchecked"): _merge("unregistered_domains", unknown=["mailhost.example"]),
    ("Wildcard DNS", "unchecked"): _merge("wildcard_dns", wildcard=None, error="timeout"),
    ("Private addresses in DNS", "unchecked"): _merge("private_addrs", error="timeout"),
    ("HTTPS DNS record", "unchecked"): _merge("https_rr", present=None, error="timeout"),
    ("IPv6", "unchecked"): _set(("ip_routing", "v6"), {"address": None, "error": "AAAA record lookup failed: timeout"}),
    ("Domains the page uses", "unchecked"): _merge("script_domains", unknown=["jsdelivr.net"]),
    ("Known-vulnerable libraries", "unchecked"): _merge("redirect", body_truncated=True, body_cap_used=262144),
    ("security.txt", "unchecked"): _set(("security_txt",), {"present": False, "contact": [], "error": "timed out"}),
    ("security.txt", "no_contact"): _merge("security_txt", contact=["security@sample-vendor.example"]),
    ("security.txt Policy", "present"): _merge("security_txt", policy="https://sample-vendor.example/security-policy"),
    ("security.txt Policy", "not_https"): _merge("security_txt", policy="http://sample-vendor.example/security-policy"),
    ("CSP script-src safety", "short_nonce"): _real_csp("script-src 'nonce-YWJj'"),
    ("CSP script-src safety", "nonce_under_128"): _real_csp("script-src 'nonce-YWJjZGVmZ2hpams='"),
    ("CSP script-src safety", "unsafe_eval"): _real_csp(
        "script-src 'nonce-MDEyMzQ1Njc4OWFiY2RlZg==' 'strict-dynamic' 'unsafe-eval'; base-uri 'none'"),
    ("CSP nonce reuse", "fresh"): _all(_real_csp("script-src 'nonce-MDEyMzQ1Njc4OWFiY2RlZg=='"), _set(("csp_nonce",), {
        "outcome": "fresh", "url": "https://sample-vendor.example/", "first": ["MDEyMzQ1Njc4OWFiY2RlZg=="],
        "second": ["ZmVkY2JhOTg3NjU0MzIxMA=="], "repeated": [], "error": None})),
    ("CSP nonce reuse", "reused"): _all(_real_csp("script-src 'nonce-MDEyMzQ1Njc4OWFiY2RlZg=='"), _set(("csp_nonce",), {
        "outcome": "reused", "url": "https://sample-vendor.example/", "first": ["MDEyMzQ1Njc4OWFiY2RlZg=="],
        "second": ["MDEyMzQ1Njc4OWFiY2RlZg=="], "repeated": ["MDEyMzQ1Njc4OWFiY2RlZg=="], "error": None})),
    ("Integrity-Policy", "enforced"): _merge("server_header", integrity_policy="blocked-destinations=(script)"),
    ("Integrity-Policy", "report_only"): _merge(
        "server_header", integrity_policy_report_only="blocked-destinations=(script), endpoints=(default)"),
    ("Certificate Transparency", "too_few"): _merge("tls", cert_sct_logs=1),
    ("Extended master secret", "missing"): _merge("tls_legacy", ems="no"),
    ("TLS 1.2 SHA-1 signatures", "accepted"): _merge("tls_legacy", sha1_sig="accepted", sha1_sig_alg="SHA-1"),
    ("MTA-STS certificate names", "match"): _sts_names("enforce", "*.mailhost.example"),
    ("MTA-STS certificate names", "mismatch_enforce"): _sts_names("enforce", "mail.other.example"),
    ("MTA-STS certificate names", "mismatch_testing"): _sts_names("testing", "mail.other.example"),
    ("DANE record match", "match"): _dane(True, "aa"),
    ("DANE record match", "mismatch"): _dane(True, "bb"),
    ("DANE record match", "not_used"): _dane(False, "aa"),
    # 4.1.14
    ("SPF policy", "missing_dkim_dmarc"): _set(("spf",), {
        "status": "missing", "record": None, "lookup_count": None, "redirect_target": None, "record_count": 0,
        "domain": "sample-vendor.example"}),
}
