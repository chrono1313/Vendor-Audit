"""What each collector returns (3.9.0, phase 4 of 4.0).

Each result kind is declared once below as a dataclass: the fields its
collector may return and the types of their values. A field may be absent;
None is always allowed ("not determined"). Results stay plain dicts, so
"absent" and "None" keep their meanings and every reader works as before;
the declarations are what results are checked against:

  validate(key, value)  the problems with one result: a field that isn't
                        declared, or a value of the wrong type.
  problems(results)     the same for every result of an audit.
  strict(results)       results whose reads of an undeclared field raise
                        UndeclaredField. The tests and the parity harness
                        turn it on (VENDOR_AUDIT_STRICT=1), so a check or
                        report line that reads a field no collector
                        returns fails at once, and so does a test case
                        that sets one.

The scheduler logs a warning for each problem in a real audit. A stored
audit (--json) carries SCHEMA; raise it when a field is renamed or
removed or changes type.

Generated in 3.9.0 from the 158-domain corpus and the fields the real
check functions return during the test suite. Keep it by hand from now
on: a new field goes here when its collector starts returning it.

Keys starting with "_" (_scan, _partial, ...) are the audit's own notes,
not collector results, and aren't declared.
"""
import os
import types
import typing
from dataclasses import dataclass, fields
from typing import Any

SCHEMA = 1

RESULTS: dict = {}          # result key -> its dataclass


def result(*keys):
    """Declare the dataclass below as the result of these keys."""
    def wrap(cls):
        for k in keys:
            RESULTS[k] = cls
        return cls
    return wrap


class UndeclaredField(KeyError):
    """A read of a field the result doesn't declare (strict mode)."""


@result('bimi')
@dataclass
class Bimi:
    error: str | None = None
    has_logo: bool | None = None
    has_vmc: bool | None = None
    logo_url: str | None = None
    present: bool | None = None
    record: str | None = None
    selfassert: bool | None = None
    vmc_url: str | None = None


@result('caa')
@dataclass
class Caa:
    error: str | None = None
    inherited_from: str | None = None
    iodef: list | None = None
    issue: list | None = None
    issue_wild: list | None = None
    outside: dict | None = None
    present: bool | None = None
    records: list | None = None


@result('cert_variant')
@dataclass
class CertVariant:
    error: str | None = None
    host: str | None = None
    issuer: str | None = None
    missing: list | None = None
    names: list | None = None
    not_after: str | None = None
    outcome: str | None = None
    sha256: str | None = None
    tls_version: str | None = None


@result('redirecting_cert')
@dataclass
class RedirectingCert:
    error: str | None = None
    host: str | None = None
    issuer: str | None = None
    names: list | None = None
    not_after: str | None = None
    outcome: str | None = None
    sha256: str | None = None
    tls_version: str | None = None


@result('change_password')
@dataclass
class ChangePassword:
    control_location: str | None = None
    control_status: int | None = None
    error: str | None = None
    location: str | None = None
    outcome: str | None = None
    status: int | None = None
    url: str | None = None


@result('clock')
@dataclass
class Clock:
    error: str | None = None
    home_page_time: str | None = None
    outcome: str | None = None
    server_time: str | None = None
    skew_seconds: float | None = None


@result('connection_reliability')
@dataclass
class ConnectionReliability:
    dropped: int | None = None
    error: str | None = None
    failed: list | None = None
    failed_by_label: list | None = None
    hosts: list | None = None
    requests: int | None = None
    status: str | None = None


@result('cors')
@dataclass
class Cors:
    details: dict | None = None
    error: str | None = None
    outcome: str | None = None


@result('csp_analysis')
@dataclass
class CspAnalysis:
    base_uri_outcome: str | None = None
    directives: dict | None = None
    enforcement_outcome: str | None = None
    error: str | None = None
    findings: list | None = None
    form_action_outcome: str | None = None
    frame_ancestors_outcome: str | None = None
    object_src_outcome: str | None = None
    policies: int | None = None
    present: bool | None = None
    script_src_outcome: str | None = None
    trusted_types_outcome: str | None = None


@result('csp_nonce')
@dataclass
class CspNonce:
    error: str | None = None
    first: list | None = None
    outcome: str | None = None
    repeated: list | None = None
    second: list | None = None
    url: str | None = None


@result('dane', 'redirect_target_dane')
@dataclass
class Dane:
    error: str | None = None
    failed: list | None = None
    mx_count: int | None = None
    records: dict | None = None
    secure: dict | None = None
    with_tlsa: list | None = None
    without_tlsa: list | None = None


@result('dangling_cname')
@dataclass
class DanglingCname:
    dangling: list | None = None
    error: str | None = None
    names: dict | None = None


@result('dkim', 'redirect_target_dkim')
@dataclass
class Dkim:
    checked: list | None = None
    error: str | None = None
    failed: list | None = None
    found: list | None = None
    keys: dict | None = None
    records: dict | None = None
    worst_strength: str | None = None


@result('dmarc', 'redirect_target_dmarc')
@dataclass
class Dmarc:
    adkim: str | None = None
    aspf: str | None = None
    bad_tags: list | None = None
    error: str | None = None
    inherited_from: str | None = None
    not_first: str | None = None
    np: str | None = None
    outside: dict | None = None
    pct: int | None = None
    policy: str | None = None
    policy_error: str | None = None
    present: bool | None = None
    record: str | None = None
    record_count: int | None = None
    records: list | None = None
    rua: list | None = None
    rua_external: list | dict | None = None
    rua_valid: bool | None = None
    ruf: list | None = None
    ruf_outside: list | None = None
    sp: str | None = None
    testing: bool | None = None
    walked: list | None = None
    wrong_version: str | None = None


@result('dnssec')
@dataclass
class Dnssec:
    domain: dict | None = None
    error: str | None = None
    name: str | None = None
    tld: dict | None = None


@result('error_page')
@dataclass
class ErrorPage:
    banner: Any = None
    detected: str | None = None
    error: str | None = None
    outcome: str | None = None
    probe_url: str | None = None
    status: int | None = None
    version: Any = None


@result('gpc')
@dataclass
class Gpc:
    error: str | None = None
    gpc: bool | None = None
    outcome: str | None = None
    status: int | None = None


@result('hsts')
@dataclass
class Hsts:
    error: str | None = None
    header: str | None = None
    includes_subdomains: bool | None = None
    max_age: int | None = None
    preload_cached_at: float | None = None
    preload_directive: bool | None = None
    preload_error: str | None = None
    preload_list_date: str | None = None
    preload_status: str | None = None
    preloaded: bool | None = None
    preloaded_via: str | None = None
    present: bool | None = None


@result('http_redirect', 'http_redirect_typed')
@dataclass
class HttpRedirect:
    challenge: str | None = None
    detail: str | None = None
    error: str | None = None
    final_url: str | None = None
    first_hop_url: str | None = None
    page_moves: dict | None = None
    page_title: str | None = None
    port: str | None = None
    redirect_codes: list | None = None
    redirect_hops: list | None = None
    start_host: str | None = None
    status: str | None = None
    status_code: int | None = None


@result('http_redirect_other')
@dataclass
class HttpRedirectOther:
    challenge: str | None = None
    detail: str | None = None
    error: str | None = None
    final_url: str | None = None
    first_hop_url: str | None = None
    host: str | None = None
    page_moves: dict | None = None
    page_title: str | None = None
    port: str | None = None
    redirect_codes: list | None = None
    redirect_hops: list | None = None
    resolves: bool | None = None
    start_host: str | None = None
    status: str | None = None
    status_code: int | None = None


@result('http_version')
@dataclass
class HttpVersion:
    error: str | None = None
    version: str | None = None


@result('https_rr')
@dataclass
class HttpsRr:
    alpn: list | None = None
    ech: bool | None = None
    error: str | None = None
    present: bool | None = None
    records: list | None = None


@result('infra_routing', 'redirect_target_infra_routing')
@dataclass
class InfraRouting:
    error: str | None = None
    max_lookups: int | None = None
    mx: dict | None = None
    ns: dict | None = None


@result('ip_routing')
@dataclass
class IpRouting:
    error: str | None = None
    ripe_cached_at: float | None = None
    ripe_fresh: bool | None = None
    v4: dict | None = None
    v6: dict | None = None


@result('ms_setup', 'redirect_target_ms_setup')
@dataclass
class MsSetup:
    error: str | None = None
    names: list | None = None


@result('site_names')
@dataclass
class SiteNames:
    error: str | None = None
    names: list | None = None


@result('mail_srv')
@dataclass
class MailSrv:
    error: str | None = None
    services: dict | None = None


@result('mta_sts', 'redirect_target_mta_sts')
@dataclass
class MtaSts:
    error: str | None = None
    id: str | None = None
    invalid: str | None = None
    present: bool | None = None
    record: str | None = None


@result('mta_sts_policy', 'redirect_target_mta_sts_policy')
@dataclass
class MtaStsPolicy:
    error: str | None = None
    failure: str | None = None
    fetched: bool | None = None
    max_age: int | None = None
    mode: str | None = None
    mx: list | None = None
    problems: list | None = None


@result('mx', 'redirect_target_mx')
@dataclass
class Mx:
    entries: list | None = None
    error: str | None = None
    mx_hosts: dict | None = None
    mx_targets_cname: list | None = None
    mx_targets_ip: list | None = None
    null_mx: bool | None = None
    alias_of: str | None = None


@result('mx_weak_tls')
@dataclass
class MxWeakTls:
    error: str | None = None
    results: dict | None = None


@result('ns_health', 'redirect_target_ns_health')
@dataclass
class NsHealth:
    behaviour_cached: dict | None = None
    edns: dict | None = None
    error: str | None = None
    glue_old: dict | None = None
    glue_own: dict | None = None
    lame_ns: list | None = None
    ns_cname: dict | None = None
    ns_list: list | None = None
    ns_sets: dict | None = None
    open_resolver_ns: list | None = None
    outside: bool | None = None
    parent: dict | None = None
    primaries: dict | None = None
    probed: int | None = None
    serials: dict | None = None
    soa_sigs: dict | None = None
    soa_ttls: dict | None = None
    tcp: dict | None = None
    ttls: list | None = None
    ttls_asked: bool | None = None
    unprobed: list | None = None
    versions: dict | None = None


@result('ns_soa')
@dataclass
class NsSoa:
    error: str | None = None
    name: str | None = None
    nameservers: list | None = None
    ns_count: int | None = None
    ns_error: Any = None
    outside: bool | None = None
    soa: dict | None = None
    soa_error: Any = None
    zone: str | None = None


@result('os_eol')
@dataclass
class OsEol:
    any_eol: bool | None = None
    error: str | None = None
    os_findings: list | None = None
    tls_old_stack: bool | None = None
    tls_signals: list | None = None


@result('page_signals', 'page_contents')
@dataclass
class PageSignals:
    a11y: dict | None = None
    body_bytes: int | None = None
    error: str | None = None
    external: list | None = None
    external_scripts: int | None = None
    external_styles: int | None = None
    external_urls: list | None = None
    file_listing: str | None = None
    forms_http_action: list | None = None
    forms_https_page: bool | None = None
    forms_total: int | None = None
    iframe_count: int | None = None
    js_shell: bool | None = None
    meta_csp: str | None = None
    mixed_active: list | None = None
    mixed_active_count: int | None = None
    mixed_outcome: str | None = None
    parsed: bool | None = None
    plugins: list | None = None
    private_refs: list | None = None
    private_refs_total: int | None = None
    scripts_total: int | None = None
    seen: dict | None = None
    sri_external_total: int | None = None
    sri_missing: list | None = None
    sri_outcome: str | None = None
    sri_protected: int | None = None
    stylesheets_total: int | None = None
    third_party_origins: list | None = None
    third_party_script_origins: list | None = None


@result('private_addrs')
@dataclass
class PrivateAddrs:
    error: str | None = None
    names: dict | None = None
    private: list | None = None


@result('redirect')
@dataclass
class Redirect:
    _https_timed_out: bool | None = None
    _why: str | None = None
    _why_host: str | None = None
    body_cap_used: int | None = None
    body_looks_like_html: bool | None = None
    body_truncated: bool | None = None
    elapsed_ms: float | None = None
    error: str | None = None
    final: str | None = None
    final_url: str | None = None
    first_hop_url: str | None = None
    http2_refused: int | str | None = None
    original: str | None = None
    redirected: bool | None = None
    retried: bool | None = None
    slow_site: bool | None = None
    start_url: str | None = None
    www_fallback: bool | None = None
    www_fallback_host: str | None = None


@result('script_domains')
@dataclass
class ScriptDomains:
    checked: list | None = None
    error: str | None = None
    fetched: bool | None = None
    missing: list | None = None
    unknown: list | None = None
    untrusted: list | None = None
    uses: dict | None = None


@result('security_txt')
@dataclass
class SecurityTxt:
    canonical: list | None = None
    contact: list | None = None
    error: str | None = None
    excerpt: str | None = None
    expired: bool | None = None
    expires: str | None = None
    expires_far: bool | None = None
    final_url: str | None = None
    found_at: str | None = None
    other_answer: str | None = None
    policy: str | None = None
    present: bool | None = None
    unformatted_at: str | None = None


@result('server_header')
@dataclass
class ServerHeader:
    age: str | None = None
    alt_svc: str | None = None
    atlassian_product: Any = None
    atlassian_version: Any = None
    body_bytes: int | None = None
    bot_challenge: bool | None = None
    bot_challenge_kind: str | None = None
    cache_control: str | None = None
    cdn: str | None = None
    charset: str | None = None
    charset_source: str | None = None
    coep: str | None = None
    content_encoding: str | None = None
    content_length_actual: int | None = None
    content_length_hdr: str | None = None
    content_type: str | None = None
    cookies: list | None = None
    coop: str | None = None
    corp: str | None = None
    csp: str | None = None
    csp_frame_ancestors: bool | None = None
    csp_quality: str | None = None
    csp_report_only: str | None = None
    date: str | None = None
    debug_headers: dict | None = None
    error: str | None = None
    exchange_version: str | None = None
    exchange_version_source: str | None = None
    expect_ct: str | None = None
    expires: str | None = None
    final_url: str | None = None
    grafana_version: str | None = None
    http3_advertised: bool | None = None
    integrity_policy: str | None = None
    integrity_policy_report_only: str | None = None
    jenkins_version: Any = None
    kibana_version: str | None = None
    nel: str | None = None
    obsolete_csp_headers: dict | None = None
    origin_agent_cluster: str | None = None
    permissions_policy: str | None = None
    public_key_pins: Any = None
    referrer_policy: str | None = None
    refusal_title: str | None = None
    report_to: str | None = None
    reporting_endpoints: str | None = None
    roundcube_version: str | None = None
    server: str | None = None
    sharepoint_version: str | None = None
    stack: list | None = None
    status_code: int | None = None
    via: str | None = None
    x_aspnet_version: str | None = None
    x_aspnetmvc_version: str | None = None
    x_content_type: str | None = None
    x_frame_options: str | None = None
    x_powered_by: str | None = None
    x_xss_protection: str | None = None


@result('site_files')
@dataclass
class SiteFiles:
    error: str | None = None
    fetched: bool | None = None
    files: list | None = None
    libraries: list | None = None
    not_read: list | None = None


@result('source_maps')
@dataclass
class SourceMaps:
    checked: list | None = None
    error: str | None = None
    errors: list | None = None
    fetched: bool | None = None
    maps: list | None = None


@result('redirect_target_spf', 'spf')
@dataclass
class Spf:
    domain: str | None = None
    error: str | None = None
    failed_lookups: list | None = None
    include_pass_all: list | None = None
    include_wide: list | None = None
    ipv4_addresses: int | None = None
    lookup_count: int | None = None
    lookup_tree: list | None = None
    missing_includes: list | None = None
    record: str | None = None
    record_count: int | None = None
    redirect_record: str | None = None
    redirect_target: str | None = None
    status: str | None = None
    syntax_errors: list | None = None
    txt_records: list | None = None
    txt_size: int | None = None
    uses_ptr: bool | None = None
    void_lookups: int | None = None


@result('ssl_labs')
@dataclass
class SslLabs:
    criteria_version: str | None = None
    error: str | None = None
    findings: list | None = None
    grades: list | None = None
    test_time_ms: int | None = None
    worst_grade: str | None = None


@result('redirect_target_starttls_mx', 'starttls_mx')
@dataclass
class StarttlsMx:
    error: str | None = None
    mx_count: int | None = None
    results: dict | None = None


@result('tech_eol')
@dataclass
class TechEol:
    any_eol: bool | None = None
    error: str | None = None
    techs: list | None = None


@result('tls')
@dataclass
class Tls:
    address: str | None = None
    alpn_protocol: str | None = None
    ca_keys: list | None = None
    ca_keys_read: str | None = None
    cert_aki: str | None = None
    cert_checked: str | None = None
    cert_crl: list | None = None
    cert_earliest_sct: str | None = None
    cert_error_reason: str | None = None
    cert_expires: str | None = None
    cert_failed_details: dict | None = None
    cert_issued: str | None = None
    cert_issuer: str | None = None
    cert_key_bits: int | None = None
    cert_key_curve: str | None = None
    cert_key_fault: str | None = None
    cert_key_type: str | None = None
    cert_lifetime_days: int | None = None
    cert_names_match: bool | None = None
    cert_ocsp: list | None = None
    cert_org: str | None = None
    cert_remaining_pct: float | None = None
    cert_remaining_seconds: int | None = None
    cert_san_names: list | None = None
    cert_sct_logs: int | None = None
    cert_serial: str | None = None
    cert_sha256: str | None = None
    cert_sig_alg: str | None = None
    cert_uses: list | None = None
    chain_key_ids: list | None = None
    chain_missing: str | None = None
    chain_root_name: str | None = None
    chain_root_sha256: str | None = None
    chain_sent: list | None = None
    chain_sent_count: int | None = None
    chain_status: str | None = None
    chain_verified: list | None = None
    chain_verified_count: int | None = None
    cipher: str | None = None
    error: str | None = None
    host: str | None = None
    port: str | None = None
    retried: bool | None = None
    tls_cert_error: bool | None = None
    version: str | None = None


@result('tls_legacy')
@dataclass
class TlsLegacy:
    cbc: str | None = None
    cbc_suite: str | None = None
    classic: str | None = None
    classic_group: str | None = None
    des3: str | None = None
    des3_suite: str | None = None
    dhe: str | None = None
    dhe_bits: int | None = None
    dhe_suite: str | None = None
    ems: str | None = None
    error: str | None = None
    null_cipher: str | None = None
    pq: str | None = None
    pq_group: str | None = None
    rc4: str | None = None
    rc4_suite: str | None = None
    reneg: str | None = None
    sha1_sig: str | None = None
    sha1_sig_alg: str | None = None
    static_ecdh: str | None = None
    static_ecdh_suite: str | None = None
    static_rsa: str | None = None
    tls1_0: str | None = None
    tls1_1: str | None = None


@result('redirect_target_tls_rpt', 'tls_rpt')
@dataclass
class TlsRpt:
    error: str | None = None
    present: bool | None = None
    record: str | None = None
    record_count: int | None = None
    rua: str | None = None


@result('transcript')
@dataclass
class Transcript:
    """What the audit asked and what came back (transcript.py)."""
    cut: bool | None = None
    dns: list | None = None
    domain: str | None = None
    error: str | None = None
    http: list | None = None
    site: str | None = None
    tls: list | None = None


@result('unregistered_domains')
@dataclass
class UnregisteredDomains:
    checked: list | None = None
    error: str | None = None
    fetched: bool | None = None
    missing: dict | None = None
    unknown: list | None = None


@result('mail_web')
@dataclass
class MailWeb:
    error: str | None = None
    results: dict | None = None


@result('software_updates')
@dataclass
class SoftwareUpdates:
    error: str | None = None
    items: list | None = None


@result('versioned_libs')
@dataclass
class VersionedLibs:
    any_eol: bool | None = None
    error: str | None = None
    libraries: list | None = None
    vulnerable: dict | None = None


@result('wildcard_dns')
@dataclass
class WildcardDns:
    addresses: list | None = None
    error: str | None = None
    name: str | None = None
    wildcard: bool | None = None


@result('www_apex_unified')
@dataclass
class WwwApexUnified:
    apex_canonical: str | None = None
    apex_error: str | None = None
    apex_final: str | None = None
    apex_final_https: bool | None = None
    apex_first_hsts: str | None = None
    apex_host: str | None = None
    apex_resolves: bool | None = None
    canonical_host: str | None = None
    error: str | None = None
    missing_side: str | None = None
    outcome: str | None = None
    www_canonical: str | None = None
    www_error: str | None = None
    www_final: str | None = None
    www_final_https: bool | None = None
    www_first_hsts: str | None = None
    www_host: str | None = None
    www_resolves: bool | None = None


# ── Checking ─────────────────────────────────────────────────────────────────

def _types(annotation):
    if annotation is Any:
        return None
    args = typing.get_args(annotation) if isinstance(annotation, types.UnionType) else (annotation,)
    return tuple(a for a in args if a is not type(None))


_FIELDS = {cls: {f.name: _types(f.type) for f in fields(cls)} for cls in set(RESULTS.values())}


def declared(key):
    """{field: allowed types or None for any} for a result key; None when
    the key isn't a declared result."""
    cls = RESULTS.get(key)
    return _FIELDS[cls] if cls else None


def validate(key, value):
    """The problems with one result, as short sentences; [] when none."""
    if key.startswith("_") or value is None:
        return []
    spec = declared(key)
    if spec is None:
        return [f"{key}: not a declared result"]
    if not isinstance(value, dict):
        return [f"{key}: a {type(value).__name__}, not a dict"]
    out = []
    for name, v in value.items():
        if name not in spec:
            out.append(f"{key}.{name}: not declared")
        elif v is not None and spec[name] and not isinstance(v, spec[name]):
            want = " or ".join(t.__name__ for t in spec[name])
            out.append(f"{key}.{name}: a {type(v).__name__}, declared {want}")
    return out


def problems(results):
    """Every problem with an audit's results."""
    return [p for k, v in (results or {}).items() for p in validate(k, v)]


# ── Strict reads ─────────────────────────────────────────────────────────────

def is_strict():
    return os.environ.get("VENDOR_AUDIT_STRICT", "").strip() == "1"


class _StrictResult(dict):
    """One result whose reads of an undeclared field raise."""
    __slots__ = ("_key", "_spec")

    def _check(self, name):
        if name not in self._spec:
            raise UndeclaredField(f"{self._key}.{name} is read but not declared in schema.py")

    def __getitem__(self, name):
        self._check(name)
        return dict.__getitem__(self, name)

    def get(self, name, default=None):
        self._check(name)
        return dict.get(self, name, default)

    def __contains__(self, name):
        self._check(name)
        return dict.__contains__(self, name)


class _StrictResults(dict):
    """An audit's results whose reads of an undeclared result raise."""

    def _check(self, key):
        if isinstance(key, str) and not key.startswith("_") and key not in RESULTS:
            raise UndeclaredField(f"results[{key!r}] is read but not declared in schema.py")

    def __getitem__(self, key):
        self._check(key)
        return dict.__getitem__(self, key)

    def get(self, key, default=None):
        self._check(key)
        return dict.get(self, key, default)

    def __contains__(self, key):
        self._check(key)
        return dict.__contains__(self, key)


def _strict_one(key, value):
    spec = declared(key)
    if spec is None or not isinstance(value, dict) or isinstance(value, _StrictResult):
        return value
    out = _StrictResult(value)
    out._key, out._spec = key, spec
    return out


def strict(results):
    """`results` with strict reads when strict mode is on (a copy; results
    are never written after the audit), else `results` itself."""
    if not is_strict() or isinstance(results, _StrictResults) or not isinstance(results, dict):
        return results
    return _StrictResults({k: _strict_one(k, v) for k, v in results.items()})
