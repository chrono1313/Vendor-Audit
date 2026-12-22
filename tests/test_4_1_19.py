"""4.1.19: ratings that didn't follow the standard they cite, and failed
lookups that were rated as answers."""
import os
import sys
from unittest import mock

import httpx
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

import evidence_fixtures as fx                      # noqa: E402
from vendor_audit import audit_checks as ac         # noqa: E402

D = "sample-vendor.example"
KEY = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC7"


def _dns(zone, failing=()):
    def resolve(name, rtype, *a, **k):
        name = str(name).lower().rstrip(".")
        return ["ERROR:timeout"] if (name, rtype) in failing else list(zone.get((name, rtype), []))
    return mock.patch.object(ac, "resolve", resolve)


def _rate(label, **results):
    d = fx.base()
    for key, value in results.items():
        d[key] = value
    return next(((f["outcome"], f["severity"]) for f in ac.assess_results(d) if f["label"] == label), None)


def _txt(check, name, *records, failing=()):
    with _dns({(name, "TXT"): records}, failing):
        return check(D)


# ── DMARC, DKIM, MTA-STS, TLS-RPT, BIMI ─────────────────────────────────────

@pytest.mark.parametrize("record, policy, rating", [
    ("v=DMARC1; p = reject; rua = mailto:d@sample-vendor.example", "reject", ("reject", "pass")),
    ("v = DMARC1 ; P=Reject", "reject", ("reject", "pass")), ("v=DMARC1;p=quarantine;", "quarantine", ("quarantine", "low")),
    ("v=DMARC1; p=none", "none", ("none", "high")), ("v=dmarc1; p=reject", None, ("wrong_version", "critical")),
    ("p=reject; v=DMARC1", None, ("not_first", "critical")), ("v=DMARC10; p=reject", None, ("not_first", "critical")),
])
def test_dmarc(record, policy, rating):
    r = _txt(ac.check_dmarc, f"_dmarc.{D}", record)
    assert r.get("policy") == policy and _rate("DMARC policy", dmarc=r) == rating


def test_dmarc_tags_with_spaces():
    r = ac._parse_dmarc_record("v=DMARC1; p = reject; sp =none; t= y; pct = 50; adkim = s; rua = mailto:a@b.example , mailto:c@d.example")
    assert (r["sp"], r["testing"], r["pct"], r["adkim"], r["rua"], r["bad_tags"]) == \
        ("none", True, 50, "s", ["mailto:a@b.example", "mailto:c@d.example"], [])


@pytest.mark.parametrize("record, found", [
    (f"v=DKIM1; k=rsa; p={KEY}", True), (f"k=rsa; p={KEY}", True), (f"p={KEY}", True), (f"v = DKIM1; p={KEY}", True),
    ("v=DKIM1; p=", True), (f"v=DKIM2; p={KEY}", False), ("v=spf1 -all", False), ("v=DMARC1; p=reject", False), ("hello", False),
])
def test_dkim_keys_without_a_version(record, found):
    assert _txt(ac.check_dkim_common, f"selector1._domainkey.{D}", record)["found"] == (["selector1"] if found else [])


@pytest.mark.parametrize("records, outcome", [
    (["v=STSv1; id=20260101"], "published"), (["v=STSv1; id=1", "v=STSv1; id=2"], "record_invalid"),
    (["v=STSv1;"], "record_invalid"), (["other", "v=STSv1; id=1;"], "published"), (["x v=STSv1; id=1"], "missing"),
])
def test_mta_sts_record(records, outcome):
    r = _txt(ac.check_mta_sts, f"_mta-sts.{D}", *records)
    assert _rate("MTA-STS", mta_sts=r, mta_sts_policy={"fetched": False, "error": "timed out"})[0] == outcome


@pytest.mark.parametrize("records, outcome", [
    (["v=TLSRPTv1; rua=mailto:a@b.example"], "present"), (["v=TLSRPTv1;"], "bad_address"),
    (["v=TLSRPTv1; rua=mailto:a@b.example", "v=TLSRPTv1; rua=mailto:c@d.example"], "multiple"), ([], "missing"),
])
def test_tls_rpt_record(records, outcome):
    assert _rate("TLS-RPT", tls_rpt=_txt(ac.check_tls_rpt, f"_smtp._tls.{D}", *records))[0] == outcome


def test_bimi_does_not_blame_a_dmarc_record_it_could_not_read():
    bimi = {"present": True, "has_logo": True, "record": "v=BIMI1; l=https://x.example/l.svg", "logo_url": "https://x.example/l.svg"}
    failed = {"present": False, "policy": None, "error": "timeout"}
    assert _rate("BIMI", bimi=bimi, dmarc=failed) == ("dmarc_unchecked", "info")


# ── Failed lookups ──────────────────────────────────────────────────────────

def test_routing_lookup_that_failed():
    def run(failing):
        answers = {"prefix-overview": {"data": {"resource": "192.0.2.0/24", "asns": [{"asn": 64500, "holder": "X"}]}},
                   "rpki-validation": {"data": {"status": "valid"}},
                   "ris-prefixes": {"data": {"prefixes": {"v4": {"originating": []}}}}}

        def ask(endpoint, *a, **k):
            if endpoint == failing:
                raise TimeoutError("no answer")
            return answers[endpoint], 1, None
        with _dns({(D, "A"): ["192.0.2.80"]}), mock.patch.object(ac, "ripestat_json", ask):
            return ac.check_ip_routing(D)
    assert _rate("IPv4 IRR/RIS", ip_routing=run("ris-prefixes")) == ("lookup_failed", "info")
    assert _rate("IPv4 IRR/RIS", ip_routing=run(None)) == ("not_in_ris", "low")


def test_caa_lookup_that_failed_is_not_the_parents_answer():
    with _dns({("example.com", "CAA"): ['0 issue "letsencrypt.org"']}, failing={("a.example.com", "CAA")}):
        r = ac.check_caa("a.example.com")
        assert not r["present"] and r["error"] and _rate("CAA records", caa=r) == ("unchecked", "info")
        assert ac.check_caa("b.example.com")["inherited_from"] == "example.com", "no record of its own: the parent's"


def test_cors_second_request_that_failed():
    answers = [httpx.Response(200, headers={"Access-Control-Allow-Origin": f"https://{D}"}), httpx.ReadTimeout("timed out")]
    with mock.patch.object(ac, "_http_get", side_effect=answers):
        assert ac.check_cors(D)["outcome"] == "error"


# ── Routing, certificates, headers ──────────────────────────────────────────

def test_a_mail_server_on_a_nameservers_address_is_rated():
    zone = {(D, "NS"): [f"ns1.{D}."], (D, "MX"): [f"10 mail.{D}."], (f"ns1.{D}", "A"): ["192.0.2.1"], (f"mail.{D}", "A"): ["192.0.2.1"]}
    asked = []

    def prefix(ip):
        asked.append(ip)
        return {"address": ip, "prefix": "192.0.2.0/24", "asn": 64500, "rpki_status": "valid", "error": None}
    with _dns(zone), mock.patch.object(ac, "_ripe_prefix_rpki", prefix):
        r = ac.check_infra_routing(D)
    assert len(r["ns"]["lookups"]) == len(r["mx"]["lookups"]) == 1 and asked == ["192.0.2.1"], "one lookup serves both"
    assert _rate("Mail server RPKI", infra_routing=r) == ("valid", "pass")


def test_certificate_common_name_does_not_count():
    cert = {"subject": ((("commonName", D),),)}
    assert ac._cert_matches_domain(D, cert) == (False, [D])
    assert ac._cert_matches_domain(D, {**cert, "subjectAltName": (("DNS", "*.example"), ("DNS", D.upper()))})[0]


@pytest.mark.parametrize("headers, age, subdomains", [
    (["max-age=31536000; includeSubDomains"], 31536000, True), (['max-age="31536000"'], 31536000, False),
    (["max-age=31536000", "max-age=31536000"], 31536000, False), (["max-age=31536000; includeSubDomains", "max-age=0"], 31536000, True),
    (["max-age=0", "max-age=31536000"], 0, False), (["MAX-AGE = 31536000 ; INCLUDESUBDOMAINS"], 31536000, True),
    (["max-age=100, max-age=200; includeSubDomains"], 100, False), (["max-age=abc"], None, False), (["includeSubDomains"], None, True),
    (["max-age=-1"], None, False),
])
def test_hsts_header(headers, age, subdomains):
    page = httpx.Response(200, headers=[("Strict-Transport-Security", h) for h in headers])
    with mock.patch.object(ac, "_http_get", side_effect=OSError("offline")):
        r = ac.check_hsts(D, _cached_response=page)
    assert r["present"] and (r["max_age"], r["includes_subdomains"]) == (age, subdomains)


NONCE = "'nonce-AAAAAAAAAAAAAAAAAAAAAA=='"


@pytest.mark.parametrize("policy, outcome", [
    (f"script-src {NONCE}", "nonce_or_hash"), (f"script-src {NONCE} https:", "wildcard_or_scheme"),
    (f"script-src {NONCE} *", "wildcard_or_scheme"), (f"script-src {NONCE} https: 'strict-dynamic' 'unsafe-inline'", "strict"),
    (f"script-src {NONCE} https://cdn.example", "nonce_or_hash"), ("script-src https://*", "wildcard_or_scheme"),
    ("script-src 'self'; script-src *", "host_allowlist"), ("script-src *; script-src 'self'", "wildcard_or_scheme"),
    ("default-src *; script-src", "none"), ("default-src 'self'", "host_allowlist"), ("img-src 'self'", "missing"),
])
def test_csp_script_src(policy, outcome):
    assert ac.analyze_csp(policy)["script_src_outcome"] == outcome


def test_csp_directives_that_let_in_any_site():
    for source, outcome in (("https:", "missing"), ("*", "missing"), ("https://*", "missing"), ("'self'", "set"),
                            ("https://a.example", "set"), ("'none'", "set")):
        r = ac.analyze_csp(f"script-src 'self'; frame-ancestors {source}; base-uri {source}; form-action {source}")
        assert (r["frame_ancestors_outcome"], r["base_uri_outcome"], r["form_action_outcome"]) == (outcome,) * 3, source


def test_repeated_and_listed_headers():
    def rate(label, **headers):
        d = fx.base()
        return _rate(label, server_header={**d["server_header"], **headers})[0]
    assert rate("X-Content-Type-Options", x_content_type="nosniff, nosniff") == "nosniff"
    assert rate("X-Content-Type-Options", x_content_type="sniff") == "missing"
    for value, outcome in (("no-referrer, unsafe-url", "weak"), ("unsafe-url, strict-origin-when-cross-origin", "strong"),
                           ("strict-origin, some-future-value", "strong"), ("nonsense", "weak"), ("", "missing")):
        assert rate("Referrer-Policy", referrer_policy=value) == outcome, value
