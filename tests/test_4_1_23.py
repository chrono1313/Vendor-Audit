"""4.1.23: what the rest of the bug review found: certificates browsers accept,
the other form's certificate, DNSSEC behind a CNAME, cookies, library
versions, cached clocks and SSL Labs values."""
import datetime as dt
import ssl
from email.utils import format_datetime
from types import SimpleNamespace
from unittest import mock

import dns.flags
import dns.rcode
import dns.rdatatype
import httpx
import pytest

import evidence_fixtures as fx
from vendor_audit import audit_checks as ac
from vendor_audit import cli

D = "sample-vendor.example"
SCRIPT = '<script src="{}"></script>'


def _rated(d):
    return {f["label"]: (f["severity"], f["outcome"]) for f in ac.assess_results(d)}


# ── Certificates ─────────────────────────────────────────────────────────────

def test_certificates_are_held_to_what_browsers_hold_them_to():
    # Python 3.13 turned this on in create_default_context(). One root
    # browsers trust has no Subject Key Identifier, which it refuses.
    for ctx in (ac.browser_like_context(), ac._TLS_CTX):
        assert not ctx.verify_flags & ssl.VERIFY_X509_STRICT
        assert ctx.verify_mode == ssl.CERT_REQUIRED


def test_a_private_ca_is_not_called_self_signed():
    assert ac._CERT_VERIFY_REASONS[18] == "self_signed" and ac._CERT_VERIFY_REASONS[19] == "untrusted"


def test_an_expired_certificate_above_the_sites_own_is_told_apart():
    def reason(days):
        end = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        tls = mock.MagicMock()
        with mock.patch.object(ac.socket, "create_connection"), \
                mock.patch.object(ac.ssl, "SSLContext", return_value=tls), \
                mock.patch.object(ac, "_cert_details", return_value={"not_after": end}), \
                mock.patch.object(ac, "_cert_key_info", return_value={}):
            return ac._cert_failure(D, 443, SimpleNamespace(verify_code=10))["cert_error_reason"]
    assert reason(-1) == "expired" and reason(30) == "chain_expired"
    d = fx.base()
    d["tls"] = {"error": "x", "tls_cert_error": True, "cert_error_reason": "chain_expired", "host": f"{D}:443"}
    assert _rated(d)["TLS connection"] == ("critical", "cert_error")


@pytest.mark.parametrize("names, outcome", [
    ([f"www.{D}"], "covers"), ([f"*.{D}"], "covers"), ([D], "missing_variant"), (["host.provider.example"], "missing_variant")])
def test_the_other_form_is_judged_by_its_own_certificate(names, outcome):
    tls = mock.MagicMock()
    tls.getpeercert.return_value = {"subjectAltName": [("DNS", n) for n in names]}
    ctx = mock.MagicMock()
    ctx.wrap_socket.return_value.__enter__.return_value = tls
    asked = []
    with mock.patch.object(ac, "_has_a_or_aaaa", return_value=True), mock.patch.object(ac, "_TLS_CTX", ctx), \
            mock.patch.object(ac.socket, "create_connection", side_effect=lambda a, **k: asked.append(a) or mock.MagicMock()):
        r = ac.check_cert_covers_variant(D)
    assert asked == [(f"www.{D}", 443)] and r["outcome"] == outcome
    d = fx.base()
    d["cert_variant"] = r
    assert _rated(d)["Cert covers www variant"][1] == outcome


def test_no_finding_without_the_other_form_or_twice_for_one_cause():
    with mock.patch.object(ac, "_has_a_or_aaaa", return_value=False), \
            mock.patch.object(ac.socket, "create_connection", side_effect=AssertionError("not needed")):
        r = ac.check_cert_covers_variant(D)
    assert r["outcome"] is None
    d = fx.base()
    d["cert_variant"] = r
    assert "Cert covers www variant" not in _rated(d)
    d["cert_variant"] = {"outcome": "missing_variant", "host": f"www.{D}", "missing": [f"www.{D}"], "names": ["x.example"]}
    d["tls"] = {**d["tls"], "cert_names_match": False, "cert_san_names": ["x.example"]}
    got = _rated(d)
    assert got["Certificate name match"][1] == "no_match" and "Cert covers www variant" not in got


# ── DNSSEC ───────────────────────────────────────────────────────────────────

def _dnssec(answer):
    """check_dnssec for www.example.com, in the signed zone example.com."""
    asked = []

    def udp(name, rtype, _ns, **_k):
        asked.append((name, dns.rdatatype.to_text(rtype)))
        return answer(name, dns.rdatatype.to_text(rtype))
    with mock.patch.object(ac, "zone_apex", return_value="example.com"), mock.patch.object(ac, "udp_query", side_effect=udp), \
            mock.patch.object(ac, "resolve", side_effect=lambda n, t, **k: ["257 3 13 AAAA"] if t == "DNSKEY" else []):
        return ac.check_dnssec("www.example.com"), asked


def _reply(ad=False, rcode=dns.rcode.NOERROR):
    return SimpleNamespace(flags=dns.flags.AD if ad else 0, answer=[], rcode=lambda: rcode)


def test_a_cname_to_an_unsigned_provider_does_not_break_the_chain():
    # www is a CNAME to a CDN that doesn't sign: its A answer isn't validated,
    # the zone's own answers are.
    r, asked = _dnssec(lambda name, rtype: _reply(ad=(name, rtype) != ("www.example.com", "A")))
    assert r["domain"]["ad_flag"] is True and ("example.com", "SOA") in asked


def test_a_server_failure_is_not_an_unsigned_zone():
    r, _asked = _dnssec(lambda name, rtype: _reply(rcode=dns.rcode.SERVFAIL))
    assert r["domain"]["error"] == "SERVFAIL" and r["tld"]["error"] == "SERVFAIL"
    d = fx.base()
    d["dnssec"] = r
    assert _rated(d)["DNSSEC"][1] == "unchecked" and "DNSSEC TLD signed" not in _rated(d)


# ── Cookies ──────────────────────────────────────────────────────────────────

def _cookies(*headers):
    return ac._parse_set_cookies(httpx.Response(200, headers=[("Set-Cookie", h) for h in headers]))


def test_attributes_count_whatever_value_they_carry():
    [ck] = _cookies("sid=1; Secure=true; HttpOnly=; SameSite = Lax; Path=/")
    assert ck["secure"] and ck["httponly"] and ck["samesite"] == "Lax" and ck["issues"] == []


@pytest.mark.parametrize("header", [
    "sid=deleted; expires=Thu, 01-Jan-1970 00:00:01 GMT; Max-Age=0; path=/", "sid=; Max-Age=-1",
    "sid=; Expires=Thu, 01 Jan 1970 00:00:00 GMT"])
def test_a_deleted_cookie_has_nothing_to_protect(header):
    assert _cookies(header) == []


def test_max_age_wins_over_expires_and_odd_dates_keep_the_cookie():
    assert len(_cookies("a=1; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT")) == 1
    assert len(_cookies("a=1; Expires=soon", "b=1; Expires=Fri, 31 Dec 2099 00:00:00 GMT", "c=1")) == 3


def test_the_last_of_two_copies_is_the_one_kept():
    got = _cookies("sid=1; Path=/", "sid=2; Path=/; Secure; HttpOnly", "sid=3; Path=/app")
    assert [(c["path"], c["secure"]) for c in got] == [("/", True), ("/app", False)]
    assert _cookies("sid=1; Path=/", "sid=; Path=/; Max-Age=0") == []


def test_host_prefix_needs_its_path_written_out():
    d = fx.base()
    for header, want in (("__Host-sid=1; Secure; HttpOnly; Path=/", "valid"), ("__Host-sid=1; Secure; HttpOnly", "invalid_prefix")):
        d["server_header"]["cookies"] = _cookies(header)
        assert _rated(d)["Cookie name prefixes"][1] == want


# ── Library versions ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("older, newer", [
    ("3.5.0-beta", "3.5.0"), ("1.9.0b1", "1.9.0"), ("2.0.0-rc.1", "2.0.0"), ("5.0.0-alpha2", "5.0.0"), ("4.0.0-dev", "4.0.0")])
def test_prereleases_come_before_their_release(older, newer):
    assert ac._version_cmp(older, newer) < 0


@pytest.mark.parametrize("build, release", [
    ("3.5.0-custom", "3.5.0"), ("4.7.8.runtime", "4.7.8"), ("2.29.4-with-locales", "2.29.4"), ("1.13.2.custom", "1.13.2"),
    ("3.5.0.abcdef12", "3.5.0")])
def test_a_build_word_does_not_make_a_version_older(build, release):
    assert ac._version_cmp(build, release) == 0


@pytest.mark.parametrize("src, version", [
    ("/bootstrap-4.3.1-dist/js/bootstrap.min.js", "4.3.1"), ("/js/bootstrap-3.4.1.min.js", "3.4.1"),
    ("/jquery-ui-1.14.1.custom/jquery-ui.min.js", "1.14.1"), ("/bootstrap/5.3/js/x.js", "5.3")])
def test_a_folder_name_gives_the_whole_version(src, version):
    assert [x["version"] for x in ac.check_versioned_libraries(SCRIPT.format(src))["libraries"]] == [version]


@pytest.mark.parametrize("build, release", [
    ("/js/jquery-3.5.0-custom.js", "/js/jquery-3.5.0.js"), ("/js/jquery-3.4.1-custom.js", "/js/jquery-3.4.1.js"),
    ("/js/moment-2.29.4-with-locales.min.js", "/js/moment-2.29.4.min.js")])
def test_a_build_has_the_same_known_flaws_as_its_release(build, release):
    def flaws(src):
        return [x["vulnerabilities"] for x in ac.check_versioned_libraries(SCRIPT.format(src))["vulnerable"]["libraries"]]
    assert flaws(build) == flaws(release)


def test_each_copy_of_a_library_is_listed():
    def found(*srcs):
        return [x["version"] for x in ac.check_versioned_libraries("".join(map(SCRIPT.format, srcs)))["libraries"]]
    assert found("/a/jquery-1.9.min.js", "/b/jquery-3.7.1.min.js") == ["1.9", "3.7.1"]
    assert found("/b/jquery-3.7.1.min.js", "/a/jquery-3.7.min.js") == ["3.7.1"]
    assert found("/a/jquery-3.7.min.js", "/b/jquery-3.7.1.min.js") == ["3.7.1"]
    assert len(found(*(f"/a/jquery-1.{i}.0.min.js" for i in range(50)))) == ac._MAX_COPIES


# ── Clock and SSL Labs ───────────────────────────────────────────────────────

def test_a_cached_page_is_not_a_slow_clock():
    made = format_datetime(dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=20), usegmt=True)
    assert ac.check_clock_skew(made)["outcome"] == "bad_skew"
    assert ac.check_clock_skew(made, "1200")["outcome"] == "in_sync"
    assert ac.check_clock_skew(made, "nonsense")["outcome"] == "bad_skew"


def test_ssl_labs_values_are_read_as_documented():
    def found(**details):
        return " | ".join(cli._extract_ssllabs_findings({"endpoints": [{"details": details}]}))
    assert "ROBOT" not in found(bleichenbacher=4) and "ROBOT" in found(bleichenbacher=2)
    assert "Ticketbleed" not in found(ticketbleed=3) and "Ticketbleed" in found(ticketbleed=2)
    assert "but not exploitable" in found(openSslCcs=2) and "Possibly" not in found(openSslCcs=3)
    assert "GOLDENDOODLE" in found(goldenDoodle=4) and "Sleeping" in found(sleepingPoodle=11)
    suites = [{"list": [{"name": "TLS_RSA_WITH_RC4_128_MD5", "q": 0}, {"name": "TLS_RSA_WITH_AES_128_CBC_SHA", "q": 1},
                        {"name": "TLS_AES_128_GCM_SHA256"}]}]
    got = found(suites=suites)
    assert "1 insecure cipher suite(s) offered: TLS_RSA_WITH_RC4_128_MD5" in got
    assert "1 weak cipher suite(s) offered: TLS_RSA_WITH_AES_128_CBC_SHA" in got and "GCM" not in got
