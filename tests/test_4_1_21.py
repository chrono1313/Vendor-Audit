"""4.1.21: the proof behind each check: what the audit asked and what came back."""
import copy
import json
import shlex
import time
from types import SimpleNamespace
from unittest import mock

import httpx
import pytest

from vendor_audit import audit_checks as ac
from vendor_audit import proof, schema, transcript
from vendor_audit.audit_records import evidence_for
from vendor_audit.web import example

D = "sample-vendor.example"


@pytest.fixture
def log():
    transcript.start()
    yield transcript.current()
    transcript.take(D, D)


def _text(label, results):
    return json.dumps(evidence_for(label, results), ensure_ascii=False)


def _respond(status, headers, body=b"", url=f"http://{D}/", sent=None):
    return httpx.Response(status, headers=headers, content=body, request=httpx.Request("GET", url, headers=sent or {}),
                          extensions={"http_version": b"HTTP/1.1"})


# ── The transcript ───────────────────────────────────────────────────────────

def test_lookups_are_noted_as_answered(log):
    import dns.resolver
    answer = SimpleNamespace(canonical_name=SimpleNamespace(to_text=lambda: f"{D}."), response=None)

    class Answers(list):
        canonical_name = answer.canonical_name
        response = None

    def resolve(name, rtype, **_kw):
        if name.startswith("gone."):
            raise dns.resolver.NXDOMAIN
        return Answers([SimpleNamespace(strings=[b"v=spf1 ", b"-all"])] if rtype == "TXT" else [])

    with mock.patch.object(ac, "_get_resolver", return_value=SimpleNamespace(resolve=resolve, lifetime=5)):
        assert ac.resolve(D, "TXT") == ["v=spf1 -all"]
        assert ac.resolve(D, "CAA") == []
        assert ac.resolve(f"gone.{D}", "A") == []
    got = {(e["type"], e["name"]): e for e in transcript.take(D, D)["dns"]}
    assert got["TXT", D]["answers"] == ["v=spf1 -all"]
    assert "error" not in got["CAA", D]                       # no such records …
    assert got["A", f"gone.{D}"]["error"] == "NXDOMAIN"       # … is not the same as no such name
    assert proof.dns_block(got["CAA", D])[2] == "No CAA records"


def test_an_answer_replaces_a_failure_but_not_the_reverse(log):
    transcript.note_dns(log, D, "A", error="no answer in time")
    transcript.note_dns(log, D, "A", ["192.0.2.1"])
    transcript.note_dns(log, D, "A", error="no answer in time")
    [e] = transcript.take(D, D)["dns"]
    assert e["answers"] == ["192.0.2.1"] and "error" not in e


def test_cookie_values_and_our_own_address_are_left_out(log):
    r = _respond(200, [("Set-Cookie", "sid=SECRET123; Path=/; HttpOnly"), ("X-Client-IP", "81.2.69.142"),
                       ("Server", "Exchange/15.1.2.6"), ("Content-Type", "text/html")],
                 b"<html>Blocked: 81.2.69.142, 2001:4860:4860::8888. Version 4.8.1 at 10:20:30</html>")
    transcript.note_http(log, r.request, r)
    transcript.note_body(r, r.content)
    [e] = transcript.take(D, D)["http"]
    text = json.dumps(e)
    assert "SECRET123" not in text and "81.2.69.142" not in text and "2001:4860" not in text
    assert "sid=(value left out); Path=/; HttpOnly" in text
    assert "Exchange/15.1.2.6" in text and "4.8.1 at 10:20:30" in text


def test_a_mail_refusal_does_not_repeat_our_address():
    said = "554 5.7.1 [81.2.69.142] refused; host-81-2-69-142.isp.example"
    assert "81" not in transcript.without_addresses(said).replace("(IP address left out)", "").split("refused")[0]


def test_control_characters_never_reach_a_report(log):
    transcript.note_dns(log, D, "TXT", ["a\n```\n<script>x</script>\x1b[31m"])
    [e] = transcript.take(D, D)["dns"]
    assert "\n" not in e["answers"][0] and "\x1b" not in e["answers"][0]


def test_everything_has_a_limit(log):
    for i in range(500):
        transcript.note_dns(log, f"{i}.{D}", "TXT", ["x" * 5000] * 50)
    r = _respond(200, [("X", "y" * 100_000)] * 200)
    transcript.note_http(log, r.request, r)
    got = transcript.take(D, D)
    assert got["cut"] is True and len(json.dumps(got)) < 2 * transcript.MAX_TOTAL


def test_a_late_answer_stays_out_of_the_next_audit():
    transcript.start()
    old = transcript.current()
    transcript.take("other.example", "other.example")
    transcript.start()
    transcript.note_dns(old, "other.example", "A", ["192.0.2.9"])
    transcript.note_dns(transcript.current(), "mail.other.example", "A", ["192.0.2.9"])     # a new question of the old one
    transcript.note_dns(transcript.current(), f"_dmarc.{D}", "TXT", ["v=DMARC1; p=none"])
    got = transcript.take(D, D, {"mx": {"entries": []}})
    assert [e["name"] for e in got["dns"]] == [f"_dmarc.{D}"]


# ── Plain HTTP ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("page, how", [
    ('<script>window.location.replace("https://x.example/")</script>', "script"),
    ("<script>location.href = 'https:' + location.href.substring(5);</script>", "script"),
    ("<script>if (location.protocol != 'https:') { location.protocol = 'https:'; }</script>", "script"),
    ('<meta http-equiv="Refresh" content="0; url=https://x.example/">', "meta"),
    ("<a href='https://x.example/'>Go</a>", None),
    ("<script>if (location.protocol == 'https:') track();</script>", None),
    ("<script>location.href = '/home';</script>", None),
    ("", None),
])
def test_page_that_moves_visitors_on(page, how):
    got = ac.page_moves_to_https(page)
    assert (got or {}).get("how") == how, got


def test_page_moves_search_cannot_stall():
    t = time.perf_counter()
    for page in ("location=" * 8000, "location.replace" + " " * 65000, "<meta http-equiv=" * 4000):
        ac.page_moves_to_https(page[:65536])
    assert time.perf_counter() - t < 1


def test_plain_http_shows_the_request_the_answer_and_why_a_browser_differs(log):
    page = b'<html><title>Loading</title><script>location.replace("https://sample-vendor.example/")</script></html>'
    resp = _respond(200, [("Content-Type", "text/html"), ("Server", "nginx")], page, url=f"http://{D}")

    class Stream:
        def __enter__(self):
            transcript.note_http(log, resp.request, resp)
            return resp

        def __exit__(self, *a):
            return False

    with mock.patch.object(ac, "_http_stream", return_value=Stream()):
        r = ac.check_http_redirect(D)
    assert r["status"] == "http_available" and r["page_moves"]["how"] == "script"
    results = {"http_redirect": r, "transcript": transcript.take(D, D)}
    assert not schema.problems(results)
    text = _text("HTTP→HTTPS redirect", results)
    for wanted in (f"Request: GET http://{D}", "HTTP/1.1 200", "server: nginx", "<title>Loading</title>",
                   "Page sends visitors on with", "in the clear", f"curl -s -i http://{D}"):
        assert wanted in text, wanted


def test_plain_http_without_a_script_explains_the_browser_too():
    text = _text("HTTP→HTTPS redirect", {"http_redirect": {"status": "http_available", "detail": "x"}})
    assert "current browsers try https:// first" in text


# ── The proof of each check ──────────────────────────────────────────────────

def test_every_check_of_the_example_shows_proof():
    r = example.results()
    assert not schema.problems(r)
    for f in ac.assess_results(r):
        items = proof.proof_for(f["label"], r, lambda k: r.get(k) or {})
        assert items, f["label"]
        for kind, *rest in items:
            assert kind in ("kv", "code", "list", "note") and all(rest), (f["label"], kind, rest)


def test_spf_size_lists_every_txt_record():
    records = ["v=spf1 -all", "MS=ms1", "token=" + "x" * 480]
    with mock.patch.object(ac, "resolve", return_value=records):
        spf = ac.check_spf(D)
    items = evidence_for("SPF record size", {"spf": spf})
    rows = next(i[2] for i in items if i[0] == "list")
    assert rows == ["11 octets: v=spf1 -all", "6 octets: MS=ms1", f"486 octets: {records[2]}"]
    assert f'{spf["txt_size"]} octets' in str(items)


def test_commands_quote_what_the_site_chose():
    evil = "http://x.example/$(touch${IFS}y)';reboot;'"
    cmd = proof.http_command({"url": evil})
    assert shlex.split(cmd)[-1] == evil
    cmd = proof.dns_command({"type": "TXT", "name": "a;reboot.example"})
    assert shlex.split(cmd) == ["dig", "TXT", "a;reboot.example"]


def test_a_report_saved_before_4_1_21_still_renders():
    r = copy.deepcopy(example.results())
    del r["transcript"]
    for k in ("cert_serial", "cert_sha256", "cipher", "chain_sent", "chain_verified"):
        r["tls"].pop(k)
    for f in ac.assess_results(r):
        assert evidence_for(f["label"], r), f["label"]


def test_the_text_report_lists_questions_and_answers():
    md = example.markdown()
    part = md.split("## Questions and answers")[1]
    for wanted in (f"TXT _dmarc.{D}: v=DMARC1", f"GET http://{D}: HTTP/1.1 302 → https://{D}/",
                   "offered TLS 1.0 only: alert protocol version", "audit: STARTTLS"):
        assert wanted in part, wanted


def test_the_certificate_is_identified():
    import hashlib
    import ssl
    ders = ssl.create_default_context().get_ca_certs(binary_form=True)
    if not ders:
        pytest.skip("no CA certificates on this system")
    info = ac._cert_key_info(ders[0])
    assert info["cert_sha256"] == hashlib.sha256(ders[0]).hexdigest().upper()
    assert int(info["cert_serial"], 16) >= 0
