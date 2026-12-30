"""4.1.79: the registry's addresses for a domain's own nameservers, and three
things read from the home page: a file listing, retired browser plugins, and
addresses that only work inside a private network."""
import os
import sys
from unittest import mock

import dns.flags
import dns.message
import dns.rdatatype
import dns.rrset
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

import evidence_fixtures as fx                                           # noqa: E402
from vendor_audit import audit_checks as ac, audit_records               # noqa: E402

D = "sample-vendor.com"


def _page(html):
    return ac.check_page_security_signals(html, f"https://{D}/", D)


# ── the file listing ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("html, title", [
    ('<html><head><title>Index of /</title></head><body><h1>Index of /</h1><a href="?C=N;O=D">Name</a>', "Index of /"),       # Apache
    ("<html>\r\n<head><title>Index of /</title></head>\r\n<body>\r\n<h1>Index of /</h1><hr><pre>", "Index of /"),            # nginx
    ("<title>Index of /old/</title><h2>Index of /old/</h2><h1>Index of /old/</h1>", "Index of /old/"),
    (f"<html><head><title>{D} - /</title></head><body><H1>{D} - /</H1><hr>", f"{D} - /"),                                    # IIS
    ("<title>Directory listing for /</title><h1>Directory listing for /</h1>", "Directory listing for /"),                   # Python
    ("<title>Directory Listing For [/]</title><h1>Directory Listing For [/]</h1>", "Directory Listing For [/]"),             # Tomcat
    ("<title>Index of /</title><h1>Our library</h1>", None), ("<title>Index of Refraction</title><h1>Index of Refraction</h1>", None),
    ("<title>Sample - / Vendor</title><h1>Welcome</h1>", None), ("<h1>Index of /</h1>", None), ("", None)])
def test_only_a_web_servers_own_list_is_a_listing(html, title):
    assert ac.file_listing(html) == title


# ── plugins ──────────────────────────────────────────────────────────────────

FLASH_CLASS = "clsid:D27CDB6E-AE6D-11cf-96B8-444553540000"


@pytest.mark.parametrize("html, kinds", [
    ('<embed src="intro.swf?x=1">', ["flash"]), ('<embed type="application/x-shockwave-flash" src="/a">', ["flash"]),
    (f'<object classid="{FLASH_CLASS}"><param name="movie" value="a.swf"><embed src="a.swf"></object>', ["flash"]),
    ('<object width="1"><param name="movie" value="a.swf"></object>', ["flash"]),
    ('<object data="a.swf"><a href="https://get.adobe.com/flashplayer/"><img src="g.gif" alt="Get Adobe Flash player"></a></object>', ["flash"]),
    (f'<object classid="{FLASH_CLASS}"><object type="application/x-shockwave-flash" data="a.swf"></object></object>', ["flash"]),
    ('<object data="data:application/x-silverlight-2," type="application/x-silverlight-2"></object>', ["silverlight"]),
    ('<applet code="Clock.class"></applet>', ["java"]), ('<object type="application/x-java-applet"></object>', ["java"]),
    # the page works without it
    ('<object data="a.swf"><img src="photo.jpg" alt="Our office"></object>', []), ('<object data="a.swf">Our opening hours</object>', []),
    ('<video src="a.mp4"><object data="a.swf"></object></video>', []), ('<audio><embed src="a.swf"></audio>', []),
    ('<noscript><embed src="a.swf"></noscript>', []), ("<!-- <embed src='a.swf'> -->", []), ('<script>var x = "a.swf"</script>', []),
    # not a plugin
    ('<object type="application/pdf" data="a.pdf"></object>', []), ('<object data="logo.svg" type="image/svg+xml"></object>', []),
    ('<embed src="a.pdf">', []), ('<a href="old.swf">Download</a>', []), ('<iframe src="https://example.com/flash"></iframe>', [])])
def test_plugins(html, kinds):
    assert [k for k, _d in _page(f"<html><body><p>Hello</p>{html}</body></html>")["plugins"]] == kinds


# ── private addresses ────────────────────────────────────────────────────────

@pytest.mark.parametrize("url, private", [
    ("http://localhost/", True), ("https://localhost:3000/x", True), ("http://app.localhost", True), ("//192.168.1.5/a.js", True),
    ("http://10.0.0.8:8080/", True), ("http://172.16.0.1", True), ("http://172.31.255.1", True), ("http://127.0.0.1", True),
    ("http://[::1]/", True), ("http://[fd00::5]/", True), ("http://169.254.1.1/", True), ("HTTP://LOCALHOST/", True),
    ("http://172.32.0.1", False), ("http://11.0.0.1", False), ("http://192.0.2.1/", False), ("http://localhost.example.com/", False),
    ("https://example.com/?u=http://localhost/", False), ("/localhost", False), ("localhost/a", False), ("mailto:a@localhost", False),
    ("javascript:void(0)", False), ("http://[bad", False), ("", False)])
def test_private_address(url, private):
    assert ac.private_address(url) is private


def test_where_private_addresses_are_read_from():
    p = _page('<a href="http://192.168.1.5/x">a</a><a href="http://192.168.1.5/x">b</a><img src="http://localhost/i.png">'
              '<form action="http://10.1.1.1/"></form><script src="//127.0.0.1/a.js"></script>'
              '<link rel="canonical" href="http://localhost/"><link rel="stylesheet" href="http://localhost/s.css">'
              '<template><a href="http://localhost/t">t</a></template><p>http://localhost/in-the-text</p>')
    assert p["private_refs"] == ["link: http://192.168.1.5/x", "image: http://localhost/i.png", "form: http://10.1.1.1/",
                                 "script: //127.0.0.1/a.js", "file: http://localhost/s.css"]
    assert p["private_refs_total"] == 6


# ── how the page checks are rated ────────────────────────────────────────────

NEW = ("Home page file listing", "Retired browser plugins", "Internal addresses in the page")


def _rated(change=None, deep=True, **redirect):
    d = fx.base()
    d["page_signals"].update(change or {})
    d.setdefault("redirect", {}).update(redirect)
    if not deep:
        d["page_contents"] = d.pop("page_signals")
    return {x["label"]: (x["outcome"], x["severity"]) for x in ac.assess_results(d) if x["label"] in NEW}


FOUND = {"file_listing": "Index of /", "plugins": [["flash", "<embed>"]], "private_refs": ["link: http://10.0.0.1/"], "private_refs_total": 1}


@pytest.mark.parametrize("deep", [True, False])
def test_every_audit_rates_them(deep):
    assert _rated(deep=deep) == {NEW[0]: ("page", "pass"), NEW[1]: ("none", "pass"), NEW[2]: ("none", "pass")}
    assert _rated(FOUND, deep=deep) == {NEW[0]: ("listing", "low"), NEW[1]: ("flash", "medium"), NEW[2]: ("found", "low")}


def test_nothing_found_in_part_of_a_page_is_not_a_pass():
    assert set(_rated(body_truncated=True)) == {NEW[0]}
    assert len(_rated(FOUND, body_truncated=True)) == 3


def test_a_page_built_by_javascript_can_still_add_them():
    got = _rated({"js_shell": True})
    assert got[NEW[1]][1] == got[NEW[2]][1] == "info"
    assert _rated({**FOUND, "js_shell": True})[NEW[1]] == ("flash", "medium")


# ── nameserver addresses at the registry ─────────────────────────────────────

N1, N2 = f"ns1.{D}", f"ns2.{D}"


def _glue(glue, looked_up, own, aa=True):
    """_check_glue with a nameserver that answers from `own`; and how many questions it got."""
    asked = []

    def ask(_name, _address, _send, q, _wait, _note):
        name, rtype = q.question[0].name.to_text().rstrip("."), dns.rdatatype.to_text(q.question[0].rdtype)
        asked.append((name, rtype))
        r = dns.message.make_response(q)
        r.flags |= dns.flags.AA if aa else 0
        for a in own.get((name, rtype), []):
            r.answer.append(dns.rrset.from_text(name + ".", 300, "IN", rtype, a))
        return r
    with mock.patch.object(ac, "_is_public_ip", return_value=True):
        return *ac._check_glue(D, glue, looked_up, ask), len(asked)


UP = {N1: {"A": ["192.0.2.1"], "AAAA": ["2001:db8::1"]}, N2: {"A": ["192.0.2.2"], "AAAA": []}}


def test_the_same_addresses_cost_no_question():
    own, old, asked = _glue({N1: {"A": ["192.0.2.1"], "AAAA": ["2001:DB8:0::1"]}, N2: {"A": ["192.0.2.2"]}}, UP, {})
    assert (old, asked) == ({}, 0) and own[N1] == {"A": ["192.0.2.1"], "AAAA": ["2001:db8::1"]}


def test_a_difference_is_confirmed_at_the_domains_own_servers():
    glue = {N1: {"A": ["192.0.2.99"]}, N2: {"A": ["192.0.2.2"]}}
    assert _glue(glue, UP, {(N1, "A"): ["192.0.2.1"]})[1:] == ({N1: ["192.0.2.99"]}, 2)
    assert _glue(glue, UP, {(N1, "A"): ["192.0.2.99"]})[1] == {}               # the resolver's copy was old
    assert _glue(glue, UP, {})[:2] == (None, None)                             # nothing to compare with
    assert _glue(glue, UP, {(N1, "A"): ["192.0.2.1"]}, aa=False)[:2] == (None, None)


def test_an_address_the_registry_lacks_is_no_finding():
    up = {N1: {"A": ["192.0.2.1", "192.0.2.7"], "AAAA": []}}
    assert _glue({N1: {"A": ["192.0.2.1"]}}, up, {})[1:] == ({}, 0)


def test_only_a_registry_counts_and_only_the_domains_own_names():
    assert ac._check_glue(f"dept.{D}", {f"ns1.dept.{D}": {"A": ["192.0.2.1"]}}, {}, None) == (None, None)
    assert ac._check_glue(D, {}, UP, None) == ac._check_glue(D, None, UP, None) == (None, None)


@pytest.mark.parametrize("cut", [False, True])
def test_the_registrys_answer_is_read(cut):
    def udp(q, _where, **_k):
        r = dns.message.make_response(q)
        if cut:
            r.flags |= dns.flags.TC
        r.authority.append(dns.rrset.from_text(D + ".", 172800, "IN", "NS", N1 + ".", "ns.dnshost.example."))
        r.additional.append(dns.rrset.from_text(N1 + ".", 172800, "IN", "A", "192.0.2.1"))
        r.additional.append(dns.rrset.from_text(N1 + ".", 172800, "IN", "AAAA", "2001:db8::1"))
        r.additional.append(dns.rrset.from_text("ns.dnshost.example.", 172800, "IN", "A", "192.0.2.50"))
        return r
    look = {("com", "NS"): ["a.nic.example."], ("a.nic.example", "A"): ["192.0.2.200"]}
    with mock.patch.object(ac, "resolve", lambda n, t, **_k: look.get((n, t), [])), mock.patch.object(ac, "_is_public_ip", return_value=True), \
            mock.patch.object(ac.dns.query, "udp", side_effect=udp):
        got = ac._parent_delegation(D)
    assert got["ns"] == ["ns.dnshost.example", N1]
    assert got["glue"] == ({} if cut else {N1: {"A": ["192.0.2.1"], "AAAA": ["2001:db8::1"]}})


def test_the_nameserver_rating_and_what_the_report_shows():
    label = "Nameserver addresses at the registry"
    d = fx.base()
    assert label not in {x["label"] for x in ac.assess_results(d)}             # its nameservers are a provider's
    fx.FIXTURES[(label, "out_of_date")](d)
    assert [(x["outcome"], x["severity"]) for x in ac.assess_results(d) if x["label"] == label] == [("out_of_date", "medium")]
    items = audit_records._ev_glue(lambda k: d.get(k) or {})
    assert ("list", "Only at the registry", ["ns1.sample-vendor.example: 192.0.2.99"]) in items
    assert ("list", "In your own DNS", ["ns1.sample-vendor.example: 192.0.2.53"]) in items
