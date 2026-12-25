"""3.8.3: the home page is parsed once per audit, for the page analysis, the
script source domains and the source maps, and the answers are the same as
when each parsed it."""
import os
import sys
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

from vendor_audit import audit_checks as ac                              # noqa: E402

PAGE = ('<html lang="en"><head><title>Acme</title>'
        '<script src="https://cdn.example.net/lib.js"></script>'
        '<script src="/js/app.js"></script><script src="https://www.example.com/js/b.js"></script></head>'
        '<body><img src="a.png"><input id="q"><a href="/privacy">Privacy</a>'
        '<form action="http://example.com/login"><input type="password"></form></body></html>')
URL = "https://www.example.com/"


def test_shared_parse_gives_the_same_answers():
    page = ac.parse_page(PAGE)
    assert page.error is None
    assert ac.check_page_security_signals(PAGE, URL, "example.com", page=page) == \
        ac.check_page_security_signals(PAGE, URL, "example.com")
    assert ac.script_source_domains(PAGE, "example.com", page) == \
        ac.script_source_domains(PAGE, "example.com") == ["example.net"]
    assert ac.site_file_addresses(PAGE, URL, page) == ac.site_file_addresses(PAGE, URL) == \
        [("https://www.example.com/js/app.js", "script"), ("https://www.example.com/js/b.js", "script")]


def test_broken_markup_keeps_what_was_read():
    real = ac._DeepHTMLParser.handle_starttag

    def breaks_at_img(self, tag, attrs):
        if tag == "img":
            raise ValueError("bad")
        return real(self, tag, attrs)

    with mock.patch.object(ac._DeepHTMLParser, "handle_starttag", breaks_at_img):
        page = ac.parse_page(PAGE)
    assert page.error == "parse: bad"
    assert page.scripts, "the scripts read before the break are kept"


def test_one_parse_per_audit():
    import test_scheduler as ts
    calls = []
    real = ac.parse_page

    def counting(html):
        calls.append(len(html))
        return real(html)

    deep = next(sc for sc in ts.SCENARIOS if sc["name"] == "deep")
    with mock.patch.object(ac, "parse_page", counting):
        ts._run(deep)
    assert len(calls) == 1, f"the home page was parsed {len(calls)} times"
    calls.clear()
    plain = next(sc for sc in ts.SCENARIOS if sc["name"] == "plain")
    with mock.patch.object(ac, "parse_page", counting):
        ts._run(plain)
    # 4.1.35: once too, for the Vendor profile's page contents.
    assert len(calls) == 1, f"a normal audit parsed the page {len(calls)} times"
