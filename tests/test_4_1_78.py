"""4.1.78: downloads stand out in the audit log page, have a filter, and one
visitor's two formats of the same report share a row."""
import os
import re
from datetime import datetime, timedelta, timezone
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
D, IP = "sample-vendor.example", "203.0.113.7"


@pytest.fixture(scope="module")
def tool():
    loader = SourceFileLoader("vendor_audit_logview_78", os.path.join(HERE, "..", "deploy", "vendor-audit-logview"))
    mod = module_from_spec(spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


def _rows(*items):
    start = datetime(2026, 12, 29, 7, 0, tzinfo=timezone.utc)
    return [{"what": what, "time": start + timedelta(seconds=s), "ip": ip, "domain": d}
            for s, what, ip, d in ((*i, IP, D)[:4] if len(i) == 2 else i for i in items)]


def _whats(tool, *items):
    return [r["what"] for r in tool.fold_downloads(_rows(*items))]


def test_both_formats_share_a_row_at_the_time_of_the_second(tool):
    rows = _rows((0, "audit (deep)"), (10, "downloaded .md (deep)"), (12, "cached", "192.0.2.1", "example.com"),
                 (20, "downloaded .html (deep)"))
    got = tool.fold_downloads(rows)
    assert [r["what"] for r in got] == ["audit (deep)", "cached", "downloaded .md + .html (deep)"]
    assert got[-1]["time"] == rows[-1]["time"] and len(rows) == 4
    assert _whats(tool, (0, "downloaded .html"), (600, "downloaded .md")) == ["downloaded .html + .md"]


@pytest.mark.parametrize("second", [
    (601, "downloaded .html"), (5, "downloaded .html (deep)"), (5, "downloaded .md"),
    (5, "downloaded .html", "192.0.2.1", D), (5, "downloaded .html", IP, "example.com")])
def test_anything_else_keeps_its_own_row(tool, second):
    assert _whats(tool, (0, "downloaded .md"), second) == ["downloaded .md", second[1]]


def test_a_third_download_starts_a_new_row(tool):
    assert _whats(tool, (0, "downloaded .md"), (1, "downloaded .html"), (2, "downloaded .md"), (3, "downloaded .html")) == \
        ["downloaded .md + .html"] * 2


LOG = [(0, "audit"), (5, "downloaded .md"), (9, "downloaded .html"), (20, "cached", "192.0.2.1", "example.com"),
       (30, "audit for a download", "192.0.2.1", "example.com")]


def _page(tool, **q):
    return tool.render({k: [v] for k, v in q.items()}, lambda *_a: _rows(*LOG))


def test_downloads_are_marked_and_nothing_else_is(tool):
    page = _page(tool)
    assert re.findall(r"<span class=dl>([^<]+)</span>", page) == ["downloaded .md + .html"]
    assert page.count('class="row isdl"') == 1 and page.count("<div class=row>") == 3
    assert "5 requests" in page                                    # both downloads still count


def test_the_downloads_button(tool):
    assert '<a href="/?since=24h&amp;dl=1">Downloads</a>' in _page(tool)
    page = _page(tool, dl="1")
    assert "2 downloads, last" in page and "example.com" not in page and "<div class=row>" not in page
    assert '<a class="on" href="/?since=24h">Downloads</a>' in page
    # It stays on with a new period, a search, Top, and a visitor's or a domain's own list.
    for link in ("since=7d&amp;dl=1", "since=24h&amp;view=top&amp;dl=1", f"since=24h&amp;dl=1&amp;ip={IP}"):
        assert set(link.split("&amp;")) <= {x for m in re.findall(r'href="/\?([^"]+)"', page)
                                            if set(link.split("&amp;")) <= set(m.split("&amp;")) for x in m.split("&amp;")}, link
    assert '<input type=hidden name=dl value="1">' in page
    top = _page(tool, dl="1", view="top")
    assert "Visitors (1)" in top and "Domains (1)" in top and "dl=1" in top
    assert "No downloads in this period." in tool.render({"dl": ["1"]}, lambda *_a: [])
