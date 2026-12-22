"""Tags read from a page in one pass (4.1.17).

A page belongs to the site being audited, so whoever runs it chooses every
character. A search such as `<meta[^>]+name=...[^>]+content=...` looks ahead
to the next ">" from every "<meta" it finds: on a page that repeats "<meta "
and never closes it, the work grows with the square of the page's size, and a
256 KB page kept an audit busy for minutes. Python's `re` can't be
interrupted, so no deadline helps.

These helpers walk the page once. A tag ends at the first ">", as those
searches had it, and the next one is looked for after that, so no part of the
page is read twice. Without a ">" left, no tag is left either.

Searches that stay regular expressions must not be able to run from one of
their own beginnings over the next: leave out a character the beginning
contains ([^<>], not [^>]) or bound the repeat. tests/test_4_1_17.py times
every one of them on pages made to be slow.
"""
from __future__ import annotations

import functools
import re

# Longer than any tag that matters here. The rest of a longer one (an image
# written into the address, say) isn't read.
MAX_TAG = 8192

_ATTR = re.compile(r"""([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>]+)))?""")


@functools.lru_cache(maxsize=32)
def _start(name):
    return re.compile(rf"<{re.escape(name)}(?=[\s/>])", re.IGNORECASE)


def tags(html, name):
    """The attributes of each <name ...> tag, in page order: a dict of
    lower-case names to values, the first of a repeated name kept."""
    html, start, pos = html or "", _start(name), 0
    while m := start.search(html, pos):
        end = html.find(">", m.end())
        if end < 0:
            return
        yield attributes(html[m.end():min(end, m.end() + MAX_TAG)])
        pos = end + 1


def attributes(text):
    out = {}
    for name, double, single, bare in _ATTR.findall(text):
        out.setdefault(name.lower(), double or single or bare)
    return out


def meta(html, name):
    """The content of each <meta name=... content=...> tag called `name`."""
    for a in tags(html, "meta"):
        if a.get("name", "").strip().lower() == name and a.get("content"):
            yield a["content"]


def element_text(html, name):
    """What is between the first <name ...> and its </name, or None."""
    html = html or ""
    m = _start(name).search(html)
    begin = html.find(">", m.end()) if m else -1
    if begin < 0:
        return None
    close = re.compile(rf"</{re.escape(name)}", re.IGNORECASE).search(html, begin)
    return html[begin + 1:close.start()] if close else None
