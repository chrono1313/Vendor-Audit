"""4.1.9: the Email authentication card.

- Its DKIM line counts the keys found and names the ones with a problem the
  DKIM checks rate: "4 DKIM keys found (1 in testing mode, 1 weak)".
- "Mostly enforced" (the worst SPF/DMARC policy rating is Low) is amber,
  not green; "Enforced" stays green and "Not enforced" red.
"""
import copy
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from vendor_audit.web import example, render_html                       # noqa: E402

ROMTEC_LIKE = {
    "checked": ["selector1", "dkim", "k2", "k3"], "found": ["selector1", "dkim", "k2", "k3"],
    "worst_strength": "weak",
    "keys": {
        "selector1": {"algorithm": "rsa", "bits": 1024, "strength": "weak", "testing": False, "hashes": None},
        "dkim": {"algorithm": "rsa", "bits": 2048, "strength": "good", "testing": True, "hashes": None},
        "k2": {"algorithm": "rsa", "bits": 2048, "strength": "good", "testing": False, "hashes": None},
        "k3": {"algorithm": "rsa", "bits": 2048, "strength": "good", "testing": False, "hashes": None},
    },
}


def test_dkim_line():
    line = render_html._dkim_card_line
    assert line(ROMTEC_LIKE) == "4 DKIM keys found (1 in testing mode, 1 weak)"
    one = {"found": ["selector1"], "keys": {"selector1": {"strength": "good", "testing": False, "hashes": None}}}
    assert line(one) == "DKIM key found"
    sha1 = {"found": ["s1"], "keys": {"s1": {"strength": "good", "testing": False, "hashes": ["sha1"]}}}
    assert line(sha1) == "DKIM key found (1 SHA-1 only)"
    revoked = {"found": ["a", "b"], "keys": {"a": {"strength": "good", "testing": False, "hashes": None},
                                             "b": {"strength": "revoked", "testing": True, "hashes": None}}}
    assert line(revoked) == "DKIM key found", "a revoked key isn't counted"
    assert line({"found": []}) is None and line(None) is None


def _card(results_change):
    env = copy.deepcopy(example.envelope())
    results_change(env["results"])
    page = render_html.render_result(env)
    m = re.search(r'<span class="stat-title">Email authentication</span>\s*'
                  r'<span class="stat-value stat-value-text (stat-\w+)">([^<]+)</span>(.*?)</a>', page, re.S)
    return m.group(1), m.group(2), re.findall(r'<span class="stat-line">([^<]+)</span>', m.group(3))


def test_card_colors_and_line():
    cls, value, lines = _card(lambda r: r.update(dkim=ROMTEC_LIKE))
    assert (cls, value) == ("stat-warn", "Mostly enforced")                # example: DMARC p=quarantine
    assert "4 DKIM keys found (1 in testing mode, 1 weak)" in lines

    def reject(r):
        r["dmarc"] = {**r["dmarc"], "policy": "reject", "sp": None}
    cls, value, _ = _card(reject)
    assert (cls, value) == ("stat-good", "Enforced")

    def none(r):
        r["dmarc"] = {**r["dmarc"], "policy": "none"}
    cls, value, _ = _card(none)
    assert (cls, value) == ("stat-bad", "Not enforced")


def test_warn_color_defined():
    page = render_html.render_result(example.envelope())
    assert ".stat-warn { color: var(--medium); }" in page
