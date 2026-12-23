"""4.1.43: maturity counts every finding rated Medium or higher, credits no finding, and says what it leaves out."""
import re

import evidence_fixtures as fx
import pytest

from vendor_audit import audit_txt_report as atr
from vendor_audit import checks, maturity, profile
from vendor_audit.report import Report
from vendor_audit.web import render_html

D, TS = "sample-vendor.example", "2026-12-22T16:20:00Z"
SERIOUS = ("medium", "high", "critical")


def _report(results):
    return Report(D, D, results, TS)


def _band(results):
    html = render_html.render_result({"ok": True, "domain": D, "audit_domain": D, "results": results, "timestamp": TS, "duration_ms": 1})
    return html[html.index('<section class="ov-band" id="maturity"'):html.index('<div class="ov-foot">')]


def test_every_outcome_rated_medium_or_higher_has_a_bad_sign():
    bad = {}
    for _area, label, _good, outcomes in maturity.SIGNS:
        bad.setdefault(label, set()).update(outcomes)
    # maturity._software reads these two, with the versions behind them.
    for label in ("Known-vulnerable libraries", "Known exploited vulnerabilities"):
        bad[label] = set(checks.REGISTRY[label].outcomes)
    missing = [(c.label, name) for c in checks.REGISTRY.values() for name, o in c.outcomes.items()
               if o.severity in SERIOUS and name not in bad.get(c.label, ())]
    assert not missing


def test_in_every_fixture_the_card_agrees_with_the_findings():
    for key, change in fx.FIXTURES.items():
        rep = _report(change(fx.base()))
        severity = {r["label"]: r["severity"] for r in rep.records}
        m = profile.build(rep).maturity
        signs = {}
        for s in (s for a in m.areas for s in a.signs):
            signs.setdefault(s.check, []).append(s.good)
        for label, sev in severity.items():
            if sev in SERIOUS:
                assert False in signs.get(label, ()), (key, label)
            if label in signs:
                assert True not in signs[label] or sev == "pass", (key, label)
                assert sev != "info", (key, label)


def test_the_line_counts_what_has_no_place_on_the_card():
    rep = _report(fx.base())
    m = profile.build(rep).maturity
    left = [r for r in rep.records if r["severity"] in ("low", *SERIOUS) and r["label"] not in m.checks]
    assert left and {r["severity"] for r in left} == {"low"}
    line = f"{len(left)} other Low findings aren't counted here."
    assert maturity.others(m, rep.records) == line
    assert line in _band(fx.base()).replace("&#x27;", "'") and line in atr.markdown_report(rep)
    assert maturity.others(m, left[:1]) == "1 other Low finding isn't counted here." and maturity.others(m, []) == ""


def test_a_dash_isnt_counted():
    signs = [maturity.Sign("a: b", True, ""), maturity.Sign("a: b", None, ""), maturity.Sign("a: b", False, "")]
    assert maturity.area_result("Key care", signs) == maturity.MIXED
    assert maturity.area_result("Key care", signs[:2]) == maturity.NOT_RATED
    m = profile.build(_report(fx.base())).maturity
    dashes = {s.text for a in m.areas for s in a.signs if s.good is None}
    assert dashes == {"DMARC policy: quarantine", "Certificate key: EC 256-bit", "HTTP/2: yes, HTTP/3: no"}
    assert m.signs == sum(len(a.signs) for a in m.areas) - len(dashes)


@pytest.mark.parametrize("area", [name for name, _words in maturity.AREAS])
def test_a_long_tile_folds_only_passes(area):
    m, band = profile.build(_report(fx.base())).maturity, _band(fx.base())
    signs = next(a.signs for a in m.areas if a.name == area)
    tile = next(t for t in band.split('<li class="ov-tile">') if f"<h3>{area}</h3>" in t)
    shown, _, folded = tile.partition('<details class="ov-more">')
    assert len(re.findall('class="pf-(?:good|bad|dash)"', tile)) == len(signs), "every sign is there"
    assert not re.search('class="pf-(?:bad|dash)"', folded)
    if folded:
        n = len(re.findall('class="pf-good"', folded))
        assert f"<summary>+{n} more passing</summary>" in folded
        assert len(re.findall('class="pf-', shown)) - shown.count('class="pf-signs"') == render_html.TILE_LINES
