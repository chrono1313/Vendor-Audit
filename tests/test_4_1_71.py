"""4.1.71: an ended Font Awesome is Low, version 5 has ended, and a deep audit
reads its version inside the site's own files."""
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
sys.path.insert(0, HERE)

import evidence_fixtures as fx                                           # noqa: E402
import update_eol_data                                                   # noqa: E402
from vendor_audit import audit_checks as ac                              # noqa: E402
from vendor_audit import audit_records, profile                          # noqa: E402
from vendor_audit.report import Report                                   # noqa: E402

D, TS = "sample-vendor.example", "2026-12-25 10:00:00"
V4 = "/*!\n *  Font Awesome 4.7.0 by @davegandy - http://fontawesome.io - @fontawesome\n */@font-face{}"
V5 = "/*!\n * Font Awesome Free 5.15.4 by @fontawesome - https://fontawesome.com\n */.fa{}"
V3 = "/*!\n *  Font Awesome 3.2.1\n *  the iconic font designed for Bootstrap\n */"


def _with(name, version):
    d = fx.base()
    d["versioned_libs"] = ac.check_versioned_libraries("", files=[
        {"library": name, "version": version, "file": f"https://www.{D}/site.css", "eol_only": True}])
    return d


@pytest.mark.parametrize("version, status, ended", [
    ("3.2.1", "eol", "2018-02-05"), ("4.7.0", "eol", "2018-02-05"), ("5.15.4", "eol", "2025-07-22"),
    ("6.7.2", "ok", None), ("7.0.0", "ok", None)])
def test_what_its_maker_has_ended(version, status, ended):
    got = ac._annotate_library_eol("font-awesome", version)
    assert (got["eol_status"], got.get("eol_last_release")) == (status, ended)


@pytest.mark.parametrize("name, version, severity", [("font-awesome", "4.7.0", "low"), ("font-awesome", "5.15.4", "low"),
                                                     ("bootstrap", "3.3.7", "high"), ("jquery", "1.12.4", "high")])
def test_only_the_icons_are_low(name, version, severity):
    label = f"EOL library: {name} {version}"
    got = [f for f in ac.assess_results(_with(name, version)) if f["label"] == label]
    assert [f["severity"] for f in got] == [severity]


def test_it_still_counts_for_software_upkeep():
    areas = profile.build(Report(D, D, _with("font-awesome", "4.7.0"), TS)).maturity.areas
    area = next(a for a in areas if a.name == "Software upkeep")
    assert area.result == "Weak" and "Font Awesome 4.7.0: end of life since February 5, 2018" in [s.text for s in area.signs if s.good is False]


def test_it_has_its_own_explanation():
    what, why, fix = audit_records.explanation_for("EOL library: font-awesome 4.7.0")
    assert "icons" in what and "rated Low" in why and "Font Awesome 7" in fix
    assert audit_records.explanation_for("EOL library: jquery 1.12.4")[0] != what
    assert "fontawesome" not in audit_records.standard_for("EOL library: jquery 1.12.4").lower()


@pytest.mark.parametrize("text, version", [(V3, "3.2.1"), (V4, "4.7.0"), (V5, "5.15.4")])
@pytest.mark.parametrize("style", [True, False])
def test_its_version_is_read_inside_a_file(text, version, style):
    assert ac.libraries_in_file("a{}\n" * 500 + text, style) == [("font-awesome", version)]


@pytest.mark.parametrize("text", ["/* icons from Font Awesome 4.7.0 */", "/*! Font Awesome 4.7.0 fallback for our theme */",
                                  "content:'Font Awesome 5 Free'"])
def test_a_mention_is_not_a_copy(text):
    assert ac.libraries_in_file(text, True) == []


def test_the_refresh_keeps_the_makers_dates():
    entry = json.load(open(os.path.join(HERE, "..", "src", "vendor_audit", "library_eol.json"), encoding="utf-8"))["font-awesome"]
    upstream = {"releases": [{"releaseCycle": c, "eol": e} for c, e in (("7", False), ("6", False), ("5", False), ("4", True), ("3", True))]}
    rows = update_eol_data._build_releases(upstream, entry["endoflife"])
    assert [rows[c]["eol"] for c in "76543"] == [None, None, "2025-07-22", "2018-02-05", "2018-02-05"]
    assert "endoflife.date" not in entry["source"]
    with pytest.raises(ValueError):
        update_eol_data._build_releases({"releases": []}, entry["endoflife"])
