"""4.1.70: a deep audit reads the site's own scripts and style sheets for
library versions, and IIS 10.0 is neither a good sign nor a bad one."""
import os
import re
import sys
import time

import httpx
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

import evidence_fixtures as fx                                           # noqa: E402
from vendor_audit import audit_checks as ac                              # noqa: E402
from vendor_audit import audit_records, maturity, profile                # noqa: E402
from vendor_audit.report import Report                                   # noqa: E402

D = "sample-vendor.example"
URL = f"https://www.{D}/"
TS = "2026-12-25 10:00:00"
JQUERY = '/*! jQuery v{} | (c) JS Foundation and other contributors | jquery.org/license */\n!function(e,t){{}}(window);'
BOOTSTRAP_JS = "/*!\n  * Bootstrap v{} (https://getbootstrap.com/)\n  * Licensed under MIT\n  */\n!function(){{}}();"
BOOTSTRAP_CSS = "/*!\n * Bootstrap v{} (https://getbootstrap.com/)\n * Licensed under MIT\n */:root{{--blue:#007bff}}"
LODASH_OLD_MIN = 'An.VERSION="4.17.15",r("bind bindKey curry curryRight partial partialRight".split(" "),function(n){})'
LODASH_MIN = ('var X,nn="4.17.21",tn=200,rn="Unsupported core-js use.",en="Expected a function",on="__lodash_hash_undefined__"')
UI_WIDGET = '/*! jQuery UI - v1.12.1 - 2018-02-10\n * Includes: widget.js */\n$.fn.datepicker = x;'
UI_FULL = '/*! jQuery UI - v1.12.1 - 2016-09-14 */\nt.datepicker=new i;'


@pytest.fixture
def site(monkeypatch):
    """Serve {path: text, status, or (status, headers, text)} from the site; the requests made are listed."""
    asked, files = [], {}

    def answer(request):
        asked.append(str(request.url))
        a = files.get(request.url.path, 404)
        status, headers, text = (a, {}, "") if isinstance(a, int) else a if isinstance(a, tuple) else (200, {}, a)
        return httpx.Response(status, headers=headers, text=text)
    client = httpx.Client(transport=httpx.MockTransport(answer))
    monkeypatch.setattr(ac, "_get_client", lambda *a, **k: client)
    return files, asked


def _page(*paths):
    return "".join(f'<link rel="stylesheet" href="{p}">' if p.endswith(".css") else f'<script src="{p}"></script>' for p in paths)


def _read(site, files):
    site[0].update(files)
    return ac.check_site_files(_page(*files), URL)


def _names(result):
    return {(x["library"], x["version"], x["eol_only"]) for x in result["libraries"]}


@pytest.mark.parametrize("path, text, found", [
    ("/js/vendor.js", JQUERY.format("1.12.4"), ("jquery", "1.12.4", False)),
    ("/js/app.js", "x();" * 1000 + BOOTSTRAP_JS.format("4.6.0"), ("bootstrap", "4.6.0", False)),
    ("/css/site.css", BOOTSTRAP_CSS.format("3.3.7"), ("bootstrap", "3.3.7", True)),              # its flaws are in the script
    ("/js/lodash.min.js", LODASH_OLD_MIN, ("lodash", "4.17.15", False)),
    ("/js/lodash.min.js", LODASH_MIN, ("lodash", "4.17.21", False)),
    ("/js/jquery.ui.widget.js", UI_WIDGET, ("jquery-ui", "1.12.1", True)),                       # only the widget base
    ("/js/jquery-ui.js", UI_FULL, ("jquery-ui", "1.12.1", False)),
    ("/wp-includes/js/jquery/jquery.js", JQUERY.format("1.12.4"), ("jquery", "1.12.4", True)),   # its maker fixes flaws in it
    ("/misc/jquery.js", JQUERY.format("1.4.4"), ("jquery", "1.4.4", True)),
    ("/core/assets/vendor/jquery/jquery.min.js", JQUERY.format("3.4.1"), ("jquery", "3.4.1", True)),
])
def test_versions_are_read_inside_the_sites_own_files(site, path, text, found):
    got = _read(site, {path: text})
    assert found in _names(got)
    assert got["files"] == [{"file": f"https://www.{D}{path}", "kind": "style" if path.endswith("css") else "script", "map": None}]


@pytest.mark.parametrize("text", [
    'var deps={jquery:"1.9.1",bootstrap:"3.3.7"};', "/* needs jQuery 1.9.1 or newer */", '// tested with Bootstrap v3.3.7',
    'const version = "1.2.3"; const build = "x";'])
def test_a_mention_is_not_a_copy(site, text):
    assert not _names(_read(site, {"/js/app.js": text}))


def test_only_the_sites_own_addresses_are_asked(site):
    files, asked = site
    files.update({"/a.js": "1", "/moved.js": (302, {"Location": "https://cdn.other.example/x.js"}, ""),
                  "/near.js": (301, {"Location": "https://static.example.com/b.js"}, ""), "/b.js": JQUERY.format("1.12.4")})
    got = ac.check_site_files(_page("/a.js", "/moved.js", "/near.js", "https://cdn.other.example/c.js",
                                    "http://www.example.com/plain.js", "data:text/javascript,1", "https://[bad/x.js"), "https://www.example.com/")
    assert not [u for u in asked if not u.split("/")[2].endswith(".example.com")] and not [u for u in asked if u.startswith("http://")]
    assert [f["why"] for f in got["not_read"]] == ["redirects to another site"]
    assert _names(got) == {("jquery", "1.12.4", False)}


def test_ten_files_at_most_the_likeliest_first(site):
    paths = ["/js/jquery-3.7.1.min.js", *(f"/js/zz{chr(97 + i)}.js" for i in range(12)), "/js/vendor.js",
             *(f"/css/{i}.css" for i in range(5)), "/css/bootstrap.css"]
    got = ac.site_file_addresses(_page(*paths), URL)
    names = [u.rsplit("/", 1)[-1] for u, _ in got]
    assert len(got) == 10 and names[:1] == ["vendor.js"] and "jquery-3.7.1.min.js" not in names
    few = [k for _u, k in ac.site_file_addresses(_page(*paths[-6:]), URL)]
    assert few == ["style"] * 3


def test_what_is_not_a_file_is_not_read(site):
    got = _read(site, {"/a.js": 403, "/b.js": (200, {"Content-Type": "text/html; charset=utf-8"}, JQUERY.format("1.12.4"))})
    assert not got["files"] and not got["libraries"] and [f["why"] for f in got["not_read"]] == ["HTTP 403", "a web page, not a file"]


def test_it_stops_at_two_seconds(monkeypatch):
    monkeypatch.setattr(ac, "SITE_FILES_BUDGET", 0.2)
    monkeypatch.setattr(ac, "_read_site_file", lambda *a: time.sleep(1))
    began = time.monotonic()
    got = ac.check_site_files(_page("/a.js", "/b.js"), URL)
    assert time.monotonic() - began < 0.8 and [f["why"] for f in got["not_read"]] == ["out of time"] * 2


def test_source_maps_come_from_the_same_files(site):
    got = _read(site, {"/app.js": "x\n//# sourceMappingURL=app.js.map", "/b.js": (200, {"SourceMap": "b.map"}, "y"), "/s.css": "a{}"})
    sm = ac.check_source_maps("", got)
    assert [m["map"] for m in sm["maps"]] == ["app.js.map", "b.map"] and len(sm["checked"]) == 2 and not sm["errors"]


def test_no_pattern_is_slow():
    worst = "".join(f'{text} ="1.2.3" /*! * version : 1.2.3 \n' for _n, text, _r in ac._CONTENT_PATTERNS)
    for filler in (worst * 60, '="1.2.3",' * 110_000, "/*!\n * " * 140_000, "a" * 1_000_000):
        began = time.process_time()
        ac.libraries_in_file(filler[:1_000_000])
        assert time.process_time() - began < 5


def _with(files):
    d = fx.base()
    d["site_files"] = {"files": [{"file": f, "kind": "script", "map": None} for f in {x["file"] for x in files}], "not_read": [],
                       "libraries": files}
    d["versioned_libs"] = ac.check_versioned_libraries("<script src='/js/jquery-3.7.1.min.js'></script>", files=files)
    return d


def _lib(name, version, eol_only=False, file=f"{URL}js/vendor.js"):
    return {"library": name, "version": version, "file": file, "eol_only": eol_only}


def test_they_are_rated_and_the_file_is_named():
    d = _with([_lib("jquery", "1.12.4"), _lib("moment.js", "2.24.0")])
    v = d["versioned_libs"]
    assert {(x["library"], x["version"], x.get("file"), x["eol_status"]) for x in v["libraries"]} == {
        ("jquery", "1.12.4", f"{URL}js/vendor.js", "eol"), ("jquery", "3.7.1", None, "ok"), ("moment", "2.24.0", f"{URL}js/vendor.js", "eol")}
    assert {(x["library"], x["file"]) for x in v["vulnerable"]["libraries"]} == {
        ("jquery", f"{URL}js/vendor.js"), ("moment.js", f"{URL}js/vendor.js")}
    said = str(audit_records._ev_vulnerable_libs(lambda k: d.get(k) or {})) + str(audit_records._ev_eol("EOL library: jquery 1.12.4", d))
    assert said.count("vendor.js") >= 3


def test_a_copy_its_maker_patches_is_only_end_of_life():
    v = _with([_lib("jquery", "1.12.4", True)])["versioned_libs"]
    assert v["any_eol"] and not v["vulnerable"]["libraries"]
    v = _with([_lib("jquery", "1.12.4", True), _lib("jquery", "1.12.4")])["versioned_libs"]      # and another copy that isn't
    assert v["vulnerable"]["libraries"]


def test_drupals_own_jquery_in_the_page_is_only_end_of_life():
    v = ac.check_versioned_libraries('<script src="/core/assets/vendor/jquery/jquery.min.js?v=3.4.1"></script>')
    assert ("jquery", "3.4.1") in {(x["library"], x["version"]) for x in v["libraries"]} and not v["vulnerable"]["libraries"]


# ── IIS 10.0 ─────────────────────────────────────────────────────────────────

def _iis(version, tls="TLSv1.2"):
    d = fx.base()
    d["server_header"] = {**d["server_header"], "server": f"Microsoft-IIS/{version}", "cdn": None}
    d["os_eol"] = ac.check_os_eol(f"Microsoft-IIS/{version}", {"version": tls}, today="2026-12-25")
    return d


@pytest.mark.parametrize("version, sign", [("10.0", None), ("8.5", False)])
def test_iis_10_is_neither_a_good_sign_nor_a_bad_one(version, sign):
    signs = [s.good for a in profile.build(Report(D, D, _iis(version), TS)).maturity.areas for s in a.signs
             if a.name == "Software upkeep" and "IIS" in s.text]
    assert signs == ([] if sign is None else [sign])


def test_why_software_upkeep_is_not_rated_with_only_iis_10():
    assert maturity.why_not_rated("Software upkeep", [], iis_10=True) == "The IIS version it shows doesn't say whether it's supported"
    assert maturity.why_not_rated("Key care", [], iis_10=True) == "Nothing that shows it"


@pytest.mark.parametrize("tls, today, says", [
    ("TLSv1.2", "2026-12-25", "so Vendor Audit can't tell which one this is. Support for 2016 ends January 12, 2027."),
    ("TLSv1.2", "2027-01-13", "Support for 2016 ended January 12, 2027."),
    ("TLSv1.3", "2026-12-25", "points to 2022 or 2025, but not to whether updates are installed.")])
def test_full_details_says_what_iis_10_means(monkeypatch, tls, today, says):
    monkeypatch.setattr(ac, "_eol_today", lambda: today)
    note = profile._iis_note(_Get(_iis("10.0", tls)))
    assert note.startswith(" Microsoft IIS 10.0 comes with Windows Server 2016, 2019, 2022 and 2025") and says in note
    assert not re.search(r"\d{4}-\d\d", note) and profile._iis_note(_Get(_iis("8.5"))) == ""


class _Get:
    def __init__(self, d):
        self.d = d

    def get(self, k):
        return self.d.get(k) or {}


def test_the_list_builder_keeps_only_quick_and_precise_patterns():
    sys.path.insert(0, os.path.join(HERE, "..", "tools"))
    import update_vuln_data as tool
    kept = tool.content_patterns(["/\\*!? jQuery v(§§version§§)", "/\\*! easy(?:\r|\n|.)+version:\"(§§version§§)\"", "(§§version§§)",
                                  "const version = ['\"](§§version§§)['\"];\\s*const build =", "(?<=a+)jQuery v(§§version§§)",
                                  "[^a-z.]jquery:[ ]?\"(§§version§§)\""])
    assert [text for text, _p in kept] == [" jQuery v"]
    assert all(len(text) >= 6 and re.search(r"\w{3}", text) for _name, text, _rx in ac._CONTENT_PATTERNS)
