#!/usr/bin/env python3
"""Parity harness: proves a code change rates and reports the same way.

For every input it records what Vendor Audit produces — findings, evidence
rows, the Markdown report, the results page, the CSV row and the summary —
and diffs two such snapshots field by field. Inputs are the test cases
(tests/evidence_fixtures.py, each on top of the example results) and,
optionally, a corpus of stored real audits.

The corpus is a folder of `vendor-audit DOMAIN --deep --json` outputs, one
file per domain, in json/ (see ARCHITECTURE.md). It holds real vendor data:
keep it, and every snapshot made from it, out of the repo.

    # Compare this checkout against another version, on the corpus too:
    python3 tools/parity.py compare --base-ref origin/main --corpus ~/va-corpus

    # The same in two steps, keeping the snapshots:
    python3 tools/parity.py snapshot --src /tmp/old/src --corpus ~/va-corpus --out /tmp/old.json.gz
    python3 tools/parity.py snapshot --corpus ~/va-corpus --out /tmp/new.json.gz
    python3 tools/parity.py diff /tmp/old.json.gz /tmp/new.json.gz

    # The golden test cases kept in the repo (tests/golden/):
    python3 tools/parity.py golden            # compare; exit 1 on a difference
    python3 tools/parity.py golden --write    # accept the current output

    # Audit times recorded in the corpus:
    python3 tools/parity.py timing --corpus ~/va-corpus

Each input is rendered with the clock stopped: test cases at GOLDEN_NOW,
a stored audit at the moment it ran. Dates in reports, and ratings that
depend on the date (end of life, certificate expiry), then don't drift.
"""
from __future__ import annotations

import argparse
import contextlib
import difflib
import gzip
import hashlib
import io
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GOLDEN_DIR = os.path.join(ROOT, "tests", "golden")
# 3.9.0: reports built here read only the result fields schema.py declares;
# reading another raises (vendor_audit.schema.strict).
os.environ.setdefault("VENDOR_AUDIT_STRICT", "1")

GOLDEN_NOW = datetime(2026, 12, 12, 0, 0, 0, tzinfo=timezone.utc)
FIELDS = ("findings", "evidence", "summary", "csv", "md", "html", "terminal")
_TAG_BREAK = re.compile(r">\s*<")
_H1 = re.compile(r'<h1 class="headline">(.*?)</h1>', re.S)


# ── Loading a source tree ───────────────────────────────────────────────────

def _use_src(src):
    """Import vendor_audit (and the test fixtures) from `src`, a src/ folder."""
    src = os.path.abspath(src)
    sys.path.insert(0, os.path.join(os.path.dirname(src), "tests"))
    sys.path.insert(0, src)
    import vendor_audit
    if not os.path.abspath(vendor_audit.__file__).startswith(src + os.sep):
        raise SystemExit(f"vendor_audit was already imported from {vendor_audit.__file__}, not {src}")


# ── A stopped clock ─────────────────────────────────────────────────────────

@contextlib.contextmanager
def frozen_clock(when):
    """datetime.now() and time.time() return `when` inside the block, in
    every module, including functions that import datetime locally."""
    import datetime as dt_mod
    import time as time_mod
    real_dt, real_time = dt_mod.datetime, time_mod.time
    ts = when.timestamp()

    class FrozenDatetime(real_dt):
        @classmethod
        def now(cls, tz=None):
            return cls.fromtimestamp(ts, tz)

        @classmethod
        def utcnow(cls):
            return cls.fromtimestamp(ts, timezone.utc).replace(tzinfo=None)

        @classmethod
        def today(cls):
            return cls.fromtimestamp(ts)

    patched = [m for name, m in list(sys.modules.items())
               if (name.startswith("vendor_audit") or name == "evidence_fixtures")
               and getattr(m, "datetime", None) is real_dt]
    dt_mod.datetime = FrozenDatetime
    time_mod.time = lambda: ts
    for m in patched:
        m.datetime = FrozenDatetime
    try:
        yield
    finally:
        dt_mod.datetime = real_dt
        time_mod.time = real_time
        for m in patched:
            m.datetime = real_dt


# ── The version number ──────────────────────────────────────────────────────

VERSION_MARK = "9.9.9-parity"


@contextlib.contextmanager
def pinned_version():
    """Every module's __version__ reads VERSION_MARK inside the block, so a
    version bump alone isn't a difference (and a library's own version
    number in a page that happens to match isn't touched)."""
    from vendor_audit import __version__ as real
    from vendor_audit import audit_checks
    mods = [m for name, m in list(sys.modules.items())
            if name.startswith("vendor_audit") and getattr(m, "__version__", None) == real]
    rubric = audit_checks.RUBRIC
    rubric_version = rubric.get("rubric_version")
    for m in mods:
        m.__version__ = VERSION_MARK
    rubric["rubric_version"] = VERSION_MARK
    try:
        yield
    finally:
        for m in mods:
            m.__version__ = real
        rubric["rubric_version"] = rubric_version


# ── The refreshed data (4.1.60) ─────────────────────────────────────────────
# Reports show data that a daily job refreshes: the KEV catalog's version,
# end-of-life dates, EPSS scores. The golden files are compared on their own
# copy of it, so a refresh can't fail the golden test, nor can a release that
# was packaged before one. `golden --write --data` takes a new copy.

PINNED = {"kev.json": "KEV", "epss.json": "EPSS", "tech_eol.json": "TECH_EOL", "os_eol.json": "OS_EOL", "library_eol.json": "LIBRARY_EOL"}


def _pinned_path():
    return os.path.join(GOLDEN_DIR, "data.json.gz")


def pin_data():
    import gzip
    from vendor_audit import audit_checks
    raw = json.dumps({name: getattr(audit_checks, attr) for name, attr in PINNED.items()}, sort_keys=True).encode()
    with open(_pinned_path(), "wb") as fh:
        fh.write(gzip.compress(raw, mtime=0))


@contextlib.contextmanager
def pinned_data():
    """audit_checks holds the golden files' copy of the data inside the block."""
    import gzip
    from vendor_audit import audit_checks
    with open(_pinned_path(), "rb") as fh:
        pinned = json.loads(gzip.decompress(fh.read()))
    kept = {}
    for name, attr in PINNED.items():
        now = getattr(audit_checks, attr)
        kept[attr] = dict(now)
        now.clear()
        now.update(pinned[name])
    try:
        yield
    finally:
        for attr, was in kept.items():
            now = getattr(audit_checks, attr)
            now.clear()
            now.update(was)


# ── What one input produces ─────────────────────────────────────────────────
# The only place that calls into Vendor Audit. When 4.0 moves these entry
# points, this function learns the new ones and keeps the snapshot's shape.

def _jsonable(x):
    return json.loads(json.dumps(x, default=str))


def outputs(domain, audit_domain, results, timestamp, now):
    """The snapshot of one input: a dict of FIELDS."""
    from vendor_audit import audit_checks, audit_records, audit_render, audit_txt_report
    from vendor_audit.web import render_html

    try:                                    # 3.7.0: every output takes a Report
        from vendor_audit.report import Report
    except ImportError:
        Report = None
    envelope = {"ok": True, "domain": domain, "audit_domain": audit_domain,
                "results": results, "timestamp": timestamp, "duration_ms": 0}
    with frozen_clock(now), pinned_version():
        if Report:
            report = Report(domain, audit_domain, results, timestamp)
            findings, counts = report.findings, report.counts
            md = audit_txt_report.markdown_report(report)
            row = audit_render.results_to_csv_row(report)
        else:
            findings = audit_checks.assess_results(results)
            counts = audit_checks.severity_counts(findings)
            md = audit_txt_report.markdown_report(domain, audit_domain, results, timestamp)
            row = audit_render.results_to_csv_row(domain, audit_domain, results, timestamp)
        evidence = {f["label"]: audit_records.evidence_for(f["label"], results, f["outcome"]) for f in findings}
        page = render_html.render_result(envelope)
        out = io.StringIO()                 # 3.7.0: the terminal report too
        with contextlib.redirect_stdout(out):
            if Report:
                audit_render.render(report, None)
            else:
                audit_render.render(domain, audit_domain, results, None)
    body = page[page.find("<body>"):]                     # the head is the same on every page
    h1 = _H1.search(body)
    return {
        "findings": [[f["label"], f["outcome"], f["severity"], f["text"]] for f in findings],
        "evidence": _jsonable(evidence),
        "summary": {"counts": counts, "verdict": audit_txt_report.verdict_for(counts),
                    "passed_pct": audit_txt_report.passed_pct(counts),
                    "headline": h1.group(1) if h1 else None},
        "csv": {k: str(v) for k, v in row.items()},
        "md": md.split("\n"),
        "html": _TAG_BREAK.sub(">\n<", body).split("\n"),
        "terminal": out.getvalue().split("\n"),
    }


# ── Inputs ──────────────────────────────────────────────────────────────────

def _parse_ts(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)


def case_inputs():
    """(id, domain, audit_domain, results thunk, timestamp, now) for the
    example results and every test case."""
    import evidence_fixtures as fx
    from vendor_audit.web import example
    ts = GOLDEN_NOW.strftime("%Y-%m-%dT%H:%M:%SZ")
    dom = example.DOMAIN
    yield "case:base", dom, dom, fx.base, ts, GOLDEN_NOW
    for (label, outcome), fix in sorted(fx.FIXTURES.items()):
        yield f"case:{label}|{outcome}", dom, dom, (lambda fix=fix: fix(fx.base())), ts, GOLDEN_NOW


def corpus_results(path):
    """One stored --json audit as (domain, audit_domain, results, timestamp).
    --json drops the results' internal keys; the ones the reports read are
    put back. The CLI before 3.5.95 also printed a line after the JSON."""
    with open(path, encoding="utf-8") as fh:
        data, _ = json.JSONDecoder().raw_decode(fh.read())
    domain = os.path.basename(path)[:-len(".json")]
    timestamp = data.pop("timestamp")
    for k in ("findings", "summary", "schema"):
        data.pop(k, None)
    scan = data.pop("scan", None) or {}
    results = dict(data)
    results["_scan"] = scan
    results["_deep_mode"] = bool(scan.get("deep"))
    redirect = results.get("redirect") or {}
    results["_audit_domain"] = (redirect.get("final") if redirect.get("redirected")
                                else redirect.get("www_fallback_host") or domain)
    return domain, results["_audit_domain"], results, timestamp


def corpus_inputs(corpus):
    folder = os.path.join(corpus, "json") if os.path.isdir(os.path.join(corpus, "json")) else corpus
    for name in sorted(os.listdir(folder)):
        if name.endswith(".json"):
            path = os.path.join(folder, name)
            domain, audit_domain, results, ts = corpus_results(path)
            yield f"corpus:{domain}", domain, audit_domain, (lambda r=results: r), ts, _parse_ts(ts)


def snapshot(cases=True, corpus=None):
    from vendor_audit import __version__
    out = {"version": __version__, "entries": {}}
    inputs = []
    if cases:
        inputs += list(case_inputs())
    if corpus:
        inputs += list(corpus_inputs(corpus))
    for eid, dom, adom, make, ts, now in inputs:
        with frozen_clock(now), pinned_version():    # fixtures read the clock and version too
            results = make()
        try:
            out["entries"][eid] = outputs(dom, adom, results, ts, now)
        except Exception as e:                                       # noqa: BLE001
            out["entries"][eid] = {"error": f"{type(e).__name__}: {e}"}
    return out


# ── Comparing ───────────────────────────────────────────────────────────────

def diff_entry(a, b):
    """Differences between two snapshots of one input, as text lines."""
    out = []
    if "error" in a or "error" in b:
        if a.get("error") != b.get("error"):
            out.append(f"  error: {a.get('error')} -> {b.get('error')}")
        return out
    fa = {tuple(f[:2]): f for f in a["findings"]}
    fb = {tuple(f[:2]): f for f in b["findings"]}
    for k in sorted(set(fa) | set(fb)):
        if fa.get(k) != fb.get(k):
            out.append(f"  finding {k[0]} [{k[1]}]: {fa.get(k, ['', '', '—', '—'])[2:]} -> "
                       f"{fb.get(k, ['', '', '—', '—'])[2:]}")
    if [f[:2] for f in a["findings"]] != [f[:2] for f in b["findings"]] and set(fa) == set(fb):
        out.append("  findings: same set, different order")
    for label in sorted(set(a["evidence"]) | set(b["evidence"])):
        ea, eb = a["evidence"].get(label), b["evidence"].get(label)
        if ea != eb:
            out.append(f"  evidence {label}: {json.dumps(ea)[:300]} -> {json.dumps(eb)[:300]}")
    if a["summary"] != b["summary"]:
        out.append(f"  summary: {a['summary']} -> {b['summary']}")
    for col in sorted(set(a["csv"]) | set(b["csv"])):
        if a["csv"].get(col) != b["csv"].get(col):
            out.append(f"  csv {col}: {a['csv'].get(col)!r} -> {b['csv'].get(col)!r}")
    for field in ("md", "html", "terminal"):
        if a.get(field) != b.get(field):
            lines = list(difflib.unified_diff(a.get(field) or [], b.get(field) or [], lineterm="", n=0))[2:]
            out.append(f"  {field}: {sum(1 for x in lines if x[:1] in '+-')} lines differ")
            out += [f"    {x}" for x in lines[:40]]
    return out


def diff_snapshots(a, b, limit=50):
    """Print the differences; return how many inputs differ."""
    ea, eb = a["entries"], b["entries"]
    differ = 0
    for eid in sorted(set(ea) | set(eb)):
        if eid not in ea or eid not in eb:
            print(f"{eid}: only in {'the base' if eid in ea else 'the new'} snapshot")
            differ += 1
            continue
        lines = diff_entry(ea[eid], eb[eid])
        if lines:
            differ += 1
            if differ <= limit:
                print(eid)
                print("\n".join(lines))
    print(f"\n{a.get('version')} -> {b.get('version')}: {len(set(ea) | set(eb))} inputs, {differ} differ")
    return differ


def _save(snap, path):
    with gzip.open(path, "wt", encoding="utf-8") as fh:
        json.dump(snap, fh)


def _load(path):
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        return json.load(fh)


# ── Golden test cases (tests/golden/) ───────────────────────────────────────
# base.json holds the example results' full outputs; cases.jsonl holds each
# test case as its differences from base, so a wording change shows up in
# the file's git diff as the lines it changes.

_DRAWN = re.compile(r'="[-\d. ]+"')


def _digest(lines):
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()[:16]


def _page_digest(lines):
    """The results page's digest, without the drawn sizes of its bars and
    ring: Python 3.12 adds floats more exactly than 3.11, so one in a
    hundred of them rounds differently. The counts they show are compared
    in "summary" and in the page's text."""
    return _digest([_DRAWN.sub('="#"', x) if "<rect " in x or "<circle " in x else x for x in lines])


def _delta(base, entry):
    """One test case as its differences from base. The results page is kept
    as a digest: one changed finding moves rows and drawers across the page,
    and `compare` shows those differences in full."""
    if "error" in entry:
        return {"error": entry["error"]}
    d = {}
    fb = {f[0]: f for f in base["findings"]}
    fe = {f[0]: f for f in entry["findings"]}
    changed = [f for label, f in fe.items() if fb.get(label) != f]
    gone = sorted(label for label in fb if label not in fe)
    if changed:
        d["findings"] = changed
    if gone:
        d["findings_gone"] = gone
    order = [f[0] for f in entry["findings"]]
    if order != [f[0] for f in base["findings"]]:
        d["order"] = _digest(order)
    ev = {k: v for k, v in entry["evidence"].items() if base["evidence"].get(k) != v}
    if ev:
        d["evidence"] = ev
    if entry["summary"] != base["summary"]:
        d["summary"] = entry["summary"]
    csv = {k: v for k, v in entry["csv"].items() if base["csv"].get(k) != v}
    if csv:
        d["csv"] = csv
    if entry["md"] != base["md"]:
        d["md"] = list(difflib.unified_diff(base["md"], entry["md"], lineterm="", n=0))[2:]
    d["html"] = _page_digest(entry["html"])
    return d


def golden_build():
    with pinned_data():
        snap = snapshot(cases=True)
    base = snap["entries"].pop("case:base")
    cases = {eid[len("case:"):]: _delta(base, e) for eid, e in snap["entries"].items()}
    base = {k: v for k, v in base.items() if k != "terminal"}
    return {**base, "html": _page_digest(base["html"])}, cases


def golden_write(base, cases):
    os.makedirs(GOLDEN_DIR, exist_ok=True)
    with open(os.path.join(GOLDEN_DIR, "base.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(base, fh, indent=1, ensure_ascii=False)
        fh.write("\n")
    with open(os.path.join(GOLDEN_DIR, "cases.jsonl"), "w", encoding="utf-8", newline="\n") as fh:
        for key in sorted(cases):
            fh.write(json.dumps({"case": key, **cases[key]}, ensure_ascii=False, sort_keys=True) + "\n")


def golden_read():
    with open(os.path.join(GOLDEN_DIR, "base.json"), encoding="utf-8") as fh:
        base = json.load(fh)
    cases = {}
    with open(os.path.join(GOLDEN_DIR, "cases.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            row = json.loads(line)
            cases[row.pop("case")] = row
    return base, cases


def golden_compare(limit=20):
    """Differences between the current code and tests/golden/, as text lines."""
    base, cases = golden_build()
    want_base, want_cases = golden_read()
    out = [f"base: {x}" for x in diff_entry({**want_base, "html": [want_base["html"]]},
                                            {**base, "html": [base["html"]]})]
    out += [f"{key}: {cases[key]['error']}" for key in sorted(cases) if "error" in cases[key]]
    for key in sorted(set(cases) | set(want_cases)):
        have, want = cases.get(key), want_cases.get(key)
        if have == want:
            continue
        if have is None or want is None:
            out.append(f"{key}: {'new test case' if want is None else 'test case gone'}")
            continue
        for field in sorted(set(have) | set(want)):
            if have.get(field) != want.get(field):
                out.append(f"{key}: {field} differs")
                if field == "md":
                    w, h = want.get(field) or [], have.get(field) or []
                    out += [f"    golden {x}" for x in w if x not in h][:10]
                    out += [f"    now    {x}" for x in h if x not in w][:10]
        if len(out) > limit * 12:
            break
    return out


# ── Timing ──────────────────────────────────────────────────────────────────

def timing(corpus):
    folder = os.path.join(corpus, "json") if os.path.isdir(os.path.join(corpus, "json")) else corpus
    elapsed, per = [], {}
    for name in sorted(os.listdir(folder)):
        if not name.endswith(".json"):
            continue
        with open(os.path.join(folder, name), encoding="utf-8") as fh:
            data, _ = json.JSONDecoder().raw_decode(fh.read())
        scan = data.get("scan") or {}
        if scan.get("elapsed_s") is not None:
            elapsed.append(scan["elapsed_s"])
        for k, v in (scan.get("check_timings") or {}).items():
            per.setdefault(k, []).append(v)

    def p90(xs):
        xs = sorted(xs)
        return xs[min(len(xs) - 1, int(0.9 * len(xs)))]

    print(f"{len(elapsed)} audits: median {statistics.median(elapsed):.1f} s, 90th percentile "
          f"{p90(elapsed):.1f} s, slowest {max(elapsed):.1f} s")
    print(f"\n{'collector':<34}{'median':>8}{'p90':>8}{'max':>8}")
    for k, xs in sorted(per.items(), key=lambda kv: -statistics.median(kv[1])):
        print(f"{k:<34}{statistics.median(xs):>8.2f}{p90(xs):>8.2f}{max(xs):>8.2f}")


# ── Command line ────────────────────────────────────────────────────────────

def _snapshot_in_subprocess(src, corpus, cases, out):
    cmd = [sys.executable, os.path.abspath(__file__), "snapshot", "--src", src, "--out", out]
    if corpus:
        cmd += ["--corpus", corpus]
    if not cases:
        cmd.append("--no-cases")
    subprocess.run(cmd, check=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("snapshot", help="record what one source tree produces")
    s.add_argument("--src", default=os.path.join(ROOT, "src"), help="a src/ folder (default: this checkout)")
    s.add_argument("--corpus", help="a corpus folder of stored --json audits")
    s.add_argument("--no-cases", action="store_true", help="skip the test cases")
    s.add_argument("--out", required=True, help="where to write the snapshot (.json.gz)")
    d = sub.add_parser("diff", help="compare two snapshots")
    d.add_argument("base")
    d.add_argument("new")
    d.add_argument("--limit", type=int, default=50, help="inputs to print in full (default 50)")
    c = sub.add_parser("compare", help="snapshot another version and this checkout, then diff")
    g = c.add_mutually_exclusive_group(required=True)
    g.add_argument("--base-ref", help="a git ref of this repo, e.g. origin/main or v3.5.95")
    g.add_argument("--base-src", help="a src/ folder of the other version")
    c.add_argument("--corpus", help="a corpus folder of stored --json audits")
    c.add_argument("--no-cases", action="store_true", help="skip the test cases")
    c.add_argument("--limit", type=int, default=50)
    gd = sub.add_parser("golden", help="compare with, or rewrite, tests/golden/")
    gd.add_argument("--write", action="store_true", help="accept the current output")
    gd.add_argument("--data", action="store_true", help="with --write: compare on a new copy of the refreshed data")
    t = sub.add_parser("timing", help="audit and collector times in a corpus")
    t.add_argument("--corpus", required=True)
    args = ap.parse_args(argv)

    if args.cmd == "snapshot":
        _use_src(args.src)
        _save(snapshot(cases=not args.no_cases, corpus=args.corpus), args.out)
        return 0
    if args.cmd == "diff":
        return 1 if diff_snapshots(_load(args.base), _load(args.new), args.limit) else 0
    if args.cmd == "compare":
        with tempfile.TemporaryDirectory() as tmp:
            base_src = args.base_src
            if args.base_ref:
                tree = os.path.join(tmp, "base")
                subprocess.run(["git", "-C", ROOT, "worktree", "add", "-q", "--detach", tree, args.base_ref],
                               check=True)
                base_src = os.path.join(tree, "src")
            try:
                a, b = os.path.join(tmp, "base.json.gz"), os.path.join(tmp, "new.json.gz")
                _snapshot_in_subprocess(base_src, args.corpus, not args.no_cases, a)
                _snapshot_in_subprocess(os.path.join(ROOT, "src"), args.corpus, not args.no_cases, b)
                return 1 if diff_snapshots(_load(a), _load(b), args.limit) else 0
            finally:
                if args.base_ref:
                    subprocess.run(["git", "-C", ROOT, "worktree", "remove", "--force", tree], check=False)
    if args.cmd == "golden":
        _use_src(os.path.join(ROOT, "src"))
        if args.write:
            if args.data or not os.path.exists(_pinned_path()):
                pin_data()
            golden_write(*golden_build())
            print(f"wrote {os.path.relpath(GOLDEN_DIR, ROOT)}/base.json and cases.jsonl")
            return 0
        lines = golden_compare()
        print("\n".join(lines) if lines else "golden: no differences")
        return 1 if lines else 0
    if args.cmd == "timing":
        timing(args.corpus)
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
