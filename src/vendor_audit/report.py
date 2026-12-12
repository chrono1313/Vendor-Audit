"""The Report: one audit's findings, built once (3.7.0, phase 2 of 4.0).

Every output reads a Report: the Markdown report (audit_txt_report), the
results page and saved copy (web/render_html), the terminal and the CSV row
(audit_render), --json (cli) and --compare (compare). Build one with

    report = Report(original_domain, audit_domain, results, timestamp)

and pass it to each output. The findings are rated once, here, by
audit_checks.assess_results(); no output rates anything again.
"""
from __future__ import annotations

from functools import cached_property

from . import audit_records
from .audit_txt_report import (
    ISSUE_SEVERITIES,
    SEVERITY_ORDER,
    _LIB_DISPLAY_NAMES,
    _OS_DISPLAY_NAMES,
    _TECH_DISPLAY_NAMES,
    __version__,
    _cert_renewal_text,
    _criticality_rank,
    passed_pct,
    verdict_for,
)


# 4.1.0: the grade. The most severe finding sets the letter, and how many
# findings there are at that severity sets the plus or minus: per severity,
# (most findings, grade), the last with no limit. Informational results
# don't count. One scale for normal and Deep audits; a Deep audit is graded
# on everything it checks.
GRADE_SCALE = (
    ("critical", ((1, "D"), (None, "F"))),
    ("high",     ((1, "C+"), (3, "C"), (None, "C-"))),
    ("medium",   ((2, "B+"), (5, "B"), (None, "B-"))),
    ("low",      ((5, "A"), (None, "A-"))),
)
GRADE_NONE = "A+"


def grade_for(counts):
    """(grade, the severity that set it or None, how many at that severity)."""
    for sev, steps in GRADE_SCALE:
        n = counts.get(sev) or 0
        if n:
            return next(g for limit, g in steps if limit is None or n <= limit), sev, n
    return GRADE_NONE, None, 0


class Report:
    """Everything one audit found, for every output: the findings, their
    severity counts, the verdict, the rows the reports show and the
    per-category totals. Build it once per audit and pass it to each
    output; none of them rates anything again."""

    def __init__(self, original_domain, audit_domain, results, timestamp,
                 report_version=None):
        self.original_domain = original_domain
        self.audit_domain    = audit_domain
        self.timestamp       = timestamp
        self.report_version  = report_version or __version__
        # 3.9.0: in the tests, reading a field no collector declares raises.
        from .schema import strict
        self.results         = strict(results)

        # Defer import to runtime to avoid a circular dependency at module
        # load time. audit_checks imports nothing from this file, so this
        # cycle exists only because the report needs the score function.
        from .audit_checks import assess_results, severity_counts, RUBRIC

        self.rubric   = RUBRIC
        self.findings = assess_results(self.results)
        self.counts   = severity_counts(self.findings)
        self.issue_count = sum(self.counts[s] for s in ISSUE_SEVERITIES)
        self.verdict  = verdict_for(self.counts)
        # Colour class for the headline: the worst severity present.
        self.worst_severity = next(
            (s for s in ISSUE_SEVERITIES if self.counts[s]), "pass")

        self._build_finding_rows()
        self._build_category_rows()
        self._build_grade()

    def _build_grade(self):
        """4.1.0: grade, grade_severity, grade_reason ("1 high finding") and
        grade_checks (the checks behind it, in report order)."""
        self.grade, self.grade_severity, n = grade_for(self.counts)
        if self.grade_severity is None:
            self.grade_reason, self.grade_checks = "No findings", []
            return
        self.grade_reason = f"{n} {self.grade_severity} finding{'s' if n != 1 else ''}"
        rows = sorted((r for r in self.finding_rows if r["severity"] == self.grade_severity),
                      key=lambda r: _criticality_rank(r["label"]))
        # An end-of-life finding's label is internal ("EOL tech: php 7.4.33");
        # its sentence names the product ("End-of-life server software: PHP 7.4.33").
        self.grade_checks = [r["display"].split(" (")[0] if r["label"].startswith("EOL ") else r["label"]
                             for r in rows]

    def grade_checks_text(self, most=2):
        """The checks behind the grade, for one line: "HSTS, CAA records and 3 more"."""
        names = self.grade_checks[:most]
        more = len(self.grade_checks) - len(names)
        if not names:
            return ""
        if more:
            return f"{', '.join(names)} and {more} more"
        return " and ".join(names) if len(names) == 2 else names[0]

    def _build_category_rows(self):
        """Per-category severity counts, in report order."""
        from .audit_checks import auditor_cannot_reach
        order = ["Email", "DNS", "Routing", "TLS", "HTTP", "Website"]
        # 3.4.4: when the site couldn't be reached at all (IPv6-only site,
        # audit host without IPv6), say "not checked" rather than leaving a
        # row that reads "no issues, 0 passed".
        unreached = {"TLS", "HTTP", "Website"} if auditor_cannot_reach(self.results) else set()
        # 3.5.73: TLS worked but the home page never came back, so no
        # Website check had a page to read.
        from .audit_checks import home_page_missing
        # Only when nothing in Website was rated: a security.txt that did
        # come back keeps the row.
        self.home_page_missing = home_page_missing(self.results) and not unreached and not any(
            r["category"] == "Website" and r["severity"] != "info" for r in self.finding_rows)
        if self.home_page_missing:
            unreached = {"Website"}
        rows = []
        for cat in order:
            in_cat = [r for r in self.finding_rows if r["category"] == cat]
            if not in_cat and cat not in unreached:
                continue
            counts = {s: 0 for s in SEVERITY_ORDER}
            for r in in_cat:
                counts[r["severity"]] += 1
            rows.append({
                "category": cat,
                "counts":   counts,
                "issues":   sum(counts[s] for s in ISSUE_SEVERITIES),
                "passed":   counts["pass"],
                "total":    len(in_cat),
                "worst":    next((s for s in ISSUE_SEVERITIES if counts[s]), "pass"),
                "not_checked": cat in unreached,
            })
        self.category_rows = rows

    def _build_finding_rows(self):
        """One row per finding, with the sentence shown in reports.

        The sentence comes from rubric.json. It is refined here only where it
        carries live values: end-of-life names and dates, and the time left
        on the certificate."""
        eol_lookup = {}
        eol_lookup.update(self._build_eol_os_lookup())
        eol_lookup.update(self._build_eol_lib_lookup())
        eol_lookup.update(self._build_eol_tech_lookup())

        rows = []
        for f in self.findings:
            label, display = f["label"], f["text"]
            if label in eol_lookup:
                display = eol_lookup[label]
            elif label == "Certificate renewal":
                live = _cert_renewal_text(self.results.get("tls") or {})
                if live:
                    display = live[1]
            if label.startswith("redirect target: "):
                display = f"{display} (redirect target)"
            rows.append({
                "label":    label,
                "outcome":  f["outcome"],
                "display":  display,
                "category": f["category"],
                "severity": f["severity"],
            })
        self.finding_rows = rows

    def issues_ranked(self):
        """Critical → low, and within a severity by how much the practice
        matters (_CRITICALITY_RANK_TABLE)."""
        order = {s: i for i, s in enumerate(ISSUE_SEVERITIES)}
        return sorted(
            (r for r in self.finding_rows if r["severity"] in order),
            key=lambda r: (order[r["severity"]], _criticality_rank(r["label"])),
        )

    def _build_eol_os_lookup(self):
        """Map EOL OS breakdown labels → vendor-friendly display strings."""
        out = {}
        os_eol = self.results.get("os_eol") or {}
        for finding in (os_eol.get("os_findings") or []):
            if finding.get("eol_status") != "eol":
                continue
            os_key = finding.get("os", "?")
            ver    = finding.get("version") or ""
            if not ver or ver == "?":
                key = f"EOL OS: {os_key}"
            else:
                key = f"EOL OS: {os_key} {ver}"
            display    = finding.get("name") or _OS_DISPLAY_NAMES.get(os_key, os_key)
            ver_disp   = "" if ver in ("", "?") else ver
            stack_label = f"{display} {ver_disp}".rstrip()
            underlying = finding.get("underlying_os")
            headline   = underlying or stack_label
            date       = finding.get("eol_last_release", "")
            paren_bits = []
            if date:
                paren_bits.append(f"EOL {date}")
            if underlying and stack_label != underlying:
                paren_bits.append(f"via {stack_label}")
            paren = f" ({', '.join(paren_bits)})" if paren_bits else ""
            out[key] = f"End-of-life OS: {headline}{paren}"
        return out

    def _build_eol_lib_lookup(self):
        """Map EOL library breakdown labels → vendor-friendly display."""
        out = {}
        vlibs = (self.results.get("versioned_libs") or {}).get("libraries") or []
        for lib in vlibs:
            if lib.get("eol_status") != "eol":
                continue
            name = lib.get("library", "?")
            ver  = lib.get("version", "?")
            key  = f"EOL library: {name} {ver}"
            msg  = lib.get("eol_message") or "version is end-of-life"
            display_name = _LIB_DISPLAY_NAMES.get(name) or lib.get("name") or name
            out[key] = f"End-of-life library: {display_name} {ver} ({msg})"
        return out

    def _build_eol_tech_lookup(self):
        """Map EOL server-side tech breakdown labels → vendor-friendly display."""
        out = {}
        tech_eol = self.results.get("tech_eol") or {}
        for t in (tech_eol.get("techs") or []):
            if t.get("eol_status") not in ("eol", "undetermined"):
                continue
            tech = t.get("tech", "?")
            ver  = t.get("version", "?")
            key  = f"EOL tech: {tech} {ver}".rstrip()
            disp = t.get("name") or _TECH_DISPLAY_NAMES.get(tech, tech.upper())
            msg  = t.get("eol_message") or "version is end-of-life"
            if t.get("eol_status") == "undetermined":
                out[key] = f"Support status undetermined: {disp} {ver} ({msg})"
                continue
            # eol_message already includes the tech name + version; use it
            # directly for the parenthetical detail but lead with a clear
            # "End-of-life runtime:" framing.
            kind = {"smtp_banner": "mail server software",
                    "version_bind": "DNS server software"}.get(t.get("source"), "server software")
            out[key] = f"End-of-life {kind}: {disp} {ver} ({msg})"
        return out

    # ── 3.7.0 ───────────────────────────────────────────────────────────────

    @property
    def passed_pct(self):
        """Checks passed out of the checks that passed or raised a finding."""
        return passed_pct(self.counts)

    def summary(self):
        """The counts, verdict and pass rate, as --json writes them."""
        return {"counts": self.counts, "verdict": self.verdict, "passed_pct": self.passed_pct,
                "grade": self.grade, "grade_reason": self.grade_reason}

    @cached_property
    def records(self):
        """One record per finding, for the results page (audit_records)."""
        return audit_records.build_records(self)
