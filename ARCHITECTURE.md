# Vendor Audit architecture

How the code is put together (4.0), what 4.0 changed, and how to prove a
change didn't alter what an audit finds. The 4.0 plan itself, with its
reasons and decisions, is kept outside the repo; this file records what a
working session needs.

## How an audit runs (4.0)

1. **Input.** The command line (`cli.py`) or the web service (`web/app.py`)
   takes a domain. The web service checks it first (`web/validate.py`) and
   guards every connection an audit makes (`netguard.py`).
2. **Collectors.** `audit.run_audit()` hands the domain to `scheduler.py`
   (below), which follows the domain's redirect and runs about 46
   declared jobs, each as soon as what it needs is in. Each job calls a
   `check_*` function in `audit_checks.py` and stores what it returns
   under a key of one results dict (`results["spf"]`, `results["tls"]`,
   …), in the shape `schema.py` declares for that key. Keys that start
   with `_` are internal (`_scan`, `_audit_domain`, `_deep_mode`,
   `_partial`, `_no_web_note`). `tls_hello.py` builds the TLS hellos that
   Python's `ssl` module can't send. `transcript.py` (4.1.21) notes every
   question the audit asks (DNS, web, TLS) and the answer, as it happens;
   `proof.py` picks the ones behind each check for the results page and lists
   them all in the text report. `page_tags.py` (4.1.17) reads tags from
   a page in one pass; see its docstring before writing a search that runs
   over a page, and add the search to `tests/test_4_1_17.py`.
3. **Rating.** `audit_checks.assess_results(results)` turns the results
   into findings: label, outcome, severity, text, category. Severities and
   texts come from `rubric.json` (`findings[label][outcome] = [severity, text]`),
   which `tools/build_rubric.py` writes from the check declarations
   (`checks/`, below).
4. **The Report** (`report.py`, 3.7.0). `Report(original_domain,
   audit_domain, results, timestamp)` rates the results once and holds the
   findings, the severity counts, the verdict, the rows the reports show,
   the per-category totals and the results page's records. Build one per
   audit and pass it to every output; none of them rates anything again.
5. **Presentation.** Every output takes the Report:
   - `audit_records.py`: per check, its topic, standard, what/why/fix texts,
     outcome texts, facts (`facts_for`) and proof (`evidence_for`: the facts,
     then what was asked and what came back).
   - `audit_txt_report.py`: the Markdown report (`markdown_report(report)`),
     its finding lines, ranks and topic texts.
   - `web/render_html.py`: the results page (`render_result(envelope,
     report)`). `web/learn.py`: the learn pages.
   - `profile.py` (4.1.35): Full details, every fact arranged by subject
     (`build(report)`), drawn by the results page and the text report. It asks
     and rates nothing: a cell names the check that rates it. A fact the audit
     doesn't have is left out. `services.py` holds the names providers publish
     for their mail, DNS and web services; a name not listed is shown as it is.
     In a normal audit the `page_contents` result feeds it the home page's
     contents; no check reads that result.
   - `maturity.py` (4.1.37): the IT maturity result under the findings.
     A table (`SIGNS`) reads check outcomes as good or bad signs in six areas;
     `area_result` rates each area and `overall` turns their points into
     one of five steps, and fixed patterns into words. What a CDN or website platform runs for the
     vendor isn't counted. A new check that says something about upkeep gets
     a row there.
   - `audit_render.py`: terminal output (`render(report)`) and the CSV row
     (`results_to_csv_row(report)`).
   - `compare.py`: the difference between two `--json` audits.
   - `progress.py`: the waiting page's live progress.

**What a domain controls (4.1.17, 4.1.18).** Its page, headers and DNS decide
what an audit reads, so they mustn't decide how much work it does. Anything
that follows names a domain publishes has a limit (`SPF_MAX_RECORDS`,
`MAX_SERVERS_ASKED`, `_MAX_SCRIPTS`), and anything sent straight to an address
from DNS, past the guard in `netguard.py`, checks it with `_is_public_ip`
first. In the web service a worker that dies or gets stuck is replaced, and
the audits it had run again (`web/app.py`, `_replace_pool`).

**Nothing to rate (4.1.20).** `audit.unresolved(results, name)` says why an
audit found nothing at a name. The website and the command line both ask it
before rating.

**The version** is written once, in `vendor_audit/__init__.py`. Then run
`python3 tools/build_rubric.py`, which copies it into `rubric.json`.

### Check declarations (from 3.6.0)

Each declared check lives in `src/vendor_audit/checks/<category>.py`, with
everything about it that isn't code:

    @check("SPF lookup count", category="Email", topic="spf", standard="RFC 7208 §4.6.4", rank=28)
    class SpfLookupCount:
        outcomes = {
            "within_limit":  Pass("SPF lookup count within limit"),
            "exceeds_limit": High("SPF needs more than 10 DNS lookups, so it doesn't work — ..."),
        }
        what = "..."    # the check's own explanation; leave out to use the topic's
        why = "..."
        fix = "..."

An outcome can carry its own `what=`, `why=` and `fix=` for its result
card. `deep_only=True` marks a check only Deep checks run. The rest of the
code reads the declarations: `audit_records` (topic, standard,
explanations), `audit_txt_report` (rank), `audit_checks` (Deep-only), and
`rubric.json` through `tools/build_rubric.py`.

Every check is declared (3.6.0 to 3.6.5, one category a release). How a
check rates (`audit_checks._collect_outcomes`) and its evidence
(`audit_records._EVIDENCE`) aren't in the declarations yet ("After 4.0").

**A lookup that failed (4.1.13).** A check that couldn't get its answer rates
`unchecked` (Informational, never counted), so it can't read as a pass or as a
missing record. Declare it with `LookupFailed("Your SPF record", "your
domain's TXT records")`, or `Info(...)` when it isn't a DNS lookup. A
collector must keep the failure apart from "none" for the rating to see it.

To change a check's wording or severity: edit its declaration, run
`python3 tools/build_rubric.py` and `python3 tools/parity.py golden
--write`, and review both diffs. `tests/test_checks.py` fails while
`rubric.json` is out of date.

Two kinds of supporting detail live beside the checks, and neither can change
a rating. `checks/deadlines.py` holds the government and industry deadlines
added to a finding's "Why it matters", each with its source.
`software_age.py` says what a result suggests about the version of the
software behind it, with end-of-life dates from `tech_eol.json` and
`os_eol.json`.

Adding a check means its declaration, plus its rating code
(`_collect_outcomes`), its evidence builder in `audit_records.py`, the example report
(`web/example.py`), a test case in `tests/evidence_fixtures.py`, the
README counts, and any new result field in `schema.py`. The text report
needs nothing: it prints each check's sentence, the facts from its evidence
builder and its standard, in the section of the check's topic (`_check_lines`
and `_rows` in `audit_txt_report.py`, 4.1.27). `_EXTRA_NOTES` there holds the
few notes only the text report has.

## What 4.0 changed

4.0 kept every check, rating, text and page, and changed how they are
defined and run. It shipped in phases, each a normal release, with the
parity harness (below) showing what each one changed:

- **Phase 0 (3.5.96).** The corpus, the parity harness, the golden files
  and this file.
- **Phase 1 (3.6.0 to 3.6.5).** Every check declared in `checks/`, one
  category a release; `rubric.json`, ranks, topics, standards, texts and
  the Deep-only list come from the declarations.
- **Phase 2 (3.7.0 to 3.7.6).** One Report per audit that every output
  reads. The text report's lines follow the rating, and every issue the
  summary lists has a line in the detail. (Until 4.1.27 the report worded
  those lines itself; now it prints the check's own.)
- **Phase 3 (3.8.0 to 3.8.4).** Declared collectors on one scheduler
  (below); the old job pool removed in 3.8.2; the home page parsed once;
  Python 3.14 the minimum.
- **Phase 4 (3.9.0).** Result shapes declared in `schema.py`, checked in
  every test (below).
- **4.0.0.** Compatibility code removed: `--compare` reads only scans with
  a `schema` number, so 3.x scans are refused; the HTTP helpers take
  httpx's own arguments; and readers of fields from 3.x results, and
  settings 3.x retired, are gone.

### After 4.0

Not yet in the declarations: how a check rates
(`audit_checks._collect_outcomes`) and its evidence builder
(`audit_records._EVIDENCE`).
Moving them is a later job, one category at a time like phase 1. The probes
Python can't do (HTTP/3, ECH) aren't written yet either.

## Proving nothing changed: the parity harness

`tools/parity.py` records what one version of the code produces for a set
of inputs, and diffs two such records field by field. For each input it
records:

| Field | What |
|---|---|
| `findings` | label, outcome, severity, text — in order |
| `evidence` | each finding's evidence rows |
| `summary` | severity counts, verdict, pass rate, the page headline |
| `csv` | the CSV row |
| `md` | the Markdown report, line by line |
| `html` | the results page body, one tag per line |
| `terminal` | the command line's report (from 3.7.0; not in the golden files) |

Every input is rendered with the clock stopped (`frozen_clock`): test cases
at 2026-12-12 00:00 UTC, a stored audit at the moment it ran. Ratings that
depend on the date (end of life, certificate expiry) and dates in reports
then don't drift. (The P-256 CA key check has no date logic yet: it needs a
rating and wording for after March 15, 2027.) Every module's version number reads `9.9.9-parity` while it renders, so a
version bump alone isn't a difference.

`outputs()` in `tools/parity.py` is the only place the harness calls into
Vendor Audit. When 4.0 moves an entry point, that function learns the new
one and the snapshot keeps its shape, so old and new snapshots still diff.

### Inputs

- **Test cases.** The example results (`web/example.py`) and each entry in
  `tests/evidence_fixtures.py` applied on top of them: one per rated
  outcome, about 330.
- **The corpus.** Stored real audits, made on the server:

      mkdir -p ~/va-corpus/json && cd ~/va-corpus
      # domains.txt: one domain per line
      /opt/vendor-audit/.venv/bin/vendor-audit --version > version.txt
      xargs -P 4 -I{} sh -c "/opt/vendor-audit/.venv/bin/vendor-audit {} --deep --json \
          > json/{}.json 2> json/{}.err" < domains.txt

  `--json` drops the results' internal keys. The harness puts back the
  ones it can (`_scan`, `_deep_mode`, `_audit_domain`). `_partial` and
  `_no_web_note` are lost, so those paths are covered by the test cases
  only. **The corpus holds real vendor data. Keep it, and every snapshot
  made from it, out of the repo.**

### Commands

    # This checkout against another version, test cases and corpus:
    python3 tools/parity.py compare --base-ref origin/main --corpus ~/va-corpus

    # Two steps, keeping the snapshots (gzip JSON, ~16 MB for 158 audits):
    python3 tools/parity.py snapshot --src /path/to/old/src --corpus ~/va-corpus --out /tmp/old.json.gz
    python3 tools/parity.py snapshot --corpus ~/va-corpus --out /tmp/new.json.gz
    python3 tools/parity.py diff /tmp/old.json.gz /tmp/new.json.gz

    # Audit and collector times recorded in a corpus:
    python3 tools/parity.py timing --corpus ~/va-corpus

`compare` and `diff` exit 1 when anything differs and print each differing
input's changes. Compare snapshots made with the same Python version:
Python 3.12 adds floats more exactly than 3.11, which moves a bar on the
results page by 0.01 in rare cases.

### Golden files

`tests/golden/` keeps the test cases' outputs in the repo, so every test
run checks them (`tests/test_golden.py`). `base.json` holds the example's
outputs. `cases.jsonl` holds each test case as its differences from the
example, plus a digest of its results page. A wording or severity change
shows in the git diff of these files as the lines it changes.

When a change is meant to alter output:

    python3 tools/parity.py golden --write

then review the diff of `tests/golden/` before committing. The golden files
use only `sample-vendor.example` test data.

## Baselines

**Corpus.** 158 domains, audited with 3.5.94 on 2026-12-12 (`--deep`,
four at a time). All 158 rate the same when re-rated from their stored
results.

**Timing**, `tools/time_audits.py` on the server with 3.7.6 (the old pool), 30 of the
corpus domains one at a time (2026-12-12):

| | Median | 90th percentile | Slowest |
|---|---|---|---|
| Normal audit | 1.5 s | 2.8 s | 9.3 s |
| Deep check | 1.7 s | 3.0 s | 7.5 s |

In Deep checks the follow-ups (page analysis, source maps, the redirect
target's mail servers) added 0.9 s on average, waiting for every other
check to finish.

## The scheduler (from 3.8.0)

`scheduler.py` declares every data-gathering job once (`COLLECTORS`): what
it runs, which results it needs, whether it runs for this audit (`when`),
whether only Deep checks run it, and what its failure records. One
scheduler starts each job the moment what it needs is in: a mail-server
probe when MX answers, the page analysis when the home page is in. The
home page fetch still runs first on the calling thread, with the jobs
that only ask about the typed domain beside it, and the deadlines are the
old ones: 15 s for the checks from the end of the fetch, then half that
for the follow-ups.

The same 30 domains on the server with the scheduler (3.8.0, 2026-12-12):

| | Median | 90th percentile | Slowest |
|---|---|---|---|
| Normal audit | 1.6 s | 2.4 s | 7.3 s |
| Deep check | 1.4 s | 3.9 s | 6.7 s |

Domain by domain, normal audits were 0.15 s faster at the median (the
engines run the same jobs at the same moments there; single domains moved
by up to 3 s between runs). Deep checks were 0.3 s faster at the median;
the 90th percentile rose on three domains whose mail servers answered
slowly, probes that start when MX answers in both engines.

**Shared inputs.** From 3.8.3 the home page is parsed once per audit
(`audit_checks.parse_page`, on first use, under a lock) and the page
analysis, script source domains and source maps all read that one parse;
each used to parse the page itself. A normal audit doesn't parse it at
all: library versions read the page with a regular expression. On a
2.5 MB page that saves about 1 s of CPU in a Deep check.

Since 3.8.1 the scheduler runs every audit, and 3.8.2 removed the old
pool. Before removing it, its results for eight scenarios with fake
network answers went into `tests/golden/scheduler.json`;
`tests/test_scheduler.py` runs the same scenarios on the scheduler and
checks the results, the partial-audit banner, which checks were timed
and the waiting page's notes still match. A change meant to alter them
rewrites the file (`python3 tests/test_scheduler.py --write`) and its
diff is reviewed before committing.

## Result shapes (from 3.9.0)

`schema.py` declares what every collector returns: one standard-library
dataclass per result kind, listing its fields and their types
(`spf` and `redirect_target_spf` share one). Results stay plain dicts, so
a field that is absent and one that is `None` keep their meanings and
every reader works as before; the declarations are what results are
checked against.

- **Writing.** `schema.validate(key, value)` lists a result's problems: a
  field that isn't declared, or a value of another type (`None` is always
  allowed). The scheduler logs a warning for each problem in a real
  audit. `tests/test_schema.py` checks the example results and every test
  case, so a test case can't set a field no collector returns.
- **Reading.** With `VENDOR_AUDIT_STRICT=1` (set by `tests/conftest.py`
  and `tools/parity.py`), the Report and `assess_results` read results
  through `schema.strict()`, and reading an undeclared field raises
  `UndeclaredField`. A check or report line that reads a field no
  collector returns fails its first test.
- **Stored audits.** `--json` writes `"schema": 1`. `--compare` refuses a
  scan with a higher number. Raise `SCHEMA` when a field is renamed,
  removed or changes type.
- **Adding a field.** Declare it in `schema.py` in the same change that
  makes the collector return it.

The declarations were generated from the 158-domain corpus and from the
fields the check functions returned while the test suite ran; they are
kept by hand from 3.9.0 on. Nested values (a per-host table, a parsed
policy) are declared as `dict` or `list` and not checked inside.

Turning strict reads on found fields that were read but never returned:
the CAA wildcard rule read `issuewild` (the result's field is
`issue_wild`), so a domain with an issuewild record was never rated
"set"; the HSTS section's raw header and its evidence read fields
(`raw`, `header`) the HSTS check didn't return, so neither ever showed the
header; and two readers fell back to an old field name (`cert_sans`).
Test cases had hidden each of these by setting the field themselves.

