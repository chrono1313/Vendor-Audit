# Vendor Audit

**Try it at [vendoraudit.org](https://vendoraudit.org)** — type a domain, get a
report in a few seconds. Nothing to install.

Vendor Audit is a passive, fast check of how closely a domain follows
published best practices for DNS, email, TLS, HTTP and the website itself.
Each finding is rated Critical, High, Medium or Low and cites the RFC, W3C
specification, OWASP guidance or CA/Browser Forum requirement it is measured
against.

<a href="docs/report-page.png"><img src="docs/report-page.png" width="720" alt="A vendoraudit.org report page with the domain hidden: a headline with the finding counts; one card with the grade F, a ring showing 68% of checks passed, the findings in each category, and a Weak IT maturity result with the signs behind its six areas; then the list of all checks with its severity and category filters."></a>

*The report page on [vendoraudit.org](https://vendoraudit.org). Select the
image to see it full size.*

## On the web

[vendoraudit.org](https://vendoraudit.org) runs the same audit as the
command-line tool. The report is one page:

- the grade, the share of checks passed, and the findings in each category
- how mature the vendor's IT looks from outside, in five steps from strong to
  poor, with the signs behind it and the rule. It never changes the grade
- a table of every check, showing the findings (with the informational items
  after them), all checks or the passes
- a detail panel for each check: what was found, what the practice is, why
  it matters and how to fix it
- **Full details**, a page of its own: everything the audit learned,
  arranged by subject instead of by check. It lists who runs the website,
  email, DNS and certificates, the services its DNS records name, what one
  company's outage would take down, other domains that look connected, the
  sites the home page links to and loads from, what its security policy
  allows, the certificates on its website and mail servers, the dates its
  records give, and the technical details down to the raw DNS
  answers. It opens with a summary and one line per subject, each of which
  opens in place, and a search box finds a word anywhere in it. A rating
  shown beside a fact is the check's own and links to it

A link to a report can point at one check. Every report can be downloaded
as a text file or a web page. The text report (`.md`) is the one to share
with the vendor: it is Markdown, so it reads as plain text in any editor
and as a formatted page wherever Markdown is shown. The web page (`.html`)
is a saved copy of the report page that works offline, with its filters
and check details, and makes no network requests when opened.

The **Deep** checkbox, ticked by default, adds DANE, the STARTTLS check on
mail servers and a read of the home page. SSL Labs grades (`--ssl`) and
bulk mode (`--file`) are command-line only: the SSL Labs Terms of Use don't
permit exposing their API on a public website, and bulk mode is meant for
generating a CSV of many domains.

To run your own copy of the website, see
[`deploy/INSTALL.md`](deploy/INSTALL.md). It's a separate, optional install:
the command-line tool from `pipx install` doesn't start a web server or
import the web packages. Only `pip install -e '.[web]'` (with the `[web]`
extra) pulls in FastAPI, uvicorn and the rest.

## On the command line

The command-line version audits one domain or a whole list, and writes the
same findings to the terminal, a text report (Markdown), a CSV row per domain or
JSON:

```bash
vendor-audit example.com --deep --report
vendor-audit --file domains.txt --outcsv results.csv
```

An email address or a web address works in place of a domain, here and on the
website: `sam.spade@example.com` and `https://www.example.com/about` both audit
`example.com`. The rest of an email address isn't logged or put in the report.

A name that isn't a domain, doesn't exist, or gets no answer from DNS isn't
rated: the exit code is 1, `--json` prints `{"schema": 1, "error": {...}}`, and
with `--file` its CSV row says why. Repeated lines in a file are audited once.

A default run makes 159 checks in one to two seconds. `--deep` adds 32 more
checks. They run alongside the others, so they add little time unless a mail
server is slow to answer. In bulk mode (`--file`) domains are audited 10 at a time, so
200 domains usually take under a minute. `--ssl` adds an SSL Labs grade;
it runs one domain at a time and adds 1–2 minutes per domain, because SSL
Labs runs the assessment on its own servers. See
[Installation](#installation) and [Usage](#usage).

## How it's meant to be used

Vendor Audit is a due-diligence tool. Run it on a vendor's domain before
purchasing a product or service to get a quick, evidence-based read on
how their domain configuration aligns with current best practices.
Findings aren't a deal-breaker on their own, but they're a useful
conversation starter and a data point alongside everything else you're
evaluating.

**Please share the text report with the vendor.** The text report
(`--report`, Markdown) is designed to be readable by their technical team, and
every section cites the RFC, W3C spec, OWASP guidance, or CA/Browser Forum
baseline it's measured against — so the report reads as feedback, not as
an accusation. Most vendors appreciate a heads-up they can act on; the
report gives them one in a form they can take straight to the people who
can address it. When more than one prospect shares these reports with the
same vendor, they're more likely to prioritize the issues raised.

## Project scope

Vendor Audit is a lightweight maturity and best-practices audit. The
guiding constraint is that a default run should complete in about a second.
New checks that can't meet that bar belong behind `--deep`, and even
`--deep` checks should add no more than a couple of seconds total.

**Not in scope: anything offensive.** No port scanning, directory
brute-forcing, file or path guessing, login probing, or other behaviour
a WAF or firewall would treat as an attack. There are good tools for
that work; this isn't one of them. Vendor Audit reads what a domain
voluntarily publishes (DNS records, HTTP responses to a single GET, SMTP
EHLO banners, public APIs like SSL Labs and RIPEstat) and compares it
with published standards.

## Findings and severity

Every check ends in one outcome, and each outcome has a severity, set in
`rubric.json`:

A severity weighs two things: the harm the finding does today, and what it
says about how well the vendor's IT is run. Software years out of date, a
setup left half-changed or a mistake nobody noticed rates higher than its
direct risk alone.

| Severity | Meaning |
| --- | --- |
| Critical | Broken or unsupported today: end-of-life OS or server software, no DMARC, no SPF (unless DKIM and an enforcing DMARC policy do its work), no working HTTPS |
| High | An important protection is missing or weak: no HSTS, TLS 1.0/1.1, SPF that doesn't work, an end-of-life library; or a clear sign of neglect: no TLS 1.3, 3DES, debugging tools in production, a report address at a domain that doesn't exist |
| Medium | An expected practice is missing: DNSSEC, CAA, IPv6, MTA-STS, a CSP, automated certificates; or a sign of old software or settings: SHA-1 signatures, nameserver lists that don't match; a US locality name instead of .gov |
| Low | A refinement: SPF `~all` without an enforcing DMARC policy, version disclosure, minor headers |
| Info | Optional (BIMI, DANE), or could not be determined: a lookup that failed is listed as that, never as a pass or a missing record. Never counted |

A report leads with a grade, the counts ("2 critical, 4 high, 11 medium, 10
low") and, in the text and terminal reports, a one-line verdict taken from
the worst severity present. Nothing is added up, and one cause is one finding: a missing HSTS header is a single
High finding, not three.

The grade, from A+ to F, also comes from the worst severity present: it
sets the letter, and how many findings share it sets the plus or minus.
Informational results don't count. Normal and Deep audits use the same
scale; a Deep audit is graded on everything it checks.

| Worst finding | Grade |
| --- | --- |
| Critical | D with 1; F with 2 or more |
| High | C+ with 1; C with 2 or 3; C- with 4 or more |
| Medium | B+ with 1 or 2; B with 3 to 5; B- with 6 or more |
| Low | A with 1 to 5; A- with 6 or more |
| None | A+ |

In the detail sections of the text and terminal reports, each check has one
line: its severity (in the text report, in bold: `- **HIGH** …`), the same
sentence as the results page, and under it the facts behind it. A finding
also names the standard it's rated against:

| Word | Meaning |
| --- | --- |
| CRITICAL, HIGH, MEDIUM, LOW, INFO | A finding of that severity |
| PASS | The check passed |
| NOTE | Observed, but not rated: a slow response, a second weakness in a content security policy |
| (none) | A plain fact, such as an address or a response time |

### Sorting a CSV of many domains

The CSV carries a few columns meant for sorting:

| Column | What it is | Sort |
| --- | --- | --- |
| `findings_sort_key` | The four counts side by side, three digits each: critical, high, medium, low. 2 critical, 4 high, 11 medium, 10 low is `2004011010` | Ascending = best first |
| `findings_issues` | Critical + high + medium + low | Ascending = fewest findings |
| `findings_critical_high` | Critical + high | Ascending |
| `findings_passed` | Checks met | Descending |
| `findings_passed_pct` | Passed as a share of passed + issues | Descending |
| `findings_grade` | The grade, A+ to F | Use `findings_sort_key` to sort; letters with plus and minus don't sort in order |

`findings_sort_key` is a sort key, not a score. Each severity has its own
block of digits, so no number of lower findings outweighs one higher
finding: fifty mediums still sort ahead of a single high. The gaps between
values mean nothing.

## What it checks

Vendor Audit has 192 checks in six categories: 159 run on every scan, 32 more
with `--deep`, and the SSL Labs grade with `--ssl`. On top of those, each
operating system, server or library version detected gets its own end-of-life
check. Checks that don't apply to a domain are skipped (mail checks for a
domain that receives no mail, for example), so a report usually lists fewer.
Every check maps to a published standard (RFC, W3C spec, OWASP, or CA/Browser
Forum baseline requirement) — no made-up checks. Where a government or industry
body set a deadline for the practice, the finding says who had to do it and by
when. Where a result dates the software behind it, the evidence names the
versions it points to and when they reached end of life; that is a clue, and
never changes a rating.

**Email** — SPF (one record, ending, lookup count, lookups that return
nothing, `ptr`, includes with no SPF record or one that ends in `+all`,
`redirect=` resolution, very wide address ranges, domains it names that don't exist), DKIM (common-selector probe, providers' fixed selectors for Microsoft 365, Fastmail and Proton, key strength, keys left in testing
mode, keys limited to SHA-1), DMARC (one record, `p=` policy, `pct=`, testing
mode (`t=y`), `sp=`, `rua=` reporting address, authorization of reports sent
to other domains, strict or relaxed alignment; a subdomain's policy is found
with RFC 9989's DNS Tree Walk), MX records (hygiene, hosts that don't resolve, reverse DNS), null MX
for domains that receive no mail, MTA-STS (record, policy fetch, policy
covering every MX host, `max_age`), TLS-RPT (record and a valid reporting
address), BIMI, mail client SRV records (RFC 6186, RFC 8314), DANE TLSA on MX
and whether it matches the certificate the server presents (`--deep`),
STARTTLS-MX, the mail servers' certificates, their keys, and the names in them when
MTA-STS is published, TLS 1.0 /
1.1, RC4 and 3DES still accepted over STARTTLS, post-quantum key exchange there (RFC 10024), Exchange Server run on your own
servers, versions named in the SMTP greeting, and password login offered before
encryption (RFC 4954) (`--deep`). MX hosts and report addresses (DMARC, TLS-RPT,
CAA `iodef`) under a domain that doesn't exist are flagged. When the site redirects to
another domain, that domain's email records, DKIM keys, mail servers, nameservers and their
routes are checked too.

**DNS** — DNSSEC chain validation (TLD signing, DNSKEY, AD flag), signing
algorithm, DS digest, NSEC3 settings (RFC 9276) and zones that can be listed through NSEC, CAA records
(including `issuewild`), whether they still allow the CA
that issued the current certificate (matched through CCADB's list of CAA
identifiers) and whether they name an ACME account (RFC 8657), nameserver count, authoritative
delegation (with nameservers under a domain that doesn't exist, and lame ones at
DNS providers where anyone can claim the zone), parent and zone listing the same nameservers, every nameserver
serving the same SOA serial, open resolvers, SOA timers, nameservers on IPv6
and spread over networks, CNAMEs that point at names which no longer
exist (subdomain takeover), wildcard records, and US locality names
(`<locality>.<state>.us`), which CISA recommends that governments replace with .gov (a .gov name passes). Records found above
a locality name's owner are shown but not rated, because the owner can't set them.

**Routing** — IPv6 reachability, IPv4 / IPv6 RPKI ROA coverage, IPv4 / IPv6
IRR/RIS presence (via RIPEstat), ROAs no looser than the prefix announced
(maxLength, RFC 9319), and RPKI for the nameservers' and mail
servers' addresses, plus mail servers on IPv6. ASN is reported for context only.
The web service keeps RIPEstat answers for 4 hours, or up to 24 while RIPEstat
is slow to answer, shared by its workers, and
the report says when cached data was looked up; a re-audit looks the site's own
addresses up live. It does the same for other facts about shared providers: DNS
answers for names outside the audited domain (for as long as their TTL allows,
up to 4 hours), each mail server's STARTTLS result, each nameserver's TCP, EDNS
and recursion behaviour, and HSTS preload status when hstspreload.org is asked (only
for a domain that isn't on the bundled list and whose header asks to be). The audited domain's own
records are always looked up live.

**TLS** — Cert validity, SAN coverage, lifetime (91 days or less reads as
automated issuance), renewal headroom (under 10% of the lifetime left is
overdue), name match, `www`-variant coverage, key size and signature, P-256
certificate authority keys (blocked by browsers from March 15, 2027; Low when the site's certificate expires first, High when it doesn't, Critical from that day), roots
browsers no longer trust (checked against a bundled copy of the Chrome Root
Store), Certificate Transparency timestamps, wildcard certificates, TLS 1.3
support, TLS 1.0 / 1.1 still accepted, forward secrecy (static RSA, static
ECDH and NULL ciphers refused), RC4 and 3DES refused, CBC cipher suites in TLS 1.2, secure
renegotiation (RFC 5746), the extended master secret (RFC 9846 Appendix D), handshakes
signed with SHA-1 or MD5 (RFC 9155), DHE key exchange (RFC 10015) and its group size (Logjam, RFC 9325),
post-quantum key exchange (ML-KEM, RFC 10024), HSTS (presence, raised on pages that ask for a password,
`includeSubDomains`, preload list, `max-age` strength, and sent by both the bare
domain and www), and an optional SSL Labs grade with per-condition findings (`--ssl`).

**HTTP** — HTTP/2 / HTTP/3 (Alt-Svc or HTTPS DNS record) support, HTTPS DNS record (RFC 9460) and
Encrypted Client Hello (RFC 9849),
HTTP→HTTPS redirect presence (on both the bare domain and www), first-hop
redirect hygiene, `www` / apex
unification, and how many of the audit's own HTTPS requests the site dropped
(resets and timeouts; no extra requests). Response time is reported for
context only.

**Website** — Server / X-Powered-By header disclosure, Microsoft IIS without
a proxy or web application firewall that shows itself, security headers (CSP
analyzed Google-Evaluator-style: `script-src`, `object-src`, `base-uri`,
`form-action`, `frame-ancestors`, Trusted Types, nonces that are short or sent
twice, `unsafe-eval`, Report-Only-only policies,
policies set only in a `<meta>` tag, and headers that carry several policies,
each judged on its own;
X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy,
Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy, Integrity-Policy, and
the deprecated X-XSS-Protection, Public-Key-Pins, Expect-CT,
X-Content-Security-Policy and X-WebKit-CSP), cookie attributes (Secure,
HttpOnly, SameSite, `__Host-` / `__Secure-` prefixes, whether shared caches may
store the response that sets them, framework default session names),
security.txt (contact, expiry, expiry under a year ahead, location, Canonical,
disclosure policy), change-password URL, Global Privacy Control
support file, default error page, CORS, server clock,
end-of-life detection for the operating system, server software and
client-side libraries, updates missing for over 30 days in applications that show their version, library versions with known vulnerabilities (from
retire.js's data, with FIRST's EPSS odds that each is exploited), versions on CISA's Known Exploited Vulnerabilities list
(Exchange, SharePoint, Confluence, Jira, Jenkins, Grafana, Kibana, Roundcube,
WordPress, Drupal, Joomla, TYPO3 and JavaScript libraries), and under `--deep` a regex-light page parse for
Subresource Integrity, mixed content, forms that send to `http://`, password
forms sent with GET, password fields that block pasting, scripts that point
to their source maps, library versions inside the site's own files (up to 10 of the scripts and style sheets the
page loads from the site's own addresses are read, for 2 seconds at most; the maps aren't), page language, title and `<h1>`, zoom, image alt text, form
labels and autofill, link, button and frame names, screen reader labels and roles,
automatic refresh, and the other domains the
page uses (scripts, forms, frames, style sheets, images, its CSP), with a DNS
check that each still exists and that no script comes from a CDN run by the operator behind the 2024 polyfill.io attack.

The checks that open extra connections to the audited server are the TLS
1.0 / 1.1, cipher, key-exchange, renegotiation and signature probes: thirteen connections, in parallel,
each capped at 1.5 seconds. OpenSSL 3 can no longer offer RC4 or 3DES, and
Python can't choose the key-exchange groups it offers, so nine of them send a
hand-built ClientHello that offers only what is being asked about and read
the server's first reply, or for DHE and signatures its first few messages, up to the group
or signature it sends (`tls_hello.py`). One connection answers one yes-or-no question;
listing every cipher suite a server supports, as SSL Labs does, takes dozens.
When the site's Content-Security-Policy uses a nonce, the home page is asked for
once more, to see whether the nonce changes.
When a site answers with a plain 403 over HTTP/2, the home page is asked for once more over
HTTP/1.1, because some bot filters go by how a client writes HTTP/2. If that gets the page, the rest
of the audit's requests to that site use HTTP/1.1 too. The audit gives its own name every time.
Otherwise the home page is loaded once for all the checks that read it, and once or twice more by
the CORS check, whose answer depends on the `Origin` header it sends. A site that serves separate
pages at its bare and www names has the other one loaded too.
With `--deep`, each of up to three MX hosts gets up to three more STARTTLS connections
(TLS 1.0 / 1.1, then RC4 or 3DES, then post-quantum key exchange), one after the other; a mail server that greets as Exchange Server
has its own web page opened once, to read the version from the sign-in page it leads to; and up to five of the
page's own scripts are fetched, as a browser would.

Every web request identifies itself as
`vendor-audit/<version> (+https://vendoraudit.org)`, so the owner of an
audited site can see who checked it and why.

## Installation

### Via pipx (recommended, all platforms)

```bash
pipx install git+https://github.com/chrono1313/Vendor-Audit.git
```

Pipx installs the tool into its own isolated virtualenv and puts a `vendor-audit`
command on your `PATH`, so dependencies don't collide with anything else on
the system. This is the smoothest path on modern Linux distros. It needs
Python 3.14 or later; if pipx's default Python is older, add
`--python python3.14`.

This installs **the CLI only**. It does not install a web server, does not
listen on any port, and does not start anything in the background. The
`vendor-audit` command is the entire program. (The web service that powers
[vendoraudit.org](https://vendoraudit.org) lives behind a separate, opt-in
`[web]` install path — see [`deploy/INSTALL.md`](deploy/INSTALL.md).)

```bash
# Install pipx itself if you don't already have it
sudo apt install pipx          # Debian / Ubuntu
sudo dnf install pipx          # Fedora
brew install pipx              # macOS
python -m pip install --user pipx   # Windows or fallback
pipx ensurepath                 # add pipx's bin dir to PATH; new shell required
```

To upgrade later:

```bash
pipx upgrade vendor-audit
```

To uninstall cleanly:

```bash
pipx uninstall vendor-audit
```

### From a clone (for development)

Python 3.14 or later. Use this method if you intend to modify the code.

```bash
git clone https://github.com/chrono1313/Vendor-Audit.git
cd Vendor-Audit
pip install -r requirements.txt
python -m vendor_audit --help
```

On Linux, if `pip install` is blocked by PEP 668 and you'd rather not use a
venv, the dependencies are also packaged by Debian/Ubuntu:

```bash
sudo apt install python3-dnspython python3-httpx python3-h2 python3-tldextract python3-idna
```

### Running the tests

The tests make no network requests and take a few seconds:

```bash
pip install -e '.[web,dev]'
python -m pytest
```

Each test file also runs on its own, without pytest:
`python3 tests/test_findings.py`. GitHub runs the full suite on every push
and pull request, on Python 3.14 (`.github/workflows/tests.yml`), twice
over: with the newest release of
every dependency, and with each at the minimum `pyproject.toml` allows
(`tools/min_constraints.py`). The newest-release run also repeats every
Thursday, so a dependency release that breaks something shows up before
the VM is upgraded.

`tests/golden/` holds what each test case produces: findings, evidence,
the Markdown report and the CSV row. A change that alters any of them fails
`tests/test_golden.py`. When the change is meant, run
`python3 tools/parity.py golden --write` and review the diff.
[ARCHITECTURE.md](ARCHITECTURE.md) explains how the code fits together and
how to compare two versions on stored audits.

## Usage

### Single domain

```bash
vendor-audit example.com                    # terminal report only
vendor-audit example.com --outcsv out.csv   # also write CSV
vendor-audit example.com --report           # also write the .md text report
vendor-audit example.com --json             # raw JSON for piping
```

### Bulk (one domain per line)

```bash
vendor-audit --file domains.txt --outcsv results.csv
vendor-audit --file domains.txt --outcsv results.csv --report reports/
```

In bulk mode, domains are audited in parallel (10 at a time by default,
adjustable via `--concurrency`). With `--report`, each successfully-audited
domain produces a separate `<domain>_<ISO>.md` report in the given directory.

### Comparing two scans

Save a scan with `--json`, save another later, and `--compare` lists what
changed:

```bash
vendor-audit example.com --json > before.json
vendor-audit example.com --json > after.json      # later
vendor-audit --compare before.json after.json
```

```
  FIXED (1)
    HIGH      →  PASS       TLS      HTTP Strict Transport Security (HSTS) not set
  WORSE (1)
    PASS      →  MEDIUM     DNS      No Certification Authority Authorization (CAA) records
  STILL OPEN (2)
    MEDIUM                  Email    MTA-STS policy not published — ...
```

Findings are grouped as fixed, worse, better, new, no longer reported and
still open. Both scans are rated with the rules of the version doing the
comparison, so a difference is a change on the site, not a change in
Vendor Audit. No new audit runs.

### Deep mode

`--deep` enables extra checks that are slower or have a higher false-
positive rate on bot-mitigated sites:

- DANE TLSA on each MX host (DNS queries that often time out on non-DNSSEC
  zones), compared with the certificate the server presents
- STARTTLS-MX and certificate probe (port 25 egress; blocked on most cloud
  providers and residential ISPs)
- HTML page parse for Subresource Integrity, mixed content, third-party
  scripts, and accessibility signals (page language, image alt text, form
  labels)

Default-mode runs typically complete in 1–3 seconds per domain. `--deep` adds
32 more checks. They run alongside the others, so they add little time unless
a mail server is slow to answer.

### Looking for wrong results

`tools/find_contradictions.py` audits a list of domains, each twice, and
prints only the results that disagree: two that can't both be true, one the
raw answer doesn't back up, or one that changed between the two audits. Run
it on the server, with the list outside the repository or in `input/`:

```bash
sudo .venv/bin/python tools/find_contradictions.py --file /tmp/domains.txt
```

### SSL Labs

`--ssl your@email.com` requests an SSL Labs API v4 assessment for the domain.
Requires a one-time email registration with Qualys (free):

```bash
vendor-audit --sslregistration --ssl your@email.com
```

The grade becomes a finding (F, T and M are Critical; D and E High; C
Medium; B and A- Low), and the report includes a Findings list explaining the conditions affecting the grade (vulnerable
protocols, named CVEs like Heartbleed/ROBOT/POODLE, missing forward secrecy,
certificate chain issues, etc.).

SSL Labs assessments take 60–120 seconds per domain and are run sequentially
to respect the API rate limit; cached reports up to 24 hours old are accepted
by default (override with `--ssl-no-cache`).

> **Running from a clone instead of a pipx install?** Replace `vendor-audit`
> in any example above with `python -m vendor_audit`. The flags are identical.

## Output

Three output formats, used independently or together:

- **Terminal report** (default) — the text report's detail lines in
  colour, without its explanation paragraphs, followed by a summary.
- **CSV** (`--outcsv`) — one row per domain with every measured field. The CSV
  schema is versioned (`meta_schema_version`); upgrades that change the schema
  cause Vendor Audit to refuse to append to the old file.
- **Text report** (`--report`) — Markdown, UTF-8: severity-grouped
  findings, then every check with its evidence and the What / Why / Fix
  for each section. One finding per line and no hard wrapping, so it greps
  cleanly; suitable for sharing with the vendor's technical team.
- **JSON** (`--json`) — the raw result of every check, plus `findings`
  (each with its severity, category and sentence) and a `summary` with the
  counts by severity and the grade. `transcript` holds every question the
  audit asked and the answer it got. `schema` numbers the shape of the results
  (`src/vendor_audit/schema.py` declares every field). The banner goes
  to stderr, so `--json > scan.json` saves pure JSON, ready for
  `--compare`.

## End-of-life data

Three data files carry end-of-life **dates**, and every audit compares them
with today's date. A release is flagged from the day its support ends; nobody
has to remember to bump a version floor.

| File | Covers | Read from |
| --- | --- | --- |
| `os_eol.json` | CentOS, CentOS Stream, RHEL, AlmaLinux, Rocky, Oracle Linux, Scientific Linux, Ubuntu, Debian / Raspbian, FreeBSD, IIS → Windows Server | `Server` header, PHP package suffix, default error page |
| `tech_eol.json` | Apache httpd, nginx, OpenSSL, PHP, Tomcat, Jetty, Python, Ruby, Perl, ASP.NET, ASP.NET MVC, SharePoint Server, Exchange Server, Jenkins, Confluence, Jira, Grafana, Kibana, Roundcube, Varnish, Squid, Exim, BIND | `Server`, `Via`, `X-Powered-By`, `X-AspNet*`, `MicrosoftSharePointTeamServices`, `X-OWA-Version`, `X-Jenkins`, `kbn-version`, the Outlook Web App / Grafana / Roundcube pages, the Confluence / Jira version tag, default error page, the nameservers' `version.bind` answer, the mail server's SMTP greeting (deep scans) |
| `library_eol.json` | ~50 of the ~185 client-side libraries and CMSes the detector recognizes | page HTML |

Most dates come from [endoflife.date](https://endoflife.date). Nothing is
fetched while auditing; the files are refreshed by a maintainer script:

```bash
python3 tools/update_eol_data.py --check   # show what would change
python3 tools/update_eol_data.py           # rewrite the three files
```

The refresh runs on its own every day, with the other data files (see
[Automatic data updates](#automatic-data-updates)).

Releases already in the files expire on schedule without a refresh. The
refresh is what teaches the audit about releases published since
(`tests/test_eol_data.py` fails once the data is a year old).

### Known exploited vulnerabilities

`kev.json` holds CISA's [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
catalog (CC0) and, for the products above, each entry's affected versions
from its CVE record ([CVE Program](https://github.com/CVEProject/cvelistV5)).
Nothing is fetched while auditing. A record whose versions can't be read
automatically is skipped, so that vulnerability isn't detected; the script
prints how many were skipped. Software that distributions patch without
changing the version (Apache httpd, Tomcat, OpenSSL, Exim, BIND) is left out.

```bash
python3 tools/update_kev_data.py --check   # show what would change
python3 tools/update_kev_data.py           # rewrite kev.json
```

It runs on its own every day (see [Automatic data updates](#automatic-data-updates)).

### Automatic data updates

Eight sources are bundled with the package, and nothing is fetched from them
while auditing:

| Data | Source | File | Script |
| --- | --- | --- | --- |
| End-of-life dates | endoflife.date | `tech_eol.json`, `os_eol.json`, `library_eol.json` | `tools/update_eol_data.py` |
| Known exploited vulnerabilities | CISA KEV and CVE records | `kev.json` | `tools/update_kev_data.py` |
| Vulnerable JavaScript libraries | retire.js | `library_vulns.json` | `tools/update_vuln_data.py` |
| Newest version of each release line | endoflife.date | `latest_releases.json` | `tools/update_latest_releases.py` |
| HSTS preload list | Chromium source | `hsts_preload.json` (renewed weekly) | `tools/update_hsts_preload.py` |
| Chance that a library flaw is exploited | FIRST's EPSS | `epss.json` | `tools/update_epss_data.py` |
| Browser root store | Chromium source (Chrome Root Store) | `chrome_roots.json` | `tools/update_chrome_roots.py` |
| CAA identifiers | CCADB | `caa_identifiers.json` | `tools/update_caa_data.py` |

`tools/refresh_data.py` runs all eight and keeps only real changes: a file
whose only change is its date is put back. The golden test
(`tests/golden/`) reads its own copy of the data, so a refresh doesn't change
what it expects. Every day at 10:11 UTC,
`.github/workflows/data-refresh.yml` runs it, then the tests, and opens a
pull request with the result. When the tests pass, it merges the pull request
itself; when they fail, the pull request stays open for a person. It needs
"Allow GitHub Actions to create and approve pull requests" turned on once,
under Settings → Actions → General.

On the server, `deploy/vendor-audit-update` (run daily by a systemd timer)
moves to the new `main` and restarts the service, but only when nothing
except these data files changed since the version it runs. Code releases
stay a manual step. Installation: `deploy/INSTALL.md`, "Automatic data
updates".

```bash
python3 tools/refresh_data.py              # all eight, by hand
python3 tools/refresh_data.py --only kev   # one source
```

### Cloudflare beacon hash

The site's Content-Security-Policy allows Cloudflare's Web Analytics beacon
by its hash. When Cloudflare ships a new beacon, browsers block it until the
hash is updated, and analytics stop without any error on the site. Check it
from anywhere that reaches the site:

```bash
python3 tools/check_beacon_hash.py   # exit 0: current; 1: prints the new CF_BEACON_HASH line
```
Entries without an `endoflife` block are curated by hand and cite a `source`:
projects with no published policy, and projects whose own maintainers have
declared them discontinued (Moment.js, CryptoJS, oidc-client-js and others).

Two rules keep the findings defensible:

- **Free support is the yardstick.** Ubuntu standard support, Debian LTS,
  RHEL maintenance support, Windows extended support. Where a paid extension
  is still on sale the finding says so, because the audit cannot see from
  outside whether a server has one.
- **Distro packages are not judged by upstream's date.** Debian, Ubuntu and
  RHEL patch the nginx / OpenSSL / Python / PHP they ship for years after
  upstream stops. Those products are flagged only when the version is old
  enough that every distribution that shipped it is itself unsupported, or
  on a Windows build, where no distribution is involved. A distro named without a version
  (`Apache/2.4.29 (Ubuntu)`) is resolved to a release from the exact package
  version and judged as that release.

## Limitations

- **Passive only.** See "Project scope" above. Safe to run against any
  third party without prior coordination.
- **External view only.** A vendor with strong externally-visible posture can
  still have weak internal controls; Vendor Audit makes no claim about what
  it can't see.
- **Single point in time.** The report reflects the moment of the scan.
  Re-run periodically and use `--compare` to see what changed.
- **Bot-mitigated sites.** Cloudflare / Akamai / AWS WAF challenge pages
  produce unreliable page-level findings, which is why page parsing is
  gated behind `--deep` rather than running by default. When Cloudflare
  answers with a challenge or block page, the report says so at the top,
  and failing Website and HSTS checks are shown as Informational, since
  they describe Cloudflare's page rather than the site. When a site
  refuses the audit's request for its home page (HTTP 403, 406, 429 or
  451, or a short "Access Denied" page marked 200), the report says so at
  the top, and the checks that read that page and its headers say "not
  checked" and don't count. These reverse
  proxies may obscure other findings like outdated server OSes, but the
  report should still be accurate as to externally-visible exposure
  and configuration.
- **Pages built by JavaScript.** Vendor Audit doesn't run JavaScript. When
  a site sends an almost empty page that JavaScript fills in, the checks of
  what's on the page say "not checked". Its headers are still rated.

### Letting Vendor Audit through

If you run the site, you can let Vendor Audit through. Every request it
sends to a site has a User-Agent that starts with `vendor-audit/`, for
example `vendor-audit/4.0.0 (+https://vendoraudit.org)`. In Cloudflare,
add a custom rule (Security → WAF → Custom rules) with this expression and
the action **Skip**, choosing what to skip (Super Bot Fight Mode, Browser
Integrity Check, rate limiting rules, managed rules):

```
starts_with(http.user_agent, "vendor-audit/")
```

Anyone can send that User-Agent, so for a tighter rule also match the
address the audits come from, with `and ip.src eq <address>`. The free
Bot Fight Mode can't be skipped by any rule; it has to be turned off
(Security → Bots).

## Contributing

Contributions welcome. New checks should map to a published standard
(RFC, W3C spec, OWASP, or CA/Browser Forum baseline requirement) — the audit's
value comes from being able to point at a citation for everything it flags.
Open an issue or pull request on GitHub.

## License

GNU General Public License v3.0 or later. See `LICENSE` for the full text.

This is free software: you are welcome to redistribute and modify it under
the terms of the GPL. There is **NO WARRANTY**, to the extent permitted by
applicable law.
