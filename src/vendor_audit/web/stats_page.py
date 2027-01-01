"""vendor_audit.web.stats_page — the public statistics page, /statistics (4.1.81).

The page is drawn from a snapshot: for each domain, its answers to the
questions below as small numbers, and nothing else (no code, no month). The
statistics thread (stats.py) makes a new one each Monday (UTC) and keeps it in
stats.sqlite, so a restart shows the same numbers. Opening the page reads memory
only: never the file, and never an audit.

What keeps one domain from standing out:
  - nothing is shown for fewer than MIN domains, filters included;
  - percentages are to the nearest 5 under 100 domains, and to the nearest 1
    from there on, where a share of fewer than 5 domains only gets a limit;
  - numbers of domains are to the nearest 10;
  - numbers change once a week, so one audit can't be watched arriving.
"""
from __future__ import annotations

from .stats_facts import NOT_CHECKED, OWN

PATH = "/statistics"
MIN = 20                                # domains, for the page and for each answer on it
YES_NO = ("Yes", "No")


# ── The questions ────────────────────────────────────────────────────────────
# Each reads one saved row: c(label) is a check's outcome, or None when there is
# none or it couldn't be checked; f(name) is a fact, or None. An answer of None
# leaves the domain out of that question.

def _from(table):
    """{outcomes: answer}, the outcomes split by spaces, as a function of one outcome."""
    flat = {o: answer for outcomes, answer in table.items() for o in outcomes.split()}
    return flat.get


_SPF = _from({"hardfail hardfail_with_dmarc null_sender": "-all", "softfail softfail_no_dmarc softfail_no_mail": "~all",
              "neutral no_all_mechanism redirect_no_all redirect_target_no_spf pass_all_DANGEROUS include_pass_all": "Something else",
              "missing missing_dkim_dmarc missing_covered": "No record"})
_DMARC = _from({"reject": "Reject", "quarantine": "Quarantine", "none": "None", "missing": "No record",
                "invalid invalid_ignored not_first no_semicolon wrong_version": "Broken record"})
_MTA = _from({"enforce": "Enforced", "testing": "Testing", "policy_broken record_invalid": "Broken", "none missing": "Not set up"})
_TLS_RPT = _from({"present": "Yes", "bad_address multiple missing": "No"})
_DANE = _from({"all_mx": "Yes", "some_mx no_mx": "No"})
_HTTPS = _from({"https_only http_error": "Yes", "http_available https_downgrade redirecting_available": "No"})
_TLS13 = _from({"negotiated": "Yes", "tls_1_2 older": "No"})
_HSTS = _from({"ok ok_preloaded": "Yes", "missing missing_login no_max_age no_max_age_login": "No"})
_SECURITY_TXT = _from({"present_with_expiry present_no_expiry expires_far expired": "Yes", "missing not_rfc9116 no_contact": "No"})
_RPKI = _from({"valid": "Yes", "not-found invalid": "No"})
_IPV6 = _from({"routed present unrouted": "Yes", "missing": "No"})
_CAA = _from({"with_iodef present": "Yes", "no_issue missing": "No"})
_DNSSEC = _from({"ok": "Yes", "not_enabled chain_incomplete": "No"})
# "TLS connection": a website answered, and one that has no HTTPS at all.
_WEBSITE = frozenset("ok cert_expired cert_not_yet_valid cert_self_signed cert_untrusted cert_error other_form_works intermittent "
                     "handshake_refused old_tls_only no_tls no_tls_no_http".split())
_NO_HTTPS = frozenset("handshake_refused old_tls_only no_tls no_tls_no_http".split())


def _mail(read):
    return lambda c, f: read(c, f) if f("gets_email") is True else None


def _website(read, without_https=None):
    def answer(c, f):
        if c("TLS connection") not in _WEBSITE or f("site_blocked") is not False:
            return None
        got = read(c, f)
        return without_https if got is None and c("TLS connection") in _NO_HTTPS else got
    return answer


def _provider(c, f):
    got = f("email_provider") or []
    for name, shown in (("Microsoft 365", "Microsoft 365"), ("Google Workspace", "Google"), ("Google", "Google"), (OWN, "Its own servers")):
        if name in got:
            return shown
    return "Another provider" if got else None


def _spf(c, f):
    return _SPF(c("SPF policy")) or ("Something else" if c("SPF single record") == "multiple" else None)


def _certificate(c, f):
    days = f("certificate_days")
    return None if days is None else ("47 days or less" if days <= 47 else "48 to 90 days" if days <= 90 else
                                      "91 to 200 days" if days <= 200 else "Over 200 days")


def _word(table, label):
    return lambda c, f: table(c(label))


def _bool(name):
    return lambda c, f: {True: "Yes", False: "No"}.get(f(name))


# key: (title, answers in the order shown, how to read it)
QUESTIONS = {
    "dmarc": ("DMARC policy", ("Reject", "Quarantine", "None", "Broken record", "No record"), _mail(_word(_DMARC, "DMARC policy"))),
    "spf": ("SPF ending", ("-all", "~all", "Something else", "No record"), _mail(_spf)),
    "mta-sts": ("MTA-STS", ("Enforced", "Testing", "Broken", "Not set up"), _mail(_word(_MTA, "MTA-STS"))),
    "tls-rpt": ("TLS-RPT", YES_NO, _mail(_word(_TLS_RPT, "TLS-RPT"))),
    "dane": ("DANE", YES_NO, _mail(_word(_DANE, "DANE TLSA on MX"))),
    "email-provider": ("Email provider", ("Microsoft 365", "Google", "Another provider", "Its own servers"), _mail(_provider)),
    "https-only": ("HTTPS only", YES_NO, _website(_word(_HTTPS, "HTTP→HTTPS redirect"), "No")),
    "tls-1-3": ("TLS 1.3", YES_NO, _website(_word(_TLS13, "TLS 1.3"), "No")),
    "hsts": ("HSTS", YES_NO, _website(_word(_HSTS, "HSTS"), "No")),
    "http-3": ("HTTP/3", YES_NO, _website(_bool("http3"), "No")),
    "csp": ("Content-Security-Policy", ("On", "Report only", "None"),
            _website(lambda c, f: {"on": "On", "report only": "Report only", "none": "None"}.get(f("csp")))),
    "security-txt": ("security.txt", YES_NO, _website(_word(_SECURITY_TXT, "security.txt"))),
    "rpki": ("RPKI", YES_NO, _word(_RPKI, "IPv4 RPKI")),
    "ipv6": ("IPv6", YES_NO, _word(_IPV6, "IPv6")),
    "caa": ("CAA", YES_NO, _word(_CAA, "CAA records")),
    "dnssec": ("DNSSEC", YES_NO, _word(_DNSSEC, "DNSSEC")),
    "certificate": ("Certificate lifetime", ("47 days or less", "48 to 90 days", "91 to 200 days", "Over 200 days"), _certificate),
    "grade": ("Grade", ("A", "B", "C", "D", "F"), lambda c, f: (f("grade") or " ")[0]),
    "maturity": ("IT maturity", ("Strong", "Good", "Mixed", "Weak", "Poor"), lambda c, f: f("maturity")),
    "ending": ("Domain ending", (".com", ".gov", ".org", ".us", ".net", ".edu", "Something else"), None),     # a column of its own
}
_COLUMN = {key: i for i, key in enumerate(QUESTIONS)}
SHAPE = [[key, list(answers)] for key, (_title, answers, _read) in QUESTIONS.items()]


def answers(data, ending):
    """One domain's line in the snapshot: each answer's number, or None."""
    checks, facts = data["checks"], data["facts"]

    def check(label):
        got = checks.get(label)
        return None if got == NOT_CHECKED else got

    line = []
    for key, (_title, known, read) in QUESTIONS.items():
        got = (ending if ending in known else "Something else") if key == "ending" else read(check, facts.get)
        line.append(known.index(got) if got in known else None)
    return line


# ── The filters ──────────────────────────────────────────────────────────────
# (heading, ((value in the address, as it is listed, in a sentence, question, answer), …))

FILTERS = (
    ("Domain ending", tuple((e[1:], f"End in {e}", f"end in {e}", "ending", e) for e in (".com", ".gov", ".org", ".us", ".net", ".edu"))),
    ("Email provider", (("microsoft-365", "Use Microsoft 365", "use Microsoft 365", "email-provider", "Microsoft 365"),
                        ("google", "Use Google", "use Google", "email-provider", "Google"))),
    ("Settings", (("dmarc-reject", "Have a DMARC policy of reject", "have a DMARC policy of reject", "dmarc", "Reject"),
                  ("mta-sts-enforced", "Enforce MTA-STS", "enforce MTA-STS", "mta-sts", "Enforced"),
                  ("dnssec", "Have DNSSEC", "have DNSSEC", "dnssec", "Yes"))),
    ("IT maturity", tuple((w.lower(), f"Are rated {w}", f"are rated {w}", "maturity", w) for w in ("Strong", "Good", "Mixed", "Weak", "Poor"))),
)
_FILTER = {value: (words, key, QUESTIONS[key][1].index(answer)) for _h, items in FILTERS for value, _l, words, key, answer in items}

ASK = (
    ("Email", ("dmarc", "spf", "mta-sts", "tls-rpt", "dane", "email-provider")),
    ("Website", ("https-only", "tls-1-3", "hsts", "http-3", "csp", "security-txt")),
    ("DNS and certificates", ("rpki", "ipv6", "caa", "dnssec", "certificate")),
    ("Overall", ("grade", "maturity")),
)

# ── What is always on the page ───────────────────────────────────────────────
# (heading, the domains it is about, question that counts them, ((name, what it
# is, Learn page, question, answers that count), …))
COMMON = (
    ("Email", "domains that receive email", "dmarc", (
        ("SPF", "Lists who can send its email", "spf", "spf", ("-all", "~all", "Something else")),
        ("DMARC", "Has a valid record, whatever its policy", "dmarc", "dmarc", ("Reject", "Quarantine", "None")),
        ("DMARC quarantine or reject", "Email that fails is sent to spam or refused", "dmarc", "dmarc", ("Reject", "Quarantine")),
        ("TLS-RPT", "Asks for reports of failed encryption", "tls-rpt", "tls-rpt", ("Yes",)),
        ("MTA-STS, enforced", "Email sent to it must be encrypted", "mta-sts", "mta-sts", ("Enforced",)),
        ("DANE", "Its mail servers' certificates are listed in DNS", "starttls-dane", "dane", ("Yes",)))),
    ("Website", "domains with a website that could be checked", "tls-1-3", (
        ("HTTPS only", "http:// goes to https://, or isn't offered", "https-redirect", "https-only", ("Yes",)),
        ("TLS 1.3", "The newest version of TLS", "tls", "tls-1-3", ("Yes",)),
        ("HSTS", "Tells browsers to use only https://", "hsts", "hsts", ("Yes",)),
        ("HTTP/3", "The newest version of HTTP", "http-versions", "http-3", ("Yes",)),
        ("Content-Security-Policy", "Limits what a page can load and run", "csp", "csp", ("On",)),
        ("security.txt", "Says where to report a security problem", "well-known", "security-txt", ("Yes",)))),
    ("DNS and certificates", "domains", "ending", (
        ("RPKI", "Its website's network route can be verified", "rpki", "rpki", ("Yes",)),
        ("IPv6", "Its website has an IPv6 address", "ipv6", "ipv6", ("Yes",)),
        ("CAA", "Names who can issue its certificates", "caa", "caa", ("Yes",)),
        ("DNSSEC", "Its DNS answers can be verified", "dnssec", "dnssec", ("Yes",)))),
)
SETTINGS = (("dmarc", "domains that receive email"), ("spf", "domains that receive email"),
            ("email-provider", "domains that receive email"), ("certificate", "domains with a certificate"))
RESULTS = (("grade", "domains. A+, A and A- count as A"), ("maturity", "domains"))


def about(n):
    """"about 210": to the nearest 10."""
    return f"about {(n + 5) // 10 * 10:,}"


def share(k, n):
    """(text, width of the bar in percent) for k of n domains. The width says no more than the text."""
    if k in (0, n):
        return ("100%", 100) if k else ("0%", 0)
    if n >= 100 and k < 5:
        limit = -(-500 // n)
        return f"Under {limit}%", limit / 2
    step = 1 if n >= 100 else 5
    p = int(100 * k / n / step + 0.5) * step
    return (f"Under {step}%", step / 2) if p == 0 else (f"Over {100 - step}%", 100 - step / 2) if p == 100 else (f"{p}%", p)


class Snapshot:
    """The answers of every domain on one day, and the page's contents from them."""

    def __init__(self, made, lines):
        self.made, self.lines = made, lines                 # a date, and answers() of each domain
        self.open = len(lines) >= MIN
        self._fixed = None

    def _column(self, key, lines=None):
        i = _COLUMN[key]
        return [line[i] for line in (self.lines if lines is None else lines) if line[i] is not None]

    def _rows(self, key, lines=None):
        """[(answer, text, width), …], or None for too few domains; and how many there are."""
        got = self._column(key, lines)
        if len(got) < MIN:
            return None, len(got)
        return [(name, *share(got.count(i), len(got))) for i, name in enumerate(QUESTIONS[key][1])], len(got)

    def _block(self, key, of):
        rows, n = self._rows(key)
        return {"name": QUESTIONS[key][0], "of": f"Of {about(n)} {of}." if rows else None, "rows": rows}

    def _common(self, name, of, base, items):
        n, rows = len(self._column(base)), []
        for title, what, page, key, count in items:
            got, known = self._column(key), QUESTIONS[key][1]
            k = sum(known[x] in count for x in got)
            text, width = share(k, len(got)) if len(got) >= MIN else (None, 0)
            rows.append((k / len(got) if text else -1, {"name": title, "what": what, "url": f"/learn/{page}", "text": text, "width": width}))
        rows.sort(key=lambda r: -r[0])                      # most common first; equal ones keep the order above
        return {"name": name, "of": f"Of {about(n)} {of}." if n >= MIN else None, "rows": [r for _k, r in rows] if n >= MIN else None}

    def fixed(self):
        """All of the page but the visitor's own question. Made once."""
        if self._fixed is None:
            filters = [(heading, [(value, label, sum(line[_COLUMN[key]] == QUESTIONS[key][1].index(answer) for line in self.lines) >= MIN)
                                  for value, label, _words, key, answer in items]) for heading, items in FILTERS]
            self._fixed = {
                "total": about(len(self.lines)), "made": f"{self.made:%B} {self.made.day}, {self.made.year}",
                "common": [self._common(*x) for x in COMMON],
                "settings": [self._block(*x) for x in SETTINGS], "results": [self._block(*x) for x in RESULTS],
                "asks": [(heading, [(key, QUESTIONS[key][0]) for key in keys]) for heading, keys in ASK], "filters": filters,
            }
        return self._fixed

    def ask(self, show, *wanted):
        """The answer to a visitor's question, or None when it isn't one of ours."""
        if show not in _COLUMN or show == "ending":
            return None
        chosen = [_FILTER[w] for w in dict.fromkeys(wanted) if w in _FILTER]
        lines = [line for line in self.lines if all(line[_COLUMN[key]] == i for _words, key, i in chosen)]
        rows, n = self._rows(show, lines)
        every, all_n = self._rows(show)
        out = {"title": QUESTIONS[show][0], "rows": None}
        if rows:
            out["these"] = f"{about(n)} domains" + (" that " + " and ".join(words for words, _k, _i in chosen) if chosen else "")
            out["all"] = f"{about(all_n)} domains" if chosen else None
            out["rows"] = [(name, text, width, every[i][1]) for i, (name, text, width) in enumerate(rows)]
        return out
