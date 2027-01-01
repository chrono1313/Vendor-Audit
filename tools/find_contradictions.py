#!/usr/bin/env python3
"""Audits many domains and prints only the results that disagree (4.1.61).

A wrong result often shows up as two results that can't both be true: a
certificate that is expired and also renewed on schedule, or post-quantum
key exchange on a server without TLS 1.3. Each domain is audited twice, once
normally and once with Deep, and this looks for:

  - two results of one audit that can't both be true (RULES below)
  - a result the raw answer doesn't back up: "no DMARC record" when the audit
    received one, or a header rated missing that the site sent (RAW_RECORDS and RAW_HEADERS)
  - a check that said one thing in the first audit and another in the second.
    A third audit then says which of them came back
  - results of a shape schema.py doesn't declare
  - a report that fails to build, or shows raw program text

It says nothing about domains whose results agree. A line isn't proof of a
bug: a server can change between two audits, or answer differently each time.
It's a result to look at by hand.

Run it on the server, so it sees what the website's own audits see:

    cd /opt/vendor-audit
    sudo .venv/bin/python tools/find_contradictions.py --file /tmp/domains.txt

A domains file has one domain per line; blank lines and # comments are
skipped. Keep it outside the repository, or in input/, which git ignores.
Nothing is cached for the website, counted or sent anywhere.
"""
from __future__ import annotations

import argparse
import contextlib
import html
import io
import json
import logging
import re
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed

# Two results that can't both be true: (check, outcomes, check, outcomes, why).
# None for the outcomes means any rated result at all.
_NO_TLS = ("no_tls", "no_tls_no_http", "silent", "no_answer", "no_website", "handshake_refused")
_DMARC_PARTS = ("DMARC sp", "DMARC pct", "DMARC testing mode", "DMARC rua reporting", "DMARC alignment", "DMARC external reports",
                "DMARC failure reports")
_SIGNED_ONLY = ("DNSSEC algorithm", "DNSSEC DS digest", "NSEC3 parameters", "DNSSEC signature expiry", "DNSSEC RSA key size")
_TXT_PARTS = ("security.txt location", "security.txt Canonical", "security.txt Policy")
RULES = [
    ("TLS 1.3", ("tls_1_2", "older"), "Post-quantum key exchange", ("offered",), "post-quantum key exchange needs TLS 1.3"),
    ("TLS connection", _NO_TLS, "TLS 1.3", ("negotiated",), "no TLS connection was made"),
    ("TLS connection", ("old_tls_only",), "TLS 1.3", ("negotiated", "tls_1_2"), "the server was said to have only old TLS versions"),
    ("TLS connection", _NO_TLS, "HTTP version", ("http2", "http3"), "HTTP/2 and HTTP/3 need TLS"),
    ("TLS connection", _NO_TLS, "HSTS", ("ok", "ok_preloaded"), "HSTS is only read over HTTPS"),
    ("TLS connection", ("cert_expired",), "Certificate renewal", ("on_schedule",), "an expired certificate wasn't renewed on schedule"),
    ("TLS connection", ("cert_untrusted", "cert_self_signed"), "Certificate in browser root store", ("trusted",),
     "a certificate browsers trust validates"),
    ("HSTS", ("missing", "missing_login", "missing_preloaded", "no_max_age", "no_max_age_login"), "HSTS max-age", ("long", "six_months"),
     "no HSTS, but a good HSTS duration"),
    ("HSTS", ("missing", "missing_login", "missing_preloaded"), "HSTS includeSubDomains", ("set",), "no HSTS header to include them"),
    ("HSTS", ("ok_preloaded",), "HSTS preload", ("not_preloaded", "not_ready", "preload_directive"), "preloaded, and not"),
    ("DNSSEC", ("not_enabled",), _SIGNED_ONLY, None, "an unsigned domain has no keys or signatures to rate"),
    ("DNSSEC", ("ok",), "DNSSEC signature expiry", ("expired",), "expired signatures don't validate"),
    ("DANE record match", ("match",), "DANE TLSA on MX", ("no_mx",), "there is no DANE record to match"),
    ("IPv6", ("missing",), ("IPv6 RPKI", "IPv6 IRR/RIS"), None, "no IPv6 address to rate a route for"),
    ("SPF policy", ("missing", "missing_dkim_dmarc", "missing_covered"),
     ("SPF syntax", "SPF mechanisms", "SPF lookup count", "SPF address ranges"), None, "no SPF record to rate"),
    ("SPF single record", ("multiple",), "SPF policy", ("missing", "missing_dkim_dmarc", "missing_covered"), "two SPF records, and none"),
    ("DMARC policy", ("missing",), _DMARC_PARTS, None, "no DMARC record to rate"),
    ("DMARC policy", ("none", "missing"), "BIMI", ("present",), "BIMI needs DMARC at quarantine or reject"),
    ("DKIM (common selectors)", ("not_found",), ("DKIM key strength", "DKIM testing mode", "DKIM hash algorithm"),
     None, "no DKIM key was found to rate"),
    ("MTA-STS", ("missing", "record_invalid"), ("MTA-STS policy MX match", "MTA-STS max_age", "MTA-STS certificate names"), None,
     "no MTA-STS policy to rate"),
    ("Null MX on no-mail domain", ("published",),
     ("STARTTLS-MX", "MX reverse DNS", "Mail servers on IPv6", "Mail server certificates", "MX hosts resolve"), None,
     "the domain says it takes no email, so it has no mail servers"),
    ("CAA records", ("missing",), ("CAA wildcard rule", "CAA account binding", "CAA allows current CA"), None, "no CAA record to rate"),
    ("Nameserver count", ("single",), "Nameserver networks", ("diverse",), "one nameserver can't be on several networks"),
    ("HTTPS DNS record", ("missing",), "Encrypted Client Hello", ("offered",), "it is offered in the HTTPS record"),
    ("HTTP→HTTPS redirect", ("http_available", "https_downgrade", "redirecting_available"), "HTTPS redirect permanent", ("permanent",),
     "no redirect to HTTPS, but a permanent one"),
    ("security.txt", ("missing",), _TXT_PARTS, None, "no security.txt to rate"),
    ("Third-party scripts", ("none",), "Domains the page uses", ("missing", "untrusted_cdn"), "no other site's scripts, but one is bad"),
    ("Known exploited vulnerabilities", ("library",), "Known-vulnerable libraries", ("none",), "a library flaw is on CISA's list"),
    ("MX hosts resolve", ("all_missing",), "Mail servers on IPv6", ("all", "partial"), "the mail servers have no address"),
]
# Outcomes that only say an answer didn't come. They differ from one audit to
# the next whenever a network is slow.
_NO_ANSWER = {"unchecked", "unprobed", "lookup_failed", "blocked", "challenge", "error", "too_few", "dmarc_unchecked", "outside"}
_RAW_TEXT = re.compile(r"Traceback \(most recent|<function |<class '|datetime\.datetime\(|\{'[a-z_]+':|\bnan%|\bNone (?:days|seconds|bytes)\b|"
                       r"(?<!%)\{[a-z_]+\}")          # not an SPF macro, %{i}


def _many(label):
    return (label,) if isinstance(label, str) else label


def _sides(findings):
    """Each side of a redirect by itself: {"": {check: finding}, "redirect target: ": {…}}."""
    out = {}
    for f in findings:
        side, label = ("redirect target: ", f["label"][17:]) if f["label"].startswith("redirect target: ") else ("", f["label"])
        out.setdefault(side, {})[label] = f
    return out


def disagreements(findings):
    """[sentence] for each pair of `findings` that RULES says can't both be true."""
    out = []
    for side, by in _sides(findings).items():
        for a, a_outcomes, others, b_outcomes, why in RULES:
            first = by.get(a)
            if not first or first["outcome"] not in a_outcomes:
                continue
            for b in _many(others):
                second = by.get(b)
                if second and (second["outcome"] in b_outcomes if b_outcomes else second["outcome"] not in _NO_ANSWER):
                    out.append(f'{side}{a} = {first["outcome"]}, but {b} = {second["outcome"]} ({why})')
    return out


def mail_disagreements(results):
    """The same mail server's two probes."""
    out = []
    weak = (results.get("mx_weak_tls") or {}).get("results") or {}
    for host, s in ((results.get("starttls_mx") or {}).get("results") or {}).items():
        s, w = s or {}, weak.get(host) or {}
        if s.get("tls_version") and s["tls_version"] != "TLSv1.3" and w.get("pq") == "offered":
            out.append(f'{host}: post-quantum key exchange offered, but it picked {s["tls_version"]} when TLS 1.3 was offered too')
        if "does not advertise STARTTLS" in str(s.get("error")) and "accepted" in (w.get("legacy"), w.get("obsolete")):
            out.append(f"{host}: said not to offer encryption, but an old kind of it was accepted")
    return out


# (check, outcomes that say it's missing, record type, name in front of the domain, how the record starts)
RAW_RECORDS = (
    ("SPF policy", ("missing", "missing_dkim_dmarc", "missing_covered"), "TXT", "", "v=spf1"),
    ("DMARC policy", ("missing",), "TXT", "_dmarc.", "v=dmarc1"),
    ("MTA-STS", ("missing",), "TXT", "_mta-sts.", "v=stsv1"),
    ("TLS-RPT", ("missing",), "TXT", "_smtp._tls.", "v=tlsrptv1"),
    ("CAA records", ("missing",), "CAA", "", ""),
    ("DNSSEC", ("not_enabled",), "DNSKEY", "", ""),
)
# (check, outcomes that say it's missing, header, what a header that counts looks like)
RAW_HEADERS = (
    ("HSTS", ("missing", "missing_login", "missing_preloaded"), "strict-transport-security", r"max-age\s*=\s*\"?[1-9]"),
    ("X-Content-Type-Options", ("missing",), "x-content-type-options", r"^nosniff$"),
    ("Clickjacking protection", ("missing",), "x-frame-options", r"^(?:deny|sameorigin)$"),
    ("CSP script-src safety", ("missing",), "content-security-policy", r"(?:^|;)\s*(?:script|default)-src\s"),
    ("Referrer-Policy", ("missing",), "referrer-policy", r"\w"),
    ("Permissions-Policy", ("missing",), "permissions-policy", r"\w"),
    ("Cross-Origin-Opener-Policy", ("missing",), "cross-origin-opener-policy", r"^same-origin"),
    ("Cross-Origin-Resource-Policy", ("missing",), "cross-origin-resource-policy", r"^same-"),
)


def raw_disagreements(results, findings):
    """Results the answers in the audit's own transcript don't back up."""
    from vendor_audit.proof import _Transcript
    raw, by, out = _Transcript(results), _sides(findings).get("", {}), []

    def says(check, outcomes):
        return by[check]["outcome"] if check in by and by[check]["outcome"] in outcomes else None
    for check, outcomes, kind, prefix, start in RAW_RECORDS:
        said = says(check, outcomes)
        if not said or not raw.domain:
            continue
        got = [a for e in raw.dns(kind, prefix + raw.domain) for a in e.get("answers") or []]
        got = [a for a in got if a.strip('" ').lower().startswith(start)]
        if got:
            out.append(f"{check} = {said}, but the audit received {got[0][:80]}")
    home = raw.home()
    if not home or not str(home.get("url")).startswith("https://") or home.get("status") != 200:
        return out
    for check, outcomes, header, right in RAW_HEADERS:
        said = says(check, outcomes)
        sent = [v for n, v in home.get("headers") or [] if n.lower() == header and re.search(right, v.strip(), re.I)]
        if said and sent:
            out.append(f"{check} = {said}, but the home page sent {header}: {sent[0][:80]}")
    return out


def report_problems(env):
    """What's wrong with the reports themselves."""
    from vendor_audit import audit_render, audit_txt_report, schema
    from vendor_audit.report import Report
    from vendor_audit.web import render_html
    out = [f"result shape: {p}" for p in schema.problems(env["results"])]
    try:
        report = Report(env["domain"], env["audit_domain"], env["results"], env["timestamp"])
        page = render_html.render_result(env)
        text = html.unescape(re.sub(r"<[^>]+>", " ", re.sub(r"(?s)<(script|style|pre|code)\b.*?</\1>", " ", page)))
        audit_txt_report.markdown_report(report)
        audit_render.results_to_csv_row(report)
        with contextlib.redirect_stdout(io.StringIO()):
            audit_render.render(report, None)
    except Exception as e:                      # noqa: BLE001 — the point is to report it
        return out + [f"the report couldn't be built: {type(e).__name__}: {e}"]
    for m in _RAW_TEXT.finditer(text):
        around = " ".join(text[max(0, m.start() - 40):m.end() + 40].split())
        out.append(f"raw program text on the page: …{around}…")
    return out


def differences(first, second, third=None):
    """Checks that both audits rated, differently. `third`: the outcomes of
    one more audit, to say which came back."""
    out = []
    for label in sorted(set(first) & set(second)):
        a, b = first[label], second[label]
        if a == b or {a, b} & _NO_ANSWER:
            continue
        again = f", then {third[label]}" if third and label in third else ""
        out.append(f"{label} = {a}, then {b}{again} (the audits disagree)")
    return out


def _audit(domain, deep):
    from vendor_audit import audit
    return audit.safe_run_audit(domain, deep=deep)


def _quiet_worker():
    from vendor_audit import netguard
    logging.disable(logging.CRITICAL)
    netguard.install()


def look_at(domain, audit_fn=_audit):
    """(problems, error) for one domain. audit_fn(domain, deep) gives an audit's envelope."""
    from vendor_audit.report import Report
    seen, problems = [], []

    def one(deep):
        env = audit_fn(domain, deep)
        if not env.get("ok"):
            raise LookupError((env.get("error") or {}).get("message") if isinstance(env.get("error"), dict) else env.get("error"))
        report = Report(env["domain"], env["audit_domain"], env["results"], env["timestamp"])
        seen.append({f["label"]: f["outcome"] for f in report.findings})
        for line in (disagreements(report.findings) + mail_disagreements(env["results"])
                     + raw_disagreements(env["results"], report.findings) + report_problems(env)):
            if line not in problems:
                problems.append(line)
    try:
        one(False)
        one(True)
        if differences(*seen):
            one(False)
        return problems + differences(*seen), None
    except LookupError as e:
        return problems, str(e) or "not audited"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("domains", nargs="*", help="domains to audit")
    ap.add_argument("--file", help="a file of domains, one per line")
    ap.add_argument("--at-once", type=int, default=3, help="domains audited at the same time (default 3)")
    ap.add_argument("--json", action="store_true", help="print the results as JSON")
    args = ap.parse_args(argv)

    from vendor_audit import audit
    names = list(args.domains)
    if args.file:
        with open(args.file, encoding="utf-8-sig") as fh:
            names += [x.strip() for x in fh if x.strip() and not x.lstrip().startswith("#")]
    names = list(dict.fromkeys(audit.normalize_domain(n) for n in names))
    if not names:
        ap.error("give domains or --file")
    logging.disable(logging.CRITICAL)
    started, found, failed = time.monotonic(), {}, {}
    # Processes, not threads: whether an audit is Deep is a setting of the whole process.
    with ProcessPoolExecutor(max_workers=max(1, args.at_once), initializer=_quiet_worker) as ex:
        jobs = {ex.submit(look_at, n): n for n in names}
        for i, job in enumerate(as_completed(jobs), 1):
            name = jobs[job]
            try:
                problems, error = job.result()
            except Exception as e:              # noqa: BLE001 — one domain must not end the run
                problems, error = [], f"{type(e).__name__}: {e}"
            if error:
                failed[name] = error
            if problems:
                found[name] = problems
                if not args.json:
                    print(f"\n{name}\n" + "\n".join(f"  - {p}" for p in problems), flush=True)
            print(f"\r{i} of {len(names)} audited", end="", file=sys.stderr, flush=True)
    print(file=sys.stderr)
    if args.json:
        print(json.dumps({"found": found, "not_audited": failed}, indent=1))
        return 1 if found else 0
    for name, error in failed.items():
        print(f"\n{name}: not audited ({error})")
    minutes, seconds = divmod(int(time.monotonic() - started), 60)
    print(f"\n{len(names) - len(failed)} domains audited in {minutes} min {seconds} s. {len(found)} "
          + ("has" if len(found) == 1 else "have") + " results to look at.")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
