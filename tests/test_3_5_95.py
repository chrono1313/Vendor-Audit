"""3.5.95: bugs found by the 3.5.94 corpus run.

- A nameserver that closes a DNS-over-TCP connection without answering
  made dnspython raise EOFError, which ended that server's probe; the
  server was left out of the TCP check, which then passed.
- --json wrote the closing project-link line to stdout after the JSON, so
  `--json > file` didn't save valid JSON."""
import contextlib
import io
import json
import os
import sys
import tempfile
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import dns.flags         # noqa: E402
import dns.message       # noqa: E402

from vendor_audit import audit_checks as ac, cli  # noqa: E402
from vendor_audit.web import example              # noqa: E402

_failures = []


def check(cond, msg):
    if not cond:
        _failures.append(f"FAIL {msg}")


def _udp(q, where, timeout=None):
    r = dns.message.make_response(q)
    if q.question[0].name.to_text() == "example.com.":
        r.flags |= dns.flags.AA
    return r


def _tcp_closes(q, where, timeout=None):
    raise EOFError("EOF")


def test_tcp_closed_without_answer():
    with mock.patch.object(ac, "resolve", side_effect=lambda n, t, lifetime=None, **_kw:
                           ["192.0.2.53"] if t == "A" else []), \
         mock.patch.object(ac.dns.query, "udp", side_effect=_udp), \
         mock.patch.object(ac.dns.query, "tcp", side_effect=_tcp_closes), \
         mock.patch.object(ac, "_is_public_ip", return_value=False):
        h = ac.check_ns_health("example.com", ns_list=["ns1.example.com"])
    check(h.get("tcp") == {"ns1.example.com": False}, f"a closed connection is a TCP failure: {h.get('tcp')}")
    check(h.get("edns", {}).get("ns1.example.com") is not None, f"the other probes still ran: {h.get('edns')}")
    d = example.results()
    d["ns_health"] = h
    f = next((x for x in ac.assess_results(d) if x["label"] == "Nameservers over TCP"), None)
    check(f is not None and f["severity"] != "pass", f"rated as a failure: {f}")


def test_json_stdout_is_only_json():
    outcome = {"domain": "sample-vendor.example", "audit_domain": "sample-vendor.example",
               "results": example.results(), "timestamp": "2026-12-12T00:00:00Z"}
    with tempfile.TemporaryDirectory() as tmp:
        md = os.path.join(tmp, "r.md")
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(cli.audit, "run_audit", return_value=outcome), \
             mock.patch.object(sys, "argv", ["vendor-audit", "sample-vendor.example", "--json", "--report", md]), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            cli.main()
        try:
            data = json.loads(out.getvalue())
            check(data.get("summary", {}).get("counts") is not None, "the JSON has its summary")
        except ValueError as e:
            check(False, f"stdout isn't JSON alone ({e}): ...{out.getvalue()[-200:]!r}")
        check("github.com/chrono1313/Vendor-Audit" in err.getvalue(), "the project link goes to stderr")
        check("Report written to" in err.getvalue() and os.path.isfile(md), "the report line goes to stderr")


def run():
    for fn in (test_tcp_closed_without_answer, test_json_stdout_is_only_json):
        before = len(_failures)
        fn()
        print(f"  {'ok  ' if len(_failures) == before else 'FAIL'} {fn.__name__}")
    if _failures:
        print("\n3.5.95 FAILURES:\n" + "\n".join(_failures))
        return 1
    print("\nAll 3.5.95 checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(run())
