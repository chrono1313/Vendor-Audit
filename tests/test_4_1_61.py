"""4.1.61: post-quantum key exchange on mail servers, and the tool that
looks for results that disagree."""
import copy
import os
import socket
import struct
import sys
import threading

import evidence_fixtures as fx
import pytest

from vendor_audit import audit_checks as ac
from vendor_audit import checks, profile, proof, tls_hello
from vendor_audit.report import Report
from vendor_audit.web import example

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import find_contradictions as fc  # noqa: E402

LABEL = "Mail server post-quantum key exchange"
D, TS = "sample-vendor.example", "2026-12-24T16:00:00Z"


# ── Mail servers ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("said, outcome", [
    (["offered", "offered"], "offered"), (["offered", "not_offered"], "not_offered"), (["offered", "unreachable"], "offered"),
    (["unreachable"], None), ([None], None), ([], None)])
def test_outcome(said, outcome):
    assert ac.mail_pq_outcome({"results": {f"mx{i}": {"pq": s} for i, s in enumerate(said)}}) == outcome


def test_an_older_audit_is_not_rated():
    assert ac.mail_pq_outcome({"results": {"mx1": {"legacy": "refused", "obsolete": "refused"}}}) is None
    assert ac.mail_pq_outcome(None) is None


def _server_hello(group):
    """A TLS 1.3 HelloRetryRequest that picks `group`."""
    exts = struct.pack("!HHH", 0x002B, 2, 0x0304) + struct.pack("!HHH", 0x0033, 2, group)
    body = b"\x03\x03" + tls_hello.HRR_RANDOM + b"\0" + b"\x13\x01" + b"\0" + struct.pack("!H", len(exts)) + exts
    msg = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(msg)) + msg


class _Mail:
    """A mail server that speaks SMTP up to STARTTLS, then sends `reply` to any TLS hello."""

    def __init__(self, reply, starttls=True):
        self.reply, self.starttls, self.hellos = reply, starttls, 0
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]

    def __enter__(self):
        threading.Thread(target=self._run, daemon=True).start()
        return self

    def __exit__(self, *_):
        self.sock.close()

    def _run(self):
        while True:
            try:
                c, _addr = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._talk, args=(c,), daemon=True).start()

    def _talk(self, c):
        with c:
            try:
                c.sendall(b"220 mail ESMTP\r\n")
                c.recv(4096)
                c.sendall(b"250-mail\r\n250 STARTTLS\r\n" if self.starttls else b"250 mail\r\n")
                c.recv(4096)
                if not self.starttls:
                    c.sendall(b"502 no\r\n")
                    return
                c.sendall(b"220 go\r\n")
                if c.recv(65536):
                    self.hellos += 1
                    c.sendall(self.reply)
            except OSError:
                pass


_ALERT = b"\x15\x03\x03\x00\x02\x02\x28"                    # handshake_failure


@pytest.mark.parametrize("reply, said, group", [
    (_server_hello(0x11EC), "offered", "X25519MLKEM768"), (_ALERT, "not_offered", None), (_server_hello(0x001D), "not_offered", None)])
def test_the_probe_over_starttls(monkeypatch, reply, said, group):
    with _Mail(reply) as m:
        monkeypatch.setattr(ac, "_SMTP_PORT", m.port)
        got = ac.check_mx_weak_tls([{"host": "127.0.0.1"}])["results"]["127.0.0.1"]
    assert (got["pq"], got["pq_group"]) == (said, group)


def test_a_server_that_never_encrypts_is_not_asked_a_third_time(monkeypatch):
    with _Mail(_ALERT, starttls=False) as m:
        monkeypatch.setattr(ac, "_SMTP_PORT", m.port)
        got = ac.check_mx_weak_tls([{"host": "127.0.0.1"}])
    assert "pq" not in got["results"]["127.0.0.1"] and ac.mail_pq_outcome(got) is None and m.hellos == 0


def test_running_out_of_time_keeps_the_first_answers(monkeypatch):
    monkeypatch.setattr(ac, "_MX_WEAK_BUDGET", 0.3)
    monkeypatch.setattr(ac, "_smtp_legacy_version_probe", lambda host: ("refused", None))
    monkeypatch.setattr(tls_hello, "cipher_probe", lambda *a, **k: {"result": "refused", "suite": None})
    monkeypatch.setattr(tls_hello, "pq_probe", lambda *a, **k: threading.Event().wait(1.0))
    got = ac.check_mx_weak_tls([{"host": "mx1.example"}])
    assert ac.mail_weak_tls_outcome(got) == "refused" and ac.mail_pq_outcome(got) is None


def _mail_table(pq, group=None):
    d = copy.deepcopy(fx.base())
    d["mx_weak_tls"]["results"]["mx1.mailhost.example"].update(pq=pq, pq_group=group)
    s = next(s for s in Report(D, D, d, TS).profile.sections if s.id == "email")
    t = next(p for p in s.parts if p.caption.startswith("Encryption on the mail"))
    cell = t.rows[0][t.heads.index("Post-quantum")]
    return cell.text if isinstance(cell, profile.Cell) else cell


def test_full_details():
    assert _mail_table("offered", "X25519MLKEM768") == "X25519MLKEM768"
    assert _mail_table("not_offered") == "Not offered" and _mail_table("unreachable") == ""


def test_the_proof_ends_with_a_command():
    r = example.results()
    rows = proof.proof_for(LABEL, r, lambda k: r.get(k) or {})[0][1]
    assert rows[0][1] == "alert 40 (handshake_failure)" and "-groups X25519MLKEM768" in rows[-1][1]
    old = proof.proof_for("Mail server legacy TLS", r, lambda k: r.get(k) or {})
    assert "post-quantum" not in str(old)


# ── The contradiction checker ────────────────────────────────────────────────

def _f(**said):
    return [{"label": k, "outcome": v} for k, v in said.items()]


def test_every_rule_names_real_checks_and_outcomes():
    real = {c.label: set(c.outcomes) for c in checks.REGISTRY.values()}
    for a, a_outcomes, others, b_outcomes, why in fc.RULES:
        assert set(a_outcomes) <= real[a] and why
        for b in fc._many(others):
            assert b in real and (b_outcomes is None or set(b_outcomes) & real[b]), (a, b)
    for check, outcomes, *_rest in fc.RAW_RECORDS + fc.RAW_HEADERS:
        assert set(outcomes) <= real[check]


def test_the_example_agrees_with_itself():
    env = example.envelope()
    findings = ac.assess_results(env["results"])
    assert fc.disagreements(findings) == [] and fc.mail_disagreements(env["results"]) == []
    assert fc.raw_disagreements(env["results"], findings) == [] and fc.report_problems(env) == []


def test_a_pair_that_cannot_both_be_true():
    both = _f(**{"TLS connection": "cert_expired", "Certificate renewal": "on_schedule"})
    assert len(fc.disagreements(both)) == 1
    assert fc.disagreements(both[:1]) == []
    # The two sides of a redirect are different domains.
    assert fc.disagreements([both[0], {"label": "redirect target: Certificate renewal", "outcome": "on_schedule"}]) == []
    # An answer that didn't come isn't a rating.
    assert fc.disagreements(_f(**{"IPv6": "missing", "IPv6 RPKI": "lookup_failed"})) == []


def test_a_result_the_raw_answer_does_not_back_up():
    r = example.results()
    r["transcript"]["dns"].append({"name": f"_smtp._tls.{D}", "type": "TXT", "answers": ['"v=TLSRPTv1; rua=mailto:a@b.example"']})
    r["transcript"]["http"][0]["headers"].append(["referrer-policy", "no-referrer"])
    got = fc.raw_disagreements(r, _f(**{"TLS-RPT": "missing", "Referrer-Policy": "missing"}))
    assert [x.split(" = ")[0] for x in got] == ["TLS-RPT", "Referrer-Policy"]
    assert fc.raw_disagreements(r, _f(**{"TLS-RPT": "present", "Referrer-Policy": "strong"})) == []


def test_two_audits_that_differ():
    assert fc.differences({"A": "x", "B": "y"}, {"A": "z", "B": "y", "C": "q"}, {"A": "x"}) == ["A = x, then z, then x (the audits disagree)"]
    assert fc.differences({"A": "unchecked"}, {"A": "x"}) == []


def test_look_at_audits_a_third_time_only_when_they_differ():
    asked = []

    def audit(domain, deep):
        asked.append(deep)
        env = example.envelope()
        if len(asked) == 2:
            env["results"]["security_txt"] = {"error": "not found"}
        return env
    problems, error = fc.look_at(D, audit)
    assert error is None and len(asked) in (2, 3)
    asked.clear()
    problems, error = fc.look_at(D, lambda d, deep: asked.append(deep) or example.envelope())
    assert (problems, error, asked) == ([], None, [False, True])
    assert fc.look_at(D, lambda d, deep: {"ok": False, "error": {"kind": "resolution", "message": "no such domain"}}) == ([], "no such domain")
