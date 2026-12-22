"""4.1.25, 4.1.26: findings rated by what they say about how the vendor's IT is
run, as well as by the harm they do today."""
import re

import pytest

import evidence_fixtures as fx
from vendor_audit import audit_checks as ac
from vendor_audit import checks

RAISED = [
    # Very old software
    ("TLS 1.2 SHA-1 signatures", "accepted", "medium"),
    ("Extended master secret", "missing", "medium"),
    ("TLS 1.3", "tls_1_2", "high"),            # Medium until 4.1.28
    ("Secure renegotiation", "insecure", "high"),
    ("Obsolete ciphers", "3des", "high"),
    ("STARTTLS-MX", "tls_legacy", "high"),
    ("Mail server certificate key", "weak_signature", "high"),
    # Nobody has checked
    ("Mail server certificates", "invalid_unenforced", "medium"),
    ("DMARC tags", "ignored", "medium"),
    ("Private addresses in DNS", "private", "medium"),
    ("Nameserver delegation match", "mismatch", "medium"),
    ("DNSSEC DS digest", "sha1_only", "medium"),
    ("Debug headers", "exposed", "high"),
    ("Forms submit over HTTPS", "http", "high"),
    ("Mail server password login", "before_tls", "high"),
    ("Unregistered domains in records", "reports", "high"),
    # 4.1.26
    ("Mail server certificates", "invalid", "high"),
    ("Mail server certificate key", "weak_key", "high"),
]


@pytest.mark.parametrize("label, outcome, severity", RAISED)
def test_raised(label, outcome, severity):
    d = fx.FIXTURES[(label, outcome)](fx.base())
    got = {f["label"]: (f["outcome"], f["severity"]) for f in ac.assess_results(d)}
    assert got[label] == (outcome, severity)


def test_no_text_explains_another_severity():
    """"so this is Low" has to match the rating it explains."""
    for c in checks.REGISTRY.values():
        used = {o.severity.capitalize() for o in c.outcomes.values()}
        for o in (None, *c.outcomes.values()):
            for text in (c.explanation if o is None else o.explanation) or ():
                for word in re.findall(r"(?:this is|It's) (Critical|High|Medium|Low)\b", text):
                    assert word in used if o is None else word == o.severity.capitalize(), (c.label, text)
