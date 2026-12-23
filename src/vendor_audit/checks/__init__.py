"""Check declarations (3.6.0, the first step towards 4.0).

Each check is declared once, in the module for its category, with
everything about it that isn't code: its outcomes with their severities and
texts, its category, explanation topic, standard, rank in the report, and
whether only Deep checks run it. The rest of Vendor Audit reads these:
audit_records, audit_txt_report and audit_checks build their tables from
REGISTRY, and tools/build_rubric.py writes rubric.json from it. Every check
is declared (3.6.5).

A declaration:

    @check("SPF lookup count", category="Email", topic="spf", standard="RFC 7208 §4.6.4", rank=28)
    class SpfLookupCount:
        outcomes = {
            "within_limit":  Pass("SPF lookup count within limit"),
            "exceeds_limit": High("SPF needs more than 10 DNS lookups, so it doesn't work — ..."),
        }
        what = "Evaluating an SPF record may trigger at most 10 DNS lookups, ..."
        why = "..."
        fix = "..."

what, why and fix are the check's own explanation, used where the topic's
text wouldn't describe it; leave all three out to use the topic's. An
outcome can carry its own what, why and fix too, for the result card of
that outcome.

sources (4.1.46) lists pages behind the advice, each (title, address): the
detail panel, the text report and the Learn page link them.

How a check rates (audit_checks._collect_outcomes) and what its evidence
shows (audit_records._EVIDENCE) move into the declarations in later steps.

This package imports nothing from the rest of Vendor Audit, so any module
can import it.
"""
from __future__ import annotations

from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info", "pass")
CATEGORIES = ("Email", "DNS", "Routing", "TLS", "HTTP", "Website")


@dataclass(frozen=True)
class Outcome:
    """One result a check can reach: its severity, its one-line text, and
    optionally its own explanation."""
    severity: str
    text: str
    what: str | None = None
    why: str | None = None
    fix: str | None = None

    def __post_init__(self):
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity {self.severity!r}")
        if not self.text:
            raise ValueError("an outcome needs its text")
        if len({self.what is None, self.why is None, self.fix is None}) != 1:
            raise ValueError(f"give all of what, why and fix, or none: {self.text!r}")

    @property
    def explanation(self):
        return None if self.what is None else (self.what, self.why, self.fix)


def Critical(text, **explain):
    return Outcome("critical", text, **explain)


def High(text, **explain):
    return Outcome("high", text, **explain)


def Medium(text, **explain):
    return Outcome("medium", text, **explain)


def Low(text, **explain):
    return Outcome("low", text, **explain)


def Info(text, **explain):
    return Outcome("info", text, **explain)


def Pass(text, **explain):
    return Outcome("pass", text, **explain)


def LookupFailed(subject, looked_up):
    """4.1.13: the result of a check whose DNS lookup failed, so a missing
    answer never reads as a pass or as a missing record. `subject` starts
    the sentence ("Your SPF record"), `looked_up` names what was asked for."""
    return Info(
        f"{subject} couldn't be checked — the DNS lookup failed or timed out",
        what=f"Vendor Audit asked DNS for {looked_up}, and the lookup failed or didn't finish in time.",
        why="Vendor Audit doesn't know the answer, so this says nothing good or bad about your setup, and it "
            "doesn't affect your grade. The usual cause is a slow nameserver or a brief network problem.",
        fix="Run the audit again. If this lookup fails every time, the nameservers for that name aren't "
            "answering properly; tell whoever runs them.")


@dataclass(frozen=True)
class Check:
    """A check's declaration, as REGISTRY holds it."""
    label: str
    category: str
    topic: str
    standard: str
    rank: int
    outcomes: dict = field(default_factory=dict)
    explanation: tuple | None = None
    deep_only: bool = False
    sources: tuple = ()


REGISTRY: dict[str, Check] = {}


def check(label, *, category, topic, standard, rank, deep_only=False):
    """Class decorator: declare the check `label` and add it to REGISTRY."""
    def declare(cls):
        if label in REGISTRY:
            raise ValueError(f"check {label!r} is declared twice")
        if category not in CATEGORIES:
            raise ValueError(f"{label}: unknown category {category!r}")
        outcomes = dict(getattr(cls, "outcomes", {}))
        if not outcomes or not all(isinstance(o, Outcome) for o in outcomes.values()):
            raise ValueError(f"{label}: outcomes must map each outcome to Pass(...), Low(...), ...")
        parts = tuple(getattr(cls, k, None) for k in ("what", "why", "fix"))
        if len({p is None for p in parts}) != 1:
            raise ValueError(f"{label}: give all of what, why and fix, or none")
        sources = tuple(getattr(cls, "sources", ()))
        if not all(len(s) == 2 and s[0] and s[1].startswith("https://") for s in sources):
            raise ValueError(f"{label}: each source is (title, https address)")
        REGISTRY[label] = cls.declaration = Check(
            label=label, category=category, topic=topic, standard=standard, rank=rank,
            outcomes=outcomes, explanation=None if parts[0] is None else parts, deep_only=deep_only,
            sources=sources)
        return cls
    return declare


# ── What the rest of Vendor Audit reads ─────────────────────────────────────

def topics():
    return {c.label: c.topic for c in REGISTRY.values()}


def standards():
    return {c.label: c.standard for c in REGISTRY.values()}


def check_texts():
    return {c.label: c.explanation for c in REGISTRY.values() if c.explanation}


def outcome_texts():
    return {(c.label, name): o.explanation for c in REGISTRY.values()
            for name, o in c.outcomes.items() if o.explanation}


def sources_for(label, outcome=None):
    """((title, address), …) behind a check's advice, then those behind its
    deadlines (4.1.47): for one outcome, or all of them when none is given.
    For a redirect target's check too."""
    label = label.removeprefix("redirect target: ")
    c = REGISTRY.get(label)
    return (*c.sources, *deadline_sources(label, outcome)) if c else ()


def ranks():
    return {c.label: c.rank for c in REGISTRY.values()}


def deep_only():
    return {c.label for c in REGISTRY.values() if c.deep_only}


def build_rubric(rubric):
    """rubric.json's contents with every declared check's outcomes and
    category membership taken from its declaration. A declared check keeps
    its place in "findings"; a new one is added at the end. A category with
    declared checks lists exactly those, in declaration order."""
    out = dict(rubric)
    findings = dict(rubric.get("findings") or {})
    for c in REGISTRY.values():
        findings[c.label] = {name: [o.severity, o.text] for name, o in c.outcomes.items()}
    out["findings"] = findings
    categories = {k: list(v) for k, v in (rubric.get("categories") or {}).items()}
    declared = {}
    for c in REGISTRY.values():
        declared.setdefault(c.category, []).append(c.label)
    for cat, labels in declared.items():
        categories[cat] = labels
    out["categories"] = {cat: categories[cat] for cat in CATEGORIES if cat in categories}
    return out


from . import email, dns, routing, tls, http, website  # noqa: E402  (each declares its category's checks)
from .deadlines import DEADLINES, deadline_for, deadline_sources, deadlines_for  # noqa: E402,F401

DECLARED_MODULES = (email, dns, routing, tls, http, website)
