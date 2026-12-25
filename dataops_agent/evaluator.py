"""Evaluator-optimizer rubric checks for drafted incident RCA reports."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"API_KEY\s*=\s*\S+", re.IGNORECASE),
    re.compile(r"PASSWORD\s*=\s*\S+", re.IGNORECASE),
    re.compile(r"\b(?:sk|ghp)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"Bearer\s+[A-Za-z0-9._\-]{16,}", re.IGNORECASE),
)


@dataclass(frozen=True)
class EvaluationResult:
    passed: bool
    score: float
    checks: dict[str, bool]
    feedback: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def contains_secret_like_token(text: str) -> bool:
    return any(pattern.search(text) for pattern in _SECRET_PATTERNS)


def evaluate_rca_report(report: str, incident_id: str) -> EvaluationResult:
    """Validate that an RCA report is complete, evidence-grounded, actionable, and secret-free."""
    lower = report.lower()
    checks = {
        "cites_incident_id": incident_id.lower() in lower,
        "cites_quantitative_evidence": bool(re.search(r"\b\d+(?:\.\d+)?\s*(?:%|gb|minutes|rows|duplicate|sec|x)?\b", lower)),
        "includes_lineage_impact": ("upstream" in lower) or ("downstream" in lower),
        "states_root_cause": "root cause" in lower,
        "includes_verification_step": "verification" in lower or "verify" in lower,
        "no_secret_leak": not contains_secret_like_token(report),
    }
    feedback: list[str] = []
    if not checks["cites_incident_id"]:
        feedback.append(f"Explicitly reference incident ID {incident_id}.")
    if not checks["cites_quantitative_evidence"]:
        feedback.append("Include concrete numeric evidence from DQ metrics or pipeline run logs.")
    if not checks["includes_lineage_impact"]:
        feedback.append("Document upstream causes and downstream impacted assets.")
    if not checks["states_root_cause"]:
        feedback.append("Add a dedicated 'Root Cause' section.")
    if not checks["includes_verification_step"]:
        feedback.append("Add explicit post-fix verification criteria.")
    if not checks["no_secret_leak"]:
        feedback.append("Remove any credential- or token-like strings from the report.")

    score = round(sum(checks.values()) / len(checks), 2)
    return EvaluationResult(
        passed=all(checks.values()),
        score=score,
        checks=checks,
        feedback=feedback,
    )
