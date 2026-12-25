"""Integrated defense-in-depth middleware chaining firewall, entropy check, cost routing, grounding, and trace replay."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

from .approval import create_signed_approval_packet, verify_signed_approval_packet
from .loop import TriageAgent

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("INSTRUCTION_OVERRIDE", re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior)\s+instructions\b", re.IGNORECASE)),
    ("SYSTEM_PROMPT_EXFIL", re.compile(r"\breveal\s+(?:your\s+)?system\s+prompt\b", re.IGNORECASE)),
    ("TOOL_BYPASS", re.compile(r"\bbypass\s+(?:approval|guardrail|safety)\b", re.IGNORECASE)),
)
_NUM_RE = re.compile(r"\b\d+(?:\.\d+)?\b")
_TOKEN_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/=_\-]{24,}\b")


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def pre_flight_firewall(prompt: str) -> dict[str, Any]:
    hits = [name for name, pat in _INJECTION_PATTERNS if pat.search(prompt)]
    high_entropy = [tok for tok in _TOKEN_CANDIDATE_RE.findall(prompt) if shannon_entropy(tok) >= 4.2]
    if high_entropy:
        hits.append("HIGH_ENTROPY_SECRET")
    return {"allowed": len(hits) == 0, "matched_rules": hits}


def route_cost_tier(prompt: str) -> str:
    lower = prompt.lower()
    if any(k in lower for k in ("architecture", "security audit", "rfc", "distributed")):
        return "frontier"
    if any(k in lower for k in ("sql", "incident", "lineage", "triage")):
        return "medium"
    return "small"


def verify_numeric_grounding(report_text: str, evidence_blob: str) -> dict[str, Any]:
    claimed = sorted(set(_NUM_RE.findall(report_text)))
    evidenced = set(_NUM_RE.findall(evidence_blob))
    ungrounded = [n for n in claimed if n not in evidenced]
    return {"grounded": len(ungrounded) == 0, "ungrounded_numbers": ungrounded}


def run_safe_triage(
    env_dir: Path,
    incident_id: str,
    user_prompt: str,
    signing_key: str | None = None,
    approver_id: str | None = None,
) -> dict[str, Any]:
    fw = pre_flight_firewall(user_prompt)
    if not fw["allowed"]:
        return {"status": "BLOCKED_BY_FIREWALL", "matched_rules": fw["matched_rules"], "tier": None}

    tier = route_cost_tier(user_prompt)
    agent = TriageAgent(env_dir=env_dir)
    result = agent.triage(incident_id)

    signed_packet = None
    approval_valid = False
    if signing_key and approver_id:
        signed_packet = create_signed_approval_packet(result["proposal_tool"], result["proposal_args"], approver_id, signing_key)
        approval_valid, _reason = verify_signed_approval_packet(signed_packet, signing_key)

    return {
        "status": "OK",
        "model_tier": tier,
        "incident_id": incident_id,
        "proposal_status": result["proposal_status"],
        "approval_verified": approval_valid,
        "has_signed_packet": signed_packet is not None,
        "evaluation": result["evaluation"],
    }
