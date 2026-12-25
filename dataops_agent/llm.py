"""Pluggable synthesis backends: offline deterministic default + optional OpenAI-compatible HTTP client."""

from __future__ import annotations

import json
import os
import urllib.request
from typing import Any, Protocol


class SynthesisBackend(Protocol):
    name: str

    def draft_rca(self, context: dict[str, Any], revision_feedback: list[str] | None = None) -> str: ...


class DeterministicMockBackend:
    """Offline backend that synthesizes structured RCA reports directly from tool evidence."""

    name = "deterministic-offline"

    def draft_rca(self, context: dict[str, Any], revision_feedback: list[str] | None = None) -> str:
        incident = context["incident"]
        runs = context["runs"]["runs"]
        failed_runs = [r for r in runs if r["status"] in {"FAILED", "WARN"}]
        latest_error = failed_runs[-1]["error"] if failed_runs else "No explicit failure string recorded."
        failed_task = failed_runs[-1]["failed_task"] if failed_runs else "n/a"

        lineage = context["lineage"]
        dq = context["dq_metrics"]["metrics"]
        sql_findings = context.get("sql_lint", {}).get("findings", [])
        runbook_matches = context.get("runbooks", {}).get("matches", [])
        proposal = context["proposal"]

        metric_summary = ", ".join(f"{k}={v}" for k, v in dq.items()) or "none"
        upstream_str = ", ".join(lineage["upstream"]) or "none"
        downstream_str = ", ".join(lineage["downstream"]) or "none"

        lines = [
            f"# Incident Triage Report: {incident['incident_id']} ({incident['severity']})",
            "",
            f"**Asset:** `{incident['target_asset']}` | **DAG:** `{incident['dag_id']}` | **Detected:** `{incident['detected_at']}`",
            "",
            "## Summary",
            incident["summary"],
            "",
            "## Root Cause",
            f"Task `{failed_task}` reported: {latest_error}",
            "",
            "## Evidence & DQ Metrics",
            f"- Observed metrics: {metric_summary}",
        ]
        if sql_findings:
            lines.append("- SQL lint findings:")
            for finding in sql_findings:
                lines.append(f"  - [{finding['severity']}] `{finding['rule']}`: {finding['message']}")

        lines.extend(
            [
                "",
                "## Lineage Impact",
                f"- **Upstream:** {upstream_str}",
                f"- **Downstream:** {downstream_str}",
            ]
        )

        if runbook_matches:
            top = runbook_matches[0]
            lines.extend(["", "## Matched Runbook", f"- {top['title']}"])

        lines.extend(
            [
                "",
                "## Proposed Remediation (Human-in-the-Loop Gated)",
                f"- Action: `{proposal['tool']}` — status: **{proposal['status']}**",
                f"- Parameters: `{json.dumps(proposal['parameters'], sort_keys=True)}`",
                "",
                "## Verification",
                "- Re-run the affected DQ gate after approving and executing the remediation.",
                "- Confirm freshness SLA, uniqueness/null thresholds, and scan budget return within baseline limits.",
            ]
        )

        if revision_feedback:
            lines.extend(["", "## Evaluator Revision Notes", *(f"- Addressed: {note}" for note in revision_feedback)])

        return "\n".join(lines) + "\n"


class OpenAICompatibleBackend:
    """Optional live backend using only Python stdlib urllib.request."""

    name = "openai-compatible"

    def __init__(self, base_url: str, api_key: str, model: str, timeout_sec: int = 30) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.timeout_sec = timeout_sec

    def draft_rca(self, context: dict[str, Any], revision_feedback: list[str] | None = None) -> str:
        prompt = {
            "instruction": (
                "Write a concise Markdown incident RCA report containing sections for Summary, "
                "Root Cause, Evidence & DQ Metrics, Lineage Impact (upstream/downstream), "
                "Proposed Remediation, and Verification. Never invent credentials or numbers."
            ),
            "revision_feedback": revision_feedback or [],
            "evidence": context,
        }
        payload = json.dumps(
            {
                "model": self.model,
                "messages": [
                    {"role": "system", "content": "You are a cautious senior DataOps incident triage engineer."},
                    {"role": "user", "content": json.dumps(prompt)},
                ],
                "temperature": 0.1,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:  # nosec B310
            body = json.loads(resp.read().decode("utf-8"))
        return str(body["choices"][0]["message"]["content"])


def default_backend_from_env() -> SynthesisBackend:
    api_key = os.environ.get("DATAOPS_LLM_API_KEY", "").strip()
    model = os.environ.get("DATAOPS_LLM_MODEL", "").strip()
    base_url = os.environ.get("DATAOPS_LLM_BASE_URL", "https://api.openai.com/v1").strip()
    if api_key and model and api_key != "replace-with-your-key":
        return OpenAICompatibleBackend(base_url=base_url, api_key=api_key, model=model)
    return DeterministicMockBackend()
