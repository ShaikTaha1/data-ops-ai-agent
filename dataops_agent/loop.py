"""Transparent tool-calling triage loop with HITL gating, evaluator-optimizer checks, and JSONL audit logs."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .evaluator import evaluate_rca_report
from .llm import SynthesisBackend, default_backend_from_env
from .tools import DataOpsToolbox, ToolResult


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


class TriageAgent:
    """Runs an inspectable read-only investigation, gates mutations via HITL, and evaluates the final RCA."""

    def __init__(
        self,
        env_dir: Path,
        backend: SynthesisBackend | None = None,
        approval_callback: Callable[[str, dict[str, Any]], bool] | None = None,
        max_revisions: int = 1,
    ) -> None:
        self.toolbox = DataOpsToolbox(env_dir=env_dir, approval_callback=approval_callback)
        self.backend = backend or default_backend_from_env()
        self.max_revisions = max_revisions

    def _record(self, audit: list[dict[str, Any]], event: str, payload: dict[str, Any]) -> None:
        audit.append({"ts": _utc_now(), "event": event, **payload})

    def _call_tool(self, audit: list[dict[str, Any]], name: str, **kwargs: Any) -> ToolResult:
        result = self.toolbox.execute(name, **kwargs)
        self._record(
            audit,
            "tool_call",
            {
                "tool": result.tool,
                "mutating": result.mutating,
                "status": result.status,
                "args": kwargs,
            },
        )
        return result

    def _select_remediation(self, incident: dict[str, Any], sql_lint: dict[str, Any] | None) -> tuple[str, dict[str, Any]]:
        if sql_lint and sql_lint.get("findings"):
            return (
                "propose_sql_patch",
                {
                    "sql_file": sql_lint["sql_file"],
                    "rules_to_fix": [f["rule"] for f in sql_lint["findings"]],
                },
            )
        return (
            "propose_backfill_dag",
            {
                "dag_id": incident["dag_id"],
                "target_asset": incident["target_asset"],
                "mode": "targeted_partition_backfill",
            },
        )

    def triage(self, incident_id: str, audit_log_path: Path | None = None) -> dict[str, Any]:
        audit: list[dict[str, Any]] = []
        self._record(audit, "triage_start", {"incident_id": incident_id, "backend": self.backend.name})

        # Phase 1: Safe read-only investigation
        inc_res = self._call_tool(audit, "get_incident", incident_id=incident_id)
        incident = inc_res.data
        runs_res = self._call_tool(audit, "get_pipeline_runs", dag_id=incident["dag_id"])
        lineage_res = self._call_tool(audit, "inspect_lineage", asset=incident["target_asset"])
        dq_res = self._call_tool(audit, "read_dq_metrics", asset=incident["target_asset"])
        runbooks_res = self._call_tool(audit, "search_runbooks", keywords=incident.get("keywords", []))

        sql_lint_res: ToolResult | None = None
        if incident.get("sql_file"):
            sql_lint_res = self._call_tool(audit, "lint_sql_query", sql_file=incident["sql_file"])

        # Phase 2: HITL-gated remediation proposal (never executes silently)
        mut_tool, mut_args = self._select_remediation(
            incident, sql_lint_res.data if sql_lint_res else None
        )
        proposal_res = self._call_tool(audit, mut_tool, **mut_args)

        context: dict[str, Any] = {
            "incident": incident,
            "runs": runs_res.data,
            "lineage": lineage_res.data,
            "dq_metrics": dq_res.data,
            "runbooks": runbooks_res.data,
            "sql_lint": sql_lint_res.data if sql_lint_res else {"findings": []},
            "proposal": {
                "tool": proposal_res.tool,
                "status": proposal_res.status,
                "parameters": mut_args,
            },
        }

        # Phase 3: Evaluator-optimizer synthesis loop
        feedback: list[str] | None = None
        draft = ""
        evaluation = None
        for attempt in range(self.max_revisions + 1):
            draft = self.backend.draft_rca(context, revision_feedback=feedback)
            evaluation = evaluate_rca_report(draft, incident_id=incident_id)
            self._record(
                audit,
                "evaluation",
                {
                    "attempt": attempt + 1,
                    "passed": evaluation.passed,
                    "score": evaluation.score,
                    "feedback": evaluation.feedback,
                },
            )
            if evaluation.passed:
                break
            feedback = evaluation.feedback

        self._record(audit, "triage_complete", {"incident_id": incident_id, "proposal_status": proposal_res.status})

        if audit_log_path is not None:
            audit_log_path.parent.mkdir(parents=True, exist_ok=True)
            with audit_log_path.open("a", encoding="utf-8") as fh:
                for entry in audit:
                    fh.write(json.dumps(entry) + "\n")

        assert evaluation is not None
        return {
            "incident_id": incident_id,
            "backend": self.backend.name,
            "proposal_status": proposal_res.status,
            "proposal_tool": proposal_res.tool,
            "proposal_args": mut_args,
            "evaluation": evaluation.to_dict(),
            "report_markdown": draft,
            "audit_events": len(audit),
        }
