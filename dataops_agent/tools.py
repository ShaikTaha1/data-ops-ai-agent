"""Read-only DataOps diagnostic tools and HITL-gated mutation proposal tools."""

from __future__ import annotations

import json
import re
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ToolResult:
    tool: str
    mutating: bool
    status: str  # OK | BLOCKED_PENDING_APPROVAL | APPROVED | DENIED | ERROR
    data: dict[str, Any]


def lint_sql_text(sql: str) -> list[dict[str, str]]:
    """Run deterministic SQL anti-pattern checks on a query string."""
    findings: list[dict[str, str]] = []
    normalized = " ".join(sql.split())
    upper = normalized.upper()

    if re.search(r"\bSELECT\s+\*", upper):
        findings.append(
            {
                "rule": "NO_SELECT_STAR",
                "severity": "MEDIUM",
                "message": "Avoid SELECT *; list explicit columns to reduce scan cost and schema fragility.",
            }
        )
    if re.search(r"\bCROSS\s+JOIN\b", upper):
        findings.append(
            {
                "rule": "AVOID_CROSS_JOIN",
                "severity": "HIGH",
                "message": "CROSS JOIN detected; verify join intent to prevent Cartesian blow-up.",
            }
        )
    if re.search(r"\bFROM\s+FACT_ORDERS\b", upper) and "WHERE" not in upper:
        findings.append(
            {
                "rule": "MISSING_PARTITION_FILTER",
                "severity": "HIGH",
                "message": "Query reads fact_orders without a WHERE/partition filter (risk of full-table scan).",
            }
        )
    if re.search(r"\b(DELETE\s+FROM|UPDATE\s+\w+)\b", upper) and "WHERE" not in upper:
        findings.append(
            {
                "rule": "UNBOUNDED_DML",
                "severity": "CRITICAL",
                "message": "DELETE/UPDATE statement lacks a WHERE clause.",
            }
        )
    if "RAW_ORDERS" in upper and "ROW_NUMBER" not in upper and "QUALIFY" not in upper and "DISTINCT" not in upper:
        findings.append(
            {
                "rule": "MISSING_DEDUPLICATION",
                "severity": "MEDIUM",
                "message": "Staging query over raw_orders has no deduplication logic (ROW_NUMBER/QUALIFY/DISTINCT).",
            }
        )
    return findings


class DataOpsToolbox:
    """Safe toolbox operating against a local DataOps environment directory."""

    READ_ONLY_TOOLS: frozenset[str] = frozenset(
        {
            "list_incidents",
            "get_incident",
            "get_pipeline_runs",
            "inspect_lineage",
            "read_dq_metrics",
            "lint_sql_query",
            "search_runbooks",
        }
    )
    MUTATING_TOOLS: frozenset[str] = frozenset({"propose_backfill_dag", "propose_sql_patch"})

    def __init__(
        self,
        env_dir: Path,
        approval_callback: Callable[[str, dict[str, Any]], bool] | None = None,
    ) -> None:
        self.env_dir = env_dir
        self.approval_callback = approval_callback
        self._incidents = json.loads((env_dir / "incidents.json").read_text(encoding="utf-8"))
        self._runs = json.loads((env_dir / "pipeline_runs.json").read_text(encoding="utf-8"))
        self._lineage = json.loads((env_dir / "lineage.json").read_text(encoding="utf-8"))
        self._dq_metrics = json.loads((env_dir / "dq_metrics.json").read_text(encoding="utf-8"))
        self._runbooks = (env_dir / "runbooks.md").read_text(encoding="utf-8")

    def execute(self, tool_name: str, **kwargs: Any) -> ToolResult:
        if tool_name in self.READ_ONLY_TOOLS:
            handler = getattr(self, f"_tool_{tool_name}")
            return ToolResult(tool=tool_name, mutating=False, status="OK", data=handler(**kwargs))

        if tool_name in self.MUTATING_TOOLS:
            proposal = {
                "tool": tool_name,
                "parameters": kwargs,
                "note": "No live infrastructure mutation is executed by this demo; approval queues a signed action packet.",
            }
            if self.approval_callback is None:
                return ToolResult(
                    tool=tool_name,
                    mutating=True,
                    status="BLOCKED_PENDING_APPROVAL",
                    data=proposal,
                )
            approved = bool(self.approval_callback(tool_name, kwargs))
            return ToolResult(
                tool=tool_name,
                mutating=True,
                status="APPROVED" if approved else "DENIED",
                data=proposal,
            )

        return ToolResult(
            tool=tool_name,
            mutating=False,
            status="ERROR",
            data={"error": f"Unknown tool: {tool_name}"},
        )

    def _tool_list_incidents(self) -> dict[str, Any]:
        return {"incidents": self._incidents}

    def _tool_get_incident(self, incident_id: str) -> dict[str, Any]:
        for inc in self._incidents:
            if inc["incident_id"] == incident_id:
                return inc
        raise KeyError(f"Incident '{incident_id}' not found.")

    def _tool_get_pipeline_runs(self, dag_id: str) -> dict[str, Any]:
        return {"dag_id": dag_id, "runs": self._runs.get(dag_id, [])}

    def _tool_inspect_lineage(self, asset: str) -> dict[str, Any]:
        downstream: list[str] = []
        visited_down: set[str] = {asset}
        queue = deque([asset])
        while queue:
            node = queue.popleft()
            for nxt in self._lineage.get(node, []):
                if nxt not in visited_down:
                    visited_down.add(nxt)
                    downstream.append(nxt)
                    queue.append(nxt)

        upstream: list[str] = []
        visited_up: set[str] = {asset}
        queue = deque([asset])
        while queue:
            node = queue.popleft()
            for parent, children in self._lineage.items():
                if node in children and parent not in visited_up:
                    visited_up.add(parent)
                    upstream.append(parent)
                    queue.append(parent)

        return {"asset": asset, "upstream": upstream, "downstream": downstream}

    def _tool_read_dq_metrics(self, asset: str) -> dict[str, Any]:
        return {"asset": asset, "metrics": self._dq_metrics.get(asset, {})}

    def _tool_lint_sql_query(self, sql_file: str) -> dict[str, Any]:
        query_path = (self.env_dir / "queries" / sql_file).resolve()
        queries_root = (self.env_dir / "queries").resolve()
        if not str(query_path).startswith(str(queries_root)) or not query_path.is_file():
            return {"sql_file": sql_file, "findings": [], "warning": "Query file not found."}
        sql_text = query_path.read_text(encoding="utf-8")
        return {"sql_file": sql_file, "findings": lint_sql_text(sql_text)}

    def _tool_search_runbooks(self, keywords: list[str]) -> dict[str, Any]:
        sections = [s.strip() for s in self._runbooks.split("## ") if s.strip() and not s.startswith("# ")]
        matches: list[dict[str, Any]] = []
        lower_keys = [k.lower() for k in keywords]
        for section in sections:
            lower_sec = section.lower()
            score = sum(1 for kw in lower_keys if kw in lower_sec)
            if score > 0:
                title = section.splitlines()[0]
                matches.append({"title": title, "score": score, "content": f"## {section}"})
        matches.sort(key=lambda item: (-item["score"], item["title"]))
        return {"matches": matches[:2]}
