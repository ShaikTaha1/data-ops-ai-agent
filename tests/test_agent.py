"""Unit and end-to-end tests for the DataOps AI agent."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from dataops_agent.evaluator import evaluate_rca_report
from dataops_agent.llm import DeterministicMockBackend
from dataops_agent.loop import TriageAgent
from dataops_agent.tools import lint_sql_text

ENV_DIR = Path(__file__).resolve().parent.parent / "sample_env"


class _FlakyOnceBackend:
    """Test helper that omits required sections on attempt 1 and fixes them after feedback."""

    name = "flaky-test-backend"

    def __init__(self) -> None:
        self.calls = 0
        self._good = DeterministicMockBackend()

    def draft_rca(self, context: dict[str, Any], revision_feedback: list[str] | None = None) -> str:
        self.calls += 1
        if self.calls == 1:
            return "Incomplete draft without details."
        return self._good.draft_rca(context, revision_feedback=revision_feedback)


class TestSqlLinter(unittest.TestCase):
    def test_detects_select_star_cross_join_and_missing_filter(self) -> None:
        rules = {f["rule"] for f in lint_sql_text("SELECT * FROM fact_orders CROSS JOIN dim_customer;")}
        self.assertIn("NO_SELECT_STAR", rules)
        self.assertIn("AVOID_CROSS_JOIN", rules)
        self.assertIn("MISSING_PARTITION_FILTER", rules)

    def test_clean_query_has_no_findings(self) -> None:
        sql = "SELECT order_id, gross_amount FROM fact_orders WHERE date_key = '2026-12-01';"
        self.assertEqual(lint_sql_text(sql), [])


class TestEvaluator(unittest.TestCase):
    def test_flags_secret_like_token(self) -> None:
        fake_secret = "sk_" + "A" * 20
        report = (
            "INC-101 Root Cause: replay caused 14 duplicate rows. "
            f"Downstream impact on bi_exec_dashboard. Verification: 0 duplicates. token={fake_secret}"
        )
        result = evaluate_rca_report(report, "INC-101")
        self.assertFalse(result.passed)
        self.assertFalse(result.checks["no_secret_leak"])


class TestTriageAgent(unittest.TestCase):
    def test_default_mode_blocks_mutating_proposals_and_writes_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit_path = Path(tmp) / "audit.jsonl"
            agent = TriageAgent(env_dir=ENV_DIR, backend=DeterministicMockBackend())
            result = agent.triage("INC-101", audit_log_path=audit_path)

            self.assertEqual(result["proposal_status"], "BLOCKED_PENDING_APPROVAL")
            self.assertTrue(result["evaluation"]["passed"])
            self.assertEqual(result["evaluation"]["score"], 1.0)
            self.assertIn("mart_daily_revenue", result["report_markdown"])
            self.assertIn("bi_exec_dashboard", result["report_markdown"])

            events = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
            self.assertTrue(any(e["event"] == "tool_call" and e["status"] == "BLOCKED_PENDING_APPROVAL" for e in events))

    def test_explicit_approval_allows_proposal_packet(self) -> None:
        agent = TriageAgent(
            env_dir=ENV_DIR,
            backend=DeterministicMockBackend(),
            approval_callback=lambda _tool, _args: True,
        )
        result = agent.triage("INC-103")
        self.assertEqual(result["proposal_status"], "APPROVED")
        self.assertEqual(result["proposal_tool"], "propose_sql_patch")
        self.assertIn("AVOID_CROSS_JOIN", result["report_markdown"])

    def test_evaluator_optimizer_triggers_revision_pass(self) -> None:
        backend = _FlakyOnceBackend()
        agent = TriageAgent(env_dir=ENV_DIR, backend=backend, max_revisions=1)
        result = agent.triage("INC-102")
        self.assertEqual(backend.calls, 2)
        self.assertTrue(result["evaluation"]["passed"])
        self.assertIn("contact_email", result["report_markdown"])


if __name__ == "__main__":
    unittest.main()
