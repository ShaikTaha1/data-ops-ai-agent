"""CLI entrypoint for the DataOps incident triage AI agent."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .loop import TriageAgent
from .tools import DataOpsToolbox


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dataops-agent",
        description="Inspect data pipeline incidents using a transparent tool-calling loop with HITL approval.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    list_cmd = sub.add_parser("list", help="List available sample incidents.")
    list_cmd.add_argument("--env-dir", type=Path, default=Path("sample_env"))

    triage_cmd = sub.add_parser("triage", help="Run RCA triage for an incident.")
    triage_cmd.add_argument("--incident", required=True, help="Incident ID (e.g., INC-101).")
    triage_cmd.add_argument("--env-dir", type=Path, default=Path("sample_env"))
    triage_cmd.add_argument("--audit-log", type=Path, default=Path("artifacts/audit.jsonl"))
    triage_cmd.add_argument(
        "--approve",
        action="store_true",
        help="Explicitly approve the gated remediation proposal packet.",
    )
    triage_cmd.add_argument("--json", action="store_true", help="Print structured JSON result.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "list":
        toolbox = DataOpsToolbox(args.env_dir)
        incidents = toolbox.execute("list_incidents").data["incidents"]
        for inc in incidents:
            print(f"{inc['incident_id']}  [{inc['severity']}]  {inc['target_asset']} — {inc['summary']}")
        return 0

    if args.command == "triage":
        approver = (lambda _tool, _params: True) if args.approve else None
        agent = TriageAgent(env_dir=args.env_dir, approval_callback=approver)
        result = agent.triage(args.incident, audit_log_path=args.audit_log)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print(result["report_markdown"])
            print(
                f"--- Evaluator: passed={result['evaluation']['passed']} "
                f"score={result['evaluation']['score']} | Proposal={result['proposal_status']} "
                f"| Audit events={result['audit_events']} ---"
            )
        return 0 if result["evaluation"]["passed"] else 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
