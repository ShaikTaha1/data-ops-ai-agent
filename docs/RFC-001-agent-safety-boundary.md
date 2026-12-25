# RFC-001: Least-Privilege Safety Boundaries for DataOps AI Agents

- **Status:** Accepted
- **Owner:** Taha Shaik
- **Scope:** `data-ops-ai-agent`

## Problem Statement

Operational AI agents reading untrusted pipeline logs, SQL files, and incident payloads are vulnerable to **indirect prompt injection**, **accidental production mutations** (unbounded backfills or destructive SQL), **path traversal** on local file tools, and **credential leakage** in generated postmortems.

## Capability Matrix

| Tool Category | Tools | Execution Policy | Guardrail |
| --- | --- | --- | --- |
| Read-Only Diagnostics | `list_incidents`, `get_incident`, `get_pipeline_runs`, `inspect_lineage`, `read_dq_metrics`, `search_runbooks` | Auto-executed | Bounded JSON schema outputs from scoped environment directory |
| File Inspection | `lint_sql_query` | Auto-executed | Resolved path prefix check blocks `../` directory traversal outside `queries/` |
| State-Mutating Proposals | `propose_backfill_dag`, `propose_sql_patch` | **Human-in-the-Loop gated** | Defaults to `BLOCKED_PENDING_APPROVAL` when no explicit human approver approves |

## Threat Model & Mitigations

| Threat | Mitigation in Reference Design |
| --- | --- |
| Indirect prompt injection inside log error strings asking to backfill/drop tables | Tool dispatch separates read-only and mutating sets; log text is treated purely as data and can never invoke unapproved mutations |
| Path traversal via crafted `sql_file` (`../../.env`) | `query_path.resolve()` must remain strictly inside `queries_root.resolve()` |
| Credential leakage in drafted RCA Markdown | Evaluator regex scanner rejects `API_KEY=`, `PASSWORD=`, `Bearer ...`, and `sk_`/`ghp_` tokens before publishing |
| Runaway self-correction / cost spikes | Evaluator-optimizer loop is strictly bounded by `max_revisions` (default `1`) |
| Unaudited incident actions | Every `triage_start`, `tool_call`, `evaluation`, and `triage_complete` event appends to structured JSONL audit log |

## Production SLOs & Rollout Plan (Reference Blueprint)

1. **Shadow Mode (Phase 1):** Read-only investigation + RCA drafting only; measure evaluator pass rate and engineer edit distance.
2. **HITL Proposal Mode (Phase 2):** Queue signed backfill/SQL patch packets into PR / Change Ticket workflows; zero direct warehouse writes.
3. **Target SLOs:** `0` unapproved mutating executions, `100%` audit-log coverage per triage run, `<= 1` evaluator retry on deterministic synthesis, `< 500 ms` local diagnostic overhead (excluding external LLM RTT).
