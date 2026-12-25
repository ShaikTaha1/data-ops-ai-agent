# DataOps AI Agent — Pipeline Incident Triage

[![CI](https://github.com/ShaikTaha1/data-ops-ai-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/ShaikTaha1/data-ops-ai-agent/actions)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Architecture](https://img.shields.io/badge/Design-Tool--Calling%20%2B%20HITL-0F766E?style=flat-square)
![Dependencies](https://img.shields.io/badge/Runtime%20Deps-Zero-success?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)

A transparent, framework-free Python AI agent for **data pipeline incident triage, lineage impact analysis, and SQL diagnostics**. Built with **human-in-the-loop (HITL) approval gates** before any mutating remediation proposal, an **evaluator-optimizer quality pass**, and a **JSONL audit trail**—running completely offline by default with a pluggable OpenAI-compatible backend.

## How the Agent Loop Works

```mermaid
sequenceDiagram
    participant U as Data Engineer
    participant A as TriageAgent Loop
    participant T as Read-Only Tools
    participant G as HITL Approval Gate
    participant E as Evaluator-Optimizer
    participant L as Audit Log (JSONL)

    U->>A: triage --incident INC-101
    A->>T: get_incident / get_pipeline_runs / inspect_lineage
    T-->>A: Metrics, failed jobs, downstream tables
    A->>T: read_dq_metrics / lint_sql_query / search_runbooks
    T-->>A: Root-cause evidence & SQL findings
    A->>A: Draft RCA & remediation plan
    A->>E: Evaluate draft against 6-point rubric
    E-->>A: PASS or targeted revision feedback
    A->>G: Propose mutating action (backfill DAG / SQL patch)
    alt Approved by human
        G-->>A: APPROVED (queued action packet written)
    else Default safe mode / denied
        G-->>A: BLOCKED_PENDING_APPROVAL
    end
    A->>L: Persist full structured trace
    A-->>U: Final RCA report + pending approval summary
```

## Key Features

- **Transparent Python Tool-Calling Loop (`dataops_agent/loop.py`):** No black-box orchestration framework—every reasoning step, tool call, observation, evaluator score, and approval check is explicitly traceable.
- **Read-Only vs. Gated Mutating Tools (`dataops_agent/tools.py`):**
  - *Read-only (auto-executed):* `list_incidents`, `get_incident`, `get_pipeline_runs`, `inspect_lineage`, `read_dq_metrics`, `lint_sql_query`, `search_runbooks`.
  - *Mutating (strictly HITL-gated):* `propose_backfill_dag`, `propose_sql_patch`. Mutating actions **never** execute automatically; without explicit approval (`--approve` or interactive `y` / callback), they emit a `BLOCKED_PENDING_APPROVAL` packet.
- **SQL Anti-Pattern Linter:** Flags `SELECT *`, missing partition/date filters on large fact tables, `DELETE`/`UPDATE` without `WHERE`, and risky `CROSS JOIN` usage.
- **Evaluator-Optimizer Quality Gate (`dataops_agent/evaluator.py`):** Scores drafted RCA reports on 6 explicit criteria (incident ID cited, quantitative evidence cited, upstream/downstream blast radius, root cause identified, remediation + verification steps included, zero secret/PII leakage) and executes a bounded revision pass when a check fails.
- **Pluggable Backend (`dataops_agent/llm.py`):** Defaults to `DeterministicMockBackend` (zero API keys needed, reproducible CI & demos) and optionally activates `OpenAICompatibleBackend` via environment variables (`DATAOPS_LLM_BASE_URL`, `DATAOPS_LLM_API_KEY`, `DATAOPS_LLM_MODEL`) using only Python stdlib `urllib.request`.
- **Full Auditability:** Writes every tool invocation, evaluation verdict, and approval state to `artifacts/audit.jsonl`.

## Quick Start

```bash
# List sample pipeline incidents
python3 -m dataops_agent.cli list

# Run safe read-only triage (mutating proposals stay blocked pending approval)
python3 -m dataops_agent.cli triage --incident INC-101

# Triage a SQL performance incident
python3 -m dataops_agent.cli triage --incident INC-103

# Approve the proposed remediation packet explicitly
python3 -m dataops_agent.cli triage --incident INC-101 --approve

# Run the automated test suite (unittest or pytest)
python3 -m unittest discover -s tests -v
```

## Design RFC & Security Verification

<p align="center">
  <img src="./assets/agent-safety-flow.svg" alt="DataOps AI Agent Defense-in-Depth and HITL Safety Boundary" width="100%" />
</p>

- **Safety RFC:** [`docs/RFC-001-agent-safety-boundary.md`](docs/RFC-001-agent-safety-boundary.md) — threat model, least-privilege capability matrix, indirect prompt-injection mitigations, evaluator retry bounds, and phased rollout SLOs.
- **Adversarial & Boundary Tests:** [`tests/test_security_boundaries.py`](tests/test_security_boundaries.py) — verifies:
  - Directory traversal (`../../README.md`) is blocked in `lint_sql_query`.
  - Indirect prompt-injection text inside pipeline error logs cannot bypass `BLOCKED_PENDING_APPROVAL`.
  - Explicit human denial marks proposals `DENIED` and records the decision in the JSONL audit log.
  - Evaluator redaction guard rejects `API_KEY=`, `PASSWORD=`, `Bearer`, and token-shaped leaks.

## Sample Incidents Included

| Incident | Severity | Scenario |
| --- | --- | --- |
| `INC-101` | `HIGH` | `mart_daily_revenue` SLA breach caused by duplicate `order_id` keys after batch replay in `stg_orders` |
| `INC-102` | `CRITICAL` | `dim_customer` row-count drop caused by upstream schema drift (`email` renamed to `contact_email`) |
| `INC-103` | `MEDIUM` | Warehouse credit spike from `mart_monthly_orders.sql` performing `SELECT *` full-table scan without partition filter |

## Repository Structure

```text
data-ops-ai-agent/
├── .github/workflows/ci.yml    # Automated CI running tests + CLI smoke checks
├── .env.example                # Optional LLM env configuration (no secrets committed)
├── dataops_agent/
│   ├── cli.py                  # CLI entrypoint (`list`, `triage`)
│   ├── evaluator.py            # 6-point RCA quality rubric & secret-leak scanner
│   ├── llm.py                  # Offline deterministic + optional OpenAI-compatible backend
│   ├── loop.py                 # Transparent tool-calling + HITL + audit loop
│   └── tools.py                # Read-only DataOps tools & gated mutation proposals
├── sample_env/                 # Sample incidents, run logs, lineage graph, DQ metrics, runbooks, SQL
├── tests/test_agent.py         # Unit & end-to-end integration tests
├── LICENSE
└── pyproject.toml
```

## Production Deployment & Governance

- **Container:** [`Dockerfile`](Dockerfile) — slim Python 3.12 image running as a non-root user.
- **Governance:** [`SECURITY.md`](SECURITY.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md)

## Author

**Taha Shaik** — Data Engineer & AI Agents Builder  
[LinkedIn](https://www.linkedin.com/in/shaiktaha) · [GitHub](https://github.com/ShaikTaha1)
