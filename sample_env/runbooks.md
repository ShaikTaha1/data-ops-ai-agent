# DataOps Runbooks

## RB-01: Duplicate Keys After Batch Replay
- **Symptom:** Uniqueness DQ gate fails in `stg_orders` or downstream `mart_daily_revenue` after retry/replay.
- **Action:** Enforce `QUALIFY ROW_NUMBER() OVER (PARTITION BY order_id ORDER BY updated_at DESC) = 1` in staging before `MERGE INTO`, then queue a targeted backfill DAG run for the impacted partition date.
- **Verification:** Confirm `duplicate_order_ids == 0` and row count matches 7-day baseline before clearing SLA alert.

## RB-02: Schema Drift / Renamed Upstream Column
- **Symptom:** Sudden row-count drop or 100% null required column paired with newly added column (e.g., `contact_email`).
- **Action:** Coordinate with upstream producer, add a backward-compatible `COALESCE(contact_email, email)` mapping in staging, and replay the affected partition. Never silently disable NOT NULL checks.
- **Verification:** Confirm null rate returns to < 1% and `dim_customer` row count recovers near 7-day average.

## RB-03: Full-Table Scan / Warehouse Cost Spike
- **Symptom:** Bytes scanned exceeds budget threshold; `SELECT *` or missing partition/date filter on `fact_orders`.
- **Action:** Replace `SELECT *` with explicit needed columns and add a bounded `WHERE order_date >= ...` partition filter.
- **Verification:** Re-check query profile to confirm partition pruning > 80% and bytes scanned <= 5.0 GB.
