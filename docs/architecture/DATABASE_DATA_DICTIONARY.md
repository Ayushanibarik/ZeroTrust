# Database Schema & Data Dictionary — ZeroTrust Twin

- **Document ID:** `ZTT-DAT-001` | **Source:** [`infra/init.sql`](../infra/init.sql) | **Engine:** PostgreSQL 16 (optional locally; memory fallback active)

```mermaid
erDiagram
    duel_runs ||--o{ findings : "tracks"
    duel_runs ||--o{ battle_events : "hash-chains"

    duel_runs {
        uuid id PK
        text target_name
        text status
        double initial_max_cvss
        double current_max_cvss
        int exploits_proven
        int exploits_blocked
        int regressions_passed
        text prev_event_hash
        timestamptz started_at
        timestamptz finished_at
    }
    findings {
        text id PK
        uuid duel_id FK
        text cwe
        text title
        text severity
        double cvss
        text symbol
        text endpoint
        text state
        jsonb poc_evidence
        text patch_diff
        boolean regression_ok
    }
    battle_events {
        bigserial id PK
        uuid duel_id FK
        int seq
        text team
        text event_type
        jsonb payload
        text prev_hash
        text event_hash
        timestamptz created_at
    }
```

- **`duel_runs`:** Top-level arena execution state & CVSS reduction metrics.
- **`findings`:** One row per CWE (`ZT-001..ZT-006`) tracking lifecycle `discovered → proven → patched → verified`.
- **`battle_events`:** Append-only ledger linked with `SHA-256(prev_hash | seq | team | event_type | payload_json)` rooted at `GENESIS`.
