# API Specification — ZeroTrust Twin

- **Document ID:** `ZTT-API-001` | **Date:** `2026-12-26`

## Duel Engine (`http://127.0.0.1:4100`)
| Method & Path | Purpose |
|---|---|
| `GET /healthz` | Service health & Twin URL |
| `GET /api/state` | Full snapshot (`maxCvss`, `findings`, `graph`, `ledger`, `chainValid`, `stats`) |
| `POST /api/duel/start` | Resets Twin and runs autonomous Red-vs-Blue duel (`202 Accepted`) |
| `POST /api/reset` | Resets Twin to unpatched 6-CWE baseline |
| `POST /api/red/fire` | Manual PoC probe: `{ id: "ZT-001".."ZT-006", payload? }` |
| `WS /ws/duel` | Live snapshot & `ledger_event` push stream |

## NovaPay Ledger Twin (`http://127.0.0.1:4101`, Loopback Only)
| Method & Path | Vulnerability (When Unpatched) |
|---|---|
| `GET /api/invoices/:id` | `ZT-001` IDOR (`CWE-639`) |
| `GET /api/transactions/search?q=` | `ZT-002` Filter/SQL Injection (`CWE-89`) |
| `POST /api/wallet/refund` | `ZT-003` 8-way TOCTOU Race Condition (`CWE-362`) |
| `PATCH /api/users/me` → `GET /api/admin/vault` | `ZT-004` Mass Assignment → Admin Vault Chain (`CWE-915`) |
| `GET /api/receipts/render?note=` | `ZT-005` Reflected XSS (`CWE-79`) |
| `GET /api/exports/file?name=` | `ZT-006` Path Traversal (`CWE-22`) |
