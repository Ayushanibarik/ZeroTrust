# Product Requirements Document (PRD) — ZeroTrust Twin

- **Document ID:** `ZTT-PRD-001` | **Version:** `1.0` | **Date:** `2026-12-26`

## Problem Statement
Static scanners (SAST) drown engineers in false positives while missing **multi-step exploit chains** and **concurrency races (TOCTOU)**. Manual pentests happen once a year and don't prove that a patch preserves business functionality.

## Solution
**ZeroTrust Twin** runs an isolated digital twin (**NovaPay Ledger Twin**), executes **real HTTP Proof-of-Concept exploits** (zero false positives), chains vulnerabilities (`Mass Assignment → Admin Vault`), deploys **surgical code-level patches**, **replays the exact attack to confirm `BLOCKED`**, validates **business-logic regression tests stay green**, and signs every action into a **SHA-256 tamper-evident Battle Ledger**.

## Functional Requirements
| ID | Requirement | Status |
|---|---|---|
| `FR-01` | Loopback-only (`127.0.0.1:4101`) vulnerable microservice seeded with 6 realistic CWEs (`CWE-639`, `CWE-89`, `CWE-362`, `CWE-915`, `CWE-79`, `CWE-22`) | Implemented |
| `FR-02` | Interactive attack-surface graph linking Red Agent → Routes → Data Assets & exploit chains | Implemented |
| `FR-03` | Real executable HTTP PoC runner (including 8-way concurrent `Promise.all` race condition burst) | Implemented |
| `FR-04` | Multi-step exploit chain (`PATCH /api/users/me` role takeover → `GET /api/admin/vault`) | Implemented |
| `FR-05` | Surgical patch registry with unified code diff + replay block verification | Implemented |
| `FR-06` | Functional business-logic regression tests ensuring Blue never breaks happy paths | Implemented |
| `FR-07` | Interactive Manual Red-Team Firing Range (edit payload before & after Blue patches) | Implemented |
| `FR-08` | SHA-256 hash-chained Battle Ledger with live `chainValid` verification | Implemented |

## Non-Functional Requirements
- `NFR-01`: `$0` runtime cost, zero external API keys, zero credit card.
- `NFR-02`: Strict `127.0.0.1` loopback containment (`X-ZeroTrust-Twin: TRAINING_TWIN_ONLY`).
- `NFR-03`: Complete autonomous duel cycle finishes in `< 6 s` for live stage demos.
- `NFR-04`: `100%` of seeded exploits verified genuinely exploitable before patch and `0%` after patch.
