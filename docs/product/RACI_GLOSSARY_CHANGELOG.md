# Governance — RACI Matrix, Glossary & Changelog

- **Document ID:** `ZTT-GOV-001` | **Date:** `2026-12-26`

## RACI
| Activity | Founder | Eng | AppSec | QA |
|---|:---:|:---:|:---:|:---:|
| Scope & containment approval | **A** | C | C | I |
| Twin & duel engine code | I | **A/R** | C | C |
| Exploit ethics & CWE accuracy | I | C | **A/R** | C |
| PoC + regression verification | I | C | C | **A/R** |

## Glossary
- **IDOR (`CWE-639`):** Insecure Direct Object Reference — missing ownership check on resource IDs.
- **Mass Assignment (`CWE-915`):** Binding untrusted JSON keys (`role`, `balance`) directly to domain objects.
- **TOCTOU (`CWE-362`):** Time-of-Check to Time-of-Use race condition enabling concurrent double-spends.
- **CVSS:** Common Vulnerability Scoring System (`0.0`–`10.0`).
- **PoC:** Proof of Concept executable request proving real exploitability.

## Changelog
- **`v0.1.0` (2026-12-26):** Initial release — loopback NovaPay Ledger Twin (6 real CWEs), autonomous Red/Blue Duel Engine, manual PoC firing range, SHA-256 Battle Ledger, Next.js split-screen Cyber Range UI, CI workflow, and MNC docs suite.
