# ZeroTrust Twin — Master Documentation Portal

| Field | Value |
|---|---|
| **Document ID** | `ZTT-DOC-000` |
| **Version** | `v0.1.0` |
| **Cost / Licensing** | **`$0` · 100% Local · Zero Credit Card · Zero External API Keys** |
| **Classification** | Internal — Engineering, AppSec, Legal & Showcase |
| **Last Updated** | `2026-12-26` |

## Documentation Index
| ID | Document | Summary |
|---|---|---|
| `ZTT-PRD-001` | [PRD.md](product/PRD.md) | Vision, personas, `FR-01..08`, `NFR-01..04`, zero-false-positive KPI |
| `ZTT-ARC-001` | [SYSTEM_ARCHITECTURE.md](architecture/SYSTEM_ARCHITECTURE.md) | C4 diagram, Red-vs-Blue sequence diagram, patch/replay loop |
| `ZTT-ADR-001` | [ADR-001-poc-gated-patching.md](adr/ADR-001-poc-gated-patching.md) | Why only PoC-proven exploits enter Blue's patch queue |
| `ZTT-DAT-001` | [DATABASE_DATA_DICTIONARY.md](architecture/DATABASE_DATA_DICTIONARY.md) | ERD & PostgreSQL 16 schema (`duel_runs`, `findings`, `battle_events`) |
| `ZTT-API-001` | [API_SPECIFICATION.md](api/API_SPECIFICATION.md) | Duel Engine (`:4100`) & NovaPay Twin (`:4101`) REST + WS specs |
| `ZTT-SEC-001` | [CONTAINMENT_AND_THREAT_MODEL.md](security/CONTAINMENT_AND_THREAT_MODEL.md) | Strict `127.0.0.1` containment, ethics/safety policy, STRIDE matrix |
| `ZTT-QA-001` | [QA_AND_SHOWCASE_RUNBOOK.md](operations/QA_AND_SHOWCASE_RUNBOOK.md) | Test plan, 3-minute live demo script, judge Q&A |
| `ZTT-GOV-001` | [RACI_GLOSSARY_CHANGELOG.md](product/RACI_GLOSSARY_CHANGELOG.md) | RACI matrix, security glossary & SemVer changelog |
