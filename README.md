# ZeroTrust Twin — Autonomous Red-vs-Blue Security Digital Twin

**100% Free · 100% Local · Zero Credit Card · Zero Paid API Keys.**

ZeroTrust Twin runs a real, isolated, loopback-only vulnerable microservice (**NovaPay Ledger Twin**), builds its **live attack-surface graph**, unleashes an **autonomous Red Team agent** that **proves real exploitability with executable HTTP PoCs** (IDOR, SQLi, 8-way race condition double-spend, mass-assignment privesc, reflected XSS, path traversal — plus multi-step exploit chaining!), and dispatches an **autonomous Blue Team agent** to apply surgical code-level patches, replay Red's exact exploits to confirm they fail, verify legitimate business-logic regressions stay green, and record everything in a **SHA-256 tamper-evident Battle Ledger**.

## Quick Start (Zero Cost, Zero Keys)
```bash
# 1. Start the Duel Engine + Sandboxed NovaPay Twin (:4100 + :4101)
cd services/duel-engine
pnpm install
pnpm dev

# 2. Start the Cyber Range Command Center (:3100)
cd services/web
pnpm install
pnpm dev
```
Open **`http://localhost:3100`** → click **Start Autonomous Duel**!

> [!CAUTION]
> **Strict Containment:** NovaPay Ledger Twin binds strictly to `127.0.0.1` (`TRAINING_TWIN_ONLY`), uses fake synthetic data, and never touches external networks or real secrets.

## Verification
```bash
cd services/duel-engine && pnpm typecheck && pnpm test
cd services/web && pnpm typecheck && pnpm build
```

## Enterprise Documentation Suite
Full MNC-grade docs (PRD, Architecture, Attack Graph & Sequence Diagrams, ADRs, Schema Dictionary, API Spec, STRIDE Threat Model, Legal/Containment Policy, QA Plan, Runbook, RACI, Glossary) live in **[`docs/INDEX.md`](docs/INDEX.md)**.
