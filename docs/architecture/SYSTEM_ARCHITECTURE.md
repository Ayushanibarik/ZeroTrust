# System Architecture — ZeroTrust Twin

- **Document ID:** `ZTT-ARC-001` | **Version:** `1.0` | **Date:** `2026-12-26`

```mermaid
flowchart LR
    UI["Cyber Range UI (Next.js :3100)"] <-->|"REST + WS /ws/duel"| Engine["Duel Engine (Fastify :4100)"]
    Engine -->|"Real HTTP PoCs & 8-way Race Burst"| Twin["NovaPay Twin (127.0.0.1:4101)"]
    Engine -->|"Surgical Patch Toggle + Regression"| Twin
    Engine --> Graph["Attack-Surface Graph & CWE Catalog"]
    Engine --> Ledger["SHA-256 Battle Ledger"]
```

## Autonomous Duel Lifecycle
```mermaid
sequenceDiagram
    actor User as Judge / Operator
    participant Engine as Duel Engine (:4100)
    participant Twin as NovaPay Twin (:4101)
    participant UI as Cyber Range (:3100)

    User->>Engine: POST /api/duel/start
    Engine->>Twin: reset() (6 unpatched CWEs)
    loop Each Finding (ZT-001..ZT-006)
        Engine->>Twin: Red PoC HTTP attack (real TCP)
        Twin-->>Engine: 200 OK leak / negative balance / admin vault
        Engine-->>UI: WS snapshot (node crimson, edge pulsing)
    end
    loop Only Proven Findings
        Engine->>Twin: Blue setPatch(id, true)
        Engine->>Twin: Replay exact Red PoC
        Twin-->>Engine: 403 / 400 / parameterized / balance >= 0
        Engine->>Twin: Run business regression test
        Twin-->>Engine: 200 OK legitimate flow intact
        Engine-->>UI: WS snapshot (node emerald, CVSS -> 0.0)
    end
```
