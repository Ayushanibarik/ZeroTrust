# QA Plan & 3-Minute Live Showcase Runbook

- **Document ID:** `ZTT-QA-001` | **Date:** `2026-12-26`

## 3-Minute Showcase Script
1. **0:00–0:30:** Open `http://localhost:3100`. Point out **MAX CVSS 9.8**, 6 real CWEs, and **`$0 LOCAL`**.
2. **0:30–1:30:** Click **Start Autonomous Duel**. Watch the **Attack-Surface Graph** ignite **crimson** with pulsing exploit chains (including the 2-step **Mass Assignment → Admin Vault** breach and **8-way `$100` wallet double-spend**), then flip **emerald** one by one as Blue deploys patches, replays every exploit (`BLOCKED`), and passes regressions (`GREEN`) — dropping **MAX CVSS `9.8 → 0.0`**.
3. **1:30–2:15:** Open **Patch Diffs & PoC** → show exact HTTP evidence alongside unified `- / +` code diffs.
4. **2:15–3:00:** Open **Manual Red-Team PoC Tester** and click **Fire PoC** (`BLOCKED` after patch!) → finish on **Battle Ledger (`CHAIN VERIFIED`)**.

## Verification Matrix
- `duel.test.ts`: loops over **all 6 vulnerabilities** proving (1) unpatched exploit succeeds, (2) patched replay is blocked, and (3) legitimate business regression test passes, plus SHA-256 chain determinism.
- `tsc --noEmit` + `next build`: strict TypeScript zero-error production gate.
