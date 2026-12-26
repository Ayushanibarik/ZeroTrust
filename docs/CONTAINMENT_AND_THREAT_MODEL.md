# Containment Policy, Safety Ethics & STRIDE Threat Model

- **Document ID:** `ZTT-SEC-001` | **Date:** `2026-12-26`

## Mandatory Ethical & Containment Boundaries
1. **Loopback Binding Only:** `arena-target.ts` binds explicitly to `127.0.0.1` (never `0.0.0.0`).
2. **Synthetic Data Only:** All names, balances, IBANs, secrets (`FAKE_TWIN_SECRET_991`), and API keys (`FAKE-VAULT-MASTER-TOKEN-7741`) are 100% fictitious.
3. **Explicit Identification:** Every Twin response carries `X-ZeroTrust-Twin: TRAINING_TWIN_ONLY`.
4. **No External Scanning:** Red Team targets **only** `twin.url` (`http://127.0.0.1:4101`).

## STRIDE Controls
| Threat | Mitigation |
|---|---|
| **Accidental network exposure** | Explicit `server.listen(port, "127.0.0.1")` bind |
| **Tampered battle logs** | SHA-256 `GENESIS`-rooted `battle_events` chain verified on every snapshot |
| **Unbounded request body DoS** | `readJsonBody` destroys socket above `64 KB` |
| **External tool misuse** | Hardcoded endpoint catalog; zero arbitrary URL SSRF |
