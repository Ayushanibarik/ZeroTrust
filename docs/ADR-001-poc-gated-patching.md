# ADR-001: PoC-Gated Patching (Zero False-Positive Remediation)

- **Document ID:** `ZTT-ADR-001` | **Status:** Accepted | **Date:** `2026-12-26`

## Decision
Only vulnerabilities **proven exploitable via a real executable HTTP Proof-of-Concept** against the live sandboxed Twin are queued for Blue Team patching. Every patch must simultaneously pass (1) **exact exploit replay blocked** and (2) **functional happy-path regression test**.

## Consequences
Eliminates noisy SAST alert fatigue and prevents "lazy blocking" patches that break real users.
