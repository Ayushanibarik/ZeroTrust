import { createHmac } from "node:crypto";
import type { ScanFindingRecord, ScanRecord } from "../infrastructure/scan-repository.js";

export interface KillChainStep {
  step: number;
  title: string;
  evidence: string;
}

export interface KillChain {
  id: string;
  title: string;
  severity: "high" | "critical";
  combinedCvss: number;
  steps: KillChainStep[];
  impact: string;
}

const WEAK_JWT_SECRETS = ["secret", "changeme", "123456", "password", "dev-secret", "jwt-secret"];

function b64url(input: string | Buffer): string {
  return Buffer.from(input).toString("base64").replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

export function forgeUnsignedJwt(payload: Record<string, unknown>): string {
  return `${b64url(JSON.stringify({ alg: "none", typ: "JWT" }))}.${b64url(JSON.stringify(payload))}.`;
}

export function forgeHs256Jwt(payload: Record<string, unknown>, secret: string): string {
  const head = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const body = b64url(JSON.stringify(payload));
  const sig = b64url(createHmac("sha256", secret).update(`${head}.${body}`).digest());
  return `${head}.${body}.${sig}`;
}

function isAllowedTarget(rawUrl: string): URL {
  let u: URL;
  try {
    u = new URL(rawUrl.trim());
  } catch {
    throw new Error("Invalid target URL");
  }
  if (!["http:", "https:"].includes(u.protocol)) {
    throw new Error("Only http:// and https:// targets are supported");
  }
  const host = u.hostname.toLowerCase();
  // Strict metadata / link-local SSRF protection
  if (host === "169.254.169.254" || host === "metadata.google.internal" || host.startsWith("169.254.")) {
    throw new Error("Cloud metadata endpoints are strictly blocked");
  }
  return u;
}

export function buildKillChains(findings: ScanFindingRecord[]): KillChain[] {
  const chains: KillChain[] = [];
  const has = (fn: (f: ScanFindingRecord) => boolean) => findings.find(fn);

  const authGap = has((f) => /auth|jwt|admin|unauthenticated|exposed/i.test(f.title));
  const dataLeak = has((f) => /leak|secret|cors|idor|sql|injection|traversal|file/i.test(f.title));
  const xss = has((f) => /xss|html|script/i.test(f.title));
  const cors = has((f) => /cors/i.test(f.title));
  const rateLimit = has((f) => /rate limit/i.test(f.title));

  if (authGap && dataLeak) {
    chains.push({
      id: "KC-AUTH-EXFIL",
      title: "Authentication Bypass → Sensitive Data Exfiltration",
      severity: "critical",
      combinedCvss: 9.6,
      impact: "An unauthenticated caller can bypass access controls and read confidential records or secrets.",
      steps: [
        { step: 1, title: authGap.title, evidence: authGap.location },
        { step: 2, title: dataLeak.title, evidence: dataLeak.location },
      ],
    });
  }

  if (cors && xss) {
    chains.push({
      id: "KC-CORS-XSS",
      title: "CORS Trust Abuse + Script Injection → Session Takeover",
      severity: "critical",
      combinedCvss: 9.1,
      impact: "Cross-origin scripts can read authenticated API responses from a victim browser session.",
      steps: [
        { step: 1, title: xss.title, evidence: xss.location },
        { step: 2, title: cors.title, evidence: cors.location },
      ],
    });
  }

  if (rateLimit && authGap) {
    chains.push({
      id: "KC-BRUTE-ADMIN",
      title: "Missing Rate Limit → Automated Credential / Token Enumeration",
      severity: "high",
      combinedCvss: 8.3,
      impact: "Attackers can automate high-speed brute-force or ID enumeration without throttling.",
      steps: [
        { step: 1, title: rateLimit.title, evidence: rateLimit.location },
        { step: 2, title: authGap.title, evidence: authGap.location },
      ],
    });
  }

  return chains;
}

export async function runDynamicTargetScan(params: {
  targetUrl: string;
  bearerToken?: string;
}): Promise<Omit<ScanRecord, "id" | "createdAt"> & { killChains: KillChain[] }> {
  const base = isAllowedTarget(params.targetUrl);
  const originBase = base.origin;
  const findings: ScanFindingRecord[] = [];
  const routesDiscovered = new Set<string>();
  const authHeaders: Record<string, string> = params.bearerToken
    ? { Authorization: `Bearer ${params.bearerToken}` }
    : {};

  // 1. Baseline probe + Security Headers + CORS Misconfiguration check
  const probeUrl = base.toString();
  const baseRes = await fetch(probeUrl, {
    headers: { Origin: "https://evil-attacker.example", ...authHeaders },
    signal: AbortSignal.timeout(5000),
  });
  routesDiscovered.add(`GET ${base.pathname || "/"}`);

  const acao = baseRes.headers.get("access-control-allow-origin");
  const acac = baseRes.headers.get("access-control-allow-credentials");
  if (acao === "https://evil-attacker.example" || (acao === "*" && acac === "true")) {
    findings.push({
      findingKey: "DYN-CORS-REFLECT",
      category: "runtime",
      title: "Permissive CORS origin reflection",
      severity: acac === "true" ? "critical" : "high",
      cvss: acac === "true" ? 8.8 : 7.2,
      location: originBase,
      description: `Server reflected untrusted Origin (ACAO: ${acao}, Credentials: ${acac ?? "false"}).`,
      evidence: `Origin: https://evil-attacker.example -> ACAO: ${acao}`,
      remediation: "Validate Origin against an explicit allowlist of trusted frontend domains.",
      cwe: "CWE-942",
    });
  }

  const missingHeaders: string[] = [];
  if (!baseRes.headers.get("x-content-type-options")) missingHeaders.push("X-Content-Type-Options");
  if (!baseRes.headers.get("x-frame-options") && !baseRes.headers.get("content-security-policy")) {
    missingHeaders.push("X-Frame-Options / CSP");
  }
  if (missingHeaders.length) {
    findings.push({
      findingKey: "DYN-SEC-HEADERS",
      category: "runtime",
      title: "Missing browser security headers",
      severity: "low",
      cvss: 3.7,
      location: originBase,
      description: `Response omitted recommended defensive headers: ${missingHeaders.join(", ")}.`,
      evidence: `Missing: ${missingHeaders.join(", ")}`,
      remediation: "Set X-Content-Type-Options: nosniff, X-Frame-Options: DENY, and Content-Security-Policy.",
      cwe: "CWE-693",
    });
  }

  // 2. Sensitive / Unauthenticated Endpoint Discovery
  const sensitivePaths = ["/api/admin/vault", "/.env", "/actuator/env", "/metrics", "/swagger.json", "/api/users/me"];
  for (const p of sensitivePaths) {
    try {
      const r = await fetch(`${originBase}${p}`, { headers: authHeaders, signal: AbortSignal.timeout(2500) });
      if (r.status === 200) {
        routesDiscovered.add(`GET ${p}`);
        const text = (await r.text()).slice(0, 200);
        if (/(secret|key|password|vault|token|openapi|swagger)/i.test(text) || p === "/.env") {
          findings.push({
            findingKey: `DYN-EXPOSED-${p}`,
            category: "runtime",
            title: `Sensitive endpoint accessible (${p})`,
            severity: p.includes("admin") || p.includes("env") ? "critical" : "medium",
            cvss: p.includes("admin") || p.includes("env") ? 9.1 : 5.8,
            location: `GET ${p}`,
            description: `Endpoint ${p} returned HTTP 200 with sensitive operational or secret-like content.`,
            evidence: text.slice(0, 140),
            remediation: "Enforce strict authentication/RBAC and remove debug/env files from web roots.",
            cwe: "CWE-200",
          });
        }
      }
    } catch {
      // ignore unreachable path
    }
  }

  // 3. JWT Security Probe (alg:none & weak HS256 secret checks against /api/admin/vault or base path)
  const jwtTargets = ["/api/admin/vault", base.pathname || "/"];
  for (const jt of jwtTargets) {
    const unsigned = forgeUnsignedJwt({ sub: "probe", role: "admin" });
    try {
      const rNone = await fetch(`${originBase}${jt}`, {
        headers: { Authorization: `Bearer ${unsigned}` },
        signal: AbortSignal.timeout(2000),
      });
      if (rNone.status === 200 && jt.includes("admin")) {
        findings.push({
          findingKey: `DYN-JWT-NONE-${jt}`,
          category: "runtime",
          title: "Unsigned JWT (alg:none) accepted",
          severity: "critical",
          cvss: 9.8,
          location: `GET ${jt}`,
          description: "Endpoint accepted an unsigned JWT with alg=none and elevated role claim.",
          evidence: `Authorization: Bearer ${unsigned.slice(0, 48)}... -> 200 OK`,
          remediation: "Reject alg=none tokens and enforce an explicit allowed signature algorithm list.",
          cwe: "CWE-347",
        });
      }
      for (const secret of WEAK_JWT_SECRETS.slice(0, 3)) {
        const forged = forgeHs256Jwt({ sub: "probe", role: "admin" }, secret);
        const rWeak = await fetch(`${originBase}${jt}`, {
          headers: { Authorization: `Bearer ${forged}` },
          signal: AbortSignal.timeout(1500),
        });
        if (rWeak.status === 200 && jt.includes("admin")) {
          findings.push({
            findingKey: `DYN-JWT-WEAK-${jt}`,
            category: "runtime",
            title: "Weak JWT signing secret detected",
            severity: "critical",
            cvss: 9.4,
            location: `GET ${jt}`,
            description: `Endpoint accepted an admin JWT signed with common weak secret "${secret}".`,
            evidence: `HS256 secret="${secret}" -> 200 OK`,
            remediation: "Rotate to a high-entropy >= 256-bit secret managed in a vault.",
            cwe: "CWE-798",
          });
          break;
        }
      }
    } catch {
      // ignore
    }
  }

  // 4. Rate-Limit Burst Check (10 rapid parallel requests)
  try {
    const burst = await Promise.all(
      Array.from({ length: 10 }, () =>
        fetch(probeUrl, { headers: authHeaders, signal: AbortSignal.timeout(2500) }).then((r) => r.status),
      ),
    );
    if (!burst.includes(429)) {
      findings.push({
        findingKey: "DYN-NO-RATELIMIT",
        category: "runtime",
        title: "No rate limiting detected on burst traffic",
        severity: "medium",
        cvss: 5.3,
        location: probeUrl,
        description: "10 concurrent rapid requests all completed without HTTP 429 throttling.",
        evidence: `Statuses: [${burst.join(", ")}]`,
        remediation: "Add sliding-window or token-bucket rate limiting on public and auth endpoints.",
        cwe: "CWE-770",
      });
    }
  } catch {
    // ignore
  }

  findings.sort((a, b) => b.cvss - a.cvss);
  const killChains = buildKillChains(findings);
  const maxCvss = Math.max(
    findings.length ? Math.max(...findings.map((f) => f.cvss)) : 0,
    killChains.length ? Math.max(...killChains.map((k) => k.combinedCvss)) : 0,
  );

  return {
    sourceType: "dynamic",
    targetName: base.host,
    status: "completed",
    maxCvss,
    totalFindings: findings.length,
    criticalCount: findings.filter((f) => f.severity === "critical").length,
    highCount: findings.filter((f) => f.severity === "high").length,
    routesDiscovered: [...routesDiscovered],
    dependenciesChecked: 0,
    findings,
    killChains,
  };
}
