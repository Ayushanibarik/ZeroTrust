import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import type { ScanFindingRecord, ScanRecord } from "../infrastructure/scan-repository.js";

const execFileAsync = promisify(execFile);

const SKIP_DIRS = new Set(["node_modules", ".git", ".next", "dist", "build", ".venv", "__pycache__", "coverage", "graphify-out"]);
const CODE_EXTS = new Set([".ts", ".tsx", ".js", ".mjs", ".cjs", ".py"]);
const GITHUB_URL_RE = /^https:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/;

interface SastRule {
  key: string;
  cwe: string;
  title: string;
  severity: ScanFindingRecord["severity"];
  cvss: number;
  pattern: RegExp;
  description: string;
  remediation: string;
}

const SAST_RULES: SastRule[] = [
  {
    key: "SAST-SQLI",
    cwe: "CWE-89",
    title: "Potential SQL string interpolation",
    severity: "critical",
    cvss: 9.1,
    pattern: /(?:SELECT|INSERT|UPDATE|DELETE)\b[^`"\n]*\$\{[^}]+\}/i,
    description: "SQL statement appears to interpolate a template variable directly instead of using parameterized queries.",
    remediation: "Use parameterized placeholders ($1, $2 or ORM query builders) so user input is never parsed as SQL.",
  },
  {
    key: "SAST-XSS",
    cwe: "CWE-79",
    title: "Unsafe HTML rendering sink",
    severity: "high",
    cvss: 7.4,
    pattern: /(?:\bdangerouslySetInnerHTML\b|\.innerHTML\s*=)/,
    description: "Direct HTML injection sink can execute attacker-controlled scripts if input is unescaped.",
    remediation: "Render plain text via framework bindings or sanitize with DOMPurify before rendering.",
  },
  {
    key: "SAST-CMDI",
    cwe: "CWE-78",
    title: "Dynamic shell execution pattern",
    severity: "critical",
    cvss: 9.0,
    pattern: /\b(execSync\(|child_process\.exec\(|subprocess\.(?:run|Popen)\([^)]*shell\s*=\s*True)/,
    description: "Shell command execution with shell=True or string command lines risks command injection.",
    remediation: "Use execFile / subprocess without shell=True and pass arguments as a fixed array.",
  },
  {
    key: "SAST-EVAL",
    cwe: "CWE-95",
    title: "Dynamic code evaluation (eval / new Function)",
    severity: "high",
    cvss: 8.2,
    pattern: /\b(eval\s*\(|new\s+Function\s*\()/,
    description: "Evaluating strings as code enables arbitrary execution if any operand is user-influenced.",
    remediation: "Replace dynamic evaluation with explicit JSON parsing or safe lookup maps.",
  },
  {
    key: "SAST-SECRET",
    cwe: "CWE-798",
    title: "Possible hardcoded credential or token",
    severity: "high",
    cvss: 7.9,
    pattern: /(?:sk_live_|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)/,
    description: "Static credential or private key literal detected inside source code.",
    remediation: "Move secrets into environment variables or a secret manager and rotate the exposed key immediately.",
  },
  {
    key: "SAST-CRYPTO",
    cwe: "CWE-327",
    title: "Weak hash algorithm (MD5 / SHA-1)",
    severity: "medium",
    cvss: 5.9,
    pattern: /createHash\(['"](?:md5|sha1)['"]\)|hashlib\.(?:md5|sha1)\(/i,
    description: "MD5/SHA-1 is cryptographically broken for signatures, integrity, or password storage.",
    remediation: "Use Argon2id for passwords and SHA-256/SHA-512 for integrity digests.",
  },
  {
    key: "SAST-SSRF",
    cwe: "CWE-918",
    title: "Unvalidated outbound URL from request input",
    severity: "high",
    cvss: 8.0,
    pattern: /\bfetch\(\s*(?:req\.(?:query|body|params)|request\.(?:args|json))/,
    description: "Outbound HTTP request appears to use a URL taken directly from incoming request parameters.",
    remediation: "Validate URLs against an explicit domain allowlist and block private/metadata IP ranges.",
  },
];

async function collectFiles(rootDir: string, maxFiles = 350): Promise<string[]> {
  const results: string[] = [];
  async function walk(dir: string): Promise<void> {
    if (results.length >= maxFiles) return;
    const entries = await fs.readdir(dir, { withFileTypes: true }).catch(() => []);
    for (const ent of entries) {
      if (results.length >= maxFiles) break;
      if (SKIP_DIRS.has(ent.name)) continue;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        await walk(full);
      } else if (ent.isFile()) {
        results.push(full);
      }
    }
  }
  await walk(rootDir);
  return results;
}

function cleanSemver(raw: string): string | null {
  const m = /(\d+\.\d+\.\d+)/.exec(raw);
  return m ? m[1] : null;
}

function compareSemver(a: string, b: string): number {
  const pa = a.split(".").map(Number);
  const pb = b.split(".").map(Number);
  for (let i = 0; i < 3; i++) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

interface OsvVuln {
  id: string;
  affected?: Array<{
    package?: { name?: string; ecosystem?: string };
    ranges?: Array<{ events?: Array<{ fixed?: string }> }>;
  }>;
}

export function pickFixedVersion(
  currentVersion: string,
  vulns: OsvVuln[],
  pkgName: string,
  ecosystem: "npm" | "PyPI",
): string | null {
  const curMajor = Number(currentVersion.split(".")[0]);
  const candidates = new Set<string>();
  const lowerPkg = pkgName.toLowerCase();

  for (const v of vulns) {
    for (const a of v.affected ?? []) {
      const aName = a.package?.name?.toLowerCase();
      const aEco = a.package?.ecosystem;
      if (aName && aName !== lowerPkg) continue;
      if (aEco && aEco !== ecosystem) continue;
      for (const r of a.ranges ?? []) {
        for (const ev of r.events ?? []) {
          if (ev.fixed && /^\d+\.\d+\.\d+$/.test(ev.fixed) && compareSemver(ev.fixed, currentVersion) > 0) {
            candidates.add(ev.fixed);
          }
        }
      }
    }
  }
  if (!candidates.size) return null;
  const sorted = [...candidates].sort(compareSemver);
  const sameMajor = sorted.filter((ver) => Number(ver.split(".")[0]) === curMajor);
  // Prefer the highest patched version inside the same major to avoid breaking upgrades while closing known advisories
  return (sameMajor.length ? sameMajor : sorted).at(-1) ?? null;
}

export async function resolveFixedVersion(
  ecosystem: "npm" | "PyPI",
  name: string,
  currentVersion: string,
): Promise<{ fixedVersion: string | null; vulnIds: string[] }> {
  try {
    const res = await fetch("https://api.osv.dev/v1/query", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ package: { name, ecosystem }, version: currentVersion }),
      signal: AbortSignal.timeout(6000),
    });
    if (!res.ok) return { fixedVersion: null, vulnIds: [] };
    const data = (await res.json()) as { vulns?: OsvVuln[] };
    const vulns = data.vulns ?? [];
    const vulnIds = vulns.map((v) => v.id);
    const fixedVersion = pickFixedVersion(currentVersion, vulns, name, ecosystem);
    return { fixedVersion, vulnIds };
  } catch {
    return { fixedVersion: null, vulnIds: [] };
  }
}

async function queryOsvBatch(
  pkgs: Array<{ ecosystem: "npm" | "PyPI"; name: string; version: string; manifestPath: string }>,
): Promise<ScanFindingRecord[]> {
  if (!pkgs.length) return [];
  const batch = pkgs.slice(0, 60);
  try {
    const res = await fetch("https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        queries: batch.map((p) => ({
          package: { name: p.name, ecosystem: p.ecosystem },
          version: p.version,
        })),
      }),
      signal: AbortSignal.timeout(6000),
    });
    if (!res.ok) return [];
    const data = (await res.json()) as { results?: Array<{ vulns?: Array<{ id: string; modified?: string }> }> };
    const hits = data.results ?? [];
    const vulnerable: Array<{ pkg: (typeof batch)[number]; vulns: Array<{ id: string }> }> = [];
    for (let i = 0; i < hits.length && vulnerable.length < 25; i++) {
      const vulns = hits[i]?.vulns ?? [];
      if (vulns.length) vulnerable.push({ pkg: batch[i], vulns });
    }

    // Resolve exact patched versions in parallel from OSV.dev advisory ranges
    const resolved = await Promise.all(
      vulnerable.map(async ({ pkg, vulns }) => {
        const { fixedVersion } = await resolveFixedVersion(pkg.ecosystem, pkg.name, pkg.version);
        const topId = vulns[0].id;
        return {
          findingKey: `CVE-${pkg.name}-${topId}`,
          category: "cve" as const,
          title: `Vulnerable dependency: ${pkg.name}@${pkg.version}`,
          severity: vulns.length >= 3 ? ("high" as const) : ("medium" as const),
          cvss: vulns.length >= 3 ? 7.8 : 6.1,
          location: `${pkg.ecosystem}:${pkg.name}@${pkg.version}`,
          description: `OSV.dev reports ${vulns.length} known advisory/advisories affecting ${pkg.name} ${pkg.version} (including ${topId}).`,
          evidence: vulns.slice(0, 4).map((v) => v.id).join(", "),
          remediation: fixedVersion
            ? `Upgrade ${pkg.name} from ${pkg.version} to ${fixedVersion} in ${pkg.manifestPath}.`
            : `Upgrade ${pkg.name} to the latest patched release and re-run dependency checks.`,
          cveId: topId,
          manifestPath: pkg.manifestPath,
          fixedVersion: fixedVersion ?? undefined,
        };
      }),
    );
    return resolved;
  } catch {
    return [];
  }
}

export async function scanRepositoryTarget(targetInput: string): Promise<Omit<ScanRecord, "id" | "createdAt">> {
  const trimmed = targetInput.trim();
  let scanDir = "";
  let tempDir: string | null = null;
  let targetName = trimmed;

  const ghMatch = GITHUB_URL_RE.exec(trimmed);
  if (ghMatch) {
    targetName = `${ghMatch[1]}/${ghMatch[2]}`;
    tempDir = path.join(os.tmpdir(), `ztt-scan-${randomUUID().slice(0, 8)}`);
    await execFileAsync(
      "git",
      ["clone", "--depth", "1", "--single-branch", "--filter=blob:limit=1m", `https://github.com/${targetName}.git`, tempDir],
      { timeout: 90_000 },
    );
    scanDir = tempDir;
  } else {
    const resolved = path.resolve(trimmed);
    const stat = await fs.stat(resolved).catch(() => null);
    if (!stat || !stat.isDirectory()) {
      throw new Error("Target must be a valid local directory or https://github.com/<owner>/<repo> URL");
    }
    scanDir = resolved;
    targetName = path.basename(resolved) || resolved;
  }

  try {
    const files = await collectFiles(scanDir);
    const findings: ScanFindingRecord[] = [];
    const routes = new Set<string>();
    const pkgs: Array<{ ecosystem: "npm" | "PyPI"; name: string; version: string; manifestPath: string }> = [];

    for (const full of files) {
      const rel = path.relative(scanDir, full).replace(/\\/g, "/");
      const base = path.basename(full);

      if (base === "package.json") {
        const raw = await fs.readFile(full, "utf8").catch(() => "");
        try {
          const pkgJson = JSON.parse(raw) as { dependencies?: Record<string, string>; devDependencies?: Record<string, string> };
          for (const [name, ver] of Object.entries({ ...(pkgJson.dependencies ?? {}), ...(pkgJson.devDependencies ?? {}) })) {
            const clean = cleanSemver(ver);
            if (clean) pkgs.push({ ecosystem: "npm", name, version: clean, manifestPath: rel });
          }
        } catch {
          // ignore invalid JSON
        }
        continue;
      }

      if (base === "requirements.txt") {
        const raw = await fs.readFile(full, "utf8").catch(() => "");
        for (const line of raw.split("\n")) {
          const m = /^([A-Za-z0-9_.-]+)==(\d+\.\d+\.\d+)/.exec(line.trim());
          if (m) pkgs.push({ ecosystem: "PyPI", name: m[1], version: m[2], manifestPath: rel });
        }
        continue;
      }

      if (!CODE_EXTS.has(path.extname(full))) continue;
      // Skip test files and scanner itself to avoid false positives on rule definitions
      if (rel.includes(".test.") || rel.includes("/tests/") || rel.endsWith("repository-scanner.ts")) continue;

      const content = await fs.readFile(full, "utf8").catch(() => "");
      if (!content || content.length > 300_000) continue;
      const lines = content.split("\n");

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const routeMatch = /\.(get|post|put|patch|delete)\(\s*['"`]([^'"`]+)['"`]/i.exec(line);
        if (routeMatch) {
          routes.add(`${routeMatch[1].toUpperCase()} ${routeMatch[2]}`);
        }
        for (const rule of SAST_RULES) {
          if (rule.pattern.test(line)) {
            findings.push({
              findingKey: `${rule.key}-${rel}:${i + 1}`,
              category: "sast",
              title: rule.title,
              severity: rule.severity,
              cvss: rule.cvss,
              location: `${rel}:${i + 1}`,
              description: rule.description,
              evidence: line.trim().slice(0, 180),
              remediation: rule.remediation,
              cwe: rule.cwe,
            });
          }
        }
      }
    }

    const cveFindings = await queryOsvBatch(pkgs);
    findings.push(...cveFindings);
    findings.sort((a, b) => b.cvss - a.cvss);

    const maxCvss = findings.length ? Math.max(...findings.map((f) => f.cvss)) : 0;
    return {
      sourceType: "repo",
      targetName,
      status: "completed",
      maxCvss,
      totalFindings: findings.length,
      criticalCount: findings.filter((f) => f.severity === "critical").length,
      highCount: findings.filter((f) => f.severity === "high").length,
      routesDiscovered: [...routes].slice(0, 40),
      dependenciesChecked: pkgs.length,
      findings: findings.slice(0, 60),
    };
  } finally {
    if (tempDir) {
      await fs.rm(tempDir, { recursive: true, force: true }).catch(() => {});
    }
  }
}

export function scanOpenApiTarget(specRaw: string, label = "OpenAPI Target"): Omit<ScanRecord, "id" | "createdAt"> {
  let doc: {
    info?: { title?: string };
    security?: unknown[];
    components?: { securitySchemes?: Record<string, unknown> };
    paths?: Record<string, Record<string, { security?: unknown[]; summary?: string }>>;
  };
  try {
    doc = JSON.parse(specRaw);
  } catch {
    throw new Error("Invalid OpenAPI JSON specification");
  }
  if (!doc || typeof doc !== "object" || !doc.paths) {
    throw new Error("OpenAPI JSON must include a `paths` object");
  }

  const hasGlobalSecurity = Array.isArray(doc.security) && doc.security.length > 0;
  const hasSchemes = Boolean(doc.components?.securitySchemes && Object.keys(doc.components.securitySchemes).length > 0);
  const findings: ScanFindingRecord[] = [];
  const routes: string[] = [];

  if (!hasSchemes) {
    findings.push({
      findingKey: "OAPI-NO-SCHEMES",
      category: "openapi",
      title: "No authentication schemes defined",
      severity: "high",
      cvss: 8.2,
      location: "components.securitySchemes",
      description: "The OpenAPI specification declares zero securitySchemes, leaving authentication unstandardized.",
      remediation: "Define Bearer/OAuth2 or cookie securitySchemes and apply them globally or per-route.",
      cwe: "CWE-306",
    });
  }

  for (const [routePath, methods] of Object.entries(doc.paths)) {
    for (const [method, op] of Object.entries(methods)) {
      const upper = method.toUpperCase();
      if (!["GET", "POST", "PUT", "PATCH", "DELETE"].includes(upper)) continue;
      routes.push(`${upper} ${routePath}`);
      const opHasAuth = Array.isArray(op?.security) ? op.security.length > 0 : hasGlobalSecurity;
      const isSensitive = /(admin|user|wallet|refund|transfer|export|token|secret|invoice)/i.test(routePath);
      const hasObjectId = /\{[^}]*id[^}]*\}/i.test(routePath);

      if (!opHasAuth && (upper !== "GET" || isSensitive)) {
        findings.push({
          findingKey: `OAPI-UNAUTH-${upper}-${routePath}`,
          category: "openapi",
          title: `Unauthenticated ${isSensitive ? "sensitive" : "mutating"} endpoint`,
          severity: isSensitive ? "critical" : "high",
          cvss: isSensitive ? 9.1 : 7.5,
          location: `${upper} ${routePath}`,
          description: `Operation ${upper} ${routePath} does not require security credentials in its OpenAPI contract.`,
          remediation: "Require explicit authentication and role checks on this operation.",
          cwe: "CWE-306",
        });
      }

      if (hasObjectId) {
        findings.push({
          findingKey: `OAPI-BOLA-${upper}-${routePath}`,
          category: "openapi",
          title: "Object-ID route requires ownership verification",
          severity: "medium",
          cvss: 6.4,
          location: `${upper} ${routePath}`,
          description: `Route accepts an object identifier parameter (${routePath}) which is a primary BOLA/IDOR risk if ownership isn't enforced server-side.`,
          remediation: "Enforce caller ownership or RBAC checks against the resolved resource owner before returning data.",
          cwe: "CWE-639",
        });
      }
    }
  }

  findings.sort((a, b) => b.cvss - a.cvss);
  const maxCvss = findings.length ? Math.max(...findings.map((f) => f.cvss)) : 0;
  return {
    sourceType: "openapi",
    targetName: doc.info?.title || label,
    status: "completed",
    maxCvss,
    totalFindings: findings.length,
    criticalCount: findings.filter((f) => f.severity === "critical").length,
    highCount: findings.filter((f) => f.severity === "high").length,
    routesDiscovered: routes.slice(0, 50),
    dependenciesChecked: 0,
    findings: findings.slice(0, 60),
  };
}
