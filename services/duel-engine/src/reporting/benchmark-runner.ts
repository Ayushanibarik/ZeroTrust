import path from "node:path";
import { performance } from "node:perf_hooks";
import { startArenaTwin } from "../twin/novapay-twin.server.js";
import { VULN_CATALOG } from "../twin/vulnerability-catalog.js";
import { previewAndVerifyPatch } from "../remediation/patch-engine.js";
import { scanRepositoryTarget } from "../scanning/repository-scanner.js";

export interface ComplianceScore {
  standard: string;
  control: string;
  readinessPct: number;
  note: string;
}

export interface NovaPayCheckResult {
  id: string;
  endpoint: string;
  exploitedBefore: boolean;
  blockedAfter: boolean;
  regressionOk: boolean;
}

export interface PolyglotCheckResult {
  cwe: string;
  label: string;
  file: string;
  detected: boolean;
  patchVerified: boolean;
  controlFile?: boolean;
}

export interface BenchmarkReport {
  runAt: string;
  novaPay: {
    totalChecks: number;
    exploitsProven: number;
    blockedOnReplay: number;
    regressionsPassed: number;
    recallPct: number;
    regressionRatePct: number;
    durationMs: number;
  };
  novaPayChecks: NovaPayCheckResult[];
  polyglot: {
    target: string;
    expectedCwes: string[];
    tp: number;
    fp: number;
    fn: number;
    precisionPct: number;
    recallPct: number;
    falsePositiveRatePct: number;
    patchesAttempted: number;
    patchesVerifiedClean: number;
    patchSuccessRatePct: number;
    durationMs: number;
  };
  polyglotChecks: PolyglotCheckResult[];
  compliance: ComplianceScore[];
}

const EXPECTED_POLYGLOT_CWES = ["CWE-327", "CWE-79", "CWE-95", "CWE-78"];
const POLYGLOT_LABELS: Record<string, string> = {
  "CWE-327": "Weak hash algorithm",
  "CWE-79": "Unsafe HTML rendering",
  "CWE-95": "Dynamic code evaluation",
  "CWE-78": "Shell command execution",
};

export async function runFullBenchmark(): Promise<BenchmarkReport> {
  // 1. Live NovaPay twin verification benchmark (ephemeral port to avoid clobbering active state)
  const t0 = performance.now();
  const twin = await startArenaTwin(4195);
  let proven = 0;
  let blocked = 0;
  let regPassed = 0;
  const novaPayChecks: NovaPayCheckResult[] = [];
  try {
    for (const v of VULN_CATALOG) {
      const before = await v.runRedPoc(twin);
      if (before.exploited) proven += 1;
      twin.setPatch(v.id, true);
      const after = await v.runRedPoc(twin);
      if (!after.exploited) blocked += 1;
      const reg = await v.runBlueRegression(twin);
      if (reg.ok) regPassed += 1;
      novaPayChecks.push({
        id: v.id,
        endpoint: v.endpoint,
        exploitedBefore: before.exploited,
        blockedAfter: !after.exploited,
        regressionOk: reg.ok,
      });
    }
  } finally {
    await twin.close();
  }
  const novaMs = Number((performance.now() - t0).toFixed(1));

  // 2. Polyglot Express + FastAPI benchmark fixture + real patch re-scan verification
  const t1 = performance.now();
  const fixtureDir = path.resolve(process.cwd(), "benchmarks", "polyglot-api");
  const scan = await scanRepositoryTarget(fixtureDir);
  const sastOnly = scan.findings.filter((f) => f.category === "sast");
  const detectedCwes = new Set(sastOnly.map((f) => f.cwe).filter(Boolean) as string[]);
  const tp = EXPECTED_POLYGLOT_CWES.filter((c) => detectedCwes.has(c)).length;
  const fn = EXPECTED_POLYGLOT_CWES.length - tp;
  const fp = sastOnly.filter((f) => f.location.includes("safe_utils.ts") || (f.cwe && !EXPECTED_POLYGLOT_CWES.includes(f.cwe))).length;

  let patchesAttempted = 0;
  let patchesVerified = 0;
  const patchStatusByCwe = new Map<string, boolean>();
  const fileByCwe = new Map<string, string>();
  for (const f of sastOnly) {
    if (!f.cwe || !EXPECTED_POLYGLOT_CWES.includes(f.cwe)) continue;
    patchesAttempted += 1;
    fileByCwe.set(f.cwe, f.location);
    const patch = await previewAndVerifyPatch({ finding: f, repoDir: fixtureDir });
    if (patch.verifiedClean) patchesVerified += 1;
    patchStatusByCwe.set(f.cwe, patch.verifiedClean);
  }
  const polyMs = Number((performance.now() - t1).toFixed(1));

  const polyglotChecks: PolyglotCheckResult[] = [
    ...EXPECTED_POLYGLOT_CWES.map((cwe) => ({
      cwe,
      label: POLYGLOT_LABELS[cwe] ?? cwe,
      file: fileByCwe.get(cwe) ?? "—",
      detected: detectedCwes.has(cwe),
      patchVerified: patchStatusByCwe.get(cwe) ?? false,
    })),
    {
      cwe: "CONTROL",
      label: "Clean helper utilities (control)",
      file: "safe_utils.ts",
      detected: sastOnly.some((f) => f.location.includes("safe_utils.ts")),
      patchVerified: true,
      controlFile: true,
    },
  ];

  const precision = tp + fp > 0 ? (tp / (tp + fp)) * 100 : 100;
  const recall = (tp / EXPECTED_POLYGLOT_CWES.length) * 100;
  const fpr = fp / Math.max(1, fp + 1) * 100; // 1 clean control file
  const patchPct = patchesAttempted > 0 ? (patchesVerified / patchesAttempted) * 100 : 100;

  const novaPct = Math.round(((blocked + regPassed) / (VULN_CATALOG.length * 2)) * 100);
  const compliance: ComplianceScore[] = [
    {
      standard: "OWASP ASVS",
      control: "V4 Access Control & V5 Validation",
      readinessPct: novaPct,
      note: `${blocked}/${VULN_CATALOG.length} live exploits blocked post-patch`,
    },
    {
      standard: "SOC 2",
      control: "CC6.1 / CC7.2 Vulnerability & Change Control",
      readinessPct: Math.round((novaPct + patchPct) / 2),
      note: `${patchesVerified}/${patchesAttempted} polyglot patches re-scan verified`,
    },
    {
      standard: "PCI DSS",
      control: "Req 6.3 / 11.3 Secure Dev & Verification",
      readinessPct: Math.round((recall + novaPct) / 2),
      note: `${recall.toFixed(0)}% benchmark recall, ${fpr.toFixed(0)}% false-positive rate`,
    },
  ];

  return {
    runAt: new Date().toISOString(),
    novaPay: {
      totalChecks: VULN_CATALOG.length,
      exploitsProven: proven,
      blockedOnReplay: blocked,
      regressionsPassed: regPassed,
      recallPct: Number(((proven / VULN_CATALOG.length) * 100).toFixed(1)),
      regressionRatePct: Number(((regPassed / VULN_CATALOG.length) * 100).toFixed(1)),
      durationMs: novaMs,
    },
    novaPayChecks,
    polyglot: {
      target: "Express + FastAPI Polyglot Benchmark",
      expectedCwes: EXPECTED_POLYGLOT_CWES,
      tp,
      fp,
      fn,
      precisionPct: Number(precision.toFixed(1)),
      recallPct: Number(recall.toFixed(1)),
      falsePositiveRatePct: Number(fpr.toFixed(1)),
      patchesAttempted,
      patchesVerifiedClean: patchesVerified,
      patchSuccessRatePct: Number(patchPct.toFixed(1)),
      durationMs: polyMs,
    },
    polyglotChecks,
    compliance,
  };
}
