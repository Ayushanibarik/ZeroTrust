import assert from "node:assert/strict";
import { test } from "node:test";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { startArenaTwin } from "../../src/twin/novapay-twin.server.js";
import { runFullBenchmark } from "../../src/reporting/benchmark-runner.js";
import { chainHash, VULN_CATALOG } from "../../src/twin/vulnerability-catalog.js";
import { exportScanToMarkdown, exportScanToSarif } from "../../src/reporting/report-exporter.js";
import { buildKillChains, forgeUnsignedJwt, runDynamicTargetScan } from "../../src/scanning/dynamic-fuzzer.js";
import { applyFindingsToContent, previewAndVerifyPatch } from "../../src/remediation/patch-engine.js";
import { generateExecutivePdf, generateScanPdf } from "../../src/reporting/pdf-generator.js";
import { pickFixedVersion, scanOpenApiTarget, scanRepositoryTarget } from "../../src/scanning/repository-scanner.js";

test("all 6 vulnerabilities are genuinely exploitable unpatched, blocked when patched, and keep regressions green", async () => {
  const twin = await startArenaTwin(4199);
  try {
    for (const v of VULN_CATALOG) {
      const before = await v.runRedPoc(twin);
      assert.equal(before.exploited, true, `${v.id} must be genuinely exploitable before Blue patch`);

      twin.setPatch(v.id, true);

      const after = await v.runRedPoc(twin);
      assert.equal(after.exploited, false, `${v.id} must be blocked after Blue patch`);

      const reg = await v.runBlueRegression(twin);
      assert.equal(reg.ok, true, `${v.id} business regression must pass after patch: ${reg.detail}`);
    }
  } finally {
    await twin.close();
  }
});

test("battle ledger hash chain produces deterministic linked digests", () => {
  const h1 = chainHash("GENESIS", 1, "red", "exploit_proven", '{"id":"ZT-001"}');
  const h2 = chainHash(h1, 2, "blue", "verified", '{"id":"ZT-001"}');
  assert.notEqual(h1, h2);
  assert.equal(h1.length, 64);
});

test("repo scanner, openapi scanner, and SARIF/Markdown exporters work end-to-end", async () => {
  const repoPath = path.resolve(process.cwd(), "src");
  const repoScan = await scanRepositoryTarget(repoPath);
  assert.equal(repoScan.sourceType, "repo");
  assert.equal(repoScan.status, "completed");

  const oapi = scanOpenApiTarget(
    JSON.stringify({
      openapi: "3.0.0",
      info: { title: "Demo Billing API" },
      paths: {
        "/admin/users/{id}": { delete: { summary: "Delete user" } },
      },
    }),
  );
  assert.equal(oapi.sourceType, "openapi");
  assert.ok(oapi.totalFindings >= 2);

  const fullScan = { ...oapi, id: "test-scan-1234", createdAt: new Date().toISOString() };
  const sarif = exportScanToSarif(fullScan) as { version: string; runs: Array<{ results: unknown[] }> };
  assert.equal(sarif.version, "2.1.0");
  assert.ok(sarif.runs[0].results.length >= 2);

  const md = exportScanToMarkdown(fullScan);
  assert.match(md, /Demo Billing API/);
});

test("dynamic fuzzer probes live target, blocks cloud metadata SSRF, and builds kill chains", async () => {
  const twin = await startArenaTwin(4198);
  try {
    const res = await runDynamicTargetScan({ targetUrl: `${twin.url}/healthz` });
    assert.equal(res.sourceType, "dynamic");
    assert.ok(res.findings.some((f) => f.findingKey === "DYN-NO-RATELIMIT"));
    assert.ok(forgeUnsignedJwt({ role: "admin" }).endsWith("."));

    await assert.rejects(() => runDynamicTargetScan({ targetUrl: "http://169.254.169.254/latest/meta-data/" }), /metadata/i);

    const chains = buildKillChains([
      {
        findingKey: "1",
        category: "runtime",
        title: "Unsigned JWT accepted",
        severity: "critical",
        cvss: 9.8,
        location: "/api/admin/vault",
        description: "desc",
        remediation: "fix",
      },
      {
        findingKey: "2",
        category: "runtime",
        title: "Permissive CORS origin reflection",
        severity: "critical",
        cvss: 8.8,
        location: "/",
        description: "desc",
        remediation: "fix",
      },
      {
        findingKey: "3",
        category: "runtime",
        title: "No rate limiting detected",
        severity: "medium",
        cvss: 5.3,
        location: "/",
        description: "desc",
        remediation: "fix",
      },
    ]);
    assert.ok(chains.length >= 2);
  } finally {
    await twin.close();
  }
});

test("patcher generates real unified diff and verifies zero remaining findings on re-scan", async () => {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), "ztt-m3-test-"));
  try {
    await fs.writeFile(
      path.join(tmp, "hash.ts"),
      `import { createHash } from "node:crypto";\nexport const h = (x: string) => createHash("md5").update(x).digest("hex");\n`,
      "utf8",
    );
    const scan = await scanRepositoryTarget(tmp);
    const weak = scan.findings.find((f) => f.cwe === "CWE-327");
    assert.ok(weak, "Expected weak hash finding");

    const patch = await previewAndVerifyPatch({ finding: weak, repoDir: tmp });
    assert.equal(patch.verifiedClean, true);
    assert.match(patch.unifiedDiff, /sha256/);
  } finally {
    await fs.rm(tmp, { recursive: true, force: true });
  }
});

test("patcher upgrades package.json and requirements.txt CVEs and picks same-major patched semver", async () => {
  const fixed = pickFixedVersion(
    "5.0.8",
    [
      {
        id: "GHSA-1",
        affected: [
          {
            package: { name: "vite", ecosystem: "npm" },
            ranges: [{ events: [{ fixed: "deadbeef123456" }, { fixed: "5.4.12" }, { fixed: "5.4.21" }, { fixed: "6.0.15" }] }],
          },
        ],
      },
    ],
    "vite",
    "npm",
  );
  assert.equal(fixed, "5.4.21");

  const pkgContent = `{\n  "devDependencies": {\n    "vite": "^5.0.8"\n  }\n}\n`;
  const npmPatched = applyFindingsToContent("frontend/package.json", pkgContent, [
    {
      findingKey: "CVE-vite-1",
      category: "cve",
      title: "Vulnerable dependency: vite@5.0.8",
      severity: "high",
      cvss: 7.8,
      location: "npm:vite@5.0.8",
      description: "desc",
      remediation: "upgrade",
      cveId: "GHSA-1",
      manifestPath: "frontend/package.json",
      fixedVersion: "5.4.21",
    },
  ]);
  assert.equal(npmPatched.appliedCount, 1);
  assert.match(npmPatched.updated, /"vite": "\^5\.4\.21"/);
  assert.match(npmPatched.unifiedDiff, /--- a\/frontend\/package\.json/);

  const reqContent = "fastapi==0.109.0\npython-dotenv==1.0.0\n";
  const pyPatched = applyFindingsToContent("backend/requirements.txt", reqContent, [
    {
      findingKey: "CVE-fastapi-1",
      category: "cve",
      title: "Vulnerable dependency: fastapi@0.109.0",
      severity: "medium",
      cvss: 6.1,
      location: "PyPI:fastapi@0.109.0",
      description: "desc",
      remediation: "upgrade",
      cveId: "PYSEC-2024-38",
      manifestPath: "backend/requirements.txt",
      fixedVersion: "0.109.1",
    },
    {
      findingKey: "CVE-dotenv-1",
      category: "cve",
      title: "Vulnerable dependency: python-dotenv@1.0.0",
      severity: "medium",
      cvss: 6.1,
      location: "PyPI:python-dotenv@1.0.0",
      description: "desc",
      remediation: "upgrade",
      cveId: "GHSA-mf9w-mj56-hr94",
      manifestPath: "backend/requirements.txt",
      fixedVersion: "1.2.2",
    },
  ]);
  assert.equal(pyPatched.appliedCount, 2);
  assert.equal(pyPatched.updated, "fastapi==0.109.1\npython-dotenv==1.2.2\n");

  const dryRun = await previewAndVerifyPatch({
    finding: {
      findingKey: "CVE-vite-1",
      category: "cve",
      title: "Vulnerable dependency: vite@5.0.8",
      severity: "high",
      cvss: 7.8,
      location: "npm:vite@5.0.8",
      description: "desc",
      remediation: "upgrade",
      manifestPath: "frontend/package.json",
      fixedVersion: "5.4.21",
    },
  });
  assert.match(dryRun.unifiedDiff, /--- a\/frontend\/package\.json/);
  assert.match(dryRun.unifiedDiff, /5\.4\.21/);
});

test("polyglot benchmark achieves 100% recall, 0 FP, and produces valid PDF 1.4 reports", async () => {
  const report = await runFullBenchmark();
  assert.equal(report.novaPay.blockedOnReplay, report.novaPay.totalChecks);
  assert.equal(report.novaPay.regressionsPassed, report.novaPay.totalChecks);
  assert.equal(report.novaPayChecks.length, report.novaPay.totalChecks);
  assert.ok(report.novaPayChecks.every((c) => c.exploitedBefore && c.blockedAfter && c.regressionOk));
  assert.equal(report.polyglot.tp, 4);
  assert.equal(report.polyglot.fp, 0);
  assert.equal(report.polyglot.recallPct, 100);
  assert.equal(report.polyglot.patchesVerifiedClean, report.polyglot.patchesAttempted);
  assert.equal(report.polyglotChecks.length, 5);
  assert.equal(report.polyglotChecks.find((c) => c.controlFile)?.detected, false);

  const execPdf = generateExecutivePdf(report).toString("utf8");
  assert.ok(execPdf.startsWith("%PDF-1.4"));
  assert.ok(execPdf.includes("xref"));
  assert.ok(execPdf.trim().endsWith("%%EOF"));

  const scanPdf = generateScanPdf({
    id: "pdf-test-1",
    sourceType: "openapi",
    targetName: "Billing API",
    status: "completed",
    maxCvss: 9.1,
    totalFindings: 1,
    criticalCount: 1,
    highCount: 0,
    routesDiscovered: ["DELETE /admin/users/{id}"],
    dependenciesChecked: 0,
    findings: [
      {
        findingKey: "f1",
        category: "openapi",
        title: "Unauthenticated admin delete",
        severity: "critical",
        cvss: 9.1,
        location: "DELETE /admin/users/{id}",
        description: "Missing authentication check.",
        remediation: "Require admin role check.",
        cwe: "CWE-306",
      },
    ],
    createdAt: new Date().toISOString(),
  }).toString("utf8");
  assert.ok(scanPdf.startsWith("%PDF-1.4"));
  assert.ok(scanPdf.includes("Unauthenticated admin delete"));
});
