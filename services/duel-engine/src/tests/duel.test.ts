import assert from "node:assert/strict";
import { test } from "node:test";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { startArenaTwin } from "../arena-target.js";
import { chainHash, VULN_CATALOG } from "../catalog.js";
import { exportScanToMarkdown, exportScanToSarif } from "../exporter.js";
import { buildKillChains, forgeUnsignedJwt, runDynamicTargetScan } from "../fuzzer.js";
import { previewAndVerifyPatch } from "../patcher.js";
import { scanOpenApiTarget, scanRepositoryTarget } from "../scanner.js";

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
