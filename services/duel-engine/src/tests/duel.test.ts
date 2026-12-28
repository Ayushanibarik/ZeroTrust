import assert from "node:assert/strict";
import { test } from "node:test";
import path from "node:path";
import { startArenaTwin } from "../arena-target.js";
import { chainHash, VULN_CATALOG } from "../catalog.js";
import { exportScanToMarkdown, exportScanToSarif } from "../exporter.js";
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
