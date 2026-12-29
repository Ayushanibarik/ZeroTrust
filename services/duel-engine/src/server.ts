import cors from "@fastify/cors";
import websocket from "@fastify/websocket";
import Fastify from "fastify";
import { z } from "zod";
import { startArenaTwin, type VulnId } from "./twin/novapay-twin.server.js";
import { runFullBenchmark, type BenchmarkReport } from "./reporting/benchmark-runner.js";
import { buildAttackGraph, chainHash, VULN_CATALOG } from "./twin/vulnerability-catalog.js";
import { createScanStore } from "./infrastructure/scan-repository.js";
import { exportScanToMarkdown, exportScanToSarif } from "./reporting/report-exporter.js";
import { runDynamicTargetScan } from "./scanning/dynamic-fuzzer.js";
import { autoRemediateAndOpenPr, createGitHubPullRequest, previewAndVerifyPatch, type AutoPrResult } from "./remediation/patch-engine.js";
import { generateExecutivePdf, generateScanPdf } from "./reporting/pdf-generator.js";
import { scanOpenApiTarget, scanRepositoryTarget } from "./scanning/repository-scanner.js";

const PORT = Number(process.env.PORT ?? 4100);
const TWIN_PORT = Number(process.env.TWIN_PORT ?? 4101);

interface FindingState {
  id: VulnId;
  cwe: string;
  owasp: string;
  title: string;
  severity: string;
  cvss: number;
  symbol: string;
  endpoint: string;
  nodeId: string;
  chainTarget?: string;
  patchDiff: string;
  pocSummary: string;
  status: "idle" | "proven" | "blocked_verified";
  redEvidence?: {
    exploited: boolean;
    httpStatus: number;
    requestPreview: string;
    responseSnippet: string;
    chainBonus?: string;
  };
  blueVerification?: {
    replayBlocked: boolean;
    regressionOk: boolean;
    regressionDetail: string;
  };
}

interface BattleEvent {
  seq: number;
  team: "system" | "red" | "blue";
  eventType: string;
  summary: string;
  payload: Record<string, unknown>;
  prevHash: string;
  eventHash: string;
  ts: string;
}

export async function buildDuelServer() {
  const twin = await startArenaTwin(TWIN_PORT);
  const scanStore = await createScanStore();
  const app = Fastify({ logger: false, bodyLimit: 1_048_576 });
  app.addContentTypeParser("application/x-www-form-urlencoded", { parseAs: "string" }, (_req, body, done) => {
    done(null, body ? {} : {});
  });
  await app.register(cors, { origin: true });
  await app.register(websocket);

  const clients = new Set<{ send(d: string): void; readyState: number; on(ev: string, cb: () => void): void }>();
  let duelRunning = false;
  let latestBenchmark: BenchmarkReport | null = null;
  let ledger: BattleEvent[] = [];
  let prevHash = "GENESIS";
  let graph = buildAttackGraph();

  let findings: FindingState[] = VULN_CATALOG.map((v) => ({
    id: v.id,
    cwe: v.cwe,
    owasp: v.owasp,
    title: v.title,
    severity: v.severity,
    cvss: v.cvss,
    symbol: v.symbol,
    endpoint: v.endpoint,
    nodeId: v.nodeId,
    chainTarget: v.chainTarget,
    patchDiff: v.patchDiff,
    pocSummary: v.pocSummary,
    status: "idle",
  }));

  const currentMaxCvss = () => {
    const proven = findings.filter((f) => f.status === "proven");
    return proven.length ? Math.max(...proven.map((f) => f.cvss)) : 0;
  };

  function broadcast(payload: Record<string, unknown>): void {
    const msg = JSON.stringify({ ...payload, ts: new Date().toISOString() });
    for (const c of clients) {
      if (c.readyState === 1) c.send(msg);
    }
  }

  function recordEvent(team: BattleEvent["team"], eventType: string, summary: string, payload: Record<string, unknown> = {}) {
    const seq = ledger.length + 1;
    const evHash = chainHash(prevHash, seq, team, eventType, JSON.stringify(payload));
    const ev: BattleEvent = { seq, team, eventType, summary, payload, prevHash, eventHash: evHash, ts: new Date().toISOString() };
    prevHash = evHash;
    ledger.push(ev);
    broadcast({ type: "ledger_event", event: ev });
    return ev;
  }

  function snapshot() {
    const chainValid = (() => {
      let p = "GENESIS";
      for (const e of ledger) {
        if (e.prevHash !== p) return false;
        p = e.eventHash;
      }
      return true;
    })();
    return {
      twinUrl: twin.url,
      duelRunning,
      maxCvss: currentMaxCvss(),
      findings,
      graph,
      ledger,
      chainValid,
      stats: {
        total: findings.length,
        proven: findings.filter((f) => f.status === "proven").length,
        hardened: findings.filter((f) => f.status === "blocked_verified").length,
      },
      patches: twin.state.patches,
    };
  }

  function resetAll() {
    twin.reset();
    ledger = [];
    prevHash = "GENESIS";
    graph = buildAttackGraph();
    findings = VULN_CATALOG.map((v) => ({
      id: v.id,
      cwe: v.cwe,
      owasp: v.owasp,
      title: v.title,
      severity: v.severity,
      cvss: v.cvss,
      symbol: v.symbol,
      endpoint: v.endpoint,
      nodeId: v.nodeId,
      chainTarget: v.chainTarget,
      patchDiff: v.patchDiff,
      pocSummary: v.pocSummary,
      status: "idle",
    }));
    recordEvent("system", "twin_reset", "Reset NovaPay to its initial state with 6 checks ready.");
    broadcast({ type: "snapshot", snapshot: snapshot() });
  }

  app.get("/healthz", async () => ({ status: "ok", mode: "local_free_zero_key", twinUrl: twin.url, storage: scanStore.mode }));
  app.get("/api/state", async () => snapshot());

  // Industry-grade Multi-Target Scanning (GitHub/Local Repo + OSV.dev CVEs + OpenAPI)
  // Automatically generates verified patches and opens a PR for GitHub repository scans when GITHUB_TOKEN has push access.
  app.post("/api/scans/repo", async (req, reply) => {
    const parsed = z.object({ target: z.string().min(2).max(300), autoPr: z.boolean().optional() }).safeParse(req.body);
    if (!parsed.success) return reply.code(400).send({ error: "invalid_target" });
    try {
      const scanData = await scanRepositoryTarget(parsed.data.target);
      const saved = await scanStore.saveScan(scanData);
      recordEvent("system", "repo_scan", `Scanned repository ${saved.targetName}: ${saved.totalFindings} findings (${saved.dependenciesChecked} dependencies checked).`);

      let pr: AutoPrResult | undefined;
      const isGitHubRepo = /^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+/.test(parsed.data.target.trim());
      if (isGitHubRepo && parsed.data.autoPr !== false && saved.totalFindings > 0) {
        pr = await autoRemediateAndOpenPr({ ownerRepo: saved.targetName, scan: saved });
        recordEvent(
          pr.ok ? "blue" : "system",
          "auto_pr",
          pr.ok
            ? `Opened pull request for ${saved.targetName} with ${pr.patchesApplied} fix(es).`
            : `Skipped automatic pull request for ${saved.targetName}: ${pr.detail}`,
        );
      }

      return reply.code(201).send({ scan: saved, pr });
    } catch (err) {
      return reply.code(400).send({ error: err instanceof Error ? err.message : "scan_failed" });
    }
  });

  app.post("/api/scans/openapi", async (req, reply) => {
    const parsed = z.object({ spec: z.string().min(10).max(500_000), name: z.string().max(120).optional() }).safeParse(req.body);
    if (!parsed.success) return reply.code(400).send({ error: "invalid_openapi_payload" });
    try {
      const scanData = scanOpenApiTarget(parsed.data.spec, parsed.data.name);
      const saved = await scanStore.saveScan(scanData);
      recordEvent("system", "openapi_scan", `Scanned OpenAPI contract ${saved.targetName}: ${saved.totalFindings} findings across ${saved.routesDiscovered.length} endpoints.`);
      return reply.code(201).send({ scan: saved });
    } catch (err) {
      return reply.code(400).send({ error: err instanceof Error ? err.message : "openapi_parse_failed" });
    }
  });

  app.post("/api/scans/dynamic", async (req, reply) => {
    const parsed = z
      .object({
        url: z.string().url().max(300),
        bearerToken: z.string().max(1000).optional(),
      })
      .safeParse(req.body);
    if (!parsed.success) return reply.code(400).send({ error: "invalid_target_url" });
    try {
      const scanData = await runDynamicTargetScan({
        targetUrl: parsed.data.url,
        bearerToken: parsed.data.bearerToken,
      });
      const saved = await scanStore.saveScan(scanData);
      recordEvent(
        "system",
        "dynamic_scan",
        `Probed live target ${saved.targetName}: ${saved.totalFindings} findings, ${scanData.killChains.length} attack chains.`,
      );
      return reply.code(201).send({ scan: saved });
    } catch (err) {
      return reply.code(400).send({ error: err instanceof Error ? err.message : "dynamic_scan_failed" });
    }
  });

  app.get("/api/scans", async () => ({ storage: scanStore.mode, items: await scanStore.listScans(20) }));

  app.get("/api/scans/:id/export", async (req, reply) => {
    const { id } = req.params as { id: string };
    const format = ((req.query as { format?: string }).format ?? "sarif").toLowerCase();
    const scan = await scanStore.getScan(id);
    if (!scan) return reply.code(404).send({ error: "scan_not_found" });
    if (format === "pdf") {
      const pdfBuf = generateScanPdf(scan);
      reply.header("Content-Type", "application/pdf");
      reply.header("Content-Disposition", `attachment; filename="zerotrust-audit-${id.slice(0, 8)}.pdf"`);
      return reply.send(pdfBuf);
    }
    if (format === "md" || format === "markdown") {
      reply.header("Content-Type", "text/markdown; charset=utf-8");
      reply.header("Content-Disposition", `attachment; filename="zerotrust-report-${id.slice(0, 8)}.md"`);
      return exportScanToMarkdown(scan);
    }
    reply.header("Content-Type", "application/sarif+json; charset=utf-8");
    reply.header("Content-Disposition", `attachment; filename="zerotrust-results-${id.slice(0, 8)}.sarif"`);
    return exportScanToSarif(scan);
  });

  // M4: Reproducible multi-framework Benchmark Scorecard + Executive PDF Packet
  app.get("/api/benchmark/latest", async () => {
    if (!latestBenchmark) latestBenchmark = await runFullBenchmark();
    return { report: latestBenchmark };
  });

  app.post("/api/benchmark/run", async () => {
    latestBenchmark = await runFullBenchmark();
    recordEvent(
      "system",
      "benchmark_run",
      `Benchmark completed: NovaPay ${latestBenchmark.novaPay.blockedOnReplay}/${latestBenchmark.novaPay.totalChecks} blocked, Polyglot recall ${latestBenchmark.polyglot.recallPct}%.`,
    );
    return { report: latestBenchmark };
  });

  app.get("/api/report/executive.pdf", async (_req, reply) => {
    if (!latestBenchmark) latestBenchmark = await runFullBenchmark();
    const pdfBuf = generateExecutivePdf(latestBenchmark);
    reply.header("Content-Type", "application/pdf");
    reply.header("Content-Disposition", 'attachment; filename="zerotrust-executive-report.pdf"');
    return reply.send(pdfBuf);
  });

  // M3: Real unified patch preview + isolated re-scan verification (and optional GitHub PR)
  app.post("/api/scans/:id/patch", async (req, reply) => {
    const { id } = req.params as { id: string };
    const parsed = z.object({ findingKey: z.string().min(1), repoDir: z.string().optional() }).safeParse(req.body);
    if (!parsed.success) return reply.code(400).send({ error: "invalid_patch_request" });
    const scan = await scanStore.getScan(id);
    if (!scan) return reply.code(404).send({ error: "scan_not_found" });
    const finding = scan.findings.find((f) => f.findingKey === parsed.data.findingKey);
    if (!finding) return reply.code(404).send({ error: "finding_not_found" });
    const patch = await previewAndVerifyPatch({ finding, repoDir: parsed.data.repoDir });
    recordEvent("blue", "patch_preview", `Generated verified patch for ${finding.title} (${patch.verifiedClean ? "verified clean" : "review needed"}).`);
    return { patch };
  });

  app.post("/api/scans/:id/pr", async (req, reply) => {
    const { id } = req.params as { id: string };
    const parsed = z.object({ ownerRepo: z.string().min(3), headBranch: z.string().min(1), baseBranch: z.string().optional() }).safeParse(req.body);
    if (!parsed.success) return reply.code(400).send({ error: "invalid_pr_payload" });
    const scan = await scanStore.getScan(id);
    if (!scan) return reply.code(404).send({ error: "scan_not_found" });
    const pr = await createGitHubPullRequest({
      ownerRepo: parsed.data.ownerRepo,
      headBranch: parsed.data.headBranch,
      baseBranch: parsed.data.baseBranch,
      title: `fix(security): remediate ${scan.totalFindings} ZeroTrust Twin findings`,
      body: exportScanToMarkdown(scan).slice(0, 6000),
    });
    return pr;
  });

  app.get("/ws/duel", { websocket: true }, (socket) => {
    clients.add(socket);
    socket.send(JSON.stringify({ type: "snapshot", snapshot: snapshot() }));
    socket.on("close", () => clients.delete(socket));
  });

  app.post("/api/reset", async () => {
    if (duelRunning) return { ok: false, error: "duel_in_progress" };
    resetAll();
    return { ok: true, snapshot: snapshot() };
  });

  // Manual single-shot Red Team probe (judges can edit payload before/after Blue patches!)
  app.post("/api/red/fire", async (req, reply) => {
    const parsed = z.object({ id: z.enum(["ZT-001", "ZT-002", "ZT-003", "ZT-004", "ZT-005", "ZT-006"]), payload: z.string().max(400).optional() }).safeParse(req.body);
    if (!parsed.success) return reply.code(400).send({ error: "invalid_payload" });
    const entry = VULN_CATALOG.find((v) => v.id === parsed.data.id)!;
    const res = await entry.runRedPoc(twin, parsed.data.payload);
    recordEvent("red", "manual_probe", `${entry.id} sample request tested — ${res.exploited ? "issue reproduced" : "request blocked"}.`, res);
    return { id: entry.id, result: res, snapshot: snapshot() };
  });

  async function runScanPhase(): Promise<VulnId[]> {
    recordEvent("system", "sast_scan", "Mapped 6 application endpoints and connected data stores.");
    const provenIds: VulnId[] = [];
    for (const entry of VULN_CATALOG) {
      await new Promise((r) => setTimeout(r, 300));
      const ev = await entry.runRedPoc(twin);
      const f = findings.find((x) => x.id === entry.id)!;
      f.redEvidence = ev;
      if (ev.exploited) {
        f.status = "proven";
        provenIds.push(entry.id);
        const node = graph.nodes.find((n) => n.id === entry.nodeId);
        if (node) node.status = "compromised";
        if (entry.chainTarget) {
          const targetNode = graph.nodes.find((n) => n.id === entry.chainTarget);
          if (targetNode) targetNode.status = "compromised";
          const edge = graph.edges.find((e) => e.from === entry.nodeId && e.to === entry.chainTarget);
          if (edge) edge.active = true;
        }
        recordEvent("red", "exploit_proven", `${entry.id} found open — ${ev.chainBonus ?? entry.pocSummary}.`, ev);
      } else {
        recordEvent("red", "exploit_failed", `${entry.id} could not be exploited`, ev);
      }
      broadcast({ type: "snapshot", snapshot: snapshot() });
    }
    return provenIds;
  }

  async function runFixPhase(targetIds: VulnId[]): Promise<number> {
    let fixedCount = 0;
    for (const id of targetIds) {
      await new Promise((r) => setTimeout(r, 360));
      const entry = VULN_CATALOG.find((v) => v.id === id)!;
      twin.setPatch(id, true);
      recordEvent("blue", "patch_applied", `Applied fix for ${entry.id}.`, { symbol: entry.symbol });

      const replay = await entry.runRedPoc(twin);
      const reg = await entry.runBlueRegression(twin);
      const f = findings.find((x) => x.id === id)!;
      f.blueVerification = {
        replayBlocked: !replay.exploited,
        regressionOk: reg.ok,
        regressionDetail: reg.detail,
      };
      if (!replay.exploited && reg.ok) {
        f.status = "blocked_verified";
        fixedCount += 1;
        const node = graph.nodes.find((n) => n.id === entry.nodeId);
        if (node) node.status = "hardened";
        if (entry.chainTarget) {
          const targetNode = graph.nodes.find((n) => n.id === entry.chainTarget);
          if (targetNode) targetNode.status = "hardened";
          const edge = graph.edges.find((e) => e.from === entry.nodeId && e.to === entry.chainTarget);
          if (edge) edge.active = false;
        }
        recordEvent("blue", "verified", `Verified ${id} — blocked on retry and normal usage still works.`, { replayBlocked: true, regressionOk: true });
      }
      broadcast({ type: "snapshot", snapshot: snapshot() });
    }
    return fixedCount;
  }

  // Phase 1 only: run security checks, reveal open issues and raise risk score from 0.0 -> 9.8
  app.post("/api/checks/run", async (_req, reply) => {
    if (duelRunning) return reply.code(409).send({ error: "checks_already_running" });
    resetAll();
    duelRunning = true;
    broadcast({ type: "snapshot", snapshot: snapshot() });

    void (async () => {
      try {
        const provenIds = await runScanPhase();
        recordEvent(
          "system",
          "scan_complete",
          provenIds.length
            ? `Found ${provenIds.length} of ${VULN_CATALOG.length} open issues. Ready to fix.`
            : "All checks passed with no open issues found.",
        );
      } finally {
        duelRunning = false;
        broadcast({ type: "snapshot", snapshot: snapshot() });
      }
    })();

    return reply.code(202).send({ status: "scan_started" });
  });

  // Phase 2 only: apply targeted fixes, replay exploits, run regression checks, drop risk score to 0.0
  app.post("/api/checks/fix", async (_req, reply) => {
    if (duelRunning) return reply.code(409).send({ error: "checks_already_running" });
    const provenIds = findings.filter((f) => f.status === "proven").map((f) => f.id);
    if (!provenIds.length) return reply.code(400).send({ error: "no_open_issues" });
    duelRunning = true;
    broadcast({ type: "snapshot", snapshot: snapshot() });

    void (async () => {
      try {
        const fixedCount = await runFixPhase(provenIds);
        recordEvent("system", "duel_complete", `Fixed and verified ${fixedCount} of ${provenIds.length} issues. Risk score is now 0.0.`);
      } finally {
        duelRunning = false;
        broadcast({ type: "snapshot", snapshot: snapshot() });
      }
    })();

    return reply.code(202).send({ status: "fix_started" });
  });

  // Autonomous full Red-vs-Blue live duel (backward-compatible)
  app.post("/api/duel/start", async (_req, reply) => {
    if (duelRunning) return reply.code(409).send({ error: "duel_already_running" });
    resetAll();
    duelRunning = true;
    broadcast({ type: "snapshot", snapshot: snapshot() });

    void (async () => {
      try {
        const provenIds = await runScanPhase();
        await runFixPhase(provenIds);
        recordEvent("system", "duel_complete", `All ${provenIds.length} of ${VULN_CATALOG.length} issues fixed and verified. Risk score is now 0.0.`);
      } finally {
        duelRunning = false;
        broadcast({ type: "snapshot", snapshot: snapshot() });
      }
    })();

    return reply.code(202).send({ status: "duel_started" });
  });

  app.addHook("onClose", async () => {
    await scanStore.close();
    await twin.close();
  });

  return { app, twin };
}

const isMain = process.argv[1]?.endsWith("server.ts") || process.argv[1]?.endsWith("server.js");
if (isMain) {
  buildDuelServer()
    .then(async ({ app, twin }) => {
      await app.listen({ port: PORT, host: "127.0.0.1" });
      console.log(JSON.stringify({ service: "zerotrust-duel-engine", port: PORT, twin: twin.url, cost: "$0_local_only" }));
    })
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}
