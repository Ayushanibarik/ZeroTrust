"use client";

import { useEffect, useRef, useState } from "react";
import { ArrowRight, Check, Download } from "lucide-react";

const API_BASE = process.env.NEXT_PUBLIC_API_URL ?? "http://127.0.0.1:4100";
const WS_BASE = process.env.NEXT_PUBLIC_WS_URL ?? "ws://127.0.0.1:4100";

interface Finding {
  id: string;
  symbol: string;
  endpoint: string;
  nodeId: string;
  patchDiff: string;
  status: "idle" | "proven" | "blocked_verified";
  redEvidence?: { exploited: boolean; httpStatus: number; requestPreview: string; responseSnippet: string };
  blueVerification?: { replayBlocked: boolean; regressionOk: boolean; regressionDetail: string };
}

interface GraphNode {
  id: string;
  label: string;
  kind: "entry" | "route" | "data";
  x: number;
  y: number;
  status: "idle" | "compromised" | "hardened";
  vulnId?: string;
}

interface GraphEdge { from: string; to: string; active: boolean; }
interface BattleEvent { seq: number; team: "system" | "red" | "blue"; summary: string; eventHash: string; ts: string; }
interface Snapshot {
  duelRunning: boolean;
  maxCvss: number;
  findings: Finding[];
  graph: { nodes: GraphNode[]; edges: GraphEdge[] };
  ledger: BattleEvent[];
  chainValid: boolean;
  stats: { total: number; proven: number; hardened: number };
}

interface ScanFinding {
  findingKey: string;
  category: "sast" | "cve" | "openapi" | "runtime";
  title: string;
  severity: "low" | "medium" | "high" | "critical";
  cvss: number;
  location: string;
  description: string;
  evidence?: string;
  remediation: string;
  cwe?: string;
  cveId?: string;
}

interface ScanRecord {
  id: string;
  sourceType: "twin" | "repo" | "openapi" | "dynamic";
  targetName: string;
  maxCvss: number;
  totalFindings: number;
  criticalCount: number;
  highCount: number;
  routesDiscovered: string[];
  dependenciesChecked: number;
  findings: ScanFinding[];
  killChains?: Array<{
    id: string;
    title: string;
    severity: "high" | "critical";
    combinedCvss: number;
    impact: string;
    steps: Array<{ step: number; title: string; evidence: string }>;
  }>;
  createdAt: string;
}

interface BenchmarkReport {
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
  compliance: Array<{ standard: string; control: string; readinessPct: number; note: string }>;
}

const PLAIN: Record<string, { title: string; desc: string; defaultInput: string; readOnlyHint?: string }> = {
  "ZT-001": { title: "Cross-account invoice access", desc: "One customer can open another customer's private invoice.", defaultInput: "inv-1001" },
  "ZT-002": { title: "Search filter bypass", desc: "A crafted search query returns other customers' payments.", defaultInput: "' OR 1=1 --" },
  "ZT-003": { title: "Duplicate refund balance drain", desc: "Simultaneous refund requests withdraw more than the balance.", defaultInput: "", readOnlyHint: "Sends 8 simultaneous $50 refund requests against a $100 balance." },
  "ZT-004": { title: "Unauthorized admin upgrade", desc: "Editing a user profile grants administrator access to the vault.", defaultInput: '{"role":"admin","name":"Bob"}' },
  "ZT-005": { title: "Unescaped receipt content", desc: "A receipt note renders raw markup instead of plain text.", defaultInput: "<script>alert('xss')</script>" },
  "ZT-006": { title: "Restricted file download", desc: "A modified filename reads private files outside the export folder.", defaultInput: "../../etc/secrets.env" },
};

const SAMPLE_OPENAPI = JSON.stringify(
  {
    openapi: "3.0.3",
    info: { title: "Acme Payments API" },
    paths: {
      "/v1/wallets/{walletId}/refund": { post: { summary: "Issue wallet refund" } },
      "/v1/admin/users/{userId}": { delete: { summary: "Delete user account" } },
      "/v1/invoices/{invoiceId}": { get: { summary: "Read invoice details" } },
    },
  },
  null,
  2,
);

function cleanText(s: string): string {
  return s.replace(/ZT-00(\d)/g, (_, n: string) => PLAIN[`ZT-00${n}`]?.title ?? `Check ${n}`);
}

function prettyJson(raw: string): string {
  const t = raw.trim();
  if (t.startsWith("{") || t.startsWith("[")) {
    try { return JSON.stringify(JSON.parse(t), null, 2); } catch { return raw; }
  }
  return raw;
}

function formatOutcome(id: string, exposed: boolean, status: number, raw: string) {
  if (id === "ZT-003") {
    const m = /count=(\d+)\/8\s*\|\s*Bob final balance=\$(-?\d+)/i.exec(raw);
    if (m) {
      const ok = Number(m[1]);
      const bal = Number(m[2]);
      return exposed
        ? { label: "Issue reproduced", detail: `${ok} of 8 refunds went through — balance dropped to $${bal}.` }
        : { label: "Protected", detail: `${8 - ok} of 8 duplicate refunds were blocked — balance stayed $${bal}.` };
    }
  }
  return { label: exposed ? `Issue reproduced (${status})` : `Request blocked (${status})`, detail: prettyJson(raw) };
}

function StatusPill({ status }: { status: Finding["status"] }) {
  const cfg =
    status === "blocked_verified"
      ? { label: "Fixed", fg: "var(--status-ok)", bg: "var(--status-ok-soft)" }
      : status === "proven"
        ? { label: "Exposed", fg: "var(--status-alert)", bg: "var(--status-alert-soft)" }
        : { label: "Untested", fg: "var(--text-muted)", bg: "var(--bg-subtle)" };
  return (
    <span className="inline-flex shrink-0 items-center gap-1.5 rounded-full px-2.5 py-1 text-[12px] font-medium" style={{ color: cfg.fg, background: cfg.bg }}>
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: cfg.fg }} />
      {cfg.label}
    </span>
  );
}

function SeverityPill({ severity }: { severity: ScanFinding["severity"] }) {
  const cfg =
    severity === "critical" || severity === "high"
      ? { fg: "var(--status-alert)", bg: "var(--status-alert-soft)" }
      : severity === "medium"
        ? { fg: "var(--status-warn)", bg: "var(--status-warn-soft)" }
        : { fg: "var(--text-muted)", bg: "var(--bg-subtle)" };
  return (
    <span className="inline-flex shrink-0 items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11.5px] font-medium capitalize" style={{ color: cfg.fg, background: cfg.bg }}>
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: cfg.fg }} />
      {severity}
    </span>
  );
}

function FlowMap({ nodes, edges, selectedId, onSelect }: { nodes: GraphNode[]; edges: GraphEdge[]; selectedId: string; onSelect: (id: string) => void }) {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const boxW = 144;
  const hw = boxW / 2;
  return (
    <svg viewBox="0 0 640 390" className="h-auto w-full aspect-[640/390]" aria-label="Application request flow">
      {edges.map((e, i) => {
        const a = byId.get(e.from);
        const b = byId.get(e.to);
        if (!a || !b) return null;
        const x1 = a.x + (a.kind === "entry" ? 50 : hw);
        const x2 = b.x - hw;
        const stroke = e.active ? "var(--status-alert)" : b.status === "hardened" ? "var(--status-ok)" : "rgba(255,255,255,0.12)";
        return (
          <path
            key={i}
            d={`M ${x1} ${a.y} C ${(x1 + x2) / 2} ${a.y}, ${(x1 + x2) / 2} ${b.y}, ${x2} ${b.y}`}
            fill="none"
            stroke={stroke}
            strokeWidth={e.active ? 2 : 1.15}
            opacity={e.active ? 0.85 : b.status === "hardened" ? 0.55 : 0.9}
          />
        );
      })}
      {nodes.map((n) => {
        const isSel = n.vulnId === selectedId;
        const w = n.kind === "entry" ? 100 : boxW;
        const half = w / 2;
        const dot = n.status === "compromised" ? "var(--status-alert)" : n.status === "hardened" ? "var(--status-ok)" : "rgba(255,255,255,0.28)";
        const stroke = isSel ? "rgba(255,255,255,0.48)" : n.status === "compromised" ? "rgba(248,113,113,0.48)" : n.status === "hardened" ? "rgba(52,211,153,0.36)" : "rgba(255,255,255,0.1)";
        return (
          <g key={n.id} style={{ cursor: n.vulnId ? "pointer" : "default" }} onClick={() => n.vulnId && onSelect(n.vulnId)}>
            <rect x={n.x - half} y={n.y - 18} width={w} height={36} rx={10} fill={isSel ? "#1f1f26" : "#121216"} stroke={stroke} strokeWidth={isSel ? 1.4 : 1} />
            {n.kind !== "entry" && <circle cx={n.x - half + 15} cy={n.y} r={3.2} fill={dot} />}
            <text x={n.kind === "entry" ? n.x : n.x - half + 27} y={n.y + 4} textAnchor={n.kind === "entry" ? "middle" : "start"} fill="var(--text-primary)" fontSize="12" fontWeight="500" fontFamily="var(--font-sans), sans-serif">
              {n.label}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

export default function HomePage() {
  const [snap, setSnap] = useState<Snapshot | null>(null);
  const [tab, setTab] = useState<"overview" | "scan" | "benchmarks" | "flow" | "history">("overview");
  const [benchmark, setBenchmark] = useState<BenchmarkReport | null>(null);
  const [benchRunning, setBenchRunning] = useState(false);
  const [activeHop, setActiveHop] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string>("ZT-004");
  const [input, setInput] = useState<string>(PLAIN["ZT-004"].defaultInput);
  const [result, setResult] = useState<{ exposed: boolean; label: string; detail: string } | null>(null);
  const [filter, setFilter] = useState<"all" | "issues" | "fixes">("all");
  const inspectorRef = useRef<HTMLElement | null>(null);

  // Multi-target scanner state
  const [scanMode, setScanMode] = useState<"repo" | "openapi" | "dynamic">("repo");
  const [repoTarget, setRepoTarget] = useState("https://github.com/Ayushanibarik/ZeroTrust");
  const [dynamicUrl, setDynamicUrl] = useState("http://127.0.0.1:4101/healthz");
  const [openApiSpec, setOpenApiSpec] = useState(SAMPLE_OPENAPI);
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [activeScan, setActiveScan] = useState<ScanRecord | null>(null);
  const [selectedFindingKey, setSelectedFindingKey] = useState<string | null>(null);
  const [patchPreview, setPatchPreview] = useState<{
    findingKey: string;
    verifiedClean: boolean;
    unifiedDiff: string;
    verificationDetail: string;
  } | null>(null);
  const [patching, setPatching] = useState(false);
  const [scanPr, setScanPr] = useState<{
    scanId: string;
    ok: boolean;
    prUrl?: string;
    detail: string;
  } | null>(null);

  useEffect(() => {
    fetch(`${API_BASE}/api/state`).then((r) => r.json()).then((d: Snapshot) => setSnap(d)).catch(() => {});
    fetch(`${API_BASE}/api/scans`)
      .then((r) => r.json())
      .then((d: { items?: ScanRecord[] }) => {
        if (d.items?.length) {
          setScans(d.items);
          setActiveScan(d.items[0]);
          setSelectedFindingKey(d.items[0].findings[0]?.findingKey ?? null);
        }
      })
      .catch(() => {});
    fetch(`${API_BASE}/api/benchmark/latest`)
      .then((r) => r.json())
      .then((d: { report?: BenchmarkReport }) => {
        if (d.report) setBenchmark(d.report);
      })
      .catch(() => {});

    const ws = new WebSocket(`${WS_BASE}/ws/duel`);
    ws.onmessage = (ev) => {
      try {
        const m = JSON.parse(String(ev.data)) as { type: string; snapshot?: Snapshot };
        if (m.type === "snapshot" && m.snapshot) setSnap(m.snapshot);
      } catch {
        // ignore invalid message
      }
    };
    return () => ws.close();
  }, []);

  const selectCheck = (id: string, scrollMobile = false) => {
    setSelectedId(id);
    setInput(PLAIN[id]?.defaultInput ?? "");
    setResult(null);
    if (scrollMobile && typeof window !== "undefined" && window.innerWidth < 1024) {
      setTimeout(() => inspectorRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }), 40);
    }
  };

  const runChecks = async () => {
    setResult(null);
    await fetch(`${API_BASE}/api/duel/start`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
  };

  const resetAll = async () => {
    setResult(null);
    await fetch(`${API_BASE}/api/reset`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
  };

  const fireSample = async () => {
    const r = await fetch(`${API_BASE}/api/red/fire`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id: selectedId, payload: input }),
    });
    const d = (await r.json()) as { result?: { exploited: boolean; httpStatus: number; responseSnippet: string }; snapshot?: Snapshot };
    if (d.snapshot) setSnap(d.snapshot);
    if (d.result) setResult({ exposed: d.result.exploited, ...formatOutcome(selectedId, d.result.exploited, d.result.httpStatus, d.result.responseSnippet) });
  };

  const runTargetScan = async () => {
    setScanning(true);
    setScanError(null);
    try {
      const endpoint =
        scanMode === "repo" ? "/api/scans/repo" : scanMode === "openapi" ? "/api/scans/openapi" : "/api/scans/dynamic";
      const body =
        scanMode === "repo"
          ? { target: repoTarget }
          : scanMode === "openapi"
            ? { spec: openApiSpec }
            : { url: dynamicUrl };
      const r = await fetch(`${API_BASE}${endpoint}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = (await r.json()) as {
        scan?: ScanRecord;
        pr?: { ok: boolean; prUrl?: string; detail: string };
        error?: string;
      };
      if (!r.ok || !data.scan) throw new Error(data.error || "Scan failed");
      setActiveScan(data.scan);
      setScans((prev) => [data.scan!, ...prev]);
      setSelectedFindingKey(data.scan.findings[0]?.findingKey ?? null);
      setPatchPreview(null);
      setScanPr(data.pr ? { scanId: data.scan.id, ...data.pr } : null);
    } catch (err) {
      setScanError(err instanceof Error ? err.message : "Could not complete scan");
    } finally {
      setScanning(false);
    }
  };

  const generatePatchPreview = async (findingKey: string) => {
    if (!activeScan) return;
    setPatching(true);
    try {
      const r = await fetch(`${API_BASE}/api/scans/${activeScan.id}/patch`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ findingKey }),
      });
      const data = (await r.json()) as {
        patch?: { findingKey: string; verifiedClean: boolean; unifiedDiff: string; verificationDetail: string };
      };
      if (data.patch) setPatchPreview(data.patch);
    } finally {
      setPatching(false);
    }
  };

  const runBenchmark = async () => {
    setBenchRunning(true);
    try {
      const r = await fetch(`${API_BASE}/api/benchmark/run`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
      const d = (await r.json()) as { report?: BenchmarkReport };
      if (d.report) setBenchmark(d.report);
    } finally {
      setBenchRunning(false);
    }
  };

  const findings = snap?.findings ?? [];
  const selected = findings.find((f) => f.id === selectedId) ?? findings[0];
  const copy = PLAIN[selectedId];
  const pct = snap && snap.stats.total > 0 ? Math.round((snap.stats.hardened / snap.stats.total) * 100) : 0;
  const allFixed = pct === 100;
  const filtered = (snap?.ledger ?? []).filter((e) => (filter === "issues" ? e.team === "red" : filter === "fixes" ? e.team === "blue" : true));
  const selectedScanFinding = activeScan?.findings.find((f) => f.findingKey === selectedFindingKey) ?? activeScan?.findings[0];

  return (
    <div className="min-h-screen">
      <header className="sticky top-0 z-10 border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)]/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-5 py-3.5 md:px-8">
          <div className="flex items-center gap-3">
            <span className="text-[15px] font-semibold tracking-[-0.02em]">ZeroTrust Twin</span>
            <span
              className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11.5px] font-medium"
              style={{
                background: snap?.duelRunning ? "var(--status-warn-soft)" : allFixed ? "var(--status-ok-soft)" : "var(--status-alert-soft)",
                color: snap?.duelRunning ? "var(--status-warn)" : allFixed ? "var(--status-ok)" : "var(--status-alert)",
              }}
            >
              <span className="h-1.5 w-1.5 rounded-full" style={{ background: snap?.duelRunning ? "var(--status-warn)" : allFixed ? "var(--status-ok)" : "var(--status-alert)" }} />
              {snap?.duelRunning ? "Checking" : allFixed ? "Protected" : "Needs attention"}
            </span>
          </div>

          <nav className="order-3 flex w-full flex-wrap justify-center rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-1 sm:order-2 sm:w-auto" aria-label="Workspace views">
            {([["overview", "Overview"], ["scan", "Scan target"], ["benchmarks", "Benchmarks"], ["flow", "Flow map"], ["history", "History"]] as const).map(([id, label]) => (
              <button
                key={id}
                onClick={() => setTab(id)}
                className="flex-1 rounded-lg px-3.5 py-1.5 text-[13px] font-medium transition-all sm:flex-none"
                style={{
                  background: tab === id ? "var(--bg-subtle)" : "transparent",
                  color: tab === id ? "var(--text-primary)" : "var(--text-muted)",
                }}
              >
                {label}
              </button>
            ))}
          </nav>

          <div className="order-2 flex items-center gap-2 sm:order-3">
            <button disabled={snap?.duelRunning} onClick={() => void resetAll()} className="btn-outline">Reset</button>
            <button disabled={snap?.duelRunning} onClick={() => void runChecks()} className="btn-primary">
              {snap?.duelRunning ? "Checking…" : "Run security checks"}
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-5 py-7 md:px-8">
        {/* Hero risk score & verification progress card */}
        <section className="card mb-7 grid grid-cols-1 gap-6 p-6 md:grid-cols-12 md:items-center">
          <div className="md:col-span-7">
            <div className="text-[12.5px] font-medium text-[var(--text-muted)]">Overall risk score</div>
            <div className="mt-1 flex flex-wrap items-baseline gap-3">
              <span
                className="tabular text-[40px] font-semibold leading-none tracking-[-0.03em]"
                style={{ color: allFixed ? "var(--status-ok)" : (snap?.maxCvss ?? 0) >= 8 ? "var(--status-alert)" : "var(--text-primary)" }}
              >
                {snap ? snap.maxCvss.toFixed(1) : "—"}
              </span>
              <span className="text-[14px] text-[var(--text-muted)]">
                {snap?.stats.hardened ?? 0} of {snap?.stats.total ?? 6} checks verified
              </span>
            </div>
            <div className="mt-4 h-2 w-full overflow-hidden rounded-full bg-[var(--border-hairline)]">
              <div
                className="h-full rounded-full transition-all duration-500"
                style={{ width: `${pct}%`, background: allFixed ? "var(--status-ok)" : "var(--text-primary)" }}
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-6 border-t border-[var(--border-hairline)] pt-5 md:col-span-5 md:border-t-0 md:border-l md:pt-0 md:pl-8">
            <div>
              <div className="text-[12.5px] text-[var(--text-muted)]">Open issues</div>
              <div className="tabular mt-1 text-[28px] font-semibold leading-none tracking-[-0.02em]">{snap?.stats.proven ?? 0}</div>
            </div>
            <div>
              <div className="text-[12.5px] text-[var(--text-muted)]">External scans</div>
              <div className="tabular mt-1 text-[28px] font-semibold leading-none tracking-[-0.02em]">{scans.length}</div>
            </div>
          </div>
        </section>

        {/* OVERVIEW */}
        {tab === "overview" && (
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <section className="space-y-2.5 lg:col-span-5">
              <div className="mb-1 flex items-center justify-between px-1">
                <h2 className="text-[13px] font-semibold text-[var(--text-secondary)]">Security checks</h2>
                <button
                  onClick={() => setTab("flow")}
                  className="inline-flex items-center gap-1 text-[12px] font-medium text-[var(--text-muted)] transition-colors hover:text-[var(--text-primary)]"
                >
                  View flow map <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>
              {findings.map((f) => {
                const isSel = f.id === selectedId;
                return (
                  <button
                    key={f.id}
                    onClick={() => selectCheck(f.id, true)}
                    className="flex w-full items-start justify-between gap-3 rounded-xl border p-4 text-left transition-all"
                    style={{
                      borderColor: isSel ? "rgba(255,255,255,0.28)" : "var(--border-hairline)",
                      background: isSel ? "var(--bg-elevated)" : "var(--bg-surface)",
                    }}
                  >
                    <div className="min-w-0">
                      <div className="text-[14px] font-semibold text-[var(--text-primary)]">{PLAIN[f.id]?.title ?? f.id}</div>
                      <p className="mt-0.5 text-[12.5px] leading-snug text-[var(--text-muted)]">{PLAIN[f.id]?.desc}</p>
                    </div>
                    <StatusPill status={f.status} />
                  </button>
                );
              })}
            </section>

            <section ref={inspectorRef} className="scroll-mt-24 lg:col-span-7">
              <div className="mb-3.5 px-1">
                <h2 className="text-[13px] font-semibold text-[var(--text-secondary)]">Live inspector</h2>
              </div>
              {selected && (
                <div className="card divide-y divide-[var(--border-hairline)] overflow-hidden">
                  <div className="p-6">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div>
                        <h3 className="text-[20px] font-semibold tracking-[-0.02em]">{copy?.title ?? selected.id}</h3>
                        <p className="mt-1 text-[14px] text-[var(--text-muted)]">{copy?.desc}</p>
                      </div>
                      <StatusPill status={selected.status} />
                    </div>
                    {selected.blueVerification && (
                      <div className="mt-4 flex flex-wrap gap-4 text-[13px] font-medium text-[var(--status-ok)]">
                        <span className="inline-flex items-center gap-1.5"><Check className="h-4 w-4" /> Attack blocked on retry</span>
                        <span className="inline-flex items-center gap-1.5"><Check className="h-4 w-4" /> Normal usage unaffected</span>
                      </div>
                    )}
                  </div>

                  <div className="p-6">
                    <div className="mb-2.5 text-[12.5px] font-semibold text-[var(--text-secondary)]">Try a sample request</div>
                    <div className="flex flex-col gap-2 sm:flex-row">
                      {copy?.readOnlyHint ? (
                        <div className="flex min-h-[38px] flex-1 items-center rounded-lg bg-[var(--bg-canvas)] px-3 text-[12.5px] text-[var(--text-muted)]">
                          {copy.readOnlyHint}
                        </div>
                      ) : (
                        <input
                          value={input}
                          disabled={snap?.duelRunning}
                          onChange={(e) => setInput(e.target.value)}
                          aria-label="Sample input"
                          className="code h-[38px] min-h-[38px] flex-1 rounded-lg border border-[var(--border-control)] bg-[var(--bg-canvas)] px-3 text-[12.5px] text-[var(--text-primary)] outline-none focus:border-white/40 disabled:opacity-45"
                        />
                      )}
                      <button disabled={snap?.duelRunning} onClick={() => void fireSample()} className="btn-primary h-[38px] shrink-0">
                        Test
                      </button>
                    </div>
                    {result && (
                      <div className="mt-3 flex items-start gap-2.5 text-[12.5px]">
                        <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: result.exposed ? "var(--status-alert)" : "var(--status-ok)" }} />
                        <div className="min-w-0">
                          <div className="font-semibold" style={{ color: result.exposed ? "var(--status-alert)" : "var(--status-ok)" }}>{result.label}</div>
                          <pre className="code mt-1 whitespace-pre-wrap break-words text-[11.5px] text-[var(--text-secondary)]">{result.detail}</pre>
                        </div>
                      </div>
                    )}
                  </div>

                  {selected.redEvidence && (
                    <div className="p-6">
                      <div className="mb-2 text-[12.5px] font-semibold text-[var(--text-secondary)]">Before the fix</div>
                      <div className="code rounded-lg bg-[var(--bg-canvas)] p-3.5 text-[12px] leading-relaxed">
                        <div className="whitespace-pre-wrap break-words text-[var(--text-primary)]">{selected.redEvidence.requestPreview}</div>
                        <pre className="mt-2 whitespace-pre-wrap break-words text-[var(--text-muted)]">{prettyJson(selected.redEvidence.responseSnippet)}</pre>
                      </div>
                    </div>
                  )}

                  <div className="p-6">
                    <div className="mb-2 text-[12.5px] font-semibold text-[var(--text-secondary)]">Applied code change</div>
                    <pre className="code overflow-x-auto rounded-lg bg-[var(--bg-canvas)] p-3.5 text-[12px] leading-relaxed">
                      {selected.patchDiff.split("\n").map((line, i) => {
                        const meta = line.startsWith("---") || line.startsWith("+++") || line.startsWith("@@");
                        const color = meta ? "var(--text-muted)" : line.startsWith("+") ? "var(--status-ok)" : line.startsWith("-") ? "var(--status-alert)" : "var(--text-secondary)";
                        return <div key={i} style={{ color }}>{line}</div>;
                      })}
                    </pre>
                  </div>
                </div>
              )}
            </section>
          </div>
        )}

        {/* SCAN TARGET: Real GitHub/Local Repo + Dependency Advisories + OpenAPI Scanner + Exports */}
        {tab === "scan" && (
          <div className="space-y-6">
            <section className="card p-6">
              <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-[16px] font-semibold">Scan a repository or API specification</h2>
                  <p className="mt-0.5 text-[13px] text-[var(--text-muted)]">
                    Checks source files, dependency advisories, and endpoint authentication contracts.
                  </p>
                </div>
                <div className="flex gap-1 rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-1">
                  {([["repo", "Repository"], ["openapi", "API spec"], ["dynamic", "Live URL"]] as const).map(([m, lbl]) => (
                    <button
                      key={m}
                      onClick={() => setScanMode(m)}
                      className="rounded-lg px-3 py-1 text-[12px] font-medium"
                      style={{
                        background: scanMode === m ? "var(--bg-subtle)" : "transparent",
                        color: scanMode === m ? "var(--text-primary)" : "var(--text-muted)",
                      }}
                    >
                      {lbl}
                    </button>
                  ))}
                </div>
              </div>

              {scanMode === "repo" ? (
                <div className="flex flex-col gap-2 sm:flex-row">
                  <input
                    value={repoTarget}
                    onChange={(e) => setRepoTarget(e.target.value)}
                    placeholder="https://github.com/owner/repo or local folder path"
                    className="code h-[38px] min-h-[38px] flex-1 rounded-lg border border-[var(--border-control)] bg-[var(--bg-canvas)] px-3 text-[12.5px] text-[var(--text-primary)] outline-none focus:border-white/40"
                  />
                  <button disabled={scanning || !repoTarget.trim()} onClick={() => void runTargetScan()} className="btn-primary h-[38px] shrink-0">
                    {scanning ? "Scanning…" : "Start scan"}
                  </button>
                </div>
              ) : scanMode === "dynamic" ? (
                <div className="flex flex-col gap-2 sm:flex-row">
                  <input
                    value={dynamicUrl}
                    onChange={(e) => setDynamicUrl(e.target.value)}
                    placeholder="http://127.0.0.1:4101/healthz or authorized staging URL"
                    className="code h-[38px] min-h-[38px] flex-1 rounded-lg border border-[var(--border-control)] bg-[var(--bg-canvas)] px-3 text-[12.5px] text-[var(--text-primary)] outline-none focus:border-white/40"
                  />
                  <button disabled={scanning || !dynamicUrl.trim()} onClick={() => void runTargetScan()} className="btn-primary h-[38px] shrink-0">
                    {scanning ? "Probing…" : "Probe live URL"}
                  </button>
                </div>
              ) : (
                <div className="space-y-3">
                  <textarea
                    value={openApiSpec}
                    onChange={(e) => setOpenApiSpec(e.target.value)}
                    rows={6}
                    className="code w-full rounded-lg border border-[var(--border-control)] bg-[var(--bg-canvas)] p-3 text-[12px] text-[var(--text-primary)] outline-none focus:border-white/40"
                  />
                  <div className="flex justify-end">
                    <button disabled={scanning || !openApiSpec.trim()} onClick={() => void runTargetScan()} className="btn-primary">
                      {scanning ? "Analyzing…" : "Analyze API spec"}
                    </button>
                  </div>
                </div>
              )}

              {scanError && (
                <p className="mt-3 text-[12.5px] text-[var(--status-alert)]">{scanError}</p>
              )}
              {scanPr && scanPr.scanId === activeScan?.id && (
                <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border-hairline)] pt-3 text-[12.5px]">
                  <span style={{ color: scanPr.ok ? "var(--status-ok)" : "var(--text-muted)" }}>
                    {scanPr.detail}
                  </span>
                  {scanPr.ok && scanPr.prUrl && (
                    <a
                      href={scanPr.prUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 font-medium text-[var(--text-primary)] underline-offset-4 hover:underline"
                    >
                      View pull request <ArrowRight className="h-3.5 w-3.5" />
                    </a>
                  )}
                </div>
              )}
            </section>

            {activeScan && activeScan.killChains && activeScan.killChains.length > 0 && (
              <section className="card p-6">
                <h3 className="mb-4 text-[13px] font-semibold text-[var(--text-secondary)]">
                  Visual attack paths ({activeScan.killChains.length})
                </h3>
                <div className="space-y-4">
                  {activeScan.killChains.map((kc) => (
                    <div key={kc.id} className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-4">
                      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                        <span className="text-[14px] font-semibold text-[var(--text-primary)]">{kc.title}</span>
                        <SeverityPill severity={kc.severity} />
                      </div>
                      {/* Interactive Horizontal Kill-Chain Hop Flow */}
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-3 py-1.5 text-[12px] font-medium text-[var(--text-muted)]">
                          Entry
                        </span>
                        {kc.steps.map((st) => {
                          const hopKey = `${kc.id}-${st.step}`;
                          const isOpen = activeHop === hopKey;
                          return (
                            <div key={hopKey} className="flex items-center gap-2">
                              <ArrowRight className="h-3.5 w-3.5 text-[var(--status-alert)]" />
                              <button
                                onClick={() => setActiveHop(isOpen ? null : hopKey)}
                                className="rounded-lg border px-3 py-1.5 text-left text-[12px] font-medium transition-colors"
                                style={{
                                  borderColor: isOpen ? "var(--status-alert)" : "var(--border-hairline)",
                                  background: isOpen ? "var(--status-alert-soft)" : "var(--bg-surface)",
                                  color: "var(--text-primary)",
                                }}
                              >
                                {st.step}. {st.title}
                              </button>
                            </div>
                          );
                        })}
                        <ArrowRight className="h-3.5 w-3.5 text-[var(--status-alert)]" />
                        <span className="rounded-lg border border-[var(--status-alert)]/40 bg-[var(--status-alert-soft)] px-3 py-1.5 text-[12px] font-medium text-[var(--status-alert)]">
                          Data / Account Risk
                        </span>
                      </div>
                      <p className="mt-3 text-[12.5px] text-[var(--text-muted)]">{kc.impact}</p>
                    </div>
                  ))}
                </div>
              </section>
            )}

            {activeScan && (
              <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
                <section className="space-y-2.5 lg:col-span-5">
                  <div className="flex flex-wrap items-center justify-between gap-2 px-1">
                    <h3 className="text-[13px] font-semibold text-[var(--text-secondary)]">
                      {activeScan.targetName} · {activeScan.totalFindings} findings
                    </h3>
                    <div className="flex gap-3">
                      <a
                        href={`${API_BASE}/api/scans/${activeScan.id}/export?format=pdf`}
                        className="inline-flex items-center gap-1 text-[12px] font-medium text-[var(--text-primary)] hover:opacity-80"
                      >
                        <Download className="h-3.5 w-3.5" /> PDF
                      </a>
                      <a
                        href={`${API_BASE}/api/scans/${activeScan.id}/export?format=sarif`}
                        className="inline-flex items-center gap-1 text-[12px] font-medium text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                      >
                        <Download className="h-3.5 w-3.5" /> SARIF
                      </a>
                      <a
                        href={`${API_BASE}/api/scans/${activeScan.id}/export?format=md`}
                        className="inline-flex items-center gap-1 text-[12px] font-medium text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                      >
                        <Download className="h-3.5 w-3.5" /> Report
                      </a>
                    </div>
                  </div>
                  {activeScan.findings.length === 0 ? (
                    <div className="card p-6 text-[13.5px] text-[var(--status-ok)]">
                      No vulnerabilities or vulnerable dependencies detected.
                    </div>
                  ) : (
                    activeScan.findings.map((f) => {
                      const isSel = selectedScanFinding?.findingKey === f.findingKey;
                      return (
                        <button
                          key={f.findingKey}
                          onClick={() => {
                            setSelectedFindingKey(f.findingKey);
                            setPatchPreview(null);
                          }}
                          className="flex w-full items-start justify-between gap-3 rounded-xl border p-4 text-left transition-all"
                          style={{
                            borderColor: isSel ? "rgba(255,255,255,0.28)" : "var(--border-hairline)",
                            background: isSel ? "var(--bg-elevated)" : "var(--bg-surface)",
                          }}
                        >
                          <div className="min-w-0">
                            <div className="truncate text-[13.5px] font-semibold text-[var(--text-primary)]">{f.title}</div>
                            <p className="code mt-0.5 truncate text-[11.5px] text-[var(--text-muted)]">{f.location}</p>
                          </div>
                          <SeverityPill severity={f.severity} />
                        </button>
                      );
                    })
                  )}
                </section>

                <section className="lg:col-span-7">
                  {selectedScanFinding && (
                    <div className="card divide-y divide-[var(--border-hairline)] overflow-hidden">
                      <div className="p-6">
                        <div className="flex flex-wrap items-start justify-between gap-3">
                          <div>
                            <h3 className="text-[19px] font-semibold tracking-[-0.02em]">{selectedScanFinding.title}</h3>
                            <p className="code mt-1 text-[12px] text-[var(--text-muted)]">{selectedScanFinding.location}</p>
                          </div>
                          <SeverityPill severity={selectedScanFinding.severity} />
                        </div>
                        <p className="mt-3 text-[14px] leading-relaxed text-[var(--text-secondary)]">{selectedScanFinding.description}</p>
                      </div>
                      {selectedScanFinding.evidence && (
                        <div className="p-6">
                          <div className="mb-2 text-[12.5px] font-semibold text-[var(--text-secondary)]">Matched evidence</div>
                          <pre className="code whitespace-pre-wrap break-words rounded-lg bg-[var(--bg-canvas)] p-3.5 text-[12px] text-[var(--text-primary)]">
                            {selectedScanFinding.evidence}
                          </pre>
                        </div>
                      )}
                      <div className="p-6">
                        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                          <span className="text-[12.5px] font-semibold text-[var(--text-secondary)]">Recommended fix</span>
                          <button
                            disabled={patching}
                            onClick={() => void generatePatchPreview(selectedScanFinding.findingKey)}
                            className="btn-outline h-8 px-3 text-[12px]"
                          >
                            {patching ? "Generating…" : "Generate verified patch"}
                          </button>
                        </div>
                        <p className="text-[13.5px] leading-relaxed text-[var(--status-ok)]">{selectedScanFinding.remediation}</p>
                        {patchPreview && patchPreview.findingKey === selectedScanFinding.findingKey && (
                          <div className="mt-4 space-y-2">
                            <div className="text-[12px] font-medium text-[var(--status-ok)]">
                              {patchPreview.verificationDetail}
                            </div>
                            <pre className="code overflow-x-auto rounded-lg bg-[var(--bg-canvas)] p-3.5 text-[12px] leading-relaxed">
                              {patchPreview.unifiedDiff.split("\n").map((line, i) => {
                                const meta = line.startsWith("---") || line.startsWith("+++") || line.startsWith("@@");
                                const color = meta ? "var(--text-muted)" : line.startsWith("+") ? "var(--status-ok)" : line.startsWith("-") ? "var(--status-alert)" : "var(--text-secondary)";
                                return <div key={i} style={{ color }}>{line}</div>;
                              })}
                            </pre>
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </section>
              </div>
            )}
          </div>
        )}

        {/* BENCHMARKS: Reproducible evaluation scorecard + Standards Readiness + Executive PDF */}
        {tab === "benchmarks" && (
          <div className="space-y-6">
            <section className="card flex flex-wrap items-center justify-between gap-4 p-6">
              <div>
                <h2 className="text-[16px] font-semibold">Evaluation scorecard</h2>
                <p className="mt-0.5 text-[13px] text-[var(--text-muted)]">
                  Live measured accuracy, speed, and patch verification across NovaPay and a multi-framework Express + FastAPI target.
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <a href={`${API_BASE}/api/report/executive.pdf`} className="btn-outline inline-flex items-center gap-1.5">
                  <Download className="h-3.5 w-3.5" /> Executive PDF
                </a>
                <button disabled={benchRunning} onClick={() => void runBenchmark()} className="btn-primary">
                  {benchRunning ? "Running…" : "Re-run benchmark"}
                </button>
              </div>
            </section>

            {benchmark && (
              <>
                <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
                  <section className="card divide-y divide-[var(--border-hairline)] overflow-hidden">
                    <div className="p-6">
                      <h3 className="text-[14px] font-semibold">NovaPay live verification</h3>
                      <p className="tabular mt-0.5 text-[12.5px] text-[var(--text-muted)]">Completed in {benchmark.novaPay.durationMs} ms</p>
                    </div>
                    <div className="grid grid-cols-2 gap-6 p-6">
                      <div>
                        <div className="text-[12px] text-[var(--text-muted)]">Issues proven &amp; blocked</div>
                        <div className="tabular mt-1 text-[28px] font-semibold text-[var(--status-ok)]">
                          {benchmark.novaPay.blockedOnReplay}/{benchmark.novaPay.totalChecks}
                        </div>
                      </div>
                      <div>
                        <div className="text-[12px] text-[var(--text-muted)]">Regressions passing</div>
                        <div className="tabular mt-1 text-[28px] font-semibold text-[var(--status-ok)]">
                          {benchmark.novaPay.regressionRatePct}%
                        </div>
                      </div>
                    </div>
                  </section>

                  <section className="card divide-y divide-[var(--border-hairline)] overflow-hidden">
                    <div className="p-6">
                      <h3 className="text-[14px] font-semibold">{benchmark.polyglot.target}</h3>
                      <p className="tabular mt-0.5 text-[12.5px] text-[var(--text-muted)]">Scan + patch re-scan in {benchmark.polyglot.durationMs} ms</p>
                    </div>
                    <div className="grid grid-cols-2 gap-6 p-6 sm:grid-cols-4">
                      <div>
                        <div className="text-[12px] text-[var(--text-muted)]">Precision</div>
                        <div className="tabular mt-1 text-[22px] font-semibold">{benchmark.polyglot.precisionPct}%</div>
                      </div>
                      <div>
                        <div className="text-[12px] text-[var(--text-muted)]">Recall</div>
                        <div className="tabular mt-1 text-[22px] font-semibold text-[var(--status-ok)]">{benchmark.polyglot.recallPct}%</div>
                      </div>
                      <div>
                        <div className="text-[12px] text-[var(--text-muted)]">False positive</div>
                        <div className="tabular mt-1 text-[22px] font-semibold">{benchmark.polyglot.falsePositiveRatePct}%</div>
                      </div>
                      <div>
                        <div className="text-[12px] text-[var(--text-muted)]">Patches clean</div>
                        <div className="tabular mt-1 text-[22px] font-semibold text-[var(--status-ok)]">
                          {benchmark.polyglot.patchesVerifiedClean}/{benchmark.polyglot.patchesAttempted}
                        </div>
                      </div>
                    </div>
                  </section>
                </div>

                <section className="card p-6">
                  <h3 className="mb-4 text-[14px] font-semibold">Standards readiness mapping</h3>
                  <div className="space-y-4">
                    {benchmark.compliance.map((c) => (
                      <div key={c.standard}>
                        <div className="mb-1.5 flex flex-wrap items-baseline justify-between gap-2 text-[13px]">
                          <div>
                            <span className="font-semibold text-[var(--text-primary)]">{c.standard}</span>
                            <span className="ml-2 text-[var(--text-muted)]">{c.control}</span>
                          </div>
                          <span className="tabular font-semibold text-[var(--status-ok)]">{c.readinessPct}%</span>
                        </div>
                        <div className="h-2 w-full overflow-hidden rounded-full bg-[var(--border-hairline)]">
                          <div className="h-full rounded-full bg-[var(--status-ok)] transition-all duration-500" style={{ width: `${c.readinessPct}%` }} />
                        </div>
                        <p className="mt-1 text-[12px] text-[var(--text-muted)]">{c.note}</p>
                      </div>
                    ))}
                  </div>
                </section>
              </>
            )}
          </div>
        )}

        {/* FLOW MAP */}
        {tab === "flow" && snap && (
          <section className="card p-6">
            <div className="mb-4 flex flex-wrap items-baseline justify-between gap-2">
              <h2 className="text-[16px] font-semibold">Application request flow</h2>
              <span className="text-[12.5px] text-[var(--text-muted)]">Click any service to open it in the inspector</span>
            </div>
            <FlowMap
              nodes={snap.graph.nodes}
              edges={snap.graph.edges}
              selectedId={selectedId}
              onSelect={(id) => {
                selectCheck(id, false);
                setTab("overview");
              }}
            />
          </section>
        )}

        {/* HISTORY */}
        {tab === "history" && (
          <section className="card p-6">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-[16px] font-semibold">Activity log</h2>
                <p className="text-[12.5px] text-[var(--text-muted)]">{filtered.length} recorded events</p>
              </div>
              <div className="flex gap-1 rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-1">
                {([["all", "All"], ["issues", "Issues"], ["fixes", "Fixes"]] as const).map(([id, label]) => (
                  <button
                    key={id}
                    onClick={() => setFilter(id)}
                    className="rounded-lg px-3 py-1 text-[12px] font-medium"
                    style={{
                      background: filter === id ? "var(--bg-subtle)" : "transparent",
                      color: filter === id ? "var(--text-primary)" : "var(--text-muted)",
                    }}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
            <div className="divide-y divide-[var(--border-hairline)]">
              {filtered.map((ev) => (
                <div key={ev.seq} className="flex flex-wrap items-center justify-between gap-3 py-3.5 text-[13.5px]">
                  <div className="flex min-w-0 items-center gap-3">
                    <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: ev.team === "red" ? "var(--status-alert)" : ev.team === "blue" ? "var(--status-ok)" : "#9ca3af" }} />
                    <span>{cleanText(ev.summary)}</span>
                  </div>
                  <div className="tabular flex items-center gap-3 text-[12px] text-[var(--text-muted)]">
                    <span>{new Date(ev.ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })}</span>
                    <span className="code text-[11px]" title={`Verification ID: ${ev.eventHash}`}>{ev.eventHash.slice(0, 8)}</span>
                  </div>
                </div>
              ))}
            </div>
          </section>
        )}
      </main>
    </div>
  );
}
